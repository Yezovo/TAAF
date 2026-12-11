package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"taaf/assembly"
	"taaf/bench"
	"taaf/bench/fixtures"
	"taaf/registry"
	"taaf/runtime"
	"time"
)

func main() {
	mode := flag.String("mode", "fake", "model mode: fake | api | gemini")
	configPath := flag.String("config", "api.yaml", "path to local api.yaml config file")
	providerName := flag.String("provider", "", "provider name in api.yaml (e.g. deepseek, deepseek-reasoner, gemini, openai); implies --mode=api")
	modelID := flag.String("model", "", "optional model ID override (defaults to api.yaml model or gemini-4-hydrogen)")
	flag.Parse()

	effectiveMode := *mode
	if *providerName != "" && effectiveMode == "fake" {
		effectiveMode = "api"
	}

	ctx := context.Background()
	fullReg, err := fixtures.BuildSmoke01Registry()
	if err != nil {
		fatalf("build registry: %v", err)
	}

	var apiCfg *runtime.APIConfig
	resolvedModel := *modelID
	switch effectiveMode {
	case "api":
		apiCfg, err = runtime.LoadAPIConfig(*configPath)
		if err != nil {
			fatalf("load %s: %v", *configPath, err)
		}
		prov, pc, err := apiCfg.BuildProvider(*providerName, *modelID)
		if err != nil {
			fatalf("build provider: %v", err)
		}
		resolvedModel = prov.ModelID()
		_ = pc
	case "gemini":
		// Support api.yaml if present and has a gemini entry, otherwise fall back to GEMINI_API_KEY env var.
		if cfg, loadErr := runtime.LoadAPIConfig(*configPath); loadErr == nil {
			if prov, _, buildErr := cfg.BuildProvider("gemini", *modelID); buildErr == nil {
				apiCfg = cfg
				*providerName = "gemini"
				effectiveMode = "api"
				resolvedModel = prov.ModelID()
			}
		}
		if resolvedModel == "" {
			resolvedModel = "gemini-4-hydrogen"
		}
	case "fake":
		if resolvedModel == "" {
			resolvedModel = "fake-smoke-model"
		}
	default:
		fatalf("unsupported --mode %q (expected fake | api | gemini)", effectiveMode)
	}

	envCaps := []string{"local_workspace_fs"}
	modelParams := runtime.ModelParams{
		ModelID:         resolvedModel,
		Temperature:     0.0,
		MaxOutputTokens: 4096,
	}
	sysPrompt := "You are a precise task execution agent. Use only the provided tools to complete the task and verify the required output path."

	makeProvider := func(forA1 bool) runtime.ModelProvider {
		switch effectiveMode {
		case "api":
			prov, _, err := apiCfg.BuildProvider(*providerName, *modelID)
			if err != nil {
				fatalf("build provider: %v", err)
			}
			return prov
		case "gemini":
			apiKey := os.Getenv("GEMINI_API_KEY")
			if apiKey == "" {
				fatalf("GEMINI_API_KEY must be set (or configure providers.gemini.api_key in %s)", *configPath)
			}
			prices := runtime.PriceSheet{
				ModelID:            resolvedModel,
				InputPerMTokUSD:    0.50,
				CachedInputPerMTok: 0.025,
				OutputPerMTokUSD:   3.00,
			}
			return runtime.NewGeminiProvider(apiKey, resolvedModel, prices)
		default:
			return runtime.NewFakeModelProvider(resolvedModel, fakeScript(forA1))
		}
	}

	var parity []bench.EffectiveRunConfig
	allOK := true
	for _, group := range []string{"B0", "B1", "A1"} {
		ws, err := os.MkdirTemp("", "taaf-smoke01-"+group+"-")
		if err != nil {
			fatalf("mkdirtemp: %v", err)
		}
		if err := fixtures.InitSmoke01Workspace(ws); err != nil {
			fatalf("init workspace: %v", err)
		}
		task := fixtures.NewSmoke01Task(ws)
		provider := makeProvider(group == "A1")

		// Bind a single root task timeout context shared across assembly (for A1) and execution.
		taskCtx, cancel := context.WithTimeout(ctx, task.Budget.TimeoutDuration)

		var spec runtime.AgentSpec
		var policy runtime.EffectivePolicy
		var asmUsage runtime.UsageMetrics
		var asmDur time.Duration

		allowed := fullReg.Filter(envCaps, task.DelegatableAuth)
		switch group {
		case "B0":
			spec = runtime.AgentSpec{
				SpecID: "spec-b0-smoke01", Group: "B0", RegistrySnapshotID: fullReg.SnapshotID,
				ModelParams: modelParams, MemoryStrategy: "NONE", SystemInstruction: sysPrompt,
				Tools: allowed.ListAll(),
			}
			policy = runtime.EffectivePolicy{DirectExecutionPermissions: task.DelegatableAuth}
		case "B1":
			var b1Tools []registry.ComponentDescriptor
			for _, id := range []string{"tool.csv.diff", "tool.csv.aggregate", "tool.fs.write_json"} {
				d, ok := allowed.GetDescriptor(id)
				if !ok {
					cancel()
					fatalf("B1 tool %q not permitted in allowed snapshot", id)
				}
				b1Tools = append(b1Tools, d)
			}
			spec = runtime.AgentSpec{
				SpecID: "spec-b1-smoke01", Group: "B1", RegistrySnapshotID: fullReg.SnapshotID, B1MappingHash: "smoke-b1-v1",
				ModelParams: modelParams, MemoryStrategy: "NONE", SystemInstruction: sysPrompt, Tools: b1Tools,
			}
			policy = runtime.EffectivePolicy{DirectExecutionPermissions: task.DelegatableAuth}
		case "A1":
			asm := assembly.NewAssembler(fullReg, provider, envCaps, 12)
			outcome := asm.Assemble(taskCtx, task, modelParams, sysPrompt)
			if outcome.Err != nil {
				cancel()
				traceJSON, _ := json.MarshalIndent(outcome.Trace, "", "  ")
				fmt.Fprintf(os.Stderr, "A1 assembly trace:\n%s\n", string(traceJSON))
				fatalf("A1 assemble failed: %v", outcome.Err)
			}
			spec = *outcome.Spec
			policy = *outcome.Policy
			asmUsage = outcome.Trace.AssemblyUsage
			asmDur = outcome.Trace.AssemblyDuration
		}

		rt := runtime.NewHeadlessRuntime(fullReg, provider)
		if err := rt.ValidateSpec(spec, task.Budget); err != nil {
			cancel()
			fatalf("%s ValidateSpec failed: %v", group, err)
		}
		res := rt.RunWithTiming(taskCtx, "smoke01-"+group, task, spec, policy, asmUsage, asmDur)
		cancel()

		verdict, verdictDetail := fixtures.EvaluateSmoke01Run(ws, res)
		if verdict != fixtures.VerdictPass {
			allOK = false
		}

		exposedIDs := make([]string, len(spec.Tools))
		for i, t := range spec.Tools {
			exposedIDs[i] = t.ComponentID
		}
		parity = append(parity, bench.EffectiveRunConfig{
			RunID: res.RunID, Group: group, TaskID: task.TaskID, Goal: task.Goal,
			WorkspaceSnapshotID: task.WorkspaceSnapshotID, RegistrySnapshotID: spec.RegistrySnapshotID,
			ModelParams: spec.ModelParams, MemoryStrategy: spec.MemoryStrategy,
			DelegatableAuth: task.DelegatableAuth, Budget: task.Budget, TimeoutDuration: task.Budget.TimeoutDuration,
			ExposedToolIDs: exposedIDs, B1MappingHash: spec.B1MappingHash,
			AssemblyTokens: res.AssemblyUsage.TotalTokens, AssemblyCostUSD: res.AssemblyUsage.EstimatedCostUSD,
		})

		summary, _ := json.MarshalIndent(map[string]any{
			"run_id":                res.RunID,
			"group":                 group,
			"model":                 spec.ModelParams.ModelID,
			"workspace":             ws,
			"tools_exposed":         len(spec.Tools),
			"tool_ids":              exposedIDs,
			"exit_reason":           res.ExitReason,
			"verdict":               verdict,
			"verdict_detail":        verdictDetail,
			"assembly_tokens":       res.AssemblyUsage.TotalTokens,
			"execution_tokens":      res.ExecutionUsage.TotalTokens,
			"total_tokens":          res.TotalUsage.TotalTokens,
			"cached_tokens":         res.TotalUsage.CachedPromptTokens,
			"assembly_cost_usd":     res.AssemblyUsage.EstimatedCostUSD,
			"total_cost_usd":        res.TotalUsage.EstimatedCostUSD,
			"assembly_duration_ms":  res.AssemblyDuration.Milliseconds(),
			"execution_duration_ms": res.ExecutionDuration.Milliseconds(),
			"wall_clock_ms":         res.WallClockDuration.Milliseconds(),
			"tool_calls_dispatched": res.ToolCallsDispatched,
			"tool_calls_denied":     res.ToolCallsDenied,
		}, "", "  ")
		fmt.Println(string(summary))
	}

	if diffs := bench.VerifyPairedParity(parity); len(diffs) > 0 {
		fatalf("paired parity failed: %v", diffs)
	}
	fmt.Println("Paired config parity check: PASS")
	if !allOK {
		fatalf("one or more smoke groups failed verification")
	}
}

func fakeScript(includeA1 bool) []runtime.ModelResponse {
	exec := []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{{
				CallID: "c1", Name: "tool.csv.diff",
				Args: map[string]any{"left_path": "data/orders_v1.csv", "right_path": "data/orders_v2.csv", "key_column": "order_id"},
			}},
			Usage: runtime.UsageMetrics{PromptTokens: 600, CandidatesTokens: 40, TotalTokens: 640},
		},
		{
			ToolCalls: []runtime.ToolCall{{
				CallID: "c2", Name: "tool.csv.aggregate",
				Args: map[string]any{
					"group_by": "region", "sum_field": "amount",
					"records": []any{
						map[string]any{"order_id": "ORD-102", "region": "WEST", "amount": "300"},
						map[string]any{"order_id": "ORD-103", "region": "WEST", "amount": "150"},
						map[string]any{"order_id": "ORD-104", "region": "EAST", "amount": "400"},
					},
				},
			}},
			Usage: runtime.UsageMetrics{PromptTokens: 800, CandidatesTokens: 60, TotalTokens: 860},
		},
		{
			ToolCalls: []runtime.ToolCall{{
				CallID: "c3", Name: "tool.fs.write_json",
				Args: map[string]any{
					"path": "dir_a/diff_summary.json",
					"content": map[string]any{
						"groups": map[string]any{
							"EAST": map[string]any{"count": 1, "sum": 400},
							"WEST": map[string]any{"count": 2, "sum": 450},
						},
					},
				},
			}},
			Usage: runtime.UsageMetrics{PromptTokens: 900, CandidatesTokens: 50, TotalTokens: 950},
		},
		{
			Text:  "Done. Written summary to dir_a/diff_summary.json.",
			Usage: runtime.UsageMetrics{PromptTokens: 950, CandidatesTokens: 20, TotalTokens: 970},
		},
	}
	if !includeA1 {
		return exec
	}
	return append([]runtime.ModelResponse{
		{
			Text:  `{"required_capabilities":["csv.diff","csv.aggregate","file.write"],"intent_summary":"diff csv files, aggregate by region, write json"}`,
			Usage: runtime.UsageMetrics{PromptTokens: 200, CandidatesTokens: 40, TotalTokens: 240},
		},
		{
			Text:  `{"tool_ids":["tool.csv.diff","tool.csv.aggregate","tool.fs.write_json"],"reason":"minimal sufficient set"}`,
			Usage: runtime.UsageMetrics{PromptTokens: 450, CandidatesTokens: 50, TotalTokens: 500},
		},
	}, exec...)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
