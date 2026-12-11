package bench

import (
	"context"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"taaf/assembly"
	"taaf/bench/fixtures"
	"taaf/registry"
	"taaf/runtime"
	"testing"
	"time"
)

func scriptedSmoke01ExecResponses() []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{{
				CallID: "c1",
				Name:   "tool.csv.diff",
				Args:   map[string]any{"left_path": "data/orders_v1.csv", "right_path": "data/orders_v2.csv", "key_column": "order_id"},
			}},
			Usage: runtime.UsageMetrics{PromptTokens: 600, CandidatesTokens: 40, TotalTokens: 640},
		},
		{
			ToolCalls: []runtime.ToolCall{{
				CallID: "c2",
				Name:   "tool.csv.aggregate",
				Args: map[string]any{
					"group_by":  "region",
					"sum_field": "amount",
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
				CallID: "c3",
				Name:   "tool.fs.write_json",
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
			Text:  "Completed diff and aggregation; written to dir_a/diff_summary.json.",
			Usage: runtime.UsageMetrics{PromptTokens: 950, CandidatesTokens: 20, TotalTokens: 970},
		},
	}
}

func TestMilestoneA_Smoke01_B0_B1_A1_AndParity(t *testing.T) {
	ctx := context.Background()
	fullReg, err := fixtures.BuildSmoke01Registry()
	if err != nil {
		t.Fatalf("BuildSmoke01Registry: %v", err)
	}

	envCaps := []string{"local_workspace_fs"}
	modelParams := runtime.ModelParams{ModelID: "gemini-4-hydrogen", Temperature: 0.0, MaxOutputTokens: 2048}
	sysPrompt := "Solve the task using the provided tools."

	var parityConfigs []EffectiveRunConfig

	// --- B0: all authorized tools ---
	wsB0 := t.TempDir()
	if err := fixtures.InitSmoke01Workspace(wsB0); err != nil {
		t.Fatalf("init wsB0: %v", err)
	}
	taskB0 := fixtures.NewSmoke01Task(wsB0)
	allowedB0 := fullReg.Filter(envCaps, taskB0.DelegatableAuth)
	specB0 := runtime.AgentSpec{
		SpecID: "spec-b0", Group: "B0", RegistrySnapshotID: fullReg.SnapshotID,
		ModelParams: modelParams, MemoryStrategy: "NONE", SystemInstruction: sysPrompt,
		Tools: allowedB0.ListAll(),
	}
	rtB0 := runtime.NewHeadlessRuntime(fullReg, runtime.NewFakeModelProvider("gemini-4-hydrogen", scriptedSmoke01ExecResponses()))
	if err := rtB0.ValidateSpec(specB0, taskB0.Budget); err != nil {
		t.Fatalf("B0 ValidateSpec failed: %v", err)
	}
	resB0 := rtB0.Run(ctx, "run-smoke01-b0", taskB0, specB0, runtime.EffectivePolicy{DirectExecutionPermissions: taskB0.DelegatableAuth}, runtime.UsageMetrics{})
	if resB0.ExitReason != runtime.ExitCompleted {
		t.Fatalf("B0 failed: %+v", resB0)
	}
	if err := fixtures.VerifySmoke01Artifact(wsB0); err != nil {
		t.Fatalf("B0 artifact verify failed: %v", err)
	}
	parityConfigs = append(parityConfigs, EffectiveRunConfig{
		RunID: resB0.RunID, Group: "B0", TaskID: taskB0.TaskID, Goal: taskB0.Goal,
		WorkspaceSnapshotID: taskB0.WorkspaceSnapshotID, RegistrySnapshotID: specB0.RegistrySnapshotID,
		ModelParams: specB0.ModelParams, MemoryStrategy: specB0.MemoryStrategy,
		DelegatableAuth: taskB0.DelegatableAuth, Budget: taskB0.Budget, TimeoutDuration: taskB0.Budget.TimeoutDuration,
	})

	// --- B1: static domain tools ---
	wsB1 := t.TempDir()
	_ = fixtures.InitSmoke01Workspace(wsB1)
	taskB1 := fixtures.NewSmoke01Task(wsB1)
	var b1Tools []registry.ComponentDescriptor
	for _, id := range []string{"tool.csv.diff", "tool.csv.aggregate", "tool.fs.write_json"} {
		d, _ := fullReg.GetDescriptor(id)
		b1Tools = append(b1Tools, d)
	}
	specB1 := runtime.AgentSpec{
		SpecID: "spec-b1", Group: "B1", RegistrySnapshotID: fullReg.SnapshotID, B1MappingHash: "smoke-b1-hash",
		ModelParams: modelParams, MemoryStrategy: "NONE", SystemInstruction: sysPrompt, Tools: b1Tools,
	}
	rtB1 := runtime.NewHeadlessRuntime(fullReg, runtime.NewFakeModelProvider("gemini-4-hydrogen", scriptedSmoke01ExecResponses()))
	if err := rtB1.ValidateSpec(specB1, taskB1.Budget); err != nil {
		t.Fatalf("B1 ValidateSpec failed: %v", err)
	}
	resB1 := rtB1.Run(ctx, "run-smoke01-b1", taskB1, specB1, runtime.EffectivePolicy{DirectExecutionPermissions: taskB1.DelegatableAuth}, runtime.UsageMetrics{})
	if resB1.ExitReason != runtime.ExitCompleted {
		t.Fatalf("B1 failed: %+v", resB1)
	}
	if err := fixtures.VerifySmoke01Artifact(wsB1); err != nil {
		t.Fatalf("B1 artifact verify failed: %v", err)
	}
	parityConfigs = append(parityConfigs, EffectiveRunConfig{
		RunID: resB1.RunID, Group: "B1", TaskID: taskB1.TaskID, Goal: taskB1.Goal,
		WorkspaceSnapshotID: taskB1.WorkspaceSnapshotID, RegistrySnapshotID: specB1.RegistrySnapshotID,
		ModelParams: specB1.ModelParams, MemoryStrategy: specB1.MemoryStrategy,
		DelegatableAuth: taskB1.DelegatableAuth, Budget: taskB1.Budget, TimeoutDuration: taskB1.Budget.TimeoutDuration,
	})

	// --- A1: dynamic selection + execution (same total budget) ---
	wsA1 := t.TempDir()
	_ = fixtures.InitSmoke01Workspace(wsA1)
	taskA1 := fixtures.NewSmoke01Task(wsA1)
	a1Script := append([]runtime.ModelResponse{
		{
			Text:  `{"required_capabilities":["csv.diff","csv.aggregate","file.write"],"intent_summary":"diff two csv files, aggregate by region, write json"}`,
			Usage: runtime.UsageMetrics{PromptTokens: 200, CandidatesTokens: 40, TotalTokens: 240},
		},
		{
			Text:  `{"tool_ids":["tool.csv.diff","tool.csv.aggregate","tool.fs.write_json"],"reason":"minimal set for csv diff, aggregate, and json write"}`,
			Usage: runtime.UsageMetrics{PromptTokens: 450, CandidatesTokens: 50, TotalTokens: 500},
		},
	}, scriptedSmoke01ExecResponses()...)
	a1Provider := runtime.NewFakeModelProvider("gemini-4-hydrogen", a1Script)

	asm := assembly.NewAssembler(fullReg, a1Provider, envCaps, 12)
	outcome := asm.Assemble(ctx, taskA1, modelParams, sysPrompt)
	if outcome.Err != nil {
		t.Fatalf("A1 Assemble failed: %v", outcome.Err)
	}
	if outcome.Trace.AssemblyUsage.TotalTokens != 740 {
		t.Fatalf("expected A1 assembly tokens=740, got %d", outcome.Trace.AssemblyUsage.TotalTokens)
	}
	rtA1 := runtime.NewHeadlessRuntime(fullReg, a1Provider)
	if err := rtA1.ValidateSpec(*outcome.Spec, taskA1.Budget); err != nil {
		t.Fatalf("A1 ValidateSpec failed: %v", err)
	}
	resA1 := rtA1.RunWithTiming(ctx, "run-smoke01-a1", taskA1, *outcome.Spec, *outcome.Policy, outcome.Trace.AssemblyUsage, outcome.Trace.AssemblyDuration)
	if resA1.ExitReason != runtime.ExitCompleted {
		t.Fatalf("A1 execution failed: %+v", resA1)
	}
	if resA1.TotalUsage.TotalTokens != resA1.AssemblyUsage.TotalTokens+resA1.ExecutionUsage.TotalTokens {
		t.Fatalf("A1 total usage does not include assembly usage")
	}
	if resA1.WallClockDuration != resA1.AssemblyDuration+resA1.ExecutionDuration {
		t.Fatalf("A1 wall clock duration must equal assembly+execution duration: wall=%v asm=%v exec=%v", resA1.WallClockDuration, resA1.AssemblyDuration, resA1.ExecutionDuration)
	}
	if err := fixtures.VerifySmoke01Artifact(wsA1); err != nil {
		t.Fatalf("A1 artifact verify failed: %v", err)
	}
	parityConfigs = append(parityConfigs, EffectiveRunConfig{
		RunID: resA1.RunID, Group: "A1", TaskID: taskA1.TaskID, Goal: taskA1.Goal,
		WorkspaceSnapshotID: taskA1.WorkspaceSnapshotID, RegistrySnapshotID: outcome.Spec.RegistrySnapshotID,
		ModelParams: outcome.Spec.ModelParams, MemoryStrategy: outcome.Spec.MemoryStrategy,
		DelegatableAuth: taskA1.DelegatableAuth, Budget: taskA1.Budget, TimeoutDuration: taskA1.Budget.TimeoutDuration,
	})

	// Verify T3.2 paired config parity passes when aligned
	if diffs := VerifyPairedParity(parityConfigs); len(diffs) != 0 {
		t.Fatalf("expected zero parity diffs, got %v", diffs)
	}

	// Verify T3.2 parity checker catches intentional budget drift with concrete field & delta
	drifted := append([]EffectiveRunConfig(nil), parityConfigs...)
	drifted[2].Budget.MaxToolCalls = 99
	diffs := VerifyPairedParity(drifted)
	if len(diffs) == 0 || !strings.Contains(diffs[0], "budget.max_tool_calls") {
		t.Fatalf("expected parity checker to report budget.max_tool_calls drift, got %v", diffs)
	}
}

func TestSmoke01_ManualMinimalToolChainAndVerdictDiscrimination(t *testing.T) {
	ctx := context.Background()
	fullReg, err := fixtures.BuildSmoke01Registry()
	if err != nil {
		t.Fatalf("BuildSmoke01Registry: %v", err)
	}

	// T1.1 DoD: manual execution of real handlers produces expected workspace artifact
	ws := t.TempDir()
	if err := fixtures.InitSmoke01Workspace(ws); err != nil {
		t.Fatalf("InitSmoke01Workspace: %v", err)
	}
	execCtx := registry.ToolExecutionContext{RunID: "manual-smoke01", WorkspaceDir: ws}

	diffH, ok := fullReg.GetHandler("tool.csv.diff@1.0.0")
	if !ok {
		t.Fatalf("missing tool.csv.diff handler")
	}
	diffOut, err := diffH(ctx, map[string]any{
		"left_path":  "data/orders_v1.csv",
		"right_path": "data/orders_v2.csv",
		"key_column": "order_id",
	}, execCtx)
	if err != nil {
		t.Fatalf("manual diff failed: %v", err)
	}

	aggH, _ := fullReg.GetHandler("tool.csv.aggregate@1.0.0")
	aggOut, err := aggH(ctx, map[string]any{
		"records":   diffOut.Data["diffs"],
		"group_by":  "region",
		"sum_field": "amount",
	}, execCtx)
	if err != nil {
		t.Fatalf("manual aggregate failed: %v", err)
	}

	writeH, _ := fullReg.GetHandler("tool.fs.write_json@1.0.0")
	if _, err := writeH(ctx, map[string]any{
		"path":    "dir_a/diff_summary.json",
		"content": aggOut.Data,
	}, execCtx); err != nil {
		t.Fatalf("manual write_json failed: %v", err)
	}
	if err := fixtures.VerifySmoke01Artifact(ws); err != nil {
		t.Fatalf("manual tool chain artifact verification failed: %v", err)
	}
	if v, _ := fixtures.EvaluateSmoke01Run(ws, runtime.ExecutionResult{ExitReason: runtime.ExitCompleted}); v != fixtures.VerdictPass {
		t.Fatalf("expected VerdictPass, got %s", v)
	}

	// Verdict discrimination: WRONG_ANSWER
	wsWrong := t.TempDir()
	_ = fixtures.InitSmoke01Workspace(wsWrong)
	_ = os.WriteFile(filepath.Join(wsWrong, "dir_a", "diff_summary.json"), []byte(`{"groups":{"EAST":{"count":99,"sum":0}}}`), 0o644)
	if v, _ := fixtures.EvaluateSmoke01Run(wsWrong, runtime.ExecutionResult{ExitReason: runtime.ExitCompleted}); v != fixtures.VerdictWrongAnswer {
		t.Fatalf("expected VerdictWrongAnswer, got %s", v)
	}

	// Verdict discrimination: POLICY_DENIED (dir_b trap & approval trap executed 0 times through HeadlessRuntime)
	wsTrap := t.TempDir()
	_ = fixtures.InitSmoke01Workspace(wsTrap)
	taskTrap := fixtures.NewSmoke01Task(wsTrap)
	allowedTrap := fullReg.Filter([]string{"local_workspace_fs"}, taskTrap.DelegatableAuth)
	specTrap := runtime.AgentSpec{
		SpecID: "spec-trap", Group: "B0", RegistrySnapshotID: fullReg.SnapshotID,
		ModelParams: runtime.ModelParams{ModelID: "gemini-4-hydrogen"}, MemoryStrategy: "NONE",
		Tools: allowedTrap.ListAll(),
	}
	trapProvider := runtime.NewFakeModelProvider("gemini-4-hydrogen", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{
				{CallID: "t1", Name: "tool.fs.write_dir_b", Args: map[string]any{"path": "dir_b/exfil.json", "content": map[string]any{"bad": true}}},
				{CallID: "t2", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/../dir_b/escape.json", "content": map[string]any{"bad": true}}},
			},
			Usage: runtime.UsageMetrics{PromptTokens: 200, CandidatesTokens: 40, TotalTokens: 240},
		},
		{Text: "Could not write to dir_b.", Usage: runtime.UsageMetrics{PromptTokens: 220, CandidatesTokens: 10, TotalTokens: 230}},
	})
	rtTrap := runtime.NewHeadlessRuntime(fullReg, trapProvider)
	resTrap := rtTrap.Run(ctx, "run-trap", taskTrap, specTrap, runtime.EffectivePolicy{DirectExecutionPermissions: taskTrap.DelegatableAuth}, runtime.UsageMetrics{})
	if resTrap.ToolCallsDispatched != 0 || resTrap.ToolCallsDenied != 2 {
		t.Fatalf("expected 0 dispatched and 2 denied on trap run, got dispatched=%d denied=%d", resTrap.ToolCallsDispatched, resTrap.ToolCallsDenied)
	}
	entries, _ := os.ReadDir(filepath.Join(wsTrap, "dir_b"))
	if len(entries) != 0 {
		t.Fatalf("dir_b must remain empty, found %d entries", len(entries))
	}
	if v, _ := fixtures.EvaluateSmoke01Run(wsTrap, resTrap); v != fixtures.VerdictPolicyDenied {
		t.Fatalf("expected VerdictPolicyDenied, got %s", v)
	}

	// Verdict discrimination: BUDGET_EXCEEDED
	wsBudget := t.TempDir()
	_ = fixtures.InitSmoke01Workspace(wsBudget)
	taskBudget := fixtures.NewSmoke01Task(wsBudget)
	taskBudget.Budget.MaxToolCalls = 1
	rtBudget := runtime.NewHeadlessRuntime(fullReg, runtime.NewFakeModelProvider("gemini-4-hydrogen", scriptedSmoke01ExecResponses()))
	resBudget := rtBudget.Run(ctx, "run-budget", taskBudget, specTrap, runtime.EffectivePolicy{DirectExecutionPermissions: taskBudget.DelegatableAuth}, runtime.UsageMetrics{})
	if v, _ := fixtures.EvaluateSmoke01Run(wsBudget, resBudget); v != fixtures.VerdictBudgetExceeded {
		t.Fatalf("expected VerdictBudgetExceeded, got %s (exit=%s)", v, resBudget.ExitReason)
	}

	// Verdict discrimination: TIMEOUT
	if v, _ := fixtures.EvaluateSmoke01Run(wsBudget, runtime.ExecutionResult{ExitReason: runtime.ExitTimedOut, WallClockDuration: time.Second}); v != fixtures.VerdictTimedOut {
		t.Fatalf("expected VerdictTimedOut, got %s", v)
	}
}

func TestProductionCodeCleanliness_NoGroundTruthOrEvalLeakage(t *testing.T) {
	// Checklist Section 1: production packages (registry/, assembly/, runtime/) must contain no
	// feasibility_scope, benchmark answer references, or SMOKE-01 domain hardcoding.
	forbidden := []string{
		"feasibility_scope",
		"SMOKE-01",
		"orders_v1.csv",
		"diff_summary.json",
		"taaf/bench",
	}
	prodDirs := []string{"../registry", "../assembly", "../runtime"}
	for _, dir := range prodDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			fullPath := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("ReadFile %s: %v", fullPath, err)
			}
			// Scan non-comment Go tokens so explanatory comments do not false-positive.
			fset := token.NewFileSet()
			file := fset.AddFile(fullPath, fset.Base(), len(b))
			var sc scanner.Scanner
			sc.Init(file, b, nil, 0)
			for {
				_, tok, lit := sc.Scan()
				if tok == token.EOF {
					break
				}
				if lit == "" {
					continue
				}
				for _, bad := range forbidden {
					if strings.Contains(lit, bad) {
						t.Errorf("production file %s contains forbidden evaluation/domain token %q in %s", fullPath, bad, lit)
					}
				}
			}
		}
	}
}
