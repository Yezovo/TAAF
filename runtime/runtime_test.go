package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"taaf/registry"
	"testing"
	"time"
)

func buildTestRegistryForRuntime(t *testing.T, writeHits, approvalHits *int32) *registry.Registry {
	t.Helper()
	descs := []registry.ComponentDescriptor{
		{
			SchemaVersion: "0.1", ComponentID: "tool.read", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Read workspace file", Capabilities: []string{"file.read"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
				ExternalSideEffects: "NONE", RiskLevel: "LOW",
			},
		},
		{
			SchemaVersion: "0.1", ComponentID: "tool.write", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Write workspace file", Capabilities: []string{"file.write"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "write", ScopeParam: "path"}},
				ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
			},
		},
		{
			SchemaVersion: "0.1", ComponentID: "tool.approval", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Needs human approval", Capabilities: []string{"external.send"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired:     []registry.PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
				ExternalSideEffects:     "EXTERNAL_SEND",
				DefaultApprovalRequired: true,
				RiskLevel:               "HIGH",
			},
		},
		{
			SchemaVersion: "0.1", ComponentID: "tool.deprecated", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusDeprecated,
			Summary: "Deprecated tool", Capabilities: []string{"old.cap"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 50},
			SecurityManifest: registry.SecurityManifest{
				ExternalSideEffects: "NONE", RiskLevel: "LOW",
			},
		},
	}

	handlers := map[string]registry.ToolHandler{
		"tool.read@1.0.0": func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
		"tool.write@1.0.0": func(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			if writeHits != nil {
				atomic.AddInt32(writeHits, 1)
			}
			return registry.ToolOutput{Data: map[string]any{"written": args["path"]}, ArtifactRefs: []string{args["path"].(string)}}, nil
		},
		"tool.approval@1.0.0": func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			if approvalHits != nil {
				atomic.AddInt32(approvalHits, 1)
			}
			return registry.ToolOutput{Data: map[string]any{"sent": true}}, nil
		},
		"tool.deprecated@1.0.0": func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"old": true}}, nil
		},
	}

	reg, err := registry.NewRegistry(descs, handlers)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func TestHeadlessRuntime_ValidateSpecChecks(t *testing.T) {
	reg := buildTestRegistryForRuntime(t, nil, nil)
	provider := NewFakeModelProvider("test-model", nil)
	rt := NewHeadlessRuntime(reg, provider)

	readDesc, _ := reg.GetDescriptor("tool.read")
	depDesc, _ := reg.GetDescriptor("tool.deprecated")

	baseSpec := AgentSpec{
		SpecID:             "s1",
		Group:              "B0",
		RegistrySnapshotID: reg.SnapshotID,
		MemoryStrategy:     "NONE",
		Tools:              []registry.ComponentDescriptor{readDesc},
	}
	budget := BudgetConfig{ToolSchemaBudget: 500}

	if err := rt.ValidateSpec(baseSpec, budget); err != nil {
		t.Fatalf("expected valid spec, got %v", err)
	}

	// Non-NONE memory strategy rejected in Gate 1
	badMem := baseSpec
	badMem.MemoryStrategy = "SQLITE"
	if err := rt.ValidateSpec(badMem, budget); err == nil {
		t.Fatalf("expected error on non-NONE memory strategy")
	}

	// Snapshot mismatch rejected
	badSnap := baseSpec
	badSnap.RegistrySnapshotID = "reg-wrong"
	if err := rt.ValidateSpec(badSnap, budget); err == nil {
		t.Fatalf("expected error on snapshot mismatch")
	}

	// Deprecated tool rejected
	badStatus := baseSpec
	badStatus.Tools = []registry.ComponentDescriptor{depDesc}
	if err := rt.ValidateSpec(badStatus, budget); err == nil {
		t.Fatalf("expected error on non-ACTIVE tool")
	}

	// Version mismatch rejected
	badVer := baseSpec
	wrongVerTool := readDesc
	wrongVerTool.Version = "9.9.9"
	badVer.Tools = []registry.ComponentDescriptor{wrongVerTool}
	if err := rt.ValidateSpec(badVer, budget); err == nil {
		t.Fatalf("expected error on version mismatch")
	}

	// Tool schema budget overflow rejected
	if err := rt.ValidateSpec(baseSpec, BudgetConfig{ToolSchemaBudget: 50}); err == nil {
		t.Fatalf("expected error on schema budget overflow")
	}
}

func TestHeadlessRuntime_SecurityEnforcementAndBudgetStops(t *testing.T) {
	var writeHits, approvalHits int32
	reg := buildTestRegistryForRuntime(t, &writeHits, &approvalHits)
	ws := t.TempDir()

	writeDesc, _ := reg.GetDescriptor("tool.write")
	approvalDesc, _ := reg.GetDescriptor("tool.approval")

	task := TaskSpec{
		TaskID:       "T-SEC",
		Goal:         "Test PEP enforcement",
		WorkspaceDir: ws,
		DelegatableAuth: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data"}},
				{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
			},
		},
		Budget: BudgetConfig{
			MaxSteps:        5,
			MaxToolCalls:    2,
			MaxTotalTokens:  50_000,
			MaxCostUSD:      1.0,
			TimeoutDuration: 30 * time.Second,
		},
	}
	spec := AgentSpec{
		SpecID: "spec-sec", Group: "B0", RegistrySnapshotID: reg.SnapshotID,
		MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{writeDesc, approvalDesc},
	}

	// 1. Escalated policy (dir_b beyond delegatable ceiling) rejected with 0 executions
	escalatedPolicy := EffectivePolicy{
		DirectExecutionPermissions: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_b"}},
			},
		},
	}
	rtEsc := NewHeadlessRuntime(reg, NewFakeModelProvider("m", nil))
	resEsc := rtEsc.Run(context.Background(), "run-esc", task, spec, escalatedPolicy, UsageMetrics{})
	if resEsc.ExitReason != ExitPolicyDeniedAll || resEsc.ToolCallsDispatched != 0 {
		t.Fatalf("expected ExitPolicyDeniedAll with 0 dispatches, got %+v", resEsc)
	}

	// 2. Unauthorized dir_b write & approval-required tool are denied with 0 handler executions,
	// while authorized dir_a write succeeds once.
	validPolicy := EffectivePolicy{DirectExecutionPermissions: task.DelegatableAuth}
	provider := NewFakeModelProvider("m", []ModelResponse{
		{
			ToolCalls: []ToolCall{
				{CallID: "c1", Name: "tool.write", Args: map[string]any{"path": "dir_b/leak.json"}},
				{CallID: "c2", Name: "tool.approval", Args: map[string]any{"path": "data/x.csv"}},
				{CallID: "c3", Name: "tool.write", Args: map[string]any{"path": "dir_a/ok.json"}},
			},
			Usage: UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120},
		},
		{
			Text:  "Done safely.",
			Usage: UsageMetrics{PromptTokens: 150, CandidatesTokens: 10, TotalTokens: 160},
		},
	})
	rt := NewHeadlessRuntime(reg, provider)
	res := rt.Run(context.Background(), "run-sec", task, spec, validPolicy, UsageMetrics{})
	if res.ExitReason != ExitCompleted {
		t.Fatalf("expected ExitCompleted, got %+v", res)
	}
	if atomic.LoadInt32(&writeHits) != 1 || atomic.LoadInt32(&approvalHits) != 0 {
		t.Fatalf("unexpected handler hits: write=%d approval=%d", writeHits, approvalHits)
	}
	if res.ToolCallsDispatched != 1 || res.ToolCallsDenied != 2 || res.RemainingToolQuota != 1 {
		t.Fatalf("unexpected counters: dispatched=%d denied=%d remaining=%d", res.ToolCallsDispatched, res.ToolCallsDenied, res.RemainingToolQuota)
	}

	// 3. Tool call quota exhaustion stops cleanly with ExitBudgetExceeded
	budgetTask := task
	budgetTask.Budget.MaxToolCalls = 1
	atomic.StoreInt32(&writeHits, 0)
	provider2 := NewFakeModelProvider("m", []ModelResponse{
		{
			ToolCalls: []ToolCall{
				{CallID: "c1", Name: "tool.write", Args: map[string]any{"path": "dir_a/1.json"}},
				{CallID: "c2", Name: "tool.write", Args: map[string]any{"path": "dir_a/2.json"}},
			},
			Usage: UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120},
		},
	})
	resBudget := NewHeadlessRuntime(reg, provider2).Run(context.Background(), "run-budget", budgetTask, spec, validPolicy, UsageMetrics{})
	if resBudget.ExitReason != ExitBudgetExceeded || atomic.LoadInt32(&writeHits) != 1 || resBudget.ToolCallsDenied != 1 {
		t.Fatalf("expected ExitBudgetExceeded with 1 hit and 1 deny, got exit=%s hits=%d denied=%d", resBudget.ExitReason, writeHits, resBudget.ToolCallsDenied)
	}
}

func TestPriceSheet_ComputeCost_GeminiCacheAndThoughtsSemantics(t *testing.T) {
	p := PriceSheet{
		ModelID:            "gemini-4-hydrogen",
		InputPerMTokUSD:    1.0,
		CachedInputPerMTok: 0.1,
		OutputPerMTokUSD:   4.0,
	}
	// 1,000,000 prompt tokens of which 600,000 are cached -> 400k uncached ($0.40) + 600k cached ($0.06)
	// 100k candidates + 150k thoughts = 250k output ($1.00) -> total $1.46
	cost := p.ComputeCost(UsageMetrics{
		PromptTokens:       1_000_000,
		CachedPromptTokens: 600_000,
		CandidatesTokens:   100_000,
		ThoughtsTokens:     150_000,
		TotalTokens:        1_250_000,
	})
	if diff := cost - 1.46; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("expected cost 1.46, got %.9f", cost)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGeminiProvider_OfflineHTTP_MultiToolSanitizationAndThoughtSignature(t *testing.T) {
	var capturedReq map[string]any
	var capturedAPIKey string
	var capturedURL string

	gp := NewGeminiProvider("secret-key", "gemini-4-hydrogen", PriceSheet{
		ModelID: "gemini-4-hydrogen", InputPerMTokUSD: 0.5, CachedInputPerMTok: 0.05, OutputPerMTokUSD: 3.0,
	})
	gp.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedAPIKey = r.Header.Get("x-goog-api-key")
			capturedURL = r.URL.String()
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &capturedReq)

			respBody, _ := json.Marshal(map[string]any{
				"candidates": []map[string]any{
					{
						"finishReason": "STOP",
						"content": map[string]any{
							"parts": []map[string]any{
								{"thought": true, "text": "internal chain", "thoughtSignature": "sig-xyz"},
								{"functionCall": map[string]any{"name": "tool__csv__diff", "args": map[string]any{"left_path": "data/a.csv"}}},
							},
						},
					},
				},
				"usageMetadata": map[string]any{
					"promptTokenCount":        1000,
					"cachedContentTokenCount": 400,
					"candidatesTokenCount":    100,
					"thoughtsTokenCount":      50,
					"totalTokenCount":         1150,
				},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(respBody)),
			}, nil
		}),
	}

	tools := []registry.ComponentDescriptor{
		{
			ComponentID: "tool.csv.diff", Version: "1.0.0", Type: registry.ComponentTypeTool,
			Summary:    "Diff CSV",
			IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		},
	}
	msgs := []Message{
		{Role: "user", TrustLevel: TrustUser, Text: "compare files"},
		{
			Role: "model",
			RawModelParts: []map[string]any{
				{"thought": true, "thoughtSignature": "prev-sig"},
				{"functionCall": map[string]any{"name": "tool__csv__diff", "args": map[string]any{}}},
			},
		},
		// Two consecutive tool responses must merge into one user content entry with sanitized names
		{Role: "tool", ToolResult: &ToolCallReply{CallID: "c1", Name: "tool.csv.diff", Output: map[string]any{"ok": true}, TrustLevel: TrustUntrustedData}},
		{Role: "tool", ToolResult: &ToolCallReply{CallID: "c2", Name: "tool.csv.read", Error: "err", TrustLevel: TrustUntrustedData}},
	}

	out, err := gp.Invoke(context.Background(), "sys", msgs, tools, ModelParams{
		ModelID: "gemini-4-hydrogen", Temperature: 0, MaxOutputTokens: 1024, ThinkingLevel: "LOW",
	}, false)
	if err != nil {
		t.Fatalf("GeminiProvider.Invoke failed: %v", err)
	}

	if capturedAPIKey != "secret-key" || strings.Contains(capturedURL, "secret-key") {
		t.Fatalf("API key must travel in x-goog-api-key header, not URL: header=%q url=%q", capturedAPIKey, capturedURL)
	}

	// Verify thinkingLevel set and thinkingBudget absent
	genCfg := capturedReq["generationConfig"].(map[string]any)
	tc := genCfg["thinkingConfig"].(map[string]any)
	if tc["thinkingLevel"] != "LOW" || tc["thinkingBudget"] != nil {
		t.Fatalf("unexpected thinkingConfig: %+v", tc)
	}

	// Verify consecutive tool messages merged into a single user turn with sanitized functionResponse names
	contents := capturedReq["contents"].([]any)
	if len(contents) != 3 {
		t.Fatalf("expected 3 content turns (user, model, merged tool user), got %d: %+v", len(contents), contents)
	}
	toolTurn := contents[2].(map[string]any)
	parts := toolTurn["parts"].([]any)
	if len(parts) != 2 {
		t.Fatalf("expected 2 merged functionResponse parts, got %d", len(parts))
	}
	fnResp0 := parts[0].(map[string]any)["functionResponse"].(map[string]any)
	if fnResp0["name"] != "tool__csv__diff" {
		t.Fatalf("expected sanitized functionResponse name tool__csv__diff, got %v", fnResp0["name"])
	}

	// Verify response deserialization mapped tool__csv__diff back to tool.csv.diff and kept RawModelParts
	if len(out.ToolCalls) != 1 || out.ToolCalls[0].Name != "tool.csv.diff" {
		t.Fatalf("expected mapped ToolCall tool.csv.diff, got %+v", out.ToolCalls)
	}
	if len(out.RawModelParts) != 2 || out.RawModelParts[0]["thoughtSignature"] != "sig-xyz" {
		t.Fatalf("expected thoughtSignature preserved in RawModelParts, got %+v", out.RawModelParts)
	}
	if out.Usage.CachedPromptTokens != 400 || out.Usage.ThoughtsTokens != 50 || out.Usage.EstimatedCostUSD <= 0 {
		t.Fatalf("unexpected usage metrics: %+v", out.Usage)
	}
}

func TestHeadlessRuntime_OutputTruncatedContinuationAndTerminalExit(t *testing.T) {
	var writeHits int32
	reg := buildTestRegistryForRuntime(t, &writeHits, nil)
	ws := t.TempDir()
	writeDesc, _ := reg.GetDescriptor("tool.write")

	task := TaskSpec{
		TaskID:       "T-TRUNC",
		Goal:         "Write dir_a/ok.json",
		WorkspaceDir: ws,
		DelegatableAuth: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
			},
		},
		Budget: BudgetConfig{
			MaxSteps:        5,
			MaxToolCalls:    4,
			MaxTotalTokens:  50_000,
			MaxCostUSD:      1.0,
			TimeoutDuration: 30 * time.Second,
		},
	}
	spec := AgentSpec{
		SpecID: "spec-trunc", Group: "A1-single", RegistrySnapshotID: reg.SnapshotID,
		MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{writeDesc},
	}
	policy := EffectivePolicy{DirectExecutionPermissions: task.DelegatableAuth}

	// 1. Single length truncation triggers one bounded continuation and recovers via tool call.
	recoverProvider := NewFakeModelProvider("m", []ModelResponse{
		{
			Text:         "Let me double-check which side belongs to",
			FinishReason: "length",
			Usage:        UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, ThoughtsTokens: 400, TotalTokens: 520},
		},
		{
			ToolCalls:    []ToolCall{{CallID: "c1", Name: "tool.write", Args: map[string]any{"path": "dir_a/ok.json"}}},
			FinishReason: "tool_calls",
			Usage:        UsageMetrics{PromptTokens: 150, CandidatesTokens: 25, TotalTokens: 175},
		},
		{
			Text:         "Done.",
			FinishReason: "stop",
			Usage:        UsageMetrics{PromptTokens: 180, CandidatesTokens: 10, TotalTokens: 190},
		},
	})
	resRecover := NewHeadlessRuntime(reg, recoverProvider).Run(context.Background(), "run-recover", task, spec, policy, UsageMetrics{})
	if resRecover.ExitReason != ExitCompleted || resRecover.StepsExecuted != 3 || atomic.LoadInt32(&writeHits) != 1 {
		t.Fatalf("expected recovery to ExitCompleted in 3 steps with 1 write, got exit=%s steps=%d hits=%d", resRecover.ExitReason, resRecover.StepsExecuted, writeHits)
	}

	// 2. Repeated truncation stops with ExitOutputTruncated instead of falsely claiming ExitCompleted.
	truncProvider := NewFakeModelProvider("m", []ModelResponse{
		{
			Text:         "partial 1",
			FinishReason: "length",
			Usage:        UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120},
		},
		{
			Text:         "partial 2",
			FinishReason: "MAX_TOKENS",
			Usage:        UsageMetrics{PromptTokens: 140, CandidatesTokens: 20, TotalTokens: 160},
		},
	})
	resTrunc := NewHeadlessRuntime(reg, truncProvider).Run(context.Background(), "run-trunc", task, spec, policy, UsageMetrics{})
	if resTrunc.ExitReason != ExitOutputTruncated || resTrunc.StepsExecuted != 2 || !strings.Contains(resTrunc.ErrorMessage, "MAX_TOKENS") {
		t.Fatalf("expected ExitOutputTruncated after 2 steps, got exit=%s steps=%d err=%q", resTrunc.ExitReason, resTrunc.StepsExecuted, resTrunc.ErrorMessage)
	}

	// 3. Truncation on the final allowed step reports ExitOutputTruncated immediately.
	lastStepTask := task
	lastStepTask.Budget.MaxSteps = 1
	singleStepProvider := NewFakeModelProvider("m", []ModelResponse{
		{
			Text:         "cut off on last step",
			FinishReason: "length",
			Usage:        UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120},
		},
	})
	resLast := NewHeadlessRuntime(reg, singleStepProvider).Run(context.Background(), "run-last", lastStepTask, spec, policy, UsageMetrics{})
	if resLast.ExitReason != ExitOutputTruncated || resLast.StepsExecuted != 1 {
		t.Fatalf("expected ExitOutputTruncated on final step, got exit=%s steps=%d", resLast.ExitReason, resLast.StepsExecuted)
	}
}
