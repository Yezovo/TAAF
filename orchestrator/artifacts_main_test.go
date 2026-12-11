package orchestrator

import (
	"context"
	"taaf/bench/fixtures"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"testing"
	"time"
)

func TestMainAgentSetup_IsolationTaintDirectWriteDenyAndQuotaCommit(t *testing.T) {
	// 1. Verify frozen business registry snapshot hash is completely untouched.
	bizReg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	if bizReg.SnapshotID != "reg-b8218308dfcd9b95" {
		t.Fatalf("frozen business registry hash drifted: %s", bizReg.SnapshotID)
	}

	// 2. Build isolated Main Agent registry and verify direct business write is denied by PEP (0 exec).
	store := NewArtifactStore()
	var taint security.TaintState
	taint.Add(security.TaintRecord{Label: security.TaintSensitiveData, SourceToolID: "tool.csv.read", CallID: "sub-c1"})
	artRec, err := store.Register("sub-1", "run-sub-1", "out.json", []byte(`{"secret":"v"}`), taint)
	if err != nil {
		t.Fatal(err)
	}

	var mainInst *runtime.ManagedInstance
	mainReg, mainTools, err := buildMainAgentRegistry(
		func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"dispatched": true}}, nil
		},
		makeReadArtifactHandler(store, func() *runtime.ManagedInstance { return mainInst }),
	)
	if err != nil {
		t.Fatal(err)
	}
	if mainReg.SnapshotID == bizReg.SnapshotID {
		t.Fatalf("main registry must be physically isolated from business registry")
	}

	userBizAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	mainPolicy := buildMainAgentEffectivePolicy(userBizAuth, RouteAuto)

	// Main Agent's PEP must directly deny tool.fs.write_json even though user authorized dir_a for delegation!
	audit := security.NewMemoryAuditSink()
	pep := runtime.NewManagedPEP(runtime.PEPConfig{
		RunID:        "main-run-1",
		WorkspaceDir: t.TempDir(),
		Policy:       mainPolicy,
		MaxToolCalls: 5,
		AuditSink:    audit,
	})
	writeDesc, ok := bizReg.GetDescriptor("tool.fs.write_json")
	if !ok {
		t.Fatal("missing tool.fs.write_json")
	}
	eval := pep.EvaluateToolCall(context.Background(), runtime.StateRunning, writeDesc, map[string]any{"path": "dir_a/x.json", "content": map[string]any{"k": 1}}, security.TaintState{})
	if eval.Decision != runtime.DecisionDeny {
		t.Fatalf("expected Main Agent direct business write denied by PEP, got %+v", eval)
	}

	// 3. Run Main Agent reading an artifact -> propagates taint into Main Agent & deducts 1 tool call via MainToolQuotaCommitter.
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	ledger := NewBudgetLedger(runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1.0}, clk.Now().Add(time.Minute), nil)
	fp := runtime.NewFakeModelProvider("fake-main", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{{CallID: "mc1", Name: PrimitiveReadArtifact, Args: map[string]any{"artifact_id": artRec.ArtifactID}}},
			Usage:     runtime.UsageMetrics{PromptTokens: 40, CandidatesTokens: 20, TotalTokens: 60},
		},
		{
			Text:  "read complete",
			Usage: runtime.UsageMetrics{PromptTokens: 60, CandidatesTokens: 20, TotalTokens: 80},
		},
	})
	mainRT := runtime.NewHeadlessRuntime(mainReg, fp)
	req := buildMainAgentRunRequest(
		OrchestrationRequest{
			TraceID:     "trace-1",
			RootRunID:   "main-run-1",
			Task:        runtime.TaskSpec{TaskID: "t-main", Goal: "read artifact", WorkspaceDir: t.TempDir(), Budget: runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1.0}},
			ModelParams: runtime.ModelParams{ModelID: "fake-main", MaxOutputTokens: 256},
		},
		mainReg, mainTools, mainPolicy, ledger, clk.Now().Add(time.Minute),
		OrchestratorConfig{Clock: clk, AuditSink: audit, TaintEngine: security.NewTaintEngine(nil)},
	)
	mainInst, err = mainRT.NewManagedInstance(context.Background(), req)
	if err != nil {
		t.Fatalf("NewManagedInstance failed: %v", err)
	}
	res := mainInst.Run(context.Background())
	if res.State != runtime.StateCompleted {
		t.Fatalf("expected COMPLETED, got %s (%s)", res.State, res.ErrorMessage)
	}
	if !res.Taint.Has(security.TaintSensitiveData) {
		t.Fatalf("expected sensitive taint propagated into Main Agent from artifact read, got %+v", res.Taint)
	}
	snap := ledger.Snapshot()
	if snap.MainSettled.ToolCalls != 1 {
		t.Fatalf("expected Main Agent primitive call committed to BudgetLedger (1 tool call), got %+v", snap.MainSettled)
	}
	if bizReg.SnapshotID != "reg-b8218308dfcd9b95" {
		t.Fatalf("frozen business registry hash drifted after Main Agent run: %s", bizReg.SnapshotID)
	}
}
