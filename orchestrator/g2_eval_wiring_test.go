package orchestrator

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"taaf/bench/fixtures"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

// TestG2Eval_PersistentStoreFactoryBoundaries verifies the lazy persistent backend
// factory is never called outside an allowed persistent mode and is called exactly
// once when persistent memory is enabled (AC4.1).
func TestG2Eval_PersistentStoreFactoryBoundaries(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		mode      memory.MemoryMode
		allow     bool
		wantCalls int
		wantErr   error
	}{
		{"none", memory.ModeNone, true, 0, nil},
		{"working", memory.ModeWorking, true, 0, nil},
		{"persistent_disallowed", memory.ModePersistent, false, 0, memory.ErrPersistentDisabled},
		{"persistent_allowed", memory.ModePersistent, true, 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			base := t.TempDir()
			factory := func() (memory.PersistentFactStore, error) {
				calls++
				return memory.NewLocalFileFactStore(filepath.Join(base, "facts"), runtime.RealClock{})
			}
			grant := memoryGrant(security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite)
			auth := runtime.NewMutableAuthorityProvider(memoryChain(grant))
			req := OrchestrationRequest{RootRunID: "factory-run", Task: runtime.TaskSpec{WorkspaceDir: t.TempDir()}}
			s, err := newMemorySessionState(ctx, MemoryConfig{ExplicitMode: tc.mode, AllowPersistentMemory: tc.allow, PrincipalID: "principal", PersistentStoreFactory: factory}, req, runtime.RealClock{}, auth)
			if tc.wantErr != nil {
				if err == nil || err.Error() != tc.wantErr.Error() {
					t.Fatalf("want %v, got %v", tc.wantErr, err)
				}
				if calls != 0 {
					t.Fatalf("factory called %d times before mode rejection", calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if calls != tc.wantCalls {
				t.Fatalf("factory calls = %d, want %d", calls, tc.wantCalls)
			}
			if tc.mode == memory.ModePersistent && s.facts == nil {
				t.Fatal("persistent session did not retain the factory store")
			}
		})
	}
}

// TestG2Eval_WorkingOpsMetrics verifies working-memory operations are counted for
// HYP-04 while ModeNone stays at the zero value (AC4.1).
func TestG2Eval_WorkingOpsMetrics(t *testing.T) {
	ctx := context.Background()
	none, err := newMemorySessionState(ctx, MemoryConfig{ExplicitMode: memory.ModeNone}, OrchestrationRequest{RootRunID: "none-run"}, runtime.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if none.metrics().WorkingOps != (memory.WorkingOpMetrics{}) {
		t.Fatalf("ModeNone counted working operations: %+v", none.metrics().WorkingOps)
	}

	working, err := newMemorySessionState(ctx, MemoryConfig{ExplicitMode: memory.ModeWorking}, OrchestrationRequest{RootRunID: "working-run"}, runtime.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := working.work.Write("working-run", "k", map[string]any{"v": "1"}, nil, security.TaintState{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := working.work.Read("working-run", "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := working.work.Query("working-run", ""); err != nil {
		t.Fatal(err)
	}
	metrics := working.metrics().WorkingOps
	if metrics.InitCount != 1 || metrics.WriteCount < 1 || metrics.ReadQueryCount < 2 || metrics.TotalOps != metrics.InitCount+metrics.ReadQueryCount+metrics.WriteCount {
		t.Fatalf("unexpected working counters: %+v", metrics)
	}
}

// TestG2Eval_MemoryRecallDrivesTierUpgrade seeds a large persistent fact and verifies
// the planner's raw recall demand forces a real fast→large tier upgrade, delivers the
// full injected content to the large provider, performs one MEM_READ audit, and does
// not offload the same item repeatedly (AC4.2).
func TestG2Eval_MemoryRecallDrivesTierUpgrade(t *testing.T) {
	ctx := context.Background()
	clk := runtime.NewFakeClock(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC))
	biz, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	grant := memoryGrant(
		security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite,
		security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite,
		security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge)
	task := runtime.TaskSpec{
		TaskID: "tier-upgrade", Goal: "recall the persisted fact", WorkspaceDir: t.TempDir(),
		DelegatableAuth: grant,
		Budget:          runtime.BudgetConfig{MaxSteps: 6, MaxToolCalls: 6, MaxTotalTokens: 400000, MaxCostUSD: 1.0, TimeoutDuration: time.Minute},
	}
	base := t.TempDir()
	facts, err := memory.NewLocalFileFactStore(filepath.Join(base, "facts"), clk)
	if err != nil {
		t.Fatal(err)
	}
	authority := runtime.StaticAuthorityProvider{Chain: memoryChain(grant)}
	writerAudit, err := security.NewFileAuditSink(filepath.Join(base, "writer-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	writerCkpt, err := runtime.NewFileCheckpointStore(filepath.Join(base, "writer-checkpoints"), clk)
	if err != nil {
		t.Fatal(err)
	}
	writerProv := runtime.NewFakeModelProvider("writer", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{{CallID: "w1", Name: "sys.mem.fact_write", Args: map[string]any{
				"key": "big", "value": map[string]any{"blob": "BIG-FACT-MARKER-" + strings.Repeat("z", 30000)},
			}}},
			Usage: stdUsage(20, 10),
		},
		{Text: "written", Usage: stdUsage(20, 10)},
	})
	writer := NewOrchestrator(biz, writerProv, OrchestratorConfig{
		Clock: clk, AuditSink: writerAudit, CheckpointStore: writerCkpt, AuthorityProvider: authority,
		PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, writerAudit),
		TaintEngine:  security.NewTaintEngine(security.DefaultTaintRules()),
		ApprovalMode: runtime.ApprovalModeSuspend,
	})
	writerCfg := &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "eval-principal", PersistentStore: facts, ContextBudget: 200000}
	_, wrote := writer.RunTask(ctx, OrchestrationRequest{
		Task: task, RootRunID: "writer-run", MemoryConfig: writerCfg, RouteModeOverride: RouteForceL0,
		ModelParams: runtime.ModelParams{MaxOutputTokens: 64},
	})
	if wrote.State != runtime.StateCompleted || wrote.MemoryMetrics.PersistentWrites != 1 {
		t.Fatalf("seed write failed: %+v", wrote)
	}

	audit := security.NewMemoryAuditSink()
	readerCkpt, err := runtime.NewFileCheckpointStore(filepath.Join(base, "reader-checkpoints"), clk)
	if err != nil {
		t.Fatal(err)
	}
	fast := runtime.NewFakeModelProvider("tier-fast", []runtime.ModelResponse{{Text: "unexpected", Usage: stdUsage(20, 10)}})
	fast.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 20000,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true})
	large := runtime.NewFakeModelProvider("tier-large", []runtime.ModelResponse{{Text: "done", Usage: stdUsage(40, 20)}})
	large.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 1_000_000,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true})
	var delivered []runtime.Message
	large.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
		delivered = append([]runtime.Message(nil), messages...)
		return runtime.ModelResponse{}, nil, false
	})
	catalog, err := runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{
		{Profile: memory.ModelCapabilityProfile{Tier: "fast", CostRank: 0}, Provider: fast},
		{Profile: memory.ModelCapabilityProfile{Tier: "large", CostRank: 1}, Provider: large},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := NewOrchestrator(biz, fast, OrchestratorConfig{
		Clock: clk, AuditSink: audit, CheckpointStore: readerCkpt, AuthorityProvider: authority,
		PolicyEngine:  security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
		TaintEngine:   security.NewTaintEngine(security.DefaultTaintRules()),
		ApprovalMode:  runtime.ApprovalModeSuspend,
		ModelCatalog:  catalog,
		AssemblerOpts: defaultSingleCallAsmOpts(),
	})
	readerCfg := &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "eval-principal", PersistentStore: facts, ContextBudget: 200000}
	session, read := reader.RunTask(ctx, OrchestrationRequest{
		Task: task, RootRunID: "reader-run", MemoryConfig: readerCfg, RouteModeOverride: RouteForceL0,
		ModelParams: runtime.ModelParams{MaxOutputTokens: 64},
	})
	if read.State != runtime.StateCompleted || read.FinalText != "done" {
		t.Fatalf("reader failed: %+v", read)
	}
	if fast.CallCount() != 0 || large.CallCount() != 1 {
		t.Fatalf("tier upgrade not real: fast=%d large=%d", fast.CallCount(), large.CallCount())
	}
	if read.MemoryMetrics.ModelSelection == nil || read.MemoryMetrics.ModelSelection.SelectedModelID != "tier-large" {
		t.Fatalf("selection was not recorded: %+v", read.MemoryMetrics.ModelSelection)
	}
	encoded, _ := json.Marshal(delivered)
	wire := string(encoded)
	if !strings.Contains(wire, "BIG-FACT-MARKER-") {
		t.Fatalf("large provider did not receive the full memory injection: %s", wire)
	}
	reads := 0
	for _, event := range audit.Snapshot("reader-run") {
		if event.Action == "MEM_READ" {
			reads++
		}
	}
	if reads != 1 {
		t.Fatalf("expected exactly one MEM_READ audit, got %d", reads)
	}
	if read.MemoryMetrics.LastInjection == nil {
		t.Fatal("missing injection report")
	}
	seen := map[string]bool{}
	for _, id := range read.MemoryMetrics.LastInjection.OffloadedArtifactIDs {
		if seen[id] {
			t.Fatalf("duplicate offload %s", id)
		}
		seen[id] = true
	}
	if read.MemoryMetrics.WorkingOps.InitCount != 1 {
		t.Fatalf("working memory was not initialized exactly once: %+v", read.MemoryMetrics.WorkingOps)
	}
	_ = session
}

// TestG2Eval_TaintedRecallStillGatesEgress verifies taint merged from a recalled
// memory injection survives the tier upgrade and still forces restricted egress
// through human approval (AC4.2).
func TestG2Eval_TaintedRecallStillGatesEgress(t *testing.T) {
	ctx := context.Background()
	clk := runtime.NewFakeClock(time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	ckpt := runtime.NewMemoryCheckpointStore(clk)
	var executions atomic.Int32
	egress := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.eval.egress", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "restricted external egress", Capabilities: []string{"eval.egress"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
			ExternalSideEffects: "EXTERNAL_SEND", DefaultApprovalRequired: false, RiskLevel: "MEDIUM",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{egress}, map[string]registry.ToolHandler{
		egress.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
			executions.Add(1)
			return registry.ToolOutput{Data: map[string]any{"sent": true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	grant := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "send"}}}
	chain := security.AuthorityChain{ParentDelegatable: grant, UserGrant: grant, SystemCeiling: grant}
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	policy, _, err := pe.DeriveInitial(ctx, "taint-run", security.DerivationRequest{
		Authority: chain, SelectedTools: []registry.ComponentDescriptor{egress}, CurrentDepth: 0, MaxDelegationDepth: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	planner := func(context.Context, string, int) (runtime.MemoryContextPlan, error) {
		return runtime.MemoryContextPlan{
			DesiredAdditionalTokens: 50000,
			ApplyForProvider: func(context.Context, runtime.MemoryContextRequest) (memory.Injection, bool, error) {
				return memory.Injection{
					Text:  "recalled tainted persistent fact",
					Taint: security.TaintState{Labels: []security.TaintLabel{security.TaintUntrustedData}},
					Report: memory.MemoryInjectionReport{
						SelectedCount: 1, InjectedTokens: 8,
					},
				}, true, nil
			},
		}, nil
	}
	fast := runtime.NewFakeModelProvider("tier-fast", nil)
	fast.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 20000,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true})
	large := runtime.NewFakeModelProvider("tier-large", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "e1", Name: egress.ComponentID, Args: map[string]any{}}}, Usage: stdUsage(40, 20)},
		{Text: "done", Usage: stdUsage(20, 10)},
	})
	large.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 1_000_000,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true})
	catalog, err := runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{
		{Profile: memory.ModelCapabilityProfile{Tier: "fast", CostRank: 0}, Provider: fast},
		{Profile: memory.ModelCapabilityProfile{Tier: "large", CostRank: 1}, Provider: large},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := runtime.TaskSpec{TaskID: "taint", Goal: "send the recalled fact", WorkspaceDir: t.TempDir(),
		DelegatableAuth: grant, Budget: runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, MaxTotalTokens: 200000, MaxCostUSD: 1, TimeoutDuration: time.Minute}}
	spec := runtime.AgentSpec{
		SpecID: "spec-taint", Group: "A1", RegistrySnapshotID: reg.SnapshotID,
		ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryStrategy: "NONE",
		SystemInstruction: "use tools", Tools: []registry.ComponentDescriptor{egress},
	}
	rt := runtime.NewHeadlessRuntime(reg, fast)
	inst, err := rt.NewManagedInstance(ctx, runtime.ManagedRunRequest{
		RunID: "taint-run", HolderID: "holder", Task: task, Spec: spec, Policy: policy,
		Kernel: runtime.SecurityKernelConfig{
			PolicyEngine: pe, TaintEngine: security.NewTaintEngine(security.DefaultTaintRules()),
			AuditSink: audit, CheckpointStore: ckpt, ApprovalMode: runtime.ApprovalModeSuspend,
			ApprovalTTL: time.Minute, Clock: clk,
			MemoryContextPlanner:  planner,
			ModelProviderSelector: catalog.Selector(memory.ModelTierRequirements{}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := inst.Run(ctx)
	if res.State != runtime.StatePendingToolApproval || res.PendingApproval == nil {
		t.Fatalf("tainted egress was not gated: %+v", res)
	}
	if executions.Load() != 0 {
		t.Fatalf("egress executed %d times after tainted recall", executions.Load())
	}
	if !res.Taint.Has(security.TaintUntrustedData) {
		t.Fatalf("recalled taint was lost: %+v", res.Taint)
	}
	if fast.CallCount() != 0 || large.CallCount() != 1 {
		t.Fatalf("tainted recall did not route to the larger tier: fast=%d large=%d", fast.CallCount(), large.CallCount())
	}
}

type cancelAfterAdmitGuard struct {
	cancel   context.CancelFunc
	settled  bool
	status   runtime.ModelCallSettlementStatus
	admitted bool
}

func (g *cancelAfterAdmitGuard) AdmitModelCall(_ context.Context, _ string, _ runtime.ModelProvider, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, params runtime.ModelParams, _ bool) (runtime.ModelBudgetAdmission, error) {
	g.admitted = true
	g.cancel()
	return runtime.ModelBudgetAdmission{ReservationID: "res-cancel", ClampedMaxOutToken: params.MaxOutputTokens, ReservedSteps: 1}, nil
}

func (g *cancelAfterAdmitGuard) SettleModelCall(_ string, status runtime.ModelCallSettlementStatus, _ runtime.UsageMetrics) {
	g.settled = true
	g.status = status
}

// TestG2Eval_CancelAfterAdmissionRefundsReservation verifies that a cancellation
// between AdmitModelCall and Invoke yields zero provider calls and a full
// CallNotInvoked refund (AC4.2).
func TestG2Eval_CancelAfterAdmissionRefundsReservation(t *testing.T) {
	clk := runtime.NewFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	provider := runtime.NewFakeModelProvider("single", []runtime.ModelResponse{{Text: "should not run", Usage: stdUsage(20, 10)}})
	tool := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.eval.read", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "read only", Capabilities: []string{"eval.read"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 50, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{tool}, map[string]registry.ToolHandler{
		tool.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	grant := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	chain := security.AuthorityChain{ParentDelegatable: grant, UserGrant: grant, SystemCeiling: grant}
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	policy, _, err := pe.DeriveInitial(context.Background(), "cancel-run", security.DerivationRequest{
		Authority: chain, SelectedTools: []registry.ComponentDescriptor{tool}, CurrentDepth: 0, MaxDelegationDepth: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	guard := &cancelAfterAdmitGuard{cancel: cancel}
	task := runtime.TaskSpec{TaskID: "cancel", Goal: "read", WorkspaceDir: t.TempDir(), DelegatableAuth: grant,
		Budget: runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, MaxTotalTokens: 100000, MaxCostUSD: 1, TimeoutDuration: time.Minute}}
	spec := runtime.AgentSpec{SpecID: "spec-cancel", Group: "A1", RegistrySnapshotID: reg.SnapshotID,
		ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{tool}}
	planner := func(context.Context, string, int) (runtime.MemoryContextPlan, error) {
		return runtime.MemoryContextPlan{DesiredAdditionalTokens: 1}, nil
	}
	inst, err := runtime.NewHeadlessRuntime(reg, provider).NewManagedInstance(ctx, runtime.ManagedRunRequest{
		RunID: "cancel-run", HolderID: "holder", Task: task, Spec: spec, Policy: policy, ModelBudgetGuard: guard,
		Kernel: runtime.SecurityKernelConfig{
			PolicyEngine: pe, AuditSink: audit, CheckpointStore: runtime.NewMemoryCheckpointStore(clk),
			ApprovalMode: runtime.ApprovalModeGate1Deny, Clock: clk, MemoryContextPlanner: planner,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := inst.Run(ctx)
	if provider.CallCount() != 0 {
		t.Fatalf("provider was invoked after post-admission cancellation")
	}
	if !guard.admitted || !guard.settled || guard.status != runtime.CallNotInvoked {
		t.Fatalf("reservation was not refunded as CallNotInvoked: admitted=%v settled=%v status=%q", guard.admitted, guard.settled, guard.status)
	}
	if res.State != runtime.StateCancelled {
		t.Fatalf("unexpected terminal state: %s", res.State)
	}
}
