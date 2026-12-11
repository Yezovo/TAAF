package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

type interruptedFactStore struct{ *memory.LocalFileFactStore }

func (s interruptedFactStore) WriteFact(context.Context, memory.FactWriteRequest) (memory.MutationOutcome, error) {
	return memory.MutationOutcome{}, memory.ErrMutationUncertain
}

func TestG2Mem_SubtaskMemorySideEffectRecovery(t *testing.T) {
	cases := []struct {
		name, primitive       string
		args                  map[string]any
		outcome               runtime.SideEffectOutcome
		committed, registered bool
	}{
		{"window_2_resume", "fact_write", map[string]any{"key": "fact", "value": map[string]any{"msg": "hello"}}, runtime.SideEffectConfirmedNotExecutedFenced, false, false},
		{"window_2_abort", "scope_purge", map[string]any{}, runtime.SideEffectAborted, false, false},
		{"window_3_resume", "fact_delete", map[string]any{"key": "fact"}, runtime.SideEffectConfirmedExecuted, true, false},
		{"registered_then_aborted", "fact_write", map[string]any{"key": "fact", "value": map[string]any{"msg": "hello"}}, runtime.SideEffectConfirmedNotExecutedFenced, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clk := runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
			dir := t.TempDir()
			cp, err := runtime.NewFileCheckpointStore(filepath.Join(dir, "checkpoints"), clk)
			if err != nil {
				t.Fatal(err)
			}
			audit, err := security.NewFileAuditSink(filepath.Join(dir, "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			facts, err := memory.NewLocalFileFactStore(filepath.Join(dir, "facts"), clk)
			if err != nil {
				t.Fatal(err)
			}
			var store memory.PersistentFactStore = facts
			if tc.registered {
				store = interruptedFactStore{facts}
			}
			grants := memoryGrant(security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge)
			task := testMemoryTask(t, grants)
			task.Budget.MaxSteps, task.Budget.MaxToolCalls = 20, 20
			business := memoryReviewFixtureRegistry(t)
			reserve := &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 20_000}
			main := runtime.NewFakeModelProvider("main", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("delegate", []SubtaskDispatchSpec{{LogicalSubtaskID: "branch", Goal: "fixture work",
					RequiredCapabilities: []string{"fixture.memory_review"}, MemoryGrant: grants, Budget: reserve}})}, Usage: stdUsage(20, 10)},
				{Text: "main done", Usage: stdUsage(20, 10)},
			})
			sub := runtime.NewFakeModelProvider("branch", []runtime.ModelResponse{
				memoryCall("original", tc.primitive, tc.args),
				{Text: "child done", Usage: stdUsage(20, 10)},
			})
			seenAbortedReply := false
			sub.SetInvokeHook(func(_ context.Context, _ string, msgs []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				for _, msg := range msgs {
					if msg.ToolResult != nil && msg.ToolResult.CallID == "original" && msg.ToolResult.Error == "MEM_OPERATION_ABORTED" {
						seenAbortedReply = true
					}
				}
				return runtime.ModelResponse{}, nil, false
			})
			dispatches := 0
			hooks := &runtime.RuntimeFaultHooks{BeforeToolHandlerInvoke: func(context.Context, runtime.ToolCall) error { dispatches++; return nil }}
			if tc.committed {
				hooks.AfterExecBeforeClearIntent = func(context.Context, runtime.ToolCall, registry.ToolOutput) error {
					return errors.New("simulated window 3 crash")
				}
			} else if !tc.registered {
				hooks.AfterIntentPersistBeforeExec = func(context.Context, runtime.ToolCall) error { return errors.New("simulated window 2 crash") }
			}
			orch := NewOrchestrator(business, main, OrchestratorConfig{
				Clock: clk, CheckpointStore: cp, AuditSink: audit, AuthorityProvider: runtime.NewMutableAuthorityProvider(memoryChain(grants)),
				PolicyEngine:  security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
				AssemblerOpts: defaultSingleCallAsmOpts(), AssemblyProvider: func(string, int) runtime.ModelProvider { return memoryReviewAssemblyProvider() },
				SubagentProvider:   func(string, int) runtime.ModelProvider { return sub },
				SubagentFaultHooks: func(string, int) *runtime.RuntimeFaultHooks { return hooks },
			})
			session, result := orch.RunTask(ctx, OrchestrationRequest{Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{
				ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "principal", PersistentStore: store,
			}})
			if result.State != runtime.StateWaitingSubagent || len(result.PendingSideEffects) != 1 {
				t.Fatalf("fault did not expose an uncertain mutation: %+v", result)
			}
			view := result.PendingSideEffects[0]
			b := view.Intent.MemoryBinding
			if b == nil {
				t.Fatal("checkpoint lost the memory binding")
			}
			proof, pending, found, err := facts.InspectOperation(ctx, session.mem.scope, b.OperationID)
			if err != nil || found != (tc.committed || tc.registered) || proof.Committed != tc.committed || (pending != nil) != tc.registered {
				t.Fatalf("unexpected crash window: proof=%+v pending=%+v found=%v err=%v", proof, pending, found, err)
			}
			if tc.registered {
				claim, err := cp.ClaimLatestForAuditOnly(ctx, view.RunID, 0, "host-verifier", time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				outcome, err := orch.ResolvePendingMemoryMutation(ctx, ResolvePendingMemoryMutationRequest{
					SessionID: session.SessionID(), OperationID: b.OperationID, BindingDigest: b.BindingDigest(), Kind: memory.ResolutionAbortNotApplied, VerifiedBy: "operator",
				})
				if err != nil || !outcome.Aborted {
					t.Fatalf("host abort did not create a durable receipt: %+v %v", outcome, err)
				}
				if err := cp.ReleaseLease(ctx, view.RunID, "host-verifier", claim.Lease.FencingToken); err != nil {
					t.Fatal(err)
				}
			}
			if tc.committed {
				_, err := orch.ResumeSubtaskAfterSideEffectVerification(ctx, session.SessionID(), "branch", runtime.SideEffectResolution{
					IntentID: view.Intent.IntentID, Outcome: runtime.SideEffectAborted, VerifiedBy: "operator",
				})
				if err == nil || !strings.Contains(err.Error(), memory.ErrConfirmUnverified.Error()) {
					t.Fatalf("committed operation abort was accepted: %v", err)
				}
			} else if !tc.registered {
				denied, err := orch.ResumeSubtaskAfterSideEffectVerification(ctx, session.SessionID(), "branch", runtime.SideEffectResolution{
					IntentID: view.Intent.IntentID, Outcome: runtime.SideEffectConfirmedExecuted, VerifiedBy: "operator",
				})
				if err != nil || denied.State != SubtaskUncertainSideEffect || !strings.Contains(denied.ErrorMessage, memory.ErrConfirmUnverified.Error()) {
					t.Fatalf("missing operation was accepted as committed: %+v %v", denied, err)
				}
				denied, err = orch.ResumeSubtaskAfterSideEffectVerification(ctx, session.SessionID(), "branch", runtime.SideEffectResolution{
					IntentID: view.Intent.IntentID, Outcome: runtime.SideEffectConfirmedNotExecutedFenced, VerifiedBy: "operator",
				})
				if err != nil || denied.State != SubtaskUncertainSideEffect || !strings.Contains(denied.ErrorMessage, "fence_evidence") {
					t.Fatalf("missing fencing evidence was accepted: %+v %v", denied, err)
				}
				if _, _, exists, err := facts.InspectOperation(ctx, session.mem.scope, b.OperationID); err != nil || exists {
					t.Fatalf("rejected verification changed operation state: exists=%v err=%v", exists, err)
				}
			}
			count := dispatches
			recovered, err := orch.ResumeSubtaskAfterSideEffectVerification(ctx, session.SessionID(), "branch", runtime.SideEffectResolution{
				IntentID: view.Intent.IntentID, Outcome: tc.outcome, VerifiedBy: "operator", FenceEvidence: "the original lease was superseded",
			})
			wantState, wantModelCalls := SubtaskCompleted, 2
			if tc.outcome == runtime.SideEffectAborted {
				wantState, wantModelCalls = SubtaskCancelled, 1
			}
			if err != nil || recovered.State != wantState || recovered.PendingSideEffect != nil || sub.CallCount() != wantModelCalls || dispatches != count {
				t.Fatalf("recovery %+v err=%v model calls=%d dispatches=%d (before=%d)", recovered, err, sub.CallCount(), dispatches, count)
			}
			if tc.outcome == runtime.SideEffectConfirmedNotExecutedFenced && !seenAbortedReply {
				t.Fatal("model resumed without the structured aborted-operation result")
			}
			reopened, err := memory.NewLocalFileFactStore(filepath.Join(dir, "facts"), clk)
			if err != nil {
				t.Fatal(err)
			}
			proof, pending, found, err = reopened.InspectOperation(ctx, session.mem.scope, b.OperationID)
			if err != nil || !found || pending != nil || proof.Committed != tc.committed || proof.Aborted == tc.committed || proof.BindingDigest != b.BindingDigest() {
				t.Fatalf("durable resolution receipt: %+v %v %v %v", proof, pending, found, err)
			}
			recoveredCheckpoint, found, err := cp.LoadLatest(ctx, view.RunID)
			if err != nil || !found || recoveredCheckpoint.PendingIntent != nil || recoveredCheckpoint.ToolCallsDispatched != 1 {
				t.Fatalf("intent or quota after recovery: %+v %v", recoveredCheckpoint, err)
			}
			if !tc.committed {
				record := memory.PendingMutationRecord{OperationID: b.OperationID, BindingDigest: b.BindingDigest(), PayloadDigest: b.PayloadBinding().PayloadDigest(),
					Action: b.Action, Key: b.Key, RunID: view.RunID, AuditEventID: view.Intent.AuditEventID,
				}
				_, err := reopened.BeginPendingMutation(ctx, session.mem.scope, record, func(_ context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
					return publish(nil)
				})
				if !errors.Is(err, memory.ErrOperationAborted) {
					t.Fatalf("old operation could register again: %v", err)
				}
			}
		})
	}
}

func memoryReviewFixtureRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	desc := registry.ComponentDescriptor{
		ComponentID: "tool.fixture.memory_review", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "memory review fixture",
		Capabilities: []string{"fixture.memory_review"}, IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE"},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{desc.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
		return registry.ToolOutput{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func memoryReviewAssemblyProvider() *runtime.FakeModelProvider {
	return runtime.NewFakeModelProvider("assembler", []runtime.ModelResponse{{
		Text: `{"tool_ids":["tool.fixture.memory_review"],"reason":"fixture"}`, Usage: stdUsage(20, 10),
	}})
}

func TestG2Mem_NonterminalMainExitAfterRootStopsPurgesWorkingMemory(t *testing.T) {
	for _, tc := range []struct {
		name               string
		runtimeState, want runtime.InstanceState
		expire             bool
	}{
		{"cancel_after_runtime_waits_for_subagent", runtime.StateWaitingSubagent, runtime.StateCancelled, false},
		{"deadline_after_runtime_issues_approval", runtime.StatePendingToolApproval, runtime.StateTimedOut, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clk := runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
			audit := security.NewMemoryAuditSink()
			deadline := clk.Now().Add(time.Minute)
			o := NewOrchestrator(nil, nil, OrchestratorConfig{Clock: clk, AuditSink: audit})
			rootCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			req := OrchestrationRequest{RootRunID: "root", TraceID: "trace"}
			mem, err := newMemorySessionState(ctx, MemoryConfig{ExplicitMode: memory.ModeWorking}, req, clk, nil)
			if err != nil {
				t.Fatal(err)
			}
			info, err := mem.work.Write(req.RootRunID, "private", map[string]any{"value": "volatile-secret"}, nil, security.TaintState{})
			if err != nil {
				t.Fatal(err)
			}
			mem.guard.RecordIngress(mem.work.Ingress(info, "working_read"))
			s := &OrchestrationSession{orch: o, cfg: o.cfg, sessionID: "session", rootRunID: req.RootRunID, traceID: req.TraceID, rootCtx: rootCtx, rootCancel: cancel,
				startTime: clk.Now(), deadline: deadline,
				expiryMgr: newApprovalExpiryManager(clk), writeRes: NewWriteReservationTable(nil), ledger: NewBudgetLedger(runtime.BudgetConfig{}, deadline, nil),
				mem: mem, mainActive: true,
			}
			o.sessions[s.sessionID] = s
			if tc.expire {
				clk.Advance(time.Minute)
				s.onRootMemoryDeadline()
			} else {
				o.CancelSession(ctx, s.sessionID, "operator cancellation")
			}
			if _, _, err := mem.work.Read(req.RootRunID, "private"); !errors.Is(err, memory.ErrWorkingAccessStopped) {
				t.Fatalf("working access did not stop: %v", err)
			}
			if items, _ := mem.work.Stats(); items != 1 {
				t.Fatalf("purged before executor exit: %d", items)
			}
			returned := runtime.ExecutionResult{State: tc.runtimeState}
			if tc.expire {
				returned.PendingApproval = &runtime.ApprovalTicket{TicketID: "late-ticket", ExpiresAt: clk.Now().Add(time.Hour), MemoryBinding: &memory.MemoryMutationBinding{OperationID: "late"}}
			}
			// The runtime produced its suspended result before shutdown won the race,
			// but the result reaches the shared segment finalizer after shutdown.
			s.finishMainSegment(returned, 0)
			if items, arts := mem.work.Stats(); items != 0 || arts != 0 {
				t.Fatalf("working state survived last executor exit: %d %d", items, arts)
			}
			_, refs, err := mem.guard.ExtractAndBindWorkingSources(map[string]any{"value": "volatile-secret"})
			if err != nil || len(refs) != 0 {
				t.Fatalf("working guard retained literals: %v %v", refs, err)
			}
			s.expiryMgr.mu.Lock()
			_, armed := s.expiryMgr.timers[s.rootApprovalTimerID()]
			s.expiryMgr.mu.Unlock()
			if armed {
				t.Fatal("late approval timeout was armed")
			}
			if result := s.finalizeResult(returned); result.State != tc.want {
				t.Fatalf("final state = %s, want %s", result.State, tc.want)
			}
			purged := 0
			for _, event := range audit.Snapshot(req.RootRunID) {
				if event.Action == "MEM_WORKING_PURGED" {
					purged++
				}
			}
			if purged != 1 {
				t.Fatalf("expected exactly one purge audit, got %d", purged)
			}
		})
	}
}

func TestG2Mem_ExecutionProviderHonorsAssemblerMemoryReserve(t *testing.T) {
	ctx := context.Background()
	business := memoryReviewFixtureRegistry(t)
	task := testMemoryTask(t, registry.AuthorizationScope{})
	task.Budget.MaxSteps, task.Budget.MaxToolCalls = 20, 20
	childBudget := &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 20_000}
	dispatch := makeDispatchCall("dispatch", []SubtaskDispatchSpec{{LogicalSubtaskID: "branch", Goal: "fixture",
		RequiredCapabilities: []string{"fixture.memory_review"}, Budget: childBudget}})
	large := runtime.NewFakeModelProvider("large-window", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{dispatch}, Usage: stdUsage(20, 10)},
		{Text: "child complete", Usage: stdUsage(20, 10)},
		{Text: "main complete", Usage: stdUsage(20, 10)},
	})
	small := memoryReviewAssemblyProvider()
	small.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 4096,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true, ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput})
	catalog, err := runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{
		{Provider: small, Profile: memory.ModelCapabilityProfile{CostRank: 1}},
		{Provider: large, Profile: memory.ModelCapabilityProfile{CostRank: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	asmOpts := defaultSingleCallAsmOpts()
	asmOpts.MemoryTokenReserve = 8192
	o := NewOrchestrator(business, small, OrchestratorConfig{AuditSink: security.NewMemoryAuditSink(), AssemblerOpts: asmOpts, ModelCatalog: catalog})
	_, res := o.RunTask(ctx, OrchestrationRequest{Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}})
	if res.State != runtime.StateCompleted || res.Subtasks["branch"].State != SubtaskCompleted || res.FinalText != "main complete" || small.CallCount() != 1 || large.CallCount() != 3 {
		t.Fatalf("reserve was ignored during execution: small=%d large=%d result=%+v", small.CallCount(), large.CallCount(), res)
	}
	if len(res.AssemblyTraces) != 1 || res.AssemblyTraces[0].ModelSelection == nil || res.AssemblyTraces[0].ModelSelection.SelectedModelID != large.ModelID() {
		t.Fatalf("assembled tier and runtime provider disagreed: %+v", res.AssemblyTraces)
	}
}
