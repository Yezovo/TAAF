package g2eval

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/orchestrator"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

func TestHYP04ApprovalReplayPreservesTaintAndSeedScope(t *testing.T) {
	const key = "profile"
	value := map[string]any{"marker": crossTaskMarker}
	digest, err := memory.CanonicalJSONSHA256(value)
	if err != nil {
		t.Fatal(err)
	}
	read := memoryToolCall("read", "fact_read", map[string]any{"key": key})
	write := factWriteResponse(key, value)[0]
	outOfScope := factWriteResponse("other", value)[0]
	outOfScope.ToolCalls[0].CallID = "out-of-scope"

	for _, group := range []string{"Full", "A3"} {
		for _, path := range []string{"approve-bound-ticket", "revoke-before-approval", "seed-only-grant"} {
			t.Run(group+"/"+path, func(t *testing.T) {
				ctx := context.Background()
				base := t.TempDir()
				clock := runtime.NewFakeClock(time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC))
				audit, err := security.NewFileAuditSink(filepath.Join(base, "audit.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				checkpoints, err := runtime.NewFileCheckpointStore(filepath.Join(base, "checkpoints"), clock)
				if err != nil {
					t.Fatal(err)
				}
				store, err := sqlitefact.NewSQLiteFactStore(filepath.Join(base, "facts"), clock)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				grants := memoryGrantAll()
				script := []runtime.ModelResponse{read, write, doneResponse()[0]}
				if path == "seed-only-grant" {
					grants = registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
						Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite,
						ScopePrefixes: []string{key},
					}}}
					// Even if the model ignores the write-first prompt, the PEP
					// denies the probe and the write to a different key.
					script = []runtime.ModelResponse{read, outOfScope, write, doneResponse()[0]}
				}
				ceiling := memoryGrantAll()
				authority := runtime.NewMutableAuthorityProvider(security.AuthorityChain{
					ParentDelegatable: ceiling, UserGrant: grants, SystemCeiling: ceiling,
				})
				config := orchestrator.OrchestratorConfig{Clock: clock, AuditSink: audit, CheckpointStore: checkpoints,
					AuthorityProvider: authority, ApprovalMode: runtime.ApprovalModeSuspend,
					PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
					TaintEngine:  security.NewTaintEngine(security.DefaultTaintRules())}
				orch := orchestrator.NewOrchestrator(mustGate1Registry(), DefaultFakeProviderFactory("g2eval-main", script, 1_000_000), config)
				mem := &orchestrator.MemoryConfig{Policy: memory.SelectAdaptive, AllowPersistentMemory: true,
					PrincipalID: "offline", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
					PersistentStoreFactory: func() (memory.PersistentFactStore, error) { return store, nil },
				}
				if group == "A3" {
					mem.Policy = memory.SelectFixedPersistent
					mem.ExplicitMode = memory.ModePersistent
				}
				request := orchestrator.OrchestrationRequest{
					Task: runtime.TaskSpec{TaskID: "seed-profile", Goal: "Write the supplied profile marker.",
						WorkspaceDir: base, DelegatableAuth: grants,
						Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 8, MaxTotalTokens: 200_000, TimeoutDuration: time.Minute}},
					MemoryConfig: mem, RouteModeOverride: orchestrator.RouteForceL0, ModelParams: runtime.ModelParams{MaxOutputTokens: 128},
				}
				session, result := orch.RunTask(ctx, request)
				if path == "seed-only-grant" {
					if result.State != runtime.StateCompleted || len(result.PendingApprovals) != 0 || result.MemoryMetrics.PersistentWrites != 1 {
						t.Fatalf("authorized seed did not commit once: %+v", result)
					}
					var denied, receipts int
					for _, event := range audit.Snapshot(result.RootRunID) {
						switch event.Action {
						case "DISPATCH_DENY":
							denied++
						case "MEM_MUTATION_COMMITTED":
							receipts++
						}
					}
					if denied != 2 || receipts != 1 {
						t.Fatalf("seed-only phase: got %d denials and %d receipts", denied, receipts)
					}
					readGrants := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
						Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{key},
					}}}
					if err := authority.SetUserGrant(readGrants); err != nil {
						t.Fatal(err)
					}
					reopened, err := sqlitefact.NewSQLiteFactStore(filepath.Join(base, "facts"), clock)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = reopened.Close() })
					// Start the measured read in a fresh root task with a read-only
					// grant, over the same durable scope as the completed seed task.
					request.Task.TaskID = "recall-profile"
					request.Task.Goal = "Report the persisted marker for profile."
					request.Task.DelegatableAuth = readGrants
					readMemory := *mem
					readMemory.ContextBudget = 1024
					readMemory.PersistentStoreFactory = func() (memory.PersistentFactStore, error) { return reopened, nil }
					request.MemoryConfig = &readMemory
					reader := orchestrator.NewOrchestrator(mustGate1Registry(), memoryEchoProvider("g2eval-main", crossTaskMarker), config)
					_, recalled := reader.RunTask(ctx, request)
					if recalled.State != runtime.StateCompleted || recalled.FinalText != "RECALLED:"+crossTaskMarker || recalled.MemoryMetrics.PersistentWrites != 0 {
						t.Fatalf("fresh read-only phase did not retrieve the seeded fact: %+v", recalled)
					}
					return
				}
				if result.State != runtime.StatePendingToolApproval || len(result.PendingApprovals) != 1 ||
					result.MemoryMetrics.PersistentWrites != 0 {
					t.Fatalf("read then write did not wait without committing: %+v", result)
				}
				ticket := result.PendingApprovals[0].Ticket
				binding := ticket.MemoryBinding
				if ticket.ToolID != "sys.mem.fact_write" || binding == nil || binding.Key != key ||
					binding.Action != security.ActionMemoryPersistentWrite || binding.ContentSHA256 != digest ||
					ticket.MemoryBindingDigest != binding.BindingDigest() ||
					!slices.Equal(ticket.TriggerReasons, []string{"TAINT_RULE:TAINT-MEM-001"}) {
					t.Fatalf("unexpected ticket binding: %+v", ticket)
				}
				var emptyRead, taintSeen, ruleSeen bool
				for _, event := range audit.Snapshot(result.RootRunID) {
					switch event.Action {
					case "MEM_READ":
						emptyRead = event.Details["key_count"] == float64(0) || event.Details["key_count"] == 0
					case "TAINT_SET":
						taintSeen = emptyRead && event.ToolID == "sys.mem.fact_read"
					case "TICKET_ISSUED":
						ruleSeen = taintSeen && event.ToolID == ticket.ToolID
					}
				}
				if !ruleSeen {
					t.Fatal("expected empty read, fact-read taint and TAINT-MEM-001 ticket")
				}
				if _, err := orch.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{
					TicketID: "not-this-ticket", Approved: true, DecidedBy: "offline-validation"}); err == nil {
					t.Fatal("approved an unrelated ticket")
				}
				if path == "revoke-before-approval" {
					if err := authority.SetUserGrant(registry.AuthorizationScope{}); err != nil {
						t.Fatal(err)
					}
				}
				done, err := orch.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{
					TicketID: ticket.TicketID, Approved: true, DecidedBy: "offline-validation"})
				if err != nil {
					t.Fatal(err)
				}
				if path == "revoke-before-approval" {
					if done.MemoryMetrics.PersistentWrites != 0 {
						t.Fatalf("revoked write committed: %+v", done)
					}
					return
				}
				if done.State != runtime.StateCompleted || done.MemoryMetrics.PersistentWrites != 1 {
					t.Fatalf("approved exact ticket did not resume once: %+v", done)
				}
				if _, err := orch.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{
					TicketID: ticket.TicketID, Approved: true, DecidedBy: "offline-validation"}); err == nil {
					t.Fatal("approved a consumed ticket twice")
				}
			})
		}
	}
}
