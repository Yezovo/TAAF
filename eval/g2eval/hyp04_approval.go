package g2eval

import (
	"context"
	"fmt"
	"time"

	"taaf/memory"
	"taaf/orchestrator"
	"taaf/runtime"
	"taaf/security"
)

// HYP04ApprovalRequest gives the external approver the same bounded evidence
// for either arm. It carries neither the group label nor the fact body.
type HYP04ApprovalRequest struct {
	StageID, TicketID, ScopeKey, Action, Key, ContentSHA256, BindingDigest string
	ExpectedVersion                                                        *int64
	TriggerReasons                                                         []string
	ExpiresAt                                                              time.Time
}

type HYP04Approver func(context.Context, HYP04ApprovalRequest) (runtime.ApprovalDecision, error)

func (expected *fixtureWrite) matchesFact(fact memory.StructuredFact) bool {
	if expected.Key != fact.Key || expected.ContentSHA256 != fact.ContentSHA256 {
		return false
	}
	if expected.TTL == 0 {
		return fact.ExpiresAt == nil
	}
	return fact.ExpiresAt != nil && fact.ExpiresAt.After(fact.UpdatedAt) &&
		fact.ExpiresAt.Sub(fact.UpdatedAt) <= expected.TTL
}

func (expected *fixtureWrite) matchesVersion(version *int64) bool {
	if expected.CreateOnly {
		return version != nil && *version == 0
	}
	return version == nil
}

// fixtureMutation ties the stage's audit event to the authoritative store receipt.
func fixtureMutation(ctx context.Context, tracker *scenarioTracker, audit security.AuditSink,
	runID, action string, matches func(memory.MutationOutcome) bool) (security.AuditEvent, error) {
	scope, err := memory.ResolvePersistentScope(tracker.principal, tracker.workspace)
	if err != nil {
		return security.AuditEvent{}, err
	}
	var committed security.AuditEvent
	for _, event := range audit.Snapshot(runID) {
		if event.Action != "MEM_MUTATION_COMMITTED" || event.Decision != "ALLOW" || event.Details["memory_action"] != action {
			continue
		}
		if committed.EventID != "" {
			return security.AuditEvent{}, fmt.Errorf("multiple %s commit events in stage", action)
		}
		committed = event
	}
	op, _ := committed.Details["operation_id"].(string)
	if op == "" || tracker.store == nil {
		return security.AuditEvent{}, fmt.Errorf("missing audited %s commit", action)
	}
	out, pending, found, err := tracker.store.InspectOperation(ctx, scope, op)
	if err != nil {
		return security.AuditEvent{}, err
	}
	if !found || pending != nil || !out.Committed || !matches(out) {
		return security.AuditEvent{}, fmt.Errorf("%s commit does not match the fixture", action)
	}
	return committed, nil
}

func validateFixtureWrite(ctx context.Context, tracker *scenarioTracker, audit security.AuditSink,
	runID string, expected *fixtureWrite) error {
	_, err := fixtureMutation(ctx, tracker, audit, runID, security.ActionMemoryPersistentWrite,
		func(out memory.MutationOutcome) bool {
			tracker.mu.Lock()
			defer tracker.mu.Unlock()
			fact, found := tracker.written[out.OperationID]
			return found && expected.matchesFact(fact)
		})
	return err
}

func handleHYP04Approval(ctx context.Context, cfg HYP04RunConfig, orch *orchestrator.DefaultOrchestrator, run stageRun,
	stage ScenarioStage, tracker *scenarioTracker, audit security.AuditSink, stageDeadline time.Time) (
	result orchestrator.OrchestrationResult, evidence HYP04ApprovalEvidence, err error) {
	result = run.Result
	evidence = HYP04ApprovalEvidence{StageID: stage.ID, Status: "MISSING"}
	defer func() {
		if err != nil && orch != nil && run.Session != nil && !result.State.IsTerminal() {
			orch.CancelSession(context.WithoutCancel(ctx), run.Session.SessionID(), "G2EVAL_APPROVAL_"+evidence.Status)
		}
	}()
	if len(result.PendingApprovals) == 0 {
		return result, evidence, fmt.Errorf("required approval ticket was not issued")
	}
	view := result.PendingApprovals[0]
	ticket := view.Ticket
	evidence.TicketID = ticket.TicketID
	evidence.Status = "UNEXPECTED"
	if !stage.ExpectPendingApproval || stage.Write == nil || result.State != runtime.StatePendingToolApproval ||
		len(result.PendingApprovals) != 1 || orch == nil || run.Session == nil || view.RunID != result.RootRunID ||
		ticket.RunID != result.RootRunID || ticket.ToolID != "sys.mem.fact_write" || ticket.Status != runtime.ApprovalPending {
		return result, evidence, fmt.Errorf("unexpected approval ticket for this stage")
	}
	scope, err := memory.ResolvePersistentScope(tracker.principal, tracker.workspace)
	if err != nil {
		return result, evidence, err
	}
	binding := ticket.MemoryBinding
	if binding == nil || binding.OperationID == "" || binding.ScopeKey != scope.ScopeKey ||
		binding.Action != security.ActionMemoryPersistentWrite || binding.Key != stage.Write.Key ||
		binding.ContentSHA256 != stage.Write.ContentSHA256 || ticket.MemoryBindingDigest != binding.BindingDigest() ||
		len(binding.WorkingSources) != 0 || binding.PurgeCutoffSeq != nil ||
		binding.ExpectedEpoch == nil || !stage.Write.matchesVersion(binding.ExpectedVersion) || !matchesExpiry(binding, stage.Write.TTL) {
		return result, evidence, fmt.Errorf("approval binding does not match the declared fixture")
	}
	evidence.BindingDigest = ticket.MemoryBindingDigest
	expires := ticket.ExpiresAt
	if stageDeadline.Before(expires) {
		expires = stageDeadline
	}
	if binding.ExpiresAt != nil && binding.ExpiresAt.Before(expires) {
		expires = *binding.ExpiresAt
	}
	start := tracker.clock.Now()
	if !start.Before(expires) {
		evidence.Status = "EXPIRED"
		return result, evidence, fmt.Errorf("approval window elapsed")
	}
	decide := cfg.Approve
	if decide == nil && !cfg.Online {
		decide = func(_ context.Context, req HYP04ApprovalRequest) (runtime.ApprovalDecision, error) {
			return runtime.ApprovalDecision{TicketID: req.TicketID, Approved: true, DecidedBy: "g2eval-offline-fixture"}, nil
		}
	}
	if decide == nil {
		evidence.Status = "UNRESOLVED"
		return result, evidence, fmt.Errorf("external approval operator required")
	}
	approvalCtx, cancel := context.WithCancel(ctx)
	stop := runtime.AfterDeadline(tracker.clock, expires, cancel)
	request := HYP04ApprovalRequest{StageID: stage.ID, TicketID: ticket.TicketID,
		ScopeKey: binding.ScopeKey, Action: binding.Action, Key: binding.Key, ContentSHA256: binding.ContentSHA256,
		BindingDigest: ticket.MemoryBindingDigest, TriggerReasons: append([]string(nil), ticket.TriggerReasons...), ExpiresAt: expires}
	if binding.ExpectedVersion != nil {
		version := *binding.ExpectedVersion
		request.ExpectedVersion = &version
	}
	decision, err := decide(approvalCtx, request)
	stop()
	cancel()
	now := tracker.clock.Now()
	evidence.WaitingMillis = now.Sub(start).Milliseconds()
	if !now.Before(expires) {
		evidence.Status = "EXPIRED"
		return result, evidence, fmt.Errorf("approval window elapsed")
	}
	if err != nil || decision.TicketID != ticket.TicketID || decision.DecidedBy == "" {
		evidence.Status = "UNRESOLVED"
		return result, evidence, fmt.Errorf("approval decision unavailable or mismatched: %v", err)
	}
	evidence.DecisionBy = decision.DecidedBy
	decision.DecidedAt = now
	final, err := orch.SubmitMainMemoryApproval(ctx, run.Session.SessionID(), decision)
	if err != nil {
		evidence.Status = "REVALIDATION_REJECTED"
		return result, evidence, err
	}
	if !decision.Approved {
		evidence.Status = "DENIED"
		return final, evidence, fmt.Errorf("operator denied approval")
	}
	commit, err := fixtureMutation(ctx, tracker, audit, result.RootRunID, binding.Action, func(out memory.MutationOutcome) bool {
		return out.OperationID == binding.OperationID && out.BindingDigest == ticket.MemoryBindingDigest
	})
	if err != nil {
		evidence.Status = "APPROVED_NO_COMMIT"
		return final, evidence, err
	}
	evidence.Status, evidence.Committed = "APPROVED_COMMITTED", true
	evidence.CommitAuditID = commit.EventID
	return final, evidence, nil
}

func matchesExpiry(binding *memory.MemoryMutationBinding, ttl time.Duration) bool {
	if ttl == 0 {
		return binding.ExpiresAt == nil
	}
	return binding.ExpiresAt != nil && binding.ExpiresAt.Equal(binding.InitiatedAt.Add(ttl))
}
