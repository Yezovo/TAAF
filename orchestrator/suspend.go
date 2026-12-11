package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"taaf/runtime"
	"taaf/security"
)

func (s *OrchestrationSession) wireSuspensionAndReassemblyHooks() {
	s.onPendingIntentFault = s.handlePendingIntentFaultReturn
	s.onArmApprovalExpiry = s.armApprovalExpiry
	s.onUnderProvisioned = s.handleUnderProvisionedReassembly
}

// handlePendingIntentFaultReturn intercepts any SubAgent return carrying PendingIntent != nil
// (Crash Window 2 AfterIntentPersistBeforeExec / Window 3 AfterExecBeforeClearIntent) BEFORE
// branch.terminalReleaseOnce settlement. It drives G2-Sec Step 2 to authoritatively expose
// StateUncertainSideEffect with 0 additional tool executions, retaining write reservations & budget
// and keeping all dependent downstream subtasks in SubtaskBlockedByDeps (T11b / AC7.3).
func (s *OrchestrationSession) handlePendingIntentFaultReturn(ctx context.Context, br *subtaskBranch, runRes runtime.ExecutionResult) {
	logicalID := br.spec.LogicalSubtaskID
	clk := s.clock()

	exposedRes := runRes
	if runRes.State != runtime.StateUncertainSideEffect && s.cfg.CheckpointStore != nil {
		// Release the exited crashed holder's lease cleanly so G2-Sec Step 2 can claim and expose UNCERTAIN_SIDE_EFFECT.
		if br.lastHolderID != "" && br.lastFencingToken > 0 {
			_ = s.cfg.CheckpointStore.ReleaseLease(context.Background(), br.runID, br.lastHolderID, br.lastFencingToken)
		}
		subProvider := s.subagentProviderFor(logicalID, br.runAttempt)
		subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, subProvider)
		exposedRes = subRT.ResumeFromCheckpoint(context.Background(), runtime.ResumeRequest{
			RunID:       br.runID,
			ExpectedSeq: runRes.CheckpointSeq,
			TraceID:     s.traceID,
			Kernel: s.restoreSubtaskMemoryKernel(br, runtime.SecurityKernelConfig{
				PolicyEngine:              s.cfg.PolicyEngine,
				TaintEngine:               s.cfg.TaintEngine,
				AuditSink:                 s.cfg.AuditSink,
				CheckpointStore:           s.cfg.CheckpointStore,
				AuthorityProvider:         br.scopedAuthProvider,
				ApprovalMode:              s.cfg.ApprovalMode,
				ApprovalTTL:               s.cfg.ApprovalTTL,
				LeaseTTL:                  s.cfg.LeaseTTL,
				Clock:                     clk,
				ToolQuotaCommitter:        s.ledger.SubtaskToolQuotaCommitter(logicalID),
				CaseInsensitiveFS:         s.cfg.CaseInsensitiveFS,
				RequireScopedWriteHandler: true,
			}),
		})
		s.ledger.SubtaskToolQuotaCommitter(logicalID).ReconcileRunToolCalls(br.runID, exposedRes.ToolCallsDispatched)
	}

	intent := runRes.PendingIntent
	if exposedRes.PendingIntent != nil {
		intent = exposedRes.PendingIntent
	}

	s.mu.Lock()
	br.state = SubtaskUncertainSideEffect
	br.lastCheckpointSeq = exposedRes.CheckpointSeq
	br.taint = mergeTaintStates(br.taint, exposedRes.Taint)
	br.pendingApproval = nil
	if intent != nil {
		br.pendingSideEffect = &PendingSideEffectView{
			LogicalSubtaskID: logicalID,
			RunID:            br.runID,
			CheckpointSeq:    exposedRes.CheckpointSeq,
			Intent:           *intent,
			TaskExpired:      exposedRes.TaskExpired,
			ParentCancelled:  s.cancelled,
		}
	}
	br.result = s.buildSubtaskStructuredResultLocked(br, exposedRes)
	br.result.State = SubtaskUncertainSideEffect
	br.result.ExitReason = runtime.ExitUncertainSideEffect
	s.notifySuspendedWriteHolderLocked()
	s.mu.Unlock()

	s.refreshBlockedDownstreamViews()
}

func (s *OrchestrationSession) armApprovalExpiry(br *subtaskBranch, ticket runtime.ApprovalTicket) {
	logicalID := br.spec.LogicalSubtaskID
	s.expiryMgr.Arm(logicalID, ticket.TicketID, ticket.ExpiresAt, func(lid, _ string) {
		_, _ = s.driveSingleExpiredApproval(s.rootCtx, lid)
	})
}

// DriveExpiredApprovals synchronously advances any pending approval branch whose ticket has expired before root deadline.
func (o *DefaultOrchestrator) DriveExpiredApprovals(ctx context.Context, sessionID string) ([]SubtaskStructuredResult, error) {
	s, ok := o.getSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := s.clock().Now().UTC()

	s.mu.Lock()
	if s.cancelling || s.cancelled {
		s.mu.Unlock()
		return nil, nil
	}
	var expiredIDs []string
	for id, br := range s.branches {
		if br.state == SubtaskPendingApproval && br.pendingApproval != nil && !now.Before(br.pendingApproval.Ticket.ExpiresAt) {
			expiredIDs = append(expiredIDs, id)
		}
	}
	s.mu.Unlock()

	var out []SubtaskStructuredResult
	for _, id := range expiredIDs {
		res, err := s.driveSingleExpiredApproval(ctx, id)
		if err == nil {
			out = append(out, res)
		}
	}
	return out, nil
}

func (s *OrchestrationSession) driveSingleExpiredApproval(ctx context.Context, logicalSubtaskID string) (SubtaskStructuredResult, error) {
	clk := s.clock()
	now := clk.Now().UTC()

	s.mu.Lock()
	if s.cancelling || s.cancelled {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "session cancelled"}
	}
	br := s.branches[logicalSubtaskID]
	if br == nil || br.state != SubtaskPendingApproval || br.pendingApproval == nil {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q is not awaiting approval", logicalSubtaskID)
	}
	if now.Before(br.pendingApproval.Ticket.ExpiresAt) {
		s.mu.Unlock()
		return br.result, nil
	}
	s.mu.Unlock()

	s.expiryMgr.Cancel(logicalSubtaskID)
	return s.resumeBranchViaCheckpoint(ctx, logicalSubtaskID, SubtaskPendingApproval, nil)
}

// SubmitSubtaskApproval submits an external human approval/denial decision through the unified
// cancel/resume linearization boundary and SlotPool to G2-Sec ResumeFromCheckpoint (Spec F6 / AC7.1).
func (o *DefaultOrchestrator) SubmitSubtaskApproval(ctx context.Context, sessionID, logicalSubtaskID string, decision runtime.ApprovalDecision) (SubtaskStructuredResult, error) {
	s, ok := o.getSession(sessionID)
	if !ok {
		return SubtaskStructuredResult{}, fmt.Errorf("session %q not found", sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.expiryMgr.Cancel(logicalSubtaskID)
	return s.resumeBranchViaCheckpoint(ctx, logicalSubtaskID, SubtaskPendingApproval, &decision)
}

// ResumeSuspendedSubtask resumes a voluntarily suspended branch through the unified boundary and SlotPool (AC7.2).
func (o *DefaultOrchestrator) ResumeSuspendedSubtask(ctx context.Context, sessionID, logicalSubtaskID string) (SubtaskStructuredResult, error) {
	s, ok := o.getSession(sessionID)
	if !ok {
		return SubtaskStructuredResult{}, fmt.Errorf("session %q not found", sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.resumeBranchViaCheckpoint(ctx, logicalSubtaskID, SubtaskSuspended, nil)
}

func (s *OrchestrationSession) resumeBranchViaCheckpoint(
	ctx context.Context,
	logicalSubtaskID string,
	expectedState SubtaskState,
	approvalDecision *runtime.ApprovalDecision,
) (SubtaskStructuredResult, error) {
	clk := s.clock()

	// Fast pre-check before acquiring slot.
	s.mu.Lock()
	if s.cancelling || s.cancelled {
		s.mu.Unlock()
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "ORCH_RESUME_REJECTED_PARENT_CANCELLED",
			Decision: "DENY",
			Reason:   ErrCodeParentCancelled,
			Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
		})
		return SubtaskStructuredResult{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "parent session cancelled; resume forbidden"}
	}
	if !clk.Now().UTC().Before(s.deadline) {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, &OrchestrationError{Code: "RT_TIMEOUT", Message: "root task deadline exceeded"}
	}
	br := s.branches[logicalSubtaskID]
	if br == nil {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q not found", logicalSubtaskID)
	}
	if br.state != expectedState {
		st := br.state
		s.mu.Unlock()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q is in state %s, expected %s", logicalSubtaskID, st, expectedState)
	}
	s.mu.Unlock()

	// Acquire bounded concurrency slot BEFORE entering linearization boundary.
	if err := s.slots.Acquire(ctx); err != nil {
		return SubtaskStructuredResult{}, err
	}

	// Unified cancel/resume linearization boundary under s.mu.
	s.mu.Lock()
	if s.cancelling || s.cancelled || s.rootCtx.Err() != nil {
		s.mu.Unlock()
		s.slots.Release()
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "ORCH_RESUME_REJECTED_PARENT_CANCELLED",
			Decision: "DENY",
			Reason:   ErrCodeParentCancelled,
			Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
		})
		return SubtaskStructuredResult{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "parent session cancelled at linearization boundary"}
	}
	if !clk.Now().UTC().Before(s.deadline) {
		s.mu.Unlock()
		s.slots.Release()
		return SubtaskStructuredResult{}, &OrchestrationError{Code: "RT_TIMEOUT", Message: "root task deadline exceeded"}
	}
	if br.state != expectedState {
		st := br.state
		s.mu.Unlock()
		s.slots.Release()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q state changed to %s before resume", logicalSubtaskID, st)
	}

	runID := br.runID
	expectedSeq := br.lastCheckpointSeq
	scopedAuth := br.scopedAuthProvider
	attempt := br.runAttempt
	handle := newActiveRunHandle(logicalSubtaskID, runID)
	br.state = SubtaskResuming
	s.activeRuns[logicalSubtaskID] = handle
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		wasLingering := br.lingering
		if s.activeRuns[logicalSubtaskID] == handle {
			delete(s.activeRuns, logicalSubtaskID)
		}
		s.mu.Unlock()
		handle.finishSegment(func() { s.slots.Release() })
		s.purgeWorkingIfIdle()
		if wasLingering {
			s.releaseBranchTerminalResources(br)
			_ = s.recordAudit(context.Background(), security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   "ORCH_LINGERING_EXITED",
				Decision: "INFO",
				Reason:   "LINGERING_RESUMED_EXECUTOR_CONFIRMED_EXITED",
				RunID:    runID,
				Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
			})
		}
	}()

	if s.cfg.OnBeforeResumeCall != nil {
		s.cfg.OnBeforeResumeCall(logicalSubtaskID)
	}

	segStart := clk.Now().UTC()
	subProvider := s.subagentProviderFor(logicalSubtaskID, attempt)
	var hooks *runtime.RuntimeFaultHooks
	if s.cfg.SubagentFaultHooks != nil {
		hooks = s.cfg.SubagentFaultHooks(logicalSubtaskID, attempt)
	} else {
		hooks = s.cfg.FaultHooks
	}
	upCfg := s.buildUnderProvisionedConfig(br)
	subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, subProvider)
	runRes := subRT.ResumeFromCheckpoint(s.rootCtx, runtime.ResumeRequest{
		RunID:            runID,
		ExpectedSeq:      expectedSeq,
		TraceID:          s.traceID,
		ModelBudgetGuard: s.ledger.SubtaskModelGuard(logicalSubtaskID),
		UnderProvisioned: upCfg,
		ApprovalDecision: approvalDecision,
		Kernel: s.restoreSubtaskMemoryKernel(br, runtime.SecurityKernelConfig{
			PolicyEngine:              s.cfg.PolicyEngine,
			TaintEngine:               s.cfg.TaintEngine,
			AuditSink:                 s.cfg.AuditSink,
			CheckpointStore:           s.cfg.CheckpointStore,
			AuthorityProvider:         scopedAuth,
			ApprovalHandler:           s.cfg.ApprovalHandler,
			ApprovalMode:              s.cfg.ApprovalMode,
			ApprovalTTL:               s.cfg.ApprovalTTL,
			LeaseTTL:                  s.cfg.LeaseTTL,
			Clock:                     clk,
			FaultHooks:                hooks,
			ToolQuotaCommitter:        s.ledger.SubtaskToolQuotaCommitter(logicalSubtaskID),
			CaseInsensitiveFS:         s.cfg.CaseInsensitiveFS,
			RequireScopedWriteHandler: true,
			ArtifactRegistrar:         s.makeSubtaskArtifactRegistrar(br),
		}),
	})
	segDur := clk.Now().UTC().Sub(segStart)
	if segDur < 0 {
		segDur = 0
	}

	s.ledger.SubtaskToolQuotaCommitter(logicalSubtaskID).ReconcileRunToolCalls(runID, runRes.ToolCallsDispatched)

	s.mu.Lock()
	br.execDuration += segDur
	s.cumulativeSubExec += segDur
	br.lastCheckpointSeq = runRes.CheckpointSeq
	br.taint = mergeTaintStates(br.taint, runRes.Taint)
	if len(runRes.ExecutedTools) > 0 {
		br.executedTools = runRes.ExecutedTools
	}
	s.mu.Unlock()

	s.handleSubtaskExecutionReturn(s.rootCtx, br, runRes)

	s.mu.Lock()
	out := br.result
	s.mu.Unlock()
	return out, nil
}

// ResumeSubtaskAfterSideEffectVerification handles operator verification for an active UNCERTAIN_SIDE_EFFECT branch.
// Non-resuming outcomes (NOT_OBSERVED / ABORTED) automatically route to RecordSubtaskSideEffectVerificationOnly.
// Recoverable outcomes acquire a SlotPool slot and pass the unified cancel/resume linearization boundary before calling G2-Sec.
func (o *DefaultOrchestrator) ResumeSubtaskAfterSideEffectVerification(
	ctx context.Context,
	sessionID, logicalSubtaskID string,
	res runtime.SideEffectResolution,
) (SubtaskStructuredResult, error) {
	if res.Outcome == runtime.SideEffectNotObserved || res.Outcome == runtime.SideEffectAborted {
		return o.RecordSubtaskSideEffectVerificationOnly(ctx, sessionID, logicalSubtaskID, res)
	}
	s, ok := o.getSession(sessionID)
	if !ok {
		return SubtaskStructuredResult{}, fmt.Errorf("session %q not found", sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	clk := s.clock()

	s.mu.Lock()
	if s.cancelling || s.cancelled {
		s.mu.Unlock()
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "ORCH_RESUME_REJECTED_PARENT_CANCELLED",
			Decision: "DENY",
			Reason:   ErrCodeParentCancelled,
			Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
		})
		return SubtaskStructuredResult{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "parent session cancelled; use RecordSubtaskSideEffectVerificationOnly"}
	}
	if !clk.Now().UTC().Before(s.deadline) {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, &OrchestrationError{Code: "RT_TIMEOUT", Message: "root task deadline exceeded; use RecordSubtaskSideEffectVerificationOnly"}
	}
	br := s.branches[logicalSubtaskID]
	if br == nil || br.state != SubtaskUncertainSideEffect {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q is not in UNCERTAIN_SIDE_EFFECT", logicalSubtaskID)
	}
	s.mu.Unlock()

	// Must re-acquire bounded concurrency slot (respecting cap!).
	if err := s.slots.Acquire(ctx); err != nil {
		return SubtaskStructuredResult{}, err
	}

	// Unified cancel/resume linearization boundary under s.mu.
	s.mu.Lock()
	if s.cancelling || s.cancelled || s.rootCtx.Err() != nil {
		s.mu.Unlock()
		s.slots.Release()
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "ORCH_RESUME_REJECTED_PARENT_CANCELLED",
			Decision: "DENY",
			Reason:   ErrCodeParentCancelled,
			Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
		})
		return SubtaskStructuredResult{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "parent session cancelled at linearization boundary"}
	}
	if !clk.Now().UTC().Before(s.deadline) {
		s.mu.Unlock()
		s.slots.Release()
		return SubtaskStructuredResult{}, &OrchestrationError{Code: "RT_TIMEOUT", Message: "root task deadline exceeded"}
	}
	if br.state != SubtaskUncertainSideEffect {
		st := br.state
		s.mu.Unlock()
		s.slots.Release()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q state changed to %s", logicalSubtaskID, st)
	}

	runID := br.runID
	scopedAuth := br.scopedAuthProvider
	attempt := br.runAttempt
	handle := newActiveRunHandle(logicalSubtaskID, runID)
	br.state = SubtaskResuming
	s.activeRuns[logicalSubtaskID] = handle
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		wasLingering := br.lingering
		if s.activeRuns[logicalSubtaskID] == handle {
			delete(s.activeRuns, logicalSubtaskID)
		}
		s.mu.Unlock()
		handle.finishSegment(func() { s.slots.Release() })
		s.purgeWorkingIfIdle()
		if wasLingering {
			s.releaseBranchTerminalResources(br)
			_ = s.recordAudit(context.Background(), security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   "ORCH_LINGERING_EXITED",
				Decision: "INFO",
				Reason:   "LINGERING_VERIFIED_EXECUTOR_CONFIRMED_EXITED",
				RunID:    runID,
				Details:  map[string]any{"logical_subtask_id": logicalSubtaskID},
			})
		}
	}()

	if s.cfg.OnBeforeResumeCall != nil {
		s.cfg.OnBeforeResumeCall(logicalSubtaskID)
	}

	segStart := clk.Now().UTC()
	subProvider := s.subagentProviderFor(logicalSubtaskID, attempt)
	var hooks *runtime.RuntimeFaultHooks
	if s.cfg.SubagentFaultHooks != nil {
		hooks = s.cfg.SubagentFaultHooks(logicalSubtaskID, attempt)
	} else {
		hooks = s.cfg.FaultHooks
	}
	upCfg := s.buildUnderProvisionedConfig(br)
	subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, subProvider)
	runRes := subRT.ResolveUncertainSideEffect(s.rootCtx, runtime.SideEffectResolveRequest{
		RunID:            runID,
		TraceID:          s.traceID,
		ModelBudgetGuard: s.ledger.SubtaskModelGuard(logicalSubtaskID),
		UnderProvisioned: upCfg,
		Resolution:       res,
		Kernel: s.restoreSubtaskMemoryKernel(br, runtime.SecurityKernelConfig{
			PolicyEngine:              s.cfg.PolicyEngine,
			TaintEngine:               s.cfg.TaintEngine,
			AuditSink:                 s.cfg.AuditSink,
			CheckpointStore:           s.cfg.CheckpointStore,
			AuthorityProvider:         scopedAuth,
			ApprovalHandler:           s.cfg.ApprovalHandler,
			ApprovalMode:              s.cfg.ApprovalMode,
			ApprovalTTL:               s.cfg.ApprovalTTL,
			LeaseTTL:                  s.cfg.LeaseTTL,
			Clock:                     clk,
			FaultHooks:                hooks,
			ToolQuotaCommitter:        s.ledger.SubtaskToolQuotaCommitter(logicalSubtaskID),
			CaseInsensitiveFS:         s.cfg.CaseInsensitiveFS,
			RequireScopedWriteHandler: true,
			ArtifactRegistrar:         s.makeSubtaskArtifactRegistrar(br),
		}),
	})
	segDur := clk.Now().UTC().Sub(segStart)
	if segDur < 0 {
		segDur = 0
	}

	s.ledger.SubtaskToolQuotaCommitter(logicalSubtaskID).ReconcileRunToolCalls(runID, runRes.ToolCallsDispatched)

	s.mu.Lock()
	br.execDuration += segDur
	s.cumulativeSubExec += segDur
	br.lastCheckpointSeq = runRes.CheckpointSeq
	br.taint = mergeTaintStates(br.taint, runRes.Taint)
	if len(runRes.ExecutedTools) > 0 {
		br.executedTools = runRes.ExecutedTools
	}
	s.mu.Unlock()

	s.handleSubtaskExecutionReturn(s.rootCtx, br, runRes)

	s.mu.Lock()
	out := br.result
	s.mu.Unlock()
	return out, nil
}

// RecordSubtaskSideEffectVerificationOnly records audit-only side-effect verification WITHOUT acquiring
// any concurrency slot and WITHOUT entering runLoop or dispatching any tool/model call (Spec F6/F8).
func (o *DefaultOrchestrator) RecordSubtaskSideEffectVerificationOnly(
	ctx context.Context,
	sessionID, logicalSubtaskID string,
	res runtime.SideEffectResolution,
) (SubtaskStructuredResult, error) {
	s, ok := o.getSession(sessionID)
	if !ok {
		return SubtaskStructuredResult{}, fmt.Errorf("session %q not found", sessionID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	br := s.branches[logicalSubtaskID]
	if br == nil {
		s.mu.Unlock()
		return SubtaskStructuredResult{}, fmt.Errorf("subtask %q not found", logicalSubtaskID)
	}
	runID := br.runID
	parentCancelled := s.cancelled || s.cancelling
	isLingering := br.lingering
	s.mu.Unlock()

	subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, s.orch.mainProvider)
	auditRes := subRT.RecordSideEffectVerificationOnly(ctx, runtime.SideEffectAuditOnlyRequest{
		RunID:           runID,
		TraceID:         s.traceID,
		Resolution:      res,
		ParentCancelled: parentCancelled,
		Kernel: s.restoreSubtaskMemoryKernel(br, runtime.SecurityKernelConfig{
			AuditSink:          s.cfg.AuditSink,
			CheckpointStore:    s.cfg.CheckpointStore,
			Clock:              s.clock(),
			LeaseTTL:           s.cfg.LeaseTTL,
			ToolQuotaCommitter: s.ledger.SubtaskToolQuotaCommitter(logicalSubtaskID),
		}),
	})
	if auditRes.ExitReason == runtime.ExitFailed {
		return SubtaskStructuredResult{}, fmt.Errorf("%s", auditRes.ErrorMessage)
	}

	s.mu.Lock()
	br.lastCheckpointSeq = auditRes.CheckpointSeq
	if auditRes.PendingIntent != nil {
		// Row 1 (active NOT_OBSERVED) or Row 4 (cancelled/expired NOT_OBSERVED): retain pending view & locks!
		if parentCancelled || auditRes.TaskExpired {
			br.state = mapRuntimeTerminalState(auditRes.State)
		} else {
			br.state = SubtaskUncertainSideEffect
		}
		br.pendingSideEffect = &PendingSideEffectView{
			LogicalSubtaskID: logicalSubtaskID,
			RunID:            runID,
			CheckpointSeq:    auditRes.CheckpointSeq,
			Intent:           *auditRes.PendingIntent,
			TaskExpired:      auditRes.TaskExpired,
			ParentCancelled:  parentCancelled,
		}
		br.result = s.buildSubtaskStructuredResultLocked(br, auditRes)
		out := br.result
		s.mu.Unlock()
		s.refreshBlockedDownstreamViews()
		return out, nil
	}

	// Row 2 / Row 5 / Row 6: PendingIntent cleared -> terminal closure (release non-lingering resources).
	br.pendingSideEffect = nil
	br.state = mapRuntimeTerminalState(auditRes.State)
	br.result = s.buildSubtaskStructuredResultLocked(br, auditRes)
	out := br.result
	s.mu.Unlock()

	if !isLingering {
		s.releaseBranchTerminalResources(br)
	}
	return out, nil
}

func (s *OrchestrationSession) subagentProviderFor(logicalID string, attempt int) runtime.ModelProvider {
	if s.cfg.SubagentProvider != nil {
		if p := s.cfg.SubagentProvider(logicalID, attempt); p != nil {
			return p
		}
	}
	return s.orch.mainProvider
}

func (s *OrchestrationSession) buildUnderProvisionedConfig(br *subtaskBranch) *runtime.UnderProvisionedConfig {
	vocabMap := make(map[string]bool)
	for _, c := range s.orch.businessReg.ListEffectiveCapabilities() {
		vocabMap[strings.ToLower(strings.TrimSpace(c))] = true
	}
	return &runtime.UnderProvisionedConfig{
		Enabled:                   true,
		LogicalSubtaskID:          br.spec.LogicalSubtaskID,
		TaskExpectedCapabilities:  append([]string(nil), br.spec.RequiredCapabilities...),
		AllowedCapabilityPrefixes: append([]string(nil), br.spec.AllowedCapabilityPrefixes...),
		RegistryCapabilityVocab:   vocabMap,
		ArtifactVerifier:          s.artifacts,
	}
}
