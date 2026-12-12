package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

// ResumeFromCheckpoint executes the strict Gate 2 recovery order (G2-Sec F7):
//  1. Integrity check, reject superseded/conflicting leases, atomically claim & bump fencing token.
//  2. PendingIntent exposure (STRICTLY prioritized over terminal states and deadline expiration).
//     2.5. Existing terminal state shortcut (STRICTLY prioritized over deadline and policy re-tightening).
//  3. Deadline expiration check.
//  4. In-place policy tightening from latest three-party authority + strict state-based dispatch.
func (rt *HeadlessRuntime) ResumeFromCheckpoint(ctx context.Context, req ResumeRequest) ExecutionResult {
	store := req.Kernel.CheckpointStore
	if store == nil {
		return ExecutionResult{
			RunID:        req.RunID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: "checkpoint store is required for ResumeFromCheckpoint",
		}
	}
	clk := clockOrDefault(req.Kernel.Clock)
	leaseTTL := req.Kernel.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	holderID := req.HolderID
	if holderID == "" {
		holderID = fmt.Sprintf("resumer-%s-%d", req.RunID, clk.Now().UnixNano())
	}

	// Step 1: Atomically verify integrity, reject superseded/conflicting leases, and acquire new fencing token.
	ckpt, err := store.ClaimLatest(ctx, req.RunID, req.ExpectedSeq, holderID, leaseTTL)
	if err != nil {
		if req.Kernel.AuditSink != nil {
			action := "CLAIM_REJECTED"
			if errors.Is(err, ErrParentCancelled) || errors.Is(err, ErrResumeForbidden) {
				action = "RECOVERY_PARENT_CANCELLED_DENIED"
			}
			_ = req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
				Timestamp: clk.Now().UTC(),
				RunID:     req.RunID,
				Category:  "RECOVERY",
				Action:    action,
				Decision:  "DENY",
				Reason:    err.Error(),
			})
		}
		state := StateFailed
		exitReason := ExitFailed
		if errors.Is(err, ErrParentCancelled) || errors.Is(err, ErrResumeForbidden) {
			state = StateCancelled
			exitReason = ExitCancelled
		}
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        state,
			ExitReason:   exitReason,
			ErrorMessage: err.Error(),
		}
	}

	var fenceToken int64
	if ckpt.Lease != nil {
		fenceToken = ckpt.Lease.FencingToken
	}

	if req.Kernel.AuditSink != nil {
		if auditErr := req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
			Timestamp:     clk.Now().UTC(),
			RunID:         req.RunID,
			Category:      "RECOVERY",
			Action:        "LEASE_CLAIMED",
			Decision:      "ALLOW",
			Reason:        "OK",
			PolicyVersion: ckpt.PolicyVersion,
			PolicyDigest:  ckpt.PolicyDigest,
			FencingToken:  fenceToken,
			CheckpointSeq: ckpt.CheckpointSeq,
			Details: map[string]any{
				"holder_id":      holderID,
				"previous_state": ckpt.State,
			},
		}); auditErr != nil {
			_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
			return ExecutionResult{
				RunID:        req.RunID,
				State:        StateFailed,
				ExitReason:   ExitFailed,
				ErrorMessage: fmt.Sprintf("fail-closed audit failed on claim: %v", auditErr),
			}
		}
	}

	inst, hydrateErr := rt.hydrateInstanceFromCheckpoint(ckpt, holderID, fenceToken, req.Kernel, req.SuspendAfterStep, req.TraceID, req.ModelBudgetGuard, req.UnderProvisioned)
	if hydrateErr != nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		if req.Kernel.AuditSink != nil {
			_ = req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
				Timestamp:     clk.Now().UTC(),
				RunID:         req.RunID,
				Category:      "RECOVERY",
				Action:        "HYDRATE_REJECTED",
				Decision:      "DENY",
				Reason:        hydrateErr.Error(),
				FencingToken:  fenceToken,
				CheckpointSeq: ckpt.CheckpointSeq,
			})
		}
		return ExecutionResult{
			RunID:        req.RunID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: hydrateErr.Error(),
		}
	}
	if req.OnHydrated != nil {
		req.OnHydrated(inst)
	}
	now := clk.Now().UTC()
	expired := !ckpt.Deadline.IsZero() && !now.Before(ckpt.Deadline)

	// Step 2: PendingIntent exposure (STRICTLY prior to terminal shortcut and deadline termination).
	if ckpt.PendingIntent != nil {
		inst.mu.Lock()
		inst.state = StateUncertainSideEffect
		inst.exitReason = ExitUncertainSideEffect
		inst.taskExpired = expired
		// Monotonically preserve ResumeForbidden.
		inst.resumeForbidden = ckpt.ResumeForbidden
		inst.resumeForbiddenReason = ckpt.ResumeForbiddenReason
		_ = inst.appendAuditLocked(ctx, security.AuditEvent{
			Category: "RECOVERY",
			Action:   "CKPT_UNCERTAIN_SIDE_EFFECT_EXPOSED",
			Decision: "PENDING",
			Reason:   "NON_IDEMPOTENT_INTENT_UNRESOLVED",
			ToolID:   ckpt.PendingIntent.ToolID,
			CallID:   ckpt.PendingIntent.CallID,
			Details: map[string]any{
				"intent_id":      ckpt.PendingIntent.IntentID,
				"audit_event_id": ckpt.PendingIntent.AuditEventID,
				"task_expired":   expired,
			},
		})
		_ = inst.persistAndReleaseIfStoreLocked(ctx, StateUncertainSideEffect)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}

	// Step 2.5: Existing terminal state shortcut (STRICTLY prior to deadline and policy re-tightening).
	// Guarantees an already COMPLETED checkpoint never gets rewritten into TIMED_OUT after deadline.
	if ckpt.State.IsTerminal() {
		inst.mu.Lock()
		inst.state = ckpt.State
		inst.exitReason = ckpt.ExitReason
		if inst.exitReason == "" {
			inst.exitReason = defaultExitForTerminal(ckpt.State)
		}
		_ = inst.appendAuditLocked(ctx, security.AuditEvent{
			Category: "RECOVERY",
			Action:   "RECOVERY_TERMINAL_SHORTCUT",
			Decision: "INFO",
			Reason:   string(ckpt.State),
		})
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}

	// Step 3: Deadline expiration check (only for non-terminal checkpoints with no PendingIntent).
	if expired {
		inst.mu.Lock()
		inst.state = StateTimedOut
		inst.exitReason = ExitTimedOut
		inst.taskExpired = true
		_ = inst.appendAuditLocked(ctx, security.AuditEvent{
			Category: "RECOVERY",
			Action:   "RECOVERY_EXPIRED",
			Decision: "DENY",
			Reason:   "RT_TIMEOUT",
		})
		_ = inst.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}

	// Step 4: In-place policy tightening against latest three-party authority chain.
	if err := inst.tightenPolicyOnResume(ctx); err != nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		inst.mu.Lock()
		inst.state = StateFailed
		inst.exitReason = ExitFailed
		inst.errMsg = err.Error()
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}

	// Strict non-terminal state routing:
	switch ckpt.State {
	case StateWaitingSubagent:
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		inst.mu.Lock()
		inst.state, inst.exitReason = StateWaitingSubagent, ExitWaitingSubagent
		inst.errMsg = "ORCH_WAITING_SUBAGENT_REQUIRES_ORIGINAL_SESSION"
		result := inst.buildResultLocked()
		inst.mu.Unlock()
		return result
	case StatePendingToolApproval:
		// Unattended approval ticket expiry before task deadline: atomically expire ticket and drive default-deny progression.
		if req.ApprovalDecision == nil {
			inst.mu.Lock()
			ticketExpired := inst.pendingApproval != nil && !now.Before(inst.pendingApproval.ExpiresAt)
			var expiredTicketID string
			if ticketExpired {
				expiredTicketID = inst.pendingApproval.TicketID
			}
			inst.mu.Unlock()

			if ticketExpired {
				submitRes, submitErr := inst.SubmitApproval(ctx, ApprovalDecision{
					TicketID:  expiredTicketID,
					Approved:  false,
					DecidedBy: "system-unattended-expiry",
					Note:      "APPROVAL_EXPIRED",
				})
				if submitErr != nil {
					inst.mu.Lock()
					if !inst.state.IsTerminal() {
						inst.state = StateFailed
						inst.exitReason = ExitFailed
						inst.errMsg = submitErr.Error()
					}
					_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
					res := inst.buildResultLocked()
					inst.mu.Unlock()
					return res
				}
				if submitRes.StateAfter.IsTerminal() || submitRes.DuplicateIgnored {
					inst.mu.Lock()
					_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
					res := inst.buildResultLocked()
					inst.mu.Unlock()
					return res
				}
				return inst.runLoop(ctx)
			}

			// Ticket still active and no approval decision supplied: NEVER drop into RUNNING.
			inst.mu.Lock()
			inst.state = StatePendingToolApproval
			inst.exitReason = ExitPendingApproval
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StatePendingToolApproval)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		submitRes, submitErr := inst.SubmitApproval(ctx, *req.ApprovalDecision)
		if submitErr != nil {
			inst.mu.Lock()
			// If a crash occurred AFTER durable WAITING_TOOL commit, preserve the in-flight checkpoint and lease state as-is.
			if inst.state != StateWaitingTool {
				if !inst.state.IsTerminal() {
					inst.state = StateFailed
					inst.exitReason = ExitFailed
					inst.errMsg = submitErr.Error()
				}
				_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
			}
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		if submitRes.StateAfter.IsTerminal() || submitRes.DuplicateIgnored {
			inst.mu.Lock()
			_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		return inst.runLoop(ctx)

	case StateWaitingTool:
		// PendingIntent is nil here (checked in Step 2).
		// If the interrupted tool call came from an already consumed approval ticket, NEVER re-dispatch or re-deduct!
		if ckpt.ActiveCallApprovedTicketID != "" {
			inst.mu.Lock()
			var activeTC ToolCall
			if inst.activeCallIndex < len(inst.pendingToolCalls) {
				activeTC = inst.pendingToolCalls[inst.activeCallIndex]
			}
			if activeTC.CallID != "" && !hasToolResultInMessages(inst.messages, activeTC.CallID) {
				inst.messages = append(inst.messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     activeTC.CallID,
						Name:       activeTC.Name,
						Error:      "APPROVED_CALL_INTERRUPTED_REAPPROVAL_REQUIRED",
						TrustLevel: TrustUntrustedData,
					},
				})
			}
			// Clear the approved-call marker AND persistently advance past the interrupted call
			// so subsequent recoveries can never re-dispatch the old call.
			interruptedTicketID := inst.activeCallApprovedTicketID
			inst.activeCallApprovedTicketID = ""
			if inst.activeCallIndex < len(inst.pendingToolCalls) {
				inst.activeCallIndex++
			}
			if inst.activeCallIndex >= len(inst.pendingToolCalls) {
				inst.pendingToolCalls = nil
				inst.activeCallIndex = 0
			}
			inst.state = StateSuspended
			inst.exitReason = ExitSuspended
			inst.errMsg = "APPROVED_CALL_INTERRUPTED_REAPPROVAL_REQUIRED"
			_ = inst.appendAuditLocked(ctx, security.AuditEvent{
				Category: "RECOVERY",
				Action:   "APPROVED_CALL_INTERRUPTED_NO_REDISPATCH",
				Decision: "INFO",
				Reason:   "APPROVED_CALL_INTERRUPTED_REAPPROVAL_REQUIRED",
				ToolID:   activeTC.Name,
				CallID:   activeTC.CallID,
				TicketID: interruptedTicketID,
			})
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StateSuspended)
			res := inst.buildResultLocked()
			inst.mu.Unlock()

			// If caller also attempted to replay the old approval decision, run idempotent deduplication audit.
			if req.ApprovalDecision != nil {
				_, _ = inst.approvals.TryConsumeForDispatch(ctx, *req.ApprovalDecision, func(_ ApprovalTicket) (ApprovalStatus, string, error) {
					return ApprovalDenied, "UNREACHABLE", nil
				})
			}
			return res
		}
		// Unapproved idempotent call interrupted: resume running loop under latest tightened policy.
		inst.mu.Lock()
		inst.state = StateRunning
		inst.mu.Unlock()
		return inst.runLoop(ctx)

	case StateSuspended, StateRunning, StateReady:
		// If caller attempted to replay an already consumed ticket against a resumed snapshot, deduplicate idempotently.
		if req.ApprovalDecision != nil {
			consumeRes, _ := inst.approvals.TryConsumeForDispatch(ctx, *req.ApprovalDecision, func(_ ApprovalTicket) (ApprovalStatus, string, error) {
				return ApprovalDenied, "NO_PENDING_TICKET", nil
			})
			if consumeRes.DuplicateIgnored {
				inst.mu.Lock()
				_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
				res := inst.buildResultLocked()
				inst.mu.Unlock()
				return res
			}
		}
		inst.mu.Lock()
		inst.state = StateRunning
		inst.mu.Unlock()
		return inst.runLoop(ctx)

	default:
		inst.mu.Lock()
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}
}

// ResolveUncertainSideEffect applies an operator's explicit verification outcome to an instance
// suspended in StateUncertainSideEffect (G2-Sec F7, AC9).
func (rt *HeadlessRuntime) ResolveUncertainSideEffect(ctx context.Context, req SideEffectResolveRequest) ExecutionResult {
	store := req.Kernel.CheckpointStore
	if store == nil {
		return ExecutionResult{
			RunID:        req.RunID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: "checkpoint store is required for ResolveUncertainSideEffect",
		}
	}
	clk := clockOrDefault(req.Kernel.Clock)
	leaseTTL := req.Kernel.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	holderID := req.HolderID
	if holderID == "" {
		holderID = fmt.Sprintf("resolver-%s-%d", req.RunID, clk.Now().UnixNano())
	}

	ckpt, err := store.ClaimLatest(ctx, req.RunID, 0, holderID, leaseTTL)
	if err != nil {
		if req.Kernel.AuditSink != nil && (errors.Is(err, ErrParentCancelled) || errors.Is(err, ErrResumeForbidden)) {
			_ = req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
				Timestamp: clk.Now().UTC(),
				RunID:     req.RunID,
				Category:  "RECOVERY",
				Action:    "RECOVERY_PARENT_CANCELLED_DENIED",
				Decision:  "DENY",
				Reason:    err.Error(),
			})
		}
		state := StateFailed
		exitReason := ExitFailed
		if errors.Is(err, ErrParentCancelled) || errors.Is(err, ErrResumeForbidden) {
			state = StateCancelled
			exitReason = ExitCancelled
		}
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        state,
			ExitReason:   exitReason,
			ErrorMessage: err.Error(),
		}
	}
	var fenceToken int64
	if ckpt.Lease != nil {
		fenceToken = ckpt.Lease.FencingToken
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		_ = store.ReleaseLease(context.Background(), req.RunID, holderID, fenceToken)
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        StateCancelled,
			ExitReason:   ExitCancelled,
			ErrorMessage: ctx.Err().Error(),
		}
	}

	if ckpt.State != StateUncertainSideEffect || ckpt.PendingIntent == nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		return ExecutionResult{
			RunID:        req.RunID,
			State:        ckpt.State,
			ExitReason:   ExitFailed,
			ErrorMessage: fmt.Sprintf("checkpoint is not awaiting side-effect resolution (state=%s)", ckpt.State),
		}
	}
	if req.Resolution.IntentID != "" && req.Resolution.IntentID != ckpt.PendingIntent.IntentID {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		return ExecutionResult{
			RunID:         req.RunID,
			State:         StateUncertainSideEffect,
			ExitReason:    ExitUncertainSideEffect,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  fmt.Sprintf("intent_id mismatch: got %q want %q", req.Resolution.IntentID, ckpt.PendingIntent.IntentID),
		}
	}

	// Validate FenceEvidence requirement before recording or clearing intent.
	if req.Resolution.Outcome == SideEffectConfirmedNotExecutedFenced && strings.TrimSpace(req.Resolution.FenceEvidence) == "" {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		return ExecutionResult{
			RunID:         req.RunID,
			State:         StateUncertainSideEffect,
			ExitReason:    ExitUncertainSideEffect,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  "CONFIRMED_NOT_EXECUTED_FENCED requires non-empty fence_evidence proving original call can no longer take effect",
		}
	}

	if err := verifyMemorySideEffect(ctx, req.Kernel, ckpt, req.Resolution, fenceToken); err != nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		return ExecutionResult{RunID: req.RunID, TraceID: req.TraceID, State: StateUncertainSideEffect, ExitReason: ExitUncertainSideEffect,
			CheckpointSeq: ckpt.CheckpointSeq, ToolCallsDispatched: ckpt.ToolCallsDispatched, PendingIntent: ckpt.PendingIntent, ErrorMessage: err.Error()}
	}

	inst, hydrateErr := rt.hydrateInstanceFromCheckpoint(ckpt, holderID, fenceToken, req.Kernel, req.SuspendAfterStep, req.TraceID, req.ModelBudgetGuard, req.UnderProvisioned)
	if hydrateErr != nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		return ExecutionResult{
			RunID:        req.RunID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: hydrateErr.Error(),
		}
	}
	now := clk.Now().UTC()
	expired := !ckpt.Deadline.IsZero() && !now.Before(ckpt.Deadline)
	intent := *ckpt.PendingIntent

	// Record fail-closed verification audit event.
	inst.mu.Lock()
	if auditErr := inst.appendAuditLocked(ctx, security.AuditEvent{
		Category: "RECOVERY",
		Action:   "CKPT_SIDE_EFFECT_RESOLVED",
		Decision: "INFO",
		Reason:   string(req.Resolution.Outcome),
		ToolID:   intent.ToolID,
		CallID:   intent.CallID,
		Details: map[string]any{
			"intent_id":      intent.IntentID,
			"audit_event_id": intent.AuditEventID,
			"outcome":        string(req.Resolution.Outcome),
			"verified_by":    req.Resolution.VerifiedBy,
			"fence_evidence": req.Resolution.FenceEvidence,
			"note":           req.Resolution.Note,
			"task_expired":   expired,
		},
	}); auditErr != nil {
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		inst.state = StateFailed
		inst.exitReason = ExitFailed
		inst.errMsg = fmt.Sprintf("fail-closed audit failed recording verification: %v", auditErr)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}

	switch req.Resolution.Outcome {
	case SideEffectNotObserved:
		// NOT_OBSERVED NEVER allows retry: keep PendingIntent when unexpired; terminate TIMED_OUT when expired.
		if expired {
			inst.state = StateTimedOut
			inst.exitReason = ExitTimedOut
			inst.taskExpired = true
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		inst.state = StateUncertainSideEffect
		inst.exitReason = ExitUncertainSideEffect
		_ = inst.persistAndReleaseIfStoreLocked(ctx, StateUncertainSideEffect)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res

	case SideEffectConfirmedExecuted:
		inst.pendingIntent = nil
		inst.activeCallApprovedTicketID = ""
		if expired {
			inst.state = StateTimedOut
			inst.exitReason = ExitTimedOut
			inst.taskExpired = true
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		var outData map[string]any
		var outVal registry.ToolOutput
		if req.Resolution.VerifiedOutput != nil {
			outVal = *req.Resolution.VerifiedOutput
			outData = outVal.Data
		}
		if desc, ok := inst.toolMap[intent.ToolID]; ok && inst.kernel.TaintEngine != nil {
			inst.kernel.TaintEngine.IngestToolOutput(&inst.taint, desc, outVal, intent.CallID, inst.step, now)
		}
		regRefs, regErrs := inst.registerToolArtifactRefsLocked(ctx, intent.ToolID, intent.CallID, outVal.ArtifactRefs)
		inst.artifacts = append(inst.artifacts, regRefs...)
		sideEffect := ""
		if desc, ok := inst.toolMap[intent.ToolID]; ok {
			sideEffect = desc.SecurityManifest.ExternalSideEffects
		}
		inst.executedTools = append(inst.executedTools, ExecutedToolRecord{
			Step:         inst.step,
			CallID:       intent.CallID,
			ToolID:       intent.ToolID,
			ArgsDigest:   intent.ArgsDigest,
			SideEffect:   sideEffect,
			Succeeded:    true,
			ArtifactRefs: append([]string(nil), regRefs...),
			CompletedAt:  now,
		})
		if len(regErrs) > 0 {
			cloned := make(map[string]any, len(outData)+1)
			for k, v := range outData {
				cloned[k] = v
			}
			cloned["artifact_registration_errors"] = append([]string(nil), regErrs...)
			outData = cloned
		}
		replyErr := ""
		if len(regErrs) > 0 {
			replyErr = strings.Join(regErrs, "; ")
		}
		inst.messages = append(inst.messages, Message{
			Role:       "tool",
			TrustLevel: TrustUntrustedData,
			ToolResult: &ToolCallReply{
				CallID:     intent.CallID,
				Name:       intent.ToolID,
				Output:     outData,
				Error:      replyErr,
				TrustLevel: TrustUntrustedData,
			},
		})
		if inst.activeCallIndex < len(inst.pendingToolCalls) {
			inst.activeCallIndex++
		}
		inst.state = StateRunning
		inst.mu.Unlock()

		if err := inst.tightenPolicyOnResume(ctx); err != nil {
			_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
			inst.mu.Lock()
			inst.state = StateFailed
			inst.exitReason = ExitFailed
			inst.errMsg = err.Error()
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		return inst.runLoop(ctx)

	case SideEffectConfirmedNotExecutedFenced:
		inst.pendingIntent = nil
		inst.activeCallApprovedTicketID = ""
		// Even when confirmed not executed & fenced, expired tasks MUST NOT dispatch any new tool call!
		if expired {
			inst.state = StateTimedOut
			inst.exitReason = ExitTimedOut
			inst.taskExpired = true
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		if intent.MemoryBinding != nil {
			// Recovery closes the original operation permanently. A new mutation must
			// arrive with a fresh call ID and pass the normal authorization path.
			inst.messages = append(inst.messages, Message{
				Role: "tool", TrustLevel: TrustUntrustedData,
				ToolResult: &ToolCallReply{
					CallID: intent.CallID, Name: intent.ToolID, TrustLevel: TrustUntrustedData,
					Error: string(memory.ErrOperationAborted), VerifiedSideEffectOutcome: req.Resolution.Outcome,
					Output: map[string]any{"operation_id": intent.MemoryBinding.OperationID, "outcome": string(req.Resolution.Outcome)},
				},
			})
			if inst.activeCallIndex < len(inst.pendingToolCalls) {
				inst.activeCallIndex++
			}
		} else if inst.activeCallIndex >= len(inst.pendingToolCalls) {
			inst.pendingToolCalls = []ToolCall{{CallID: intent.CallID, Name: intent.ToolID, Args: cloneArgs(intent.Args)}}
			inst.activeCallIndex = 0
		}
		inst.state = StateRunning
		inst.mu.Unlock()

		if err := inst.tightenPolicyOnResume(ctx); err != nil {
			_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
			inst.mu.Lock()
			inst.state = StateFailed
			inst.exitReason = ExitFailed
			inst.errMsg = err.Error()
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		return inst.runLoop(ctx)

	case SideEffectAborted:
		inst.pendingIntent = nil
		inst.activeCallApprovedTicketID = ""
		if expired {
			inst.state = StateTimedOut
			inst.exitReason = ExitTimedOut
			inst.taskExpired = true
			_ = inst.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := inst.buildResultLocked()
			inst.mu.Unlock()
			return res
		}
		inst.state = StateCancelled
		inst.exitReason = ExitCancelled
		inst.errMsg = "SIDE_EFFECT_ABORTED"
		_ = inst.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res

	default:
		_ = store.ReleaseLease(ctx, req.RunID, holderID, fenceToken)
		inst.state = StateUncertainSideEffect
		inst.errMsg = fmt.Sprintf("unknown side-effect outcome %q", req.Resolution.Outcome)
		res := inst.buildResultLocked()
		inst.mu.Unlock()
		return res
	}
}

// MarkCheckpointResumeForbidden monotonically persists ResumeForbidden=true on a checkpoint via
// ClaimLatestForAuditOnly + SaveAuditOnlyWithFence while preserving PendingIntent (never calls runLoop).
func (rt *HeadlessRuntime) MarkCheckpointResumeForbidden(ctx context.Context, runID, traceID, reason string, kernel SecurityKernelConfig) error {
	if kernel.CheckpointStore == nil {
		return nil
	}
	pStore, ok := kernel.CheckpointStore.(ParentCancelMarkerStore)
	if !ok {
		return fmt.Errorf("checkpoint store does not implement ParentCancelMarkerStore")
	}
	clk := clockOrDefault(kernel.Clock)
	leaseTTL := kernel.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	holderID := fmt.Sprintf("cancel-freeze-%s-%d", runID, clk.Now().UnixNano())
	ckpt, err := pStore.ClaimLatestForAuditOnly(ctx, runID, 0, holderID, leaseTTL)
	if err != nil {
		return err
	}
	var fenceToken int64
	if ckpt.Lease != nil {
		fenceToken = ckpt.Lease.FencingToken
	}
	defer func() {
		_ = kernel.CheckpointStore.ReleaseLease(context.Background(), runID, holderID, fenceToken)
	}()

	// Do not overwrite already-completed/failed snapshots that have no pending intent.
	if ckpt.State.IsTerminal() && ckpt.PendingIntent == nil && ckpt.State != StateCancelled && ckpt.State != StateTimedOut {
		return nil
	}
	if reason == "" {
		reason = "PARENT_CANCELLED"
	}
	ckpt.ResumeForbidden = true
	if ckpt.ResumeForbiddenReason == "" {
		ckpt.ResumeForbiddenReason = reason
	}
	if ckpt.State != StateTimedOut {
		ckpt.State = StateCancelled
		ckpt.ExitReason = ExitCancelled
	}
	if _, err := pStore.SaveAuditOnlyWithFence(ctx, ckpt, holderID, fenceToken); err != nil {
		return err
	}
	if kernel.AuditSink != nil {
		details := map[string]any{"reason": reason}
		if traceID != "" {
			details["trace_id"] = traceID
		}
		_ = kernel.AuditSink.Append(ctx, security.AuditEvent{
			Timestamp:     clk.Now().UTC(),
			RunID:         runID,
			Category:      "RECOVERY",
			Action:        "CKPT_RESUME_FORBIDDEN_MARKED",
			Decision:      "DENY",
			Reason:        reason,
			CheckpointSeq: ckpt.CheckpointSeq,
			Details:       details,
		})
	}
	return nil
}

// RecordSideEffectVerificationOnly records operator verification strictly for audit-only settlement
// according to the 2D (parent/expiry state x verification outcome) decision table.
// Structurally NEVER calls tightenPolicyOnResume, runLoop, or any model/tool handler (Spec F6/F8).
func (rt *HeadlessRuntime) RecordSideEffectVerificationOnly(ctx context.Context, req SideEffectAuditOnlyRequest) ExecutionResult {
	store := req.Kernel.CheckpointStore
	if store == nil {
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: "checkpoint store is required for RecordSideEffectVerificationOnly",
		}
	}
	pStore, ok := store.(ParentCancelMarkerStore)
	if !ok {
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: "checkpoint store does not implement ParentCancelMarkerStore",
		}
	}
	clk := clockOrDefault(req.Kernel.Clock)
	leaseTTL := req.Kernel.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	holderID := req.HolderID
	if holderID == "" {
		holderID = fmt.Sprintf("audit-only-%s-%d", req.RunID, clk.Now().UnixNano())
	}

	ckpt, err := pStore.ClaimLatestForAuditOnly(ctx, req.RunID, 0, holderID, leaseTTL)
	if err != nil {
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: err.Error(),
		}
	}
	var fenceToken int64
	if ckpt.Lease != nil {
		fenceToken = ckpt.Lease.FencingToken
	}
	release := func() {
		_ = store.ReleaseLease(context.Background(), req.RunID, holderID, fenceToken)
	}

	// Accept only checkpoints with an unresolved PendingIntent in UNCERTAIN_SIDE_EFFECT, CANCELLED, or TIMED_OUT.
	if ckpt.PendingIntent == nil || (ckpt.State != StateUncertainSideEffect && ckpt.State != StateCancelled && ckpt.State != StateTimedOut) {
		release()
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        ckpt.State,
			ExitReason:   ExitFailed,
			ErrorMessage: fmt.Sprintf("checkpoint is not eligible for audit-only side-effect verification (state=%s, has_intent=%v)", ckpt.State, ckpt.PendingIntent != nil),
		}
	}
	if req.Resolution.IntentID != "" && req.Resolution.IntentID != ckpt.PendingIntent.IntentID {
		release()
		return ExecutionResult{
			RunID:         req.RunID,
			TraceID:       req.TraceID,
			State:         ckpt.State,
			ExitReason:    ExitUncertainSideEffect,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  fmt.Sprintf("intent_id mismatch: got %q want %q", req.Resolution.IntentID, ckpt.PendingIntent.IntentID),
		}
	}
	if req.Resolution.Outcome == SideEffectConfirmedNotExecutedFenced && strings.TrimSpace(req.Resolution.FenceEvidence) == "" {
		release()
		return ExecutionResult{
			RunID:         req.RunID,
			TraceID:       req.TraceID,
			State:         ckpt.State,
			ExitReason:    ExitUncertainSideEffect,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  "CONFIRMED_NOT_EXECUTED_FENCED requires non-empty fence_evidence",
		}
	}

	now := clk.Now().UTC()
	expired := !ckpt.Deadline.IsZero() && !now.Before(ckpt.Deadline)
	parentCancelled := req.ParentCancelled || ckpt.ResumeForbidden
	if !parentCancelled && ckpt.ParentRunID != "" {
		if cancelled, _, cErr := pStore.IsParentCancelled(ctx, ckpt.ParentRunID); cErr != nil {
			release()
			return ExecutionResult{
				RunID:        req.RunID,
				TraceID:      req.TraceID,
				State:        StateFailed,
				ExitReason:   ExitFailed,
				ErrorMessage: fmt.Sprintf("check parent cancel marker failed: %v", cErr),
			}
		} else if cancelled {
			parentCancelled = true
		}
	}
	forbidResume := parentCancelled || expired

	// Row 3: Active (not cancelled, not expired, not resume_forbidden) + recoverable outcome -> REJECT (must use resume entry).
	if !forbidResume && (req.Resolution.Outcome == SideEffectConfirmedExecuted || req.Resolution.Outcome == SideEffectConfirmedNotExecutedFenced) {
		release()
		return ExecutionResult{
			RunID:         req.RunID,
			TraceID:       req.TraceID,
			State:         ckpt.State,
			ExitReason:    ExitFailed,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  "ORCH_AUDIT_ONLY_REJECTED_ACTIVE_RECOVERABLE: active branch with recoverable outcome must use ResolveUncertainSideEffect",
		}
	}

	if err := verifyMemorySideEffect(ctx, req.Kernel, ckpt, req.Resolution, fenceToken); err != nil {
		release()
		return ExecutionResult{RunID: req.RunID, TraceID: req.TraceID, State: ckpt.State, ExitReason: ExitFailed,
			CheckpointSeq: ckpt.CheckpointSeq, ToolCallsDispatched: ckpt.ToolCallsDispatched, PendingIntent: ckpt.PendingIntent, ErrorMessage: err.Error()}
	}

	intent := *ckpt.PendingIntent

	// Fail-closed audit write BEFORE persisting checkpoint update.
	if req.Kernel.AuditSink != nil {
		details := map[string]any{
			"intent_id":        intent.IntentID,
			"audit_event_id":   intent.AuditEventID,
			"outcome":          string(req.Resolution.Outcome),
			"verified_by":      req.Resolution.VerifiedBy,
			"fence_evidence":   req.Resolution.FenceEvidence,
			"note":             req.Resolution.Note,
			"parent_cancelled": parentCancelled,
			"task_expired":     expired,
			"audit_only":       true,
		}
		if req.TraceID != "" {
			details["trace_id"] = req.TraceID
		}
		if auditErr := req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
			Timestamp:     now,
			RunID:         req.RunID,
			Category:      "RECOVERY",
			Action:        "CKPT_SIDE_EFFECT_AUDIT_ONLY_RECORDED",
			Decision:      "INFO",
			Reason:        string(req.Resolution.Outcome),
			ToolID:        intent.ToolID,
			CallID:        intent.CallID,
			PolicyVersion: ckpt.PolicyVersion,
			PolicyDigest:  ckpt.PolicyDigest,
			FencingToken:  fenceToken,
			CheckpointSeq: ckpt.CheckpointSeq,
			Details:       details,
		}); auditErr != nil {
			release()
			return ExecutionResult{
				RunID:        req.RunID,
				TraceID:      req.TraceID,
				State:        StateFailed,
				ExitReason:   ExitFailed,
				ErrorMessage: fmt.Sprintf("fail-closed audit failed in RecordSideEffectVerificationOnly: %v", auditErr),
			}
		}
	}

	next := cloneCheckpoint(ckpt)
	terminalState := StateCancelled
	terminalExit := ExitCancelled
	forbidReason := "PARENT_CANCELLED"
	if expired && !parentCancelled {
		terminalState = StateTimedOut
		terminalExit = ExitTimedOut
		forbidReason = "TASK_EXPIRED"
	}

	switch req.Resolution.Outcome {
	case SideEffectNotObserved:
		// Row 1 (active) & Row 4 (parent cancelled / expired): KEEP PendingIntent so subsequent terminal verification remains possible.
		if forbidResume {
			next.State = terminalState
			next.ExitReason = terminalExit
			next.ResumeForbidden = true
			if next.ResumeForbiddenReason == "" {
				next.ResumeForbiddenReason = forbidReason
			}
		} else {
			next.State = StateUncertainSideEffect
			next.ExitReason = ExitUncertainSideEffect
		}
	case SideEffectAborted:
		// Row 2 (active) & Row 5 (parent cancelled / expired): CLEAR PendingIntent, set ResumeForbidden=true, close terminal.
		next.PendingIntent = nil
		next.ActiveCallApprovedTicketID = ""
		next.State = terminalState
		next.ExitReason = terminalExit
		next.ResumeForbidden = true
		if !forbidResume {
			next.ResumeForbiddenReason = "SIDE_EFFECT_ABORTED"
		} else if next.ResumeForbiddenReason == "" {
			next.ResumeForbiddenReason = forbidReason
		}
	case SideEffectConfirmedExecuted, SideEffectConfirmedNotExecutedFenced:
		// Row 6 (parent cancelled / expired): CLEAR PendingIntent, 0 model/tool execution, persist ResumeForbidden=true.
		next.PendingIntent = nil
		next.ActiveCallApprovedTicketID = ""
		next.State = terminalState
		next.ExitReason = terminalExit
		next.ResumeForbidden = true
		if next.ResumeForbiddenReason == "" {
			next.ResumeForbiddenReason = forbidReason
		}
	default:
		release()
		return ExecutionResult{
			RunID:         req.RunID,
			TraceID:       req.TraceID,
			State:         ckpt.State,
			ExitReason:    ExitFailed,
			PendingIntent: ckpt.PendingIntent,
			ErrorMessage:  fmt.Sprintf("unknown side-effect outcome %q", req.Resolution.Outcome),
		}
	}

	saved, saveErr := pStore.SaveAuditOnlyWithFence(ctx, next, holderID, fenceToken)
	release()
	if saveErr != nil {
		return ExecutionResult{
			RunID:        req.RunID,
			TraceID:      req.TraceID,
			State:        StateFailed,
			ExitReason:   ExitFailed,
			ErrorMessage: fmt.Sprintf("audit-only checkpoint save failed: %v", saveErr),
		}
	}
	if req.Kernel.ToolQuotaCommitter != nil {
		req.Kernel.ToolQuotaCommitter.ReconcileRunToolCalls(saved.RunID, saved.ToolCallsDispatched)
	}

	var secAudit []security.AuditEvent
	if req.Kernel.AuditSink != nil {
		secAudit = req.Kernel.AuditSink.Snapshot(req.RunID)
	}
	totalUsage := saved.AssemblyUsage
	totalUsage.Add(saved.ExecutionUsage)
	return ExecutionResult{
		RunID:               saved.RunID,
		TaskID:              saved.Task.TaskID,
		Group:               saved.Spec.Group,
		TraceID:             req.TraceID,
		State:               saved.State,
		ExitReason:          saved.ExitReason,
		CheckpointSeq:       saved.CheckpointSeq,
		FencingToken:        fenceToken,
		PendingIntent:       saved.PendingIntent,
		TaskExpired:         expired,
		ToolCallsDispatched: saved.ToolCallsDispatched,
		ToolCallsDenied:     saved.ToolCallsDenied,
		RemainingToolQuota:  saved.RemainingToolQuota,
		AssemblyUsage:       saved.AssemblyUsage,
		ExecutionUsage:      saved.ExecutionUsage,
		TotalUsage:          totalUsage,
		PolicyVersion:       saved.PolicyVersion,
		PolicyDigest:        saved.PolicyDigest,
		Taint:               saved.Taint.Clone(),
		ExecutedTools:       append([]ExecutedToolRecord(nil), saved.ExecutedTools...),
		SecurityAudit:       secAudit,
	}
}

func (rt *HeadlessRuntime) hydrateInstanceFromCheckpoint(
	ckpt Checkpoint,
	holderID string,
	fencingToken int64,
	kernel SecurityKernelConfig,
	suspendAfterStep int,
	traceID string,
	budgetGuard ModelBudgetGuard,
	underProvisioned *UnderProvisionedConfig,
) (*ManagedInstance, error) {
	if kernel.KernelPrimitives != nil && kernel.TaintEngine == nil {
		kernel.TaintEngine = security.NewTaintEngine(security.DefaultTaintRules())
	}
	clk := clockOrDefault(kernel.Clock)
	approvalMode := kernel.ApprovalMode
	if approvalMode == "" {
		if kernel.ApprovalHandler != nil {
			approvalMode = ApprovalModeCallback
		} else {
			approvalMode = ApprovalModeSuspend
		}
	}
	kernel.ApprovalMode = approvalMode
	kernel.Clock = clk
	if kernel.ApprovalTTL <= 0 {
		kernel.ApprovalTTL = 5 * time.Minute
	}
	if kernel.LeaseTTL <= 0 {
		kernel.LeaseTTL = 30 * time.Second
	}

	// Always reload authoritative reviewed descriptors from the registry (never trust deserialized SecurityManifest/Idempotent fields).
	authTools := make([]registry.ComponentDescriptor, 0, len(ckpt.Spec.Tools)+1)
	toolMap := make(map[string]registry.ComponentDescriptor, len(ckpt.Spec.Tools)+1)
	for _, t := range ckpt.Spec.Tools {
		if t.ComponentID == UnderProvisionedPrimitiveID {
			continue
		}
		authDesc, ok := rt.authoritativeToolRegistry(kernel, t.ComponentID).GetDescriptor(t.ComponentID)
		if !ok {
			return nil, fmt.Errorf("authoritative descriptor missing for %q during resume", t.ComponentID)
		}
		if authDesc.Type != registry.ComponentTypeTool || authDesc.Status != registry.StatusActive {
			return nil, fmt.Errorf("tool %q is not ACTIVE in authoritative registry during resume", t.ComponentID)
		}
		if t.Version != "" && t.Version != authDesc.Version {
			return nil, fmt.Errorf("tool %q version mismatch during resume: ckpt=%q registry=%q", t.ComponentID, t.Version, authDesc.Version)
		}
		toolMap[authDesc.ComponentID] = authDesc
		authTools = append(authTools, authDesc)
	}
	if underProvisioned != nil && underProvisioned.Enabled {
		upDesc := underProvisionedPrimitiveDescriptor()
		toolMap[upDesc.ComponentID] = upDesc
		authTools = append(authTools, upDesc)
	}
	specCopy := ckpt.Spec
	specCopy.Tools = authTools

	pep := NewManagedPEP(PEPConfig{
		RunID:                     ckpt.RunID,
		TraceID:                   traceID,
		WorkspaceDir:              ckpt.Task.WorkspaceDir,
		Policy:                    ckpt.Policy,
		Deadline:                  ckpt.Deadline,
		MaxToolCalls:              ckpt.RemainingToolQuota,
		MaxCostUSD:                ckpt.Task.Budget.MaxCostUSD,
		Clock:                     clk,
		TaintEngine:               kernel.TaintEngine,
		AuditSink:                 kernel.AuditSink,
		CheckpointStore:           kernel.CheckpointStore,
		HolderID:                  holderID,
		FencingToken:              fencingToken,
		ApprovalMode:              approvalMode,
		ToolQuotaCommitter:        kernel.ToolQuotaCommitter,
		CaseInsensitiveFS:         kernel.CaseInsensitiveFS,
		RequireScopedWriteHandler: kernel.RequireScopedWriteHandler,
		IsScopedWriteAdapted:      rt.registry.IsScopedWriteAdapted,
	})
	pep.RestoreCounters(ckpt.ToolCallsDispatched, ckpt.ToolCallsDenied, ckpt.RemainingToolQuota)
	pep.RecordModelCost(ckpt.AssemblyUsage.EstimatedCostUSD + ckpt.ExecutionUsage.EstimatedCostUSD)
	if kernel.ToolQuotaCommitter != nil {
		kernel.ToolQuotaCommitter.ReconcileRunToolCalls(ckpt.RunID, ckpt.ToolCallsDispatched)
	}

	approvals := NewApprovalCoordinator(clk, kernel.AuditSink)
	approvals.LoadFromCheckpoint(ckpt.PendingApproval, ckpt.ConsumedTicketIDs)

	var pendingAppr *ApprovalTicket
	if ckpt.PendingApproval != nil {
		cp := cloneApprovalTicket(*ckpt.PendingApproval)
		pendingAppr = &cp
	}
	var pendingIntent *PendingSideEffectIntent
	if ckpt.PendingIntent != nil {
		cp := *ckpt.PendingIntent
		cp.Args = cloneArgs(cp.Args)
		pendingIntent = &cp
	}

	var leaseExpiresAt time.Time
	if ckpt.Lease != nil {
		leaseExpiresAt = ckpt.Lease.ExpiresAt
	}
	delegationDepth := 0
	if ckpt.ParentRunID != "" {
		delegationDepth = 1
	}

	return &ManagedInstance{
		rt:                         rt,
		kernel:                     kernel,
		clock:                      clk,
		runID:                      ckpt.RunID,
		traceID:                    traceID,
		parentRunID:                ckpt.ParentRunID,
		delegationDepth:            delegationDepth,
		holderID:                   holderID,
		fencingToken:               fencingToken,
		leaseExpiresAt:             leaseExpiresAt,
		checkpointSeq:              ckpt.CheckpointSeq,
		state:                      ckpt.State,
		exitReason:                 ckpt.ExitReason,
		finalText:                  ckpt.FinalText,
		errMsg:                     ckpt.ErrorMessage,
		suspendAfterStep:           suspendAfterStep,
		task:                       ckpt.Task,
		spec:                       specCopy,
		toolMap:                    toolMap,
		deadline:                   ckpt.Deadline,
		step:                       ckpt.Step,
		messages:                   append([]Message(nil), ckpt.Messages...),
		pendingToolCalls:           append([]ToolCall(nil), ckpt.PendingToolCalls...),
		activeCallIndex:            ckpt.ActiveCallIndex,
		activeCallApprovedTicketID: ckpt.ActiveCallApprovedTicketID,
		artifacts:                  append([]string(nil), ckpt.ArtifactRefs...),
		executedTools:              append([]ExecutedToolRecord(nil), ckpt.ExecutedTools...),
		resumeForbidden:            ckpt.ResumeForbidden,
		resumeForbiddenReason:      ckpt.ResumeForbiddenReason,
		misuseCount:                ckpt.ToolMisuseCount,
		assemblyUsage:              ckpt.AssemblyUsage,
		execUsage:                  ckpt.ExecutionUsage,
		startTime:                  clk.Now().UTC(),
		taint:                      ckpt.Taint.Clone(),
		pendingApproval:            pendingAppr,
		consumedTicketIDs:          append([]string(nil), ckpt.ConsumedTicketIDs...),
		pendingIntent:              pendingIntent,
		modelBudgetGuard:           budgetGuard,
		underProvisioned:           underProvisioned,
		pep:                        pep,
		approvals:                  approvals,
	}, nil
}

func (m *ManagedInstance) tightenPolicyOnResume(ctx context.Context) error {
	// Fail-closed: resuming execution MUST re-verify and tighten against latest three-party authority chain (G2-Sec F7, N1).
	if m.kernel.AuthorityProvider == nil || m.kernel.PolicyEngine == nil {
		m.mu.Lock()
		_ = m.appendAuditLocked(ctx, security.AuditEvent{
			Category: "RECOVERY",
			Action:   "REVERIFY_DEPENDENCY_MISSING",
			Decision: "DENY",
			Reason:   "SEC_AUTHORITY_REVERIFY_UNAVAILABLE",
		})
		m.mu.Unlock()
		return fmt.Errorf("SEC_AUTHORITY_REVERIFY_UNAVAILABLE: AuthorityProvider and PolicyEngine are required on resume")
	}
	authChain, err := m.kernel.AuthorityProvider.CurrentAuthority(ctx, m.runID)
	if err != nil {
		return fmt.Errorf("fetch latest authority on resume: %w", err)
	}
	tightened, err := m.kernel.PolicyEngine.TightenOnResume(ctx, m.runID, m.pep.Policy(), authChain, m.spec.Tools)
	if err != nil {
		return fmt.Errorf("tighten policy on resume: %w", err)
	}
	return m.pep.UpdatePolicyOnResume(tightened)
}

func hasToolResultInMessages(msgs []Message, callID string) bool {
	for _, msg := range msgs {
		if msg.ToolResult != nil && msg.ToolResult.CallID == callID {
			return true
		}
	}
	return false
}

func defaultExitForTerminal(state InstanceState) ExitReason {
	switch state {
	case StateCompleted:
		return ExitCompleted
	case StateTimedOut:
		return ExitTimedOut
	case StateCancelled:
		return ExitCancelled
	default:
		return ExitFailed
	}
}

func verifyMemorySideEffect(ctx context.Context, kernel SecurityKernelConfig, checkpoint Checkpoint, resolution SideEffectResolution, token int64) error {
	intent := checkpoint.PendingIntent
	if intent.MemoryBinding == nil || resolution.Outcome == SideEffectNotObserved {
		return nil
	}
	if kernel.VerifyMemoryResolution == nil {
		return fmt.Errorf("MEM_RESOLUTION_EVIDENCE_REQUIRED")
	}
	return kernel.VerifyMemoryResolution(ctx, MemorySideEffectVerification{
		RunID: checkpoint.RunID, Intent: *intent, Resolution: resolution, RecoveryToken: token,
	})
}
