package orchestrator

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"taaf/runtime"
	"taaf/security"
	"time"
)

// approvalExpiryManager owns session-scoped one-shot timers driving unattended approval expiry (Spec F6.1).
// Pure leaf lock (Lock Level 5): NEVER invokes callbacks while holding mu.
type approvalExpiryManager struct {
	mu      sync.Mutex
	clock   runtime.Clock
	stopped bool
	timers  map[string]func() // logicalSubtaskID -> stop func
}

func newApprovalExpiryManager(clk runtime.Clock) *approvalExpiryManager {
	if clk == nil {
		clk = runtime.RealClock{}
	}
	return &approvalExpiryManager{
		clock:  clk,
		timers: make(map[string]func()),
	}
}

// Arm registers a one-shot expiry trigger for logicalSubtaskID. Replaces any existing timer for the same branch.
func (m *approvalExpiryManager) Arm(logicalSubtaskID, ticketID string, deadline time.Time, onFire func(logicalID, ticketID string)) {
	if logicalSubtaskID == "" || deadline.IsZero() || onFire == nil {
		return
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	if prev, ok := m.timers[logicalSubtaskID]; ok {
		prev()
		delete(m.timers, logicalSubtaskID)
	}
	stopFn := runtime.AfterDeadline(m.clock, deadline, func() {
		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return
		}
		delete(m.timers, logicalSubtaskID)
		m.mu.Unlock()
		onFire(logicalSubtaskID, ticketID)
	})
	m.timers[logicalSubtaskID] = stopFn
	m.mu.Unlock()
}

// Cancel removes and stops any pending expiry timer for logicalSubtaskID.
func (m *approvalExpiryManager) Cancel(logicalSubtaskID string) {
	m.mu.Lock()
	if stopFn, ok := m.timers[logicalSubtaskID]; ok {
		delete(m.timers, logicalSubtaskID)
		m.mu.Unlock()
		stopFn()
		return
	}
	m.mu.Unlock()
}

// StopAll idempotently stops and clears all pending approval expiry timers.
func (m *approvalExpiryManager) StopAll() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	stops := make([]func(), 0, len(m.timers))
	for k, fn := range m.timers {
		stops = append(stops, fn)
		delete(m.timers, k)
	}
	m.mu.Unlock()
	for _, fn := range stops {
		fn()
	}
}

// activeRunHandle tracks a single active SubAgent execution segment (initial run or resumed segment).
// Ownership split:
//   - segmentOnce (owned by the goroutine's defer): releases ONLY the SlotPool concurrency slot BEFORE closing doneCh;
//   - branch.terminalReleaseOnce: releases shared write reservation and settles BudgetLedger ONCE on confirmed terminal state.
type activeRunHandle struct {
	logicalID   string
	runID       string
	doneCh      chan struct{}
	segmentOnce sync.Once
}

func newActiveRunHandle(logicalID, runID string) *activeRunHandle {
	return &activeRunHandle{
		logicalID: logicalID,
		runID:     runID,
		doneCh:    make(chan struct{}),
	}
}

func (h *activeRunHandle) finishSegment(releaseSlot func()) {
	h.segmentOnce.Do(func() {
		if releaseSlot != nil {
			releaseSlot()
		}
		close(h.doneCh)
	})
}

// CancelSession implements the unified cancel/resume linearization boundary (Spec F6/F8/AC9):
//  1. Mark cancelling=true under s.mu (blocks in-process resume admission immediately without holding s.mu across disk I/O);
//  2. Publish atomic persistent parent cancel marker via CheckpointStore.MarkParentCancelled;
//  3. Re-acquire s.mu: set cancelled=true, cancel rootCancel(), StopAll() expiry timers, freeze suspended branches, snapshot activeRuns;
//  4. Wait for activeRuns.doneCh up to CancelGracePeriod; mark stragglers CANCEL_LINGERING keeping write reservations & budget locked;
//  5. Supplement MarkCheckpointResumeForbidden on suspended/uncertain branches (preserving PendingIntent for audit-only verification).
func (o *DefaultOrchestrator) CancelSession(ctx context.Context, sessionID, reason string) OrchestrationResult {
	s, ok := o.getSession(sessionID)
	if !ok {
		return OrchestrationResult{
			State:        runtime.StateFailed,
			ExitReason:   runtime.ExitFailed,
			ErrorCode:    ErrCodeParentCancelled,
			ErrorMessage: fmt.Sprintf("session %q not found", sessionID),
		}
	}
	return s.cancel(ctx, reason)
}

func (s *OrchestrationSession) cancel(ctx context.Context, reason string) OrchestrationResult {
	if reason == "" {
		reason = "PARENT_CANCELLED"
	}
	clk := s.clock()
	now := clk.Now().UTC()

	// Phase 1: Flip cancelling=true under s.mu to block new in-process admissions immediately.
	s.mu.Lock()
	s.cancelling = true
	s.cancelReason = reason
	rootRunID := s.rootRunID
	traceID := s.traceID
	store := s.cfg.CheckpointStore
	s.mu.Unlock()

	// Phase 2: Authoritatively persist parent cancel marker BEFORE marking cancelled (fail-closed on I/O error).
	if store != nil {
		if pStore, ok := store.(runtime.ParentCancelMarkerStore); ok {
			if err := pStore.MarkParentCancelled(context.Background(), rootRunID, reason, now); err != nil {
				s.recordAudit(context.Background(), security.AuditEvent{
					Timestamp: now,
					RunID:     rootRunID,
					Category:  "ORCHESTRATION",
					Action:    "ORCH_CANCEL_MARKER_FAILED",
					Decision:  "DENY",
					Reason:    err.Error(),
				})
				res := s.buildResultSnapshot()
				res.State = runtime.StateFailed
				res.ExitReason = runtime.ExitFailed
				res.ErrorCode = ErrCodeParentCancelled
				res.ErrorMessage = fmt.Sprintf("persist authoritative parent cancel marker failed: %v", err)
				return res
			}
		}
	}

	// Phase 3: Atomically commit cancelled=true, broadcast rootCancel, stop timers, freeze suspended branches, snapshot activeRuns.
	s.mu.Lock()
	s.cancelled = true
	cancelFn := s.rootCancel
	activeHandles := make([]*activeRunHandle, 0, len(s.activeRuns))
	activeSet := make(map[string]bool, len(s.activeRuns))
	for _, h := range s.activeRuns {
		activeHandles = append(activeHandles, h)
		activeSet[h.logicalID] = true
	}

	var freezeRunIDs []string
	var releaseNonActive []*subtaskBranch
	for _, br := range s.branches {
		if activeSet[br.spec.LogicalSubtaskID] {
			continue
		}
		if br.state == SubtaskUncertainSideEffect {
			// Preserve PendingSideEffect for audit-only verification, mark ParentCancelled=true, forbid future execution.
			if br.pendingSideEffect != nil {
				br.pendingSideEffect.ParentCancelled = true
			}
			if br.runID != "" {
				freezeRunIDs = append(freezeRunIDs, br.runID)
			}
			br.result.State = SubtaskUncertainSideEffect
			br.result.PendingSideEffect = br.clonePendingSideEffectLocked()
			continue
		}
		if !br.state.IsTerminal() {
			if br.runID != "" && (br.state == SubtaskPendingApproval || br.state == SubtaskSuspended) {
				freezeRunIDs = append(freezeRunIDs, br.runID)
			}
			br.state = SubtaskCancelled
			br.pendingApproval = nil
			br.result.State = SubtaskCancelled
			br.result.ExitReason = runtime.ExitCancelled
			br.result.ErrorCode = ErrCodeParentCancelled
			br.result.ErrorMessage = reason
			br.result.PendingApproval = nil
			releaseNonActive = append(releaseNonActive, br)
		}
	}
	grace := s.cfg.CancelGracePeriod
	if grace <= 0 {
		grace = 2 * time.Second
	}
	s.mu.Unlock()

	s.closeWorkingMemory()
	// Broadcast cancellation and clean up approval timers outside s.mu.
	if cancelFn != nil {
		cancelFn()
	}
	s.expiryMgr.StopAll()

	// Release write reservations and settle budgets for confirmed non-active cancelled branches.
	for _, br := range releaseNonActive {
		s.releaseBranchTerminalResources(br)
	}

	// Phase 4: Wait for active execution segments up to CancelGracePeriod (driven by Clock).
	if len(activeHandles) > 0 {
		allDone := make(chan struct{})
		go func() {
			for _, h := range activeHandles {
				<-h.doneCh
			}
			close(allDone)
		}()

		graceTimerCh := make(chan struct{})
		stopGrace := runtime.AfterDeadline(clk, clk.Now().UTC().Add(grace), func() {
			close(graceTimerCh)
		})
		select {
		case <-allDone:
			stopGrace()
		case <-graceTimerCh:
			stopGrace()
		}
	}

	// Mark any still-running active handles as CANCEL_LINGERING without releasing their write reservations, slots, or budgets!
	lingeringAt := clk.Now().UTC()
	var lingeringInfos []LingeringBranchInfo
	s.mu.Lock()
	for _, h := range activeHandles {
		select {
		case <-h.doneCh:
			continue
		default:
			br, exists := s.branches[h.logicalID]
			if exists {
				br.lingering = true
				br.state = SubtaskLingering
				br.result.State = SubtaskLingering
				br.result.ExitReason = runtime.ExitCancelled
				br.result.ErrorCode = "ORCH_CANCEL_LINGERING"
				br.result.ErrorMessage = "executor did not exit within cancel grace period; write reservation remains locked"
			}
			info, hasDirect := s.writeRes.MarkLingering(h.logicalID, h.runID, lingeringAt)
			mergeInfo, hasMerge := s.writeRes.MarkLingering(h.logicalID+":merge", h.runID, lingeringAt)
			if hasMerge {
				if !hasDirect {
					info = LingeringBranchInfo{
						LogicalSubtaskID:   h.logicalID,
						RunID:              h.runID,
						LockedWriteTargets: mergeInfo.LockedWriteTargets,
						MarkedAt:           lingeringAt,
					}
				} else {
					info.LockedWriteTargets = append(info.LockedWriteTargets, mergeInfo.LockedWriteTargets...)
				}
			}
			lingeringInfos = append(lingeringInfos, info)
		}
	}
	s.mu.Unlock()

	sort.Slice(lingeringInfos, func(i, j int) bool { return lingeringInfos[i].LogicalSubtaskID < lingeringInfos[j].LogicalSubtaskID })
	for _, info := range lingeringInfos {
		s.recordAudit(context.Background(), security.AuditEvent{
			Timestamp: lingeringAt,
			RunID:     info.RunID,
			Category:  "ORCHESTRATION",
			Action:    "ORCH_CANCEL_LINGERING",
			Decision:  "DENY",
			Reason:    "CANCEL_GRACE_EXCEEDED_RESERVATION_LOCKED",
			Details: map[string]any{
				"trace_id":           traceID,
				"logical_subtask_id": info.LogicalSubtaskID,
				"locked_targets":     info.LockedWriteTargets,
			},
		})
	}

	// Phase 5: Supplement MarkCheckpointResumeForbidden on frozen suspended/uncertain branches.
	if store != nil {
		subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, s.orch.mainProvider)
		for _, rid := range freezeRunIDs {
			_ = subRT.MarkCheckpointResumeForbidden(context.Background(), rid, traceID, reason, runtime.SecurityKernelConfig{
				AuditSink:       s.cfg.AuditSink,
				CheckpointStore: store,
				Clock:           clk,
				LeaseTTL:        s.cfg.LeaseTTL,
			})
		}
	}

	s.recordAudit(context.Background(), security.AuditEvent{
		Timestamp: clk.Now().UTC(),
		RunID:     rootRunID,
		Category:  "ORCHESTRATION",
		Action:    "ORCH_SESSION_CANCELLED",
		Decision:  "INFO",
		Reason:    reason,
		Details: map[string]any{
			"trace_id":        traceID,
			"lingering_count": len(lingeringInfos),
		},
	})

	s.mu.Lock()
	if s.mainInst != nil {
		s.mainInst.Cancel(context.Background(), reason)
	}
	s.mu.Unlock()

	res := s.buildResultSnapshot()
	res.State = runtime.StateCancelled
	res.ExitReason = runtime.ExitCancelled
	res.ErrorCode = ErrCodeParentCancelled
	res.ErrorMessage = reason
	if len(lingeringInfos) > 0 {
		res.LingeringBranches = lingeringInfos
	}
	return res
}
