package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"taaf/memory"
	"taaf/registry"
	"taaf/security"
	"time"
)

// SecurityKernelConfig configures the Gate 2 non-bypassable security kernel shared across A1 and A2 (F9).
type SecurityKernelConfig struct {
	KernelPrimitives          *registry.Registry
	WorkingMemoryGuard        *WorkingMemoryCheckpointGuard
	MemoryMutationBinder      MemoryMutationBinder
	VerifyMemoryResolution    func(context.Context, MemorySideEffectVerification) error
	ModelProviderSelector     ModelProviderSelector
	MemoryContextInjector     MemoryContextInjector
	MemoryContextPlanner      MemoryContextPlanner
	MemoryContextTokenCap     int
	OnMemoryInjection         func()
	PolicyEngine              *security.PolicyEngine
	TaintEngine               *security.TaintEngine
	AuditSink                 security.AuditSink
	CheckpointStore           CheckpointStore
	AuthorityProvider         AuthorityProvider
	ApprovalHandler           ApprovalHandler
	ApprovalMode              ApprovalMode
	ApprovalTTL               time.Duration
	LeaseTTL                  time.Duration
	Clock                     Clock
	FaultHooks                *RuntimeFaultHooks
	ToolQuotaCommitter        ToolQuotaCommitter
	CaseInsensitiveFS         *bool
	RequireScopedWriteHandler bool
	// ArtifactRegistrar optionally registers raw tool ArtifactRefs (e.g. relative workspace paths)
	// into a controlled ArtifactStore with ownership, SHA-256 digest, and current taint provenance,
	// returning the authoritative controlled artifact ID (G2-Orch AC6.3 / AC8.4).
	ArtifactRegistrar func(ctx context.Context, runID, workspaceDir, rawRef string, currentTaint security.TaintState) (string, error)
}

// ManagedRunRequest encapsulates inputs for HeadlessRuntime.NewManagedInstance and RunManaged.
type ManagedRunRequest struct {
	RunID            string
	HolderID         string
	TraceID          string
	ParentRunID      string
	LogicalSubtaskID string
	DelegationDepth  int
	InitialTaint     security.TaintState
	ModelBudgetGuard ModelBudgetGuard
	UnderProvisioned *UnderProvisionedConfig
	DeadlineOverride *time.Time
	Task             TaskSpec
	Spec             AgentSpec
	Policy           EffectivePolicy
	AssemblyUsage    UsageMetrics
	AssemblyDuration time.Duration
	Kernel           SecurityKernelConfig
	SuspendAfterStep int
}

// ResumeRequest encapsulates inputs for HeadlessRuntime.ResumeFromCheckpoint.
type ResumeRequest struct {
	OnHydrated       func(*ManagedInstance)
	RunID            string
	ExpectedSeq      int64
	HolderID         string
	TraceID          string
	ModelBudgetGuard ModelBudgetGuard
	UnderProvisioned *UnderProvisionedConfig
	ApprovalDecision *ApprovalDecision
	Kernel           SecurityKernelConfig
	SuspendAfterStep int
}

// SideEffectResolveRequest encapsulates operator verification inputs for UNCERTAIN_SIDE_EFFECT.
type SideEffectResolveRequest struct {
	RunID            string
	HolderID         string
	TraceID          string
	ModelBudgetGuard ModelBudgetGuard
	UnderProvisioned *UnderProvisionedConfig
	Resolution       SideEffectResolution
	Kernel           SecurityKernelConfig
	SuspendAfterStep int
}

// ManagedInstance represents a stateful Gate 2 execution instance with strict lock ordering:
// Instance.mu -> ApprovalCoordinator.mu -> PEP.mu -> CheckpointStore.mu -> AuditSink.mu.
type ManagedInstance struct {
	mu sync.Mutex

	rt            *HeadlessRuntime
	kernel        SecurityKernelConfig
	memoryMetrics MemoryMetrics
	clock         Clock

	runID                      string
	traceID                    string
	parentRunID                string
	logicalSubtaskID           string
	delegationDepth            int
	holderID                   string
	fencingToken               int64
	leaseExpiresAt             time.Time
	checkpointSeq              int64
	state                      InstanceState
	exitReason                 ExitReason
	finalText                  string
	errMsg                     string
	cancelled                  bool
	taskExpired                bool
	suspendAfterStep           int
	task                       TaskSpec
	spec                       AgentSpec
	toolMap                    map[string]registry.ComponentDescriptor
	deadline                   time.Time
	step                       int
	messages                   []Message
	pendingToolCalls           []ToolCall
	activeCallIndex            int
	activeCallApprovedTicketID string
	waitingCallID              string
	artifacts                  []string
	artifactErrors             []string
	executedTools              []ExecutedToolRecord
	resumeForbidden            bool
	resumeForbiddenReason      string
	misuseCount                int
	assemblyUsage              UsageMetrics
	execUsage                  UsageMetrics
	assemblyDur                time.Duration
	startTime                  time.Time
	taint                      security.TaintState
	pendingApproval            *ApprovalTicket
	consumedTicketIDs          []string
	pendingIntent              *PendingSideEffectIntent
	modelBudgetGuard           ModelBudgetGuard
	underProvisioned           *UnderProvisionedConfig
	underProvisionedReport     *UnderProvisionedReport

	pep       *PEP
	approvals *ApprovalCoordinator
}

// NewManagedInstance validates inputs, initializes PEP/ApprovalCoordinator, and optionally persists seq=1.
func (rt *HeadlessRuntime) NewManagedInstance(ctx context.Context, req ManagedRunRequest) (*ManagedInstance, error) {
	if req.RunID == "" {
		return nil, fmt.Errorf("run_id is required")
	}
	if req.DelegationDepth < 0 || req.DelegationDepth > 1 {
		if req.Kernel.AuditSink != nil {
			details := map[string]any{"delegation_depth": req.DelegationDepth}
			if req.TraceID != "" {
				details["trace_id"] = req.TraceID
			}
			_ = req.Kernel.AuditSink.Append(ctx, security.AuditEvent{
				Timestamp: clockOrDefault(req.Kernel.Clock).Now().UTC(),
				RunID:     req.RunID,
				Category:  "ORCHESTRATION",
				Action:    "ORCH_DEPTH_EXCEEDED",
				Decision:  "DENY",
				Reason:    fmt.Sprintf("ORCH_DEPTH_EXCEEDED: delegation_depth=%d exceeds max 1", req.DelegationDepth),
				Details:   details,
			})
		}
		return nil, fmt.Errorf("ORCH_DEPTH_EXCEEDED: delegation depth %d exceeds maximum 1", req.DelegationDepth)
	}
	validationProvider := rt.provider
	if req.Kernel.ModelProviderSelector != nil {
		selected, decision, err := req.Kernel.ModelProviderSelector(ctx, req.Spec.Tools, false, 0)
		if err == nil && selected == nil {
			err = memory.ErrNoEligibleModel
		}
		if err != nil {
			if audit := req.Kernel.AuditSink; audit != nil {
				auditErr := audit.Append(ctx, security.AuditEvent{
					Timestamp: clockOrDefault(req.Kernel.Clock).Now().UTC(), RunID: req.RunID,
					Category: "MODEL", Action: "MODEL_TIER_SELECTION", Decision: "DENY", Reason: err.Error(),
					Details: map[string]any{"trace_id": req.TraceID, "selection": decision},
				})
				return nil, errors.Join(err, auditErr)
			}
			return nil, err
		}
		validationProvider = selected
	}
	if err := rt.validateSpecWithKernel(req.Spec, req.Task.Budget, req.Kernel, validationProvider); err != nil {
		return nil, err
	}
	if len(req.Task.DelegatableAuth.Grants) > 0 {
		if err := ValidatePolicy(req.Policy, req.Task.DelegatableAuth); err != nil {
			return nil, err
		}
	}

	clk := clockOrDefault(req.Kernel.Clock)
	startTime := clk.Now().UTC()

	timeout := req.Task.Budget.TimeoutDuration
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := startTime.Add(timeout)
	if req.AssemblyDuration > 0 {
		if remaining := timeout - req.AssemblyDuration; remaining < timeout {
			deadline = startTime.Add(remaining)
		}
	}
	if req.DeadlineOverride != nil && !req.DeadlineOverride.IsZero() {
		deadline = req.DeadlineOverride.UTC()
	}

	policy := req.Policy
	if policy.ContentDigest == "" {
		policy.ContentDigest = security.ComputePolicyContentDigest(policy)
	}
	if policy.PolicyVersion <= 0 {
		policy.PolicyVersion = 1
	}

	holderID := req.HolderID
	if holderID == "" {
		holderID = "holder-" + req.RunID
	}
	leaseTTL := req.Kernel.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	approvalMode := req.Kernel.ApprovalMode
	if approvalMode == "" {
		if req.Kernel.ApprovalHandler != nil {
			approvalMode = ApprovalModeCallback
		} else if req.Kernel.CheckpointStore != nil {
			approvalMode = ApprovalModeSuspend
		} else {
			approvalMode = ApprovalModeGate1Deny
		}
	}
	kernel := req.Kernel
	if kernel.KernelPrimitives != nil && kernel.TaintEngine == nil {
		kernel.TaintEngine = security.NewTaintEngine(security.DefaultTaintRules())
	}
	kernel.ApprovalMode = approvalMode
	kernel.LeaseTTL = leaseTTL
	if kernel.ApprovalTTL <= 0 {
		kernel.ApprovalTTL = 5 * time.Minute
	}
	kernel.Clock = clk

	// Always bind authoritative human-reviewed descriptors from the registry (never trust caller-supplied Spec.Tools security metadata).
	authTools := make([]registry.ComponentDescriptor, 0, len(req.Spec.Tools)+1)
	toolMap := make(map[string]registry.ComponentDescriptor, len(req.Spec.Tools)+1)
	for _, t := range req.Spec.Tools {
		if t.ComponentID == UnderProvisionedPrimitiveID {
			continue
		}
		authDesc, ok := rt.authoritativeToolRegistry(kernel, t.ComponentID).GetDescriptor(t.ComponentID)
		if !ok {
			return nil, fmt.Errorf("authoritative descriptor missing for %q in registry snapshot %s", t.ComponentID, rt.registry.SnapshotID)
		}
		if authDesc.Type != registry.ComponentTypeTool || authDesc.Status != registry.StatusActive {
			return nil, fmt.Errorf("tool %q is not ACTIVE in authoritative registry", t.ComponentID)
		}
		if t.Version != "" && t.Version != authDesc.Version {
			return nil, fmt.Errorf("tool %q version mismatch: spec=%q registry=%q", t.ComponentID, t.Version, authDesc.Version)
		}
		toolMap[authDesc.ComponentID] = authDesc
		authTools = append(authTools, authDesc)
	}
	if req.UnderProvisioned != nil && req.UnderProvisioned.Enabled {
		upDesc := underProvisionedPrimitiveDescriptor()
		toolMap[upDesc.ComponentID] = upDesc
		authTools = append(authTools, upDesc)
	}
	specCopy := req.Spec
	specCopy.Tools = authTools

	inst := &ManagedInstance{
		rt:               rt,
		kernel:           kernel,
		clock:            clk,
		runID:            req.RunID,
		traceID:          req.TraceID,
		parentRunID:      req.ParentRunID,
		logicalSubtaskID: req.LogicalSubtaskID,
		delegationDepth:  req.DelegationDepth,
		holderID:         holderID,
		state:            StateReady,
		task:             req.Task,
		spec:             specCopy,
		toolMap:          toolMap,
		deadline:         deadline,
		messages:         []Message{{Role: "user", TrustLevel: TrustUser, Text: req.Task.Goal}},
		assemblyUsage:    req.AssemblyUsage,
		assemblyDur:      req.AssemblyDuration,
		startTime:        startTime,
		taint:            req.InitialTaint.Clone(),
		suspendAfterStep: req.SuspendAfterStep,
		modelBudgetGuard: req.ModelBudgetGuard,
		underProvisioned: req.UnderProvisioned,
		approvals:        NewApprovalCoordinator(clk, kernel.AuditSink),
	}

	var initialToken int64
	if kernel.CheckpointStore != nil {
		if req.ParentRunID != "" {
			if pStore, ok := kernel.CheckpointStore.(ParentCancelMarkerStore); ok {
				cancelled, reason, cErr := pStore.IsParentCancelled(ctx, req.ParentRunID)
				if cErr != nil {
					return nil, fmt.Errorf("check parent cancel marker: %w", cErr)
				}
				if cancelled {
					return nil, fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, req.ParentRunID, reason)
				}
			}
		}
		initCkpt := inst.buildCheckpointLocked(StateReady, policy, req.Task.Budget.MaxToolCalls, 0, 0)
		saved, err := kernel.CheckpointStore.SaveInitial(ctx, initCkpt, holderID, leaseTTL)
		if err != nil {
			return nil, fmt.Errorf("save initial checkpoint: %w", err)
		}
		inst.checkpointSeq = saved.CheckpointSeq
		if saved.Lease != nil {
			initialToken = saved.Lease.FencingToken
			inst.leaseExpiresAt = saved.Lease.ExpiresAt
		}
		inst.fencingToken = initialToken
	}

	inst.pep = NewManagedPEP(PEPConfig{
		RunID:                     req.RunID,
		TraceID:                   req.TraceID,
		WorkspaceDir:              req.Task.WorkspaceDir,
		Policy:                    policy,
		Deadline:                  deadline,
		MaxToolCalls:              req.Task.Budget.MaxToolCalls,
		MaxCostUSD:                req.Task.Budget.MaxCostUSD,
		Clock:                     clk,
		TaintEngine:               kernel.TaintEngine,
		AuditSink:                 kernel.AuditSink,
		CheckpointStore:           kernel.CheckpointStore,
		HolderID:                  holderID,
		FencingToken:              initialToken,
		ApprovalMode:              approvalMode,
		ToolQuotaCommitter:        kernel.ToolQuotaCommitter,
		CaseInsensitiveFS:         kernel.CaseInsensitiveFS,
		RequireScopedWriteHandler: kernel.RequireScopedWriteHandler,
		IsScopedWriteAdapted:      rt.registry.IsScopedWriteAdapted,
	})
	inst.pep.RecordModelCost(req.AssemblyUsage.EstimatedCostUSD)

	return inst, nil
}

// RunManaged creates a ManagedInstance and drives its loop until completion, suspension, pending approval, or failure.
func (rt *HeadlessRuntime) RunManaged(ctx context.Context, req ManagedRunRequest) ExecutionResult {
	inst, err := rt.NewManagedInstance(ctx, req)
	if err != nil {
		return ExecutionResult{
			RunID:         req.RunID,
			TaskID:        req.Task.TaskID,
			Group:         req.Spec.Group,
			State:         StateFailed,
			ExitReason:    ExitPolicyDeniedAll,
			ErrorMessage:  err.Error(),
			AssemblyUsage: req.AssemblyUsage,
			TotalUsage:    req.AssemblyUsage,
		}
	}
	return inst.Run(ctx)
}

// Cancel transitions a non-terminal instance to CANCELLED and cancels any pending approval ticket.
func (m *ManagedInstance) Cancel(ctx context.Context, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.IsTerminal() {
		return
	}
	m.cancelled = true
	m.state = StateCancelled
	m.exitReason = ExitCancelled
	m.errMsg = reason
	if m.pendingApproval != nil {
		m.approvals.MarkCancelled(ctx, m.pendingApproval.TicketID, reason)
		m.pendingApproval = nil
	}
	_ = m.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
}

// State returns the current lifecycle state of the instance.
func (m *ManagedInstance) State() InstanceState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// PendingApprovalTicket returns a copy of the pending approval ticket, if any.
func (m *ManagedInstance) PendingApprovalTicket() *ApprovalTicket {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingApproval == nil {
		return nil
	}
	cp := cloneApprovalTicket(*m.pendingApproval)
	return &cp
}

// FencingToken returns the instance's currently held lease fencing token.
func (m *ManagedInstance) FencingToken() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fencingToken
}

// Taint returns a deep copy of the instance's monotonic taint state.
func (m *ManagedInstance) Taint() security.TaintState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.taint.Clone()
}

// Messages returns a shallow copy of the instance's conversation messages (useful for context-isolation assertions).
func (m *ManagedInstance) Messages() []Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Message(nil), m.messages...)
}

// MergeExternalTaint monotonically merges external taint records (from subtask structured results
// or artifact reads) into this running instance.
func (m *ManagedInstance) MergeExternalTaint(incoming security.TaintState) {
	if len(incoming.Labels) == 0 && len(incoming.Records) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mergeTaintLocked(incoming)
}

func (m *ManagedInstance) mergeTaintLocked(incoming security.TaintState) []security.TaintRecord {
	var added []security.TaintRecord
	if len(incoming.Records) > 0 {
		for _, rec := range incoming.Records {
			if m.taint.Add(rec) {
				added = append(added, rec)
			}
		}
	}
	for _, lbl := range incoming.Labels {
		if !m.taint.Has(lbl) {
			rec := security.TaintRecord{
				Label:     lbl,
				Timestamp: m.clock.Now().UTC(),
				Reason:    "propagated_external_taint",
			}
			m.taint.Add(rec)
			added = append(added, rec)
		}
	}
	return added
}

// CompleteWaitingSubagent resumes a Main Agent paused in StateWaitingSubagent by delivering the
// aggregated batch output as TrustUntrustedData, merging propagated taint, advancing activeCallIndex,
// and re-entering runLoop (Spec F6).
func (m *ManagedInstance) CompleteWaitingSubagent(ctx context.Context, callID string, out registry.ToolOutput, sourceTaint security.TaintState) ExecutionResult {
	m.mu.Lock()
	if m.state != StateWaitingSubagent || m.waitingCallID != callID {
		m.errMsg = fmt.Sprintf("invalid CompleteWaitingSubagent: state=%s waiting_call_id=%q got=%q", m.state, m.waitingCallID, callID)
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res
	}
	if m.activeCallIndex >= len(m.pendingToolCalls) {
		m.state = StateFailed
		m.exitReason = ExitFailed
		m.errMsg = "waiting subagent active call index out of range"
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res
	}
	if m.kernel.CheckpointStore != nil && m.fencingToken > 0 {
		ttl := m.kernel.LeaseTTL
		if ttl <= 0 {
			ttl = 30 * time.Second
		}
		claimed, err := m.kernel.CheckpointStore.ClaimLatest(ctx, m.runID, m.checkpointSeq, m.holderID, ttl)
		if err != nil || claimed.Lease == nil {
			m.state, m.exitReason = StateFailed, ExitFailed
			m.errMsg = "CKPT_LEASE_UNAVAILABLE"
			if err != nil {
				m.errMsg = err.Error()
			}
			if errors.Is(err, ErrParentCancelled) {
				m.state, m.exitReason = StateCancelled, ExitCancelled
			}
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		m.checkpointSeq = claimed.CheckpointSeq
		m.fencingToken, m.leaseExpiresAt = claimed.Lease.FencingToken, claimed.Lease.ExpiresAt
		m.pep.SetFence(m.holderID, m.fencingToken)
	}

	tc := m.pendingToolCalls[m.activeCallIndex]
	if added := m.mergeTaintLocked(sourceTaint); len(added) > 0 {
		_ = m.appendAuditLocked(ctx, security.AuditEvent{
			Category:     "TAINT",
			Action:       "TAINT_PROPAGATED_FROM_SUBTASK",
			Decision:     "INFO",
			Reason:       "SUBTASK_STRUCTURED_RESULT_TAINT",
			ToolID:       tc.Name,
			CallID:       callID,
			TaintSources: added,
		})
	}
	m.artifacts = append(m.artifacts, out.ArtifactRefs...)
	m.messages = append(m.messages, Message{
		Role:       "tool",
		TrustLevel: TrustUntrustedData,
		ToolResult: &ToolCallReply{
			CallID:     tc.CallID,
			Name:       tc.Name,
			Output:     out.Data,
			TrustLevel: TrustUntrustedData,
		},
	})
	m.waitingCallID = ""
	m.activeCallIndex++
	m.state = StateRunning
	m.exitReason = ""
	m.mu.Unlock()

	return m.runLoop(ctx)
}

// Run drives the managed Agent Loop from its current state until a terminal or suspended boundary.
func (m *ManagedInstance) Run(ctx context.Context) ExecutionResult {
	m.mu.Lock()
	if m.state == StateReady || m.state == StateSuspended {
		m.state = StateRunning
	}
	m.mu.Unlock()

	return m.runLoop(ctx)
}

func (m *ManagedInstance) runLoop(ctx context.Context) ExecutionResult {
	maxSteps := m.task.Budget.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 12
	}
	const maxTruncatedContinuations = 1
	truncatedRetries := 0

	// First drain any pending tool calls carried over from a resumed checkpoint.
	if res, stop := m.drainPendingToolCalls(ctx); stop {
		return res
	}

	for {
		m.mu.Lock()
		if m.state.IsTerminal() || m.state == StateSuspended || m.state == StatePendingToolApproval || m.state == StateUncertainSideEffect || m.state == StateWaitingSubagent {
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if m.suspendAfterStep > 0 && m.step >= m.suspendAfterStep {
			m.state = StateSuspended
			m.exitReason = ExitSuspended
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateSuspended)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if m.step >= maxSteps {
			m.state = StateFailed
			m.exitReason = ExitMaxSteps
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		now := m.clock.Now().UTC()
		if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
			m.cancelled = true
			m.state = StateCancelled
			m.exitReason = ExitCancelled
			m.errMsg = ctx.Err().Error()
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if (ctx != nil && ctx.Err() != nil) || (!m.deadline.IsZero() && !now.Before(m.deadline)) {
			m.state = StateTimedOut
			m.exitReason = ExitTimedOut
			m.taskExpired = true
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if m.modelBudgetGuard == nil {
			if m.task.Budget.MaxTotalTokens > 0 && (m.assemblyUsage.TotalTokens+m.execUsage.TotalTokens) >= m.task.Budget.MaxTotalTokens {
				m.state = StateFailed
				m.exitReason = ExitBudgetExceeded
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
			if m.task.Budget.MaxCostUSD > 0 && (m.assemblyUsage.EstimatedCostUSD+m.execUsage.EstimatedCostUSD) >= m.task.Budget.MaxCostUSD {
				m.state = StateFailed
				m.exitReason = ExitBudgetExceeded
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
		}

		currentStep := m.step + 1
		messagesCopy := append([]Message(nil), m.messages...)
		specCopy := m.spec
		hooks := m.kernel.FaultHooks
		store := m.kernel.CheckpointStore
		runID := m.runID
		holderID := m.holderID
		fencingToken := m.fencingToken
		budgetGuard := m.modelBudgetGuard
		taskDeadline := m.deadline
		leaseExpiresAt := m.leaseExpiresAt
		hasCostLimit := m.task.Budget.MaxCostUSD > 0
		scopeLabel := "subagent"
		if m.delegationDepth == 0 {
			scopeLabel = "main_agent"
		}
		m.mu.Unlock()

		// Pre-model-invoke authoritative cancel/fence/budget boundary (NO runtime lock held).
		if hooks != nil && hooks.BeforeModelInvoke != nil {
			if hookErr := hooks.BeforeModelInvoke(ctx, currentStep); hookErr != nil {
				m.mu.Lock()
				if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
					m.cancelled = true
					m.state = StateCancelled
					m.exitReason = ExitCancelled
				} else {
					m.state = StateFailed
					m.exitReason = ExitFailed
				}
				m.errMsg = hookErr.Error()
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
		}
		if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
			m.mu.Lock()
			m.cancelled = true
			m.state = StateCancelled
			m.exitReason = ExitCancelled
			m.errMsg = ctx.Err().Error()
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   "MODEL_CALL_CANCELLED_PRE_ADMIT",
				Decision: "DENY",
				Reason:   context.Canceled.Error(),
			})
			if store != nil && fencingToken > 0 {
				_ = store.ReleaseLease(context.Background(), runID, holderID, fencingToken)
			}
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if (ctx != nil && ctx.Err() != nil) || (!taskDeadline.IsZero() && !m.clock.Now().UTC().Before(taskDeadline)) {
			m.mu.Lock()
			m.state = StateTimedOut
			m.exitReason = ExitTimedOut
			m.taskExpired = true
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		if store != nil && fencingToken > 0 {
			if fenceErr := store.VerifyFence(ctx, runID, holderID, fencingToken); fenceErr != nil {
				m.mu.Lock()
				_ = m.appendAuditLocked(ctx, security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   "MODEL_CALL_CANCELLED_PRE_ADMIT",
					Decision: "DENY",
					Reason:   fenceErr.Error(),
				})
				if errors.Is(fenceErr, ErrParentCancelled) || errors.Is(fenceErr, ErrResumeForbidden) {
					m.cancelled = true
					m.state = StateCancelled
					m.exitReason = ExitCancelled
					m.errMsg = fenceErr.Error()
					_ = store.ReleaseLease(context.Background(), runID, holderID, fencingToken)
				} else {
					m.pep.RecordFenceRejection()
					m.state = StateFailed
					m.exitReason = ExitFailed
					m.errMsg = fenceErr.Error()
				}
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
		}

		callParams := specCopy.ModelParams
		activeProvider := m.rt.provider
		var memoryErr error
		appliedMemory := false
		var selection memory.ModelSelectionDecision
		hasPlanner := m.kernel.MemoryContextPlanner != nil
		hasMemoryContext := hasPlanner || m.kernel.MemoryContextInjector != nil

		// Step 1: single authorized recall before the final provider is known.
		var plan MemoryContextPlan
		if hasPlanner {
			plan, memoryErr = m.kernel.MemoryContextPlanner(ctx, runID, m.kernel.MemoryContextTokenCap)
		}
		// Step 2: select a tier using the raw memory demand so a large recall can
		// trigger a real upgrade; fall back to base demand when nothing fits.
		if memoryErr == nil && m.kernel.ModelProviderSelector != nil {
			contextTokens := 0
			if hasPlanner {
				contextTokens = memoryBaseDemand(m.rt.provider, specCopy.SystemInstruction, messagesCopy, specCopy.Tools, callParams) + plan.DesiredAdditionalTokens
			}
			activeProvider, selection, memoryErr = m.kernel.ModelProviderSelector(ctx, specCopy.Tools, false, contextTokens)
			if memoryErr != nil && hasPlanner && plan.DesiredAdditionalTokens > 0 {
				base := memoryBaseDemand(m.rt.provider, specCopy.SystemInstruction, messagesCopy, specCopy.Tools, callParams)
				activeProvider, selection, memoryErr = m.kernel.ModelProviderSelector(ctx, specCopy.Tools, false, base)
			}
			m.mu.Lock()
			m.memoryMetrics.ModelSelection = &selection
			m.mu.Unlock()
			if memoryErr == nil && activeProvider == nil {
				memoryErr = memory.ErrNoEligibleModel
			}
			if memoryErr == nil {
				callParams.ModelID = activeProvider.ModelID()
			}
		}
		if memoryErr == nil && hasMemoryContext {
			m.mu.Lock()
			usageCopy := m.assemblyUsage
			usageCopy.Add(m.execUsage)
			m.mu.Unlock()
			var availability *BudgetAvailability
			if preview, ok := budgetGuard.(interface {
				BudgetAvailability() (BudgetAvailability, error)
			}); ok {
				current, err := preview.BudgetAvailability()
				if err != nil {
					memoryErr = err
				} else {
					availability = &current
				}
			}
			var retainedMemory int
			if memoryErr == nil {
				messagesCopy, retainedMemory, memoryErr = constrainMemoryReplies(activeProvider, specCopy.SystemInstruction, messagesCopy, specCopy.Tools, callParams, availability, m.kernel.MemoryContextTokenCap)
			}
			var injection memory.Injection
			reliable := false
			if memoryErr == nil {
				request := MemoryContextRequest{Availability: availability, RetainedMemoryTokens: retainedMemory, RunID: runID, Provider: activeProvider, Params: callParams, SystemInstruction: specCopy.SystemInstruction, Messages: messagesCopy, Tools: specCopy.Tools, Budget: m.task.Budget, Usage: usageCopy}
				if hasPlanner {
					if plan.ApplyForProvider != nil {
						injection, reliable, memoryErr = plan.ApplyForProvider(ctx, request)
					} else {
						injection, reliable = memory.Injection{}, true
					}
				} else {
					injection, reliable, memoryErr = m.kernel.MemoryContextInjector(ctx, request)
				}
			}
			if memoryErr == nil && !reliable {
				memoryErr = fmt.Errorf("MEM_CONTEXT_BOUND_UNAVAILABLE")
			}
			if memoryErr == nil {
				for _, ingress := range injection.WorkingIngresses {
					if m.kernel.WorkingMemoryGuard != nil {
						m.kernel.WorkingMemoryGuard.RecordIngress(ingress)
					}
				}
				m.mu.Lock()
				m.memoryMetrics.LastInjection = &injection.Report
				if injection.Text != "" {
					messagesCopy = append(messagesCopy, Message{Role: "user", Text: MemoryContextText(injection.Text), TrustLevel: TrustUntrustedData, EphemeralWorkingMemory: len(injection.WorkingIngresses) > 0})
					MergeMemoryTaint(&m.taint, injection.Taint)
					appliedMemory = true
				}
				m.mu.Unlock()
			}
		}
		if memoryErr != nil {
			m.mu.Lock()
			m.state, m.exitReason, m.errMsg = StateFailed, ExitFailed, memoryErr.Error()
			_ = m.persistAndReleaseIfStoreLocked(ctx, m.state)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}
		var admission ModelBudgetAdmission
		if budgetGuard != nil {
			var admitErr error
			admission, admitErr = budgetGuard.AdmitModelCall(ctx, scopeLabel, activeProvider, specCopy.SystemInstruction, messagesCopy, specCopy.Tools, callParams, false)
			if admitErr != nil {
				m.mu.Lock()
				if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
					m.cancelled = true
					m.state = StateCancelled
					m.exitReason = ExitCancelled
				} else {
					m.state = StateFailed
					m.exitReason = ExitBudgetExceeded
				}
				m.errMsg = admitErr.Error()
				_ = m.persistAndReleaseIfStoreLocked(ctx, m.state)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
			if admission.ClampedMaxOutToken > 0 {
				callParams.MaxOutputTokens = admission.ClampedMaxOutToken
			}
		}

		if hasMemoryContext {
			err := ctx.Err()
			if err == nil && store != nil && fencingToken > 0 {
				err = store.VerifyFence(ctx, runID, holderID, fencingToken)
			}
			if err == nil && !taskDeadline.IsZero() && !m.clock.Now().Before(taskDeadline) {
				err = context.DeadlineExceeded
			}
			if err != nil {
				if budgetGuard != nil {
					budgetGuard.SettleModelCall(admission.ReservationID, CallNotInvoked, UsageMetrics{})
				}
				m.mu.Lock()
				m.state, m.exitReason, m.errMsg = StateFailed, ExitFailed, err.Error()
				if errors.Is(err, ErrParentCancelled) || errors.Is(err, context.Canceled) {
					m.state, m.exitReason = StateCancelled, ExitCancelled
				}
				if errors.Is(err, context.DeadlineExceeded) {
					m.state, m.exitReason = StateTimedOut, ExitTimedOut
				}
				_ = m.persistAndReleaseIfStoreLocked(ctx, m.state)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res
			}
		}

		m.mu.Lock()
		m.step = currentStep
		if appliedMemory {
			m.memoryMetrics.Injections++
		}
		m.mu.Unlock()
		if appliedMemory && m.kernel.OnMemoryInjection != nil {
			m.kernel.OnMemoryInjection()
		}

		boundedCtx, cancelBounded := deriveBoundedContext(ctx, m.clock, taskDeadline, leaseExpiresAt)
		resp, err := activeProvider.Invoke(boundedCtx, specCopy.SystemInstruction, messagesCopy, specCopy.Tools, callParams, false)
		cancelBounded()

		if budgetGuard != nil {
			status, settledUsage := ClassifyModelCallUsage(err, resp, activeProvider.PriceSheet(), hasCostLimit)
			budgetGuard.SettleModelCall(admission.ReservationID, status, settledUsage)
			if status == CallUsageKnown {
				resp.Usage = settledUsage
			}
		}

		m.mu.Lock()
		if err != nil {
			if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
				m.cancelled = true
				m.state = StateCancelled
				m.exitReason = ExitCancelled
				m.errMsg = ctx.Err().Error()
			} else if (ctx != nil && ctx.Err() != nil) || (!m.deadline.IsZero() && !m.clock.Now().UTC().Before(m.deadline)) {
				m.state = StateTimedOut
				m.exitReason = ExitTimedOut
				m.taskExpired = true
			} else {
				m.state = StateFailed
				m.exitReason = ExitModelError
				m.errMsg = err.Error()
			}
			_ = m.persistAndReleaseIfStoreLocked(ctx, m.state)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}

		m.execUsage.Add(resp.Usage)
		m.pep.RecordModelCost(resp.Usage.EstimatedCostUSD)

		if len(resp.ToolCalls) == 0 && isTruncatedFinishReason(resp.FinishReason) {
			if truncatedRetries < maxTruncatedContinuations && currentStep < maxSteps {
				truncatedRetries++
				partial := strings.TrimSpace(resp.Text)
				if partial == "" {
					partial = "[previous response truncated at max_output_tokens]"
				}
				m.messages = append(m.messages,
					Message{Role: "model", TrustLevel: TrustUntrustedData, Text: partial},
					Message{
						Role:       "user",
						TrustLevel: TrustSystem,
						Text:       "Your previous response was truncated at the output token limit before finishing. Continue concisely: call the next required tool now or provide the final answer directly without repeating prior reasoning.",
					},
				)
				m.mu.Unlock()
				continue
			}
			m.messages = append(m.messages, Message{
				Role:          "model",
				TrustLevel:    TrustUntrustedData,
				Text:          resp.Text,
				RawModelParts: resp.RawModelParts,
			})
			m.finalText = resp.Text
			m.state = StateFailed
			m.exitReason = ExitOutputTruncated
			m.errMsg = fmt.Sprintf("model output truncated (finish_reason=%s)", resp.FinishReason)
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}

		m.messages = append(m.messages, Message{
			Role:          "model",
			TrustLevel:    TrustUntrustedData,
			Text:          resp.Text,
			ToolCalls:     resp.ToolCalls,
			RawModelParts: resp.RawModelParts,
		})

		if len(resp.ToolCalls) == 0 {
			m.finalText = resp.Text
			m.state = StateCompleted
			m.exitReason = ExitCompleted
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateCompleted)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res
		}

		m.pendingToolCalls = append([]ToolCall(nil), resp.ToolCalls...)
		m.activeCallIndex = 0
		m.mu.Unlock()

		if res, stop := m.drainPendingToolCalls(ctx); stop {
			return res
		}
	}
}

func (m *ManagedInstance) drainPendingToolCalls(ctx context.Context) (ExecutionResult, bool) {
	for {
		m.mu.Lock()
		if m.state.IsTerminal() || m.state == StateSuspended || m.state == StatePendingToolApproval || m.state == StateUncertainSideEffect || m.state == StateWaitingSubagent {
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
		if m.activeCallIndex >= len(m.pendingToolCalls) {
			m.pendingToolCalls = nil
			m.activeCallIndex = 0
			m.mu.Unlock()
			return ExecutionResult{}, false
		}
		tc := m.pendingToolCalls[m.activeCallIndex]
		if tc.Name == UnderProvisionedPrimitiveID && m.underProvisioned != nil && m.underProvisioned.Enabled {
			upCfg := m.underProvisioned
			businessTools := append([]registry.ComponentDescriptor(nil), m.spec.Tools...)
			execTools := append([]ExecutedToolRecord(nil), m.executedTools...)
			m.mu.Unlock()

			// Run deterministic under-provisioned verification WITHOUT holding any runtime lock.
			report, rejectMsg := evaluateUnderProvisionedReport(upCfg, businessTools, execTools, tc.Args)

			m.mu.Lock()
			if rejectMsg != "" {
				_ = m.appendAuditLocked(ctx, security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   "UNDER_PROVISIONED_REJECTED",
					Decision: "DENY",
					Reason:   rejectMsg,
					ToolID:   tc.Name,
					CallID:   tc.CallID,
				})
				m.messages = append(m.messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     tc.CallID,
						Name:       tc.Name,
						Error:      rejectMsg,
						TrustLevel: TrustUntrustedData,
					},
				})
				m.activeCallIndex++
				m.mu.Unlock()
				continue
			}
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   "UNDER_PROVISIONED_VERIFIED",
				Decision: "ALLOW",
				Reason:   strings.Join(report.VerifiedMissingCapabilities, ","),
				ToolID:   tc.Name,
				CallID:   tc.CallID,
			})
			m.underProvisionedReport = report
			m.activeCallIndex++
			m.state = StateUnderProvisioned
			m.exitReason = ExitUnderProvisioned
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateUnderProvisioned)
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
		desc, exists := m.toolMap[tc.Name]
		if !exists {
			m.misuseCount++
			m.messages = append(m.messages, Message{
				Role:       "tool",
				TrustLevel: TrustUntrustedData,
				ToolResult: &ToolCallReply{
					CallID:     tc.CallID,
					Name:       tc.Name,
					Error:      fmt.Sprintf("TOOL_NOT_IN_SPEC: %s", tc.Name),
					TrustLevel: TrustUntrustedData,
				},
			})
			m.activeCallIndex++
			m.mu.Unlock()
			continue
		}

		eval := m.pep.EvaluateToolCall(ctx, m.state, desc, tc.Args, m.taint)
		var mutation *memory.MemoryMutationBinding
		approvalCall := tc
		if eval.Decision != DecisionDeny && isMemoryMutation(desc) {
			var bindErr error
			approvalCall, mutation, bindErr = m.bindMemoryCallLocked(ctx, tc, desc)
			if bindErr != nil {
				eval.Decision, eval.Reason = DecisionDeny, bindErr.Error()
				if errors.Is(bindErr, ErrParentCancelled) || errors.Is(bindErr, context.Canceled) {
					eval.HardAbortOnDeny = true
				}
			}
		}
		switch eval.Decision {
		case DecisionDeny:
			if err := m.pep.RecordDeny(ctx, desc, tc.CallID, tc.Args, eval.Reason, eval.TaintSources); err != nil {
				m.state = StateFailed
				m.exitReason = ExitFailed
				m.errMsg = fmt.Sprintf("fail-closed audit failed on deny: %v", err)
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			}
			m.messages = append(m.messages, Message{
				Role:       "tool",
				TrustLevel: TrustUntrustedData,
				ToolResult: &ToolCallReply{
					CallID:     tc.CallID,
					Name:       tc.Name,
					Error:      eval.Reason,
					TrustLevel: TrustUntrustedData,
				},
			})
			m.activeCallIndex++
			switch eval.Reason {
			case "RT_TIMEOUT":
				if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
					m.cancelled = true
					m.state = StateCancelled
					m.exitReason = ExitCancelled
					_ = m.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
				} else {
					m.state = StateTimedOut
					m.exitReason = ExitTimedOut
					m.taskExpired = true
					_ = m.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
				}
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			case "RT_BUDGET_TOOL_CALLS_EXCEEDED", "RT_BUDGET_COST_EXCEEDED":
				m.state = StateFailed
				m.exitReason = ExitBudgetExceeded
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			case ErrStaleFenceToken.Error():
				m.state = StateFailed
				m.exitReason = ExitFailed
				m.errMsg = eval.Reason
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			default:
				if eval.HardAbortOnDeny {
					m.state = StateCancelled
					m.exitReason = ExitCancelled
					m.errMsg = eval.Reason
					_ = m.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
					res := m.buildResultLocked()
					m.mu.Unlock()
					return res, true
				}
				m.mu.Unlock()
				continue
			}

		case DecisionRequireApproval:
			ticket, err := m.approvals.IssueTicket(ctx, m.runID, approvalCall, desc, eval.TriggerReasons, eval.TaintSources, eval.HardAbortOnDeny, m.kernel.ApprovalTTL, mutation)
			if err != nil {
				m.state = StateFailed
				m.exitReason = ExitFailed
				m.errMsg = err.Error()
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			}
			m.state = StatePendingToolApproval
			m.exitReason = ExitPendingApproval
			tCopy := cloneApprovalTicket(ticket)
			m.pendingApproval = &tCopy

			if m.kernel.ApprovalMode == ApprovalModeSuspend {
				// Suspend & persist mode: save PENDING_TOOL_APPROVAL checkpoint and explicitly release lease.
				if err := m.persistAndReleaseIfStoreLocked(ctx, StatePendingToolApproval); err != nil {
					m.state = StateFailed
					m.exitReason = ExitFailed
					m.errMsg = fmt.Sprintf("persist pending approval failed: %v", err)
				}
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			}

			// In-process callback mode: release m.mu while waiting for handler within min(ticket.ExpiresAt, deadline).
			handler := m.kernel.ApprovalHandler
			m.mu.Unlock()

			if handler == nil {
				// Fail-closed: no callback handler configured -> treat as denied.
				_, _ = m.SubmitApproval(ctx, ApprovalDecision{
					TicketID:  ticket.TicketID,
					Approved:  false,
					DecidedBy: "system",
					Note:      "approval handler unavailable",
				})
				continue
			}

			waitCtx := ctx
			var cancelWait context.CancelFunc
			if _, isFake := m.clock.(*FakeClock); !isFake {
				waitDeadline := ticket.ExpiresAt
				if !m.deadline.IsZero() && m.deadline.Before(waitDeadline) {
					waitDeadline = m.deadline
				}
				waitCtx, cancelWait = context.WithDeadline(ctx, waitDeadline)
			}
			decision, cbErr := handler.RequestApproval(waitCtx, ticket)
			if cancelWait != nil {
				cancelWait()
			}
			if cbErr != nil {
				// Timeout or callback transport error defaults to fail-closed denial.
				decision = ApprovalDecision{
					TicketID:  ticket.TicketID,
					Approved:  false,
					DecidedBy: "system-timeout",
					Note:      cbErr.Error(),
				}
			}
			if decision.TicketID == "" {
				decision.TicketID = ticket.TicketID
			}
			submitRes, _ := m.SubmitApproval(ctx, decision)
			if submitRes.StateAfter.IsTerminal() {
				m.mu.Lock()
				res := m.buildResultLocked()
				m.mu.Unlock()
				return res, true
			}
			continue

		case DecisionAllow:
			m.mu.Unlock()
			if res, stop := m.executeDirectAllowedCall(WithBoundMemoryMutation(ctx, mutation), tc, desc); stop {
				return res, true
			}
		}
	}
}

func (m *ManagedInstance) executeDirectAllowedCall(ctx context.Context, tc ToolCall, desc registry.ComponentDescriptor) (ExecutionResult, bool) {
	isNonIdem := isNonIdempotentExternalWrite(desc)

	m.mu.Lock()
	// Fail-closed: non-idempotent external write tools MUST persist a write-ahead PendingIntent
	// to a crash-safe durable CheckpointStore AND durable AuditSink before external execution (G2-Sec F7, N1, AC9).
	if isNonIdem && (!isDurableCheckpointStore(m.kernel.CheckpointStore) || m.fencingToken <= 0) {
		_ = m.appendAuditLocked(ctx, security.AuditEvent{
			Category: "CHECKPOINT",
			Action:   "CKPT_DURABLE_STORE_REQUIRED",
			Decision: "DENY",
			Reason:   "CKPT_DURABLE_STORE_REQUIRED",
			ToolID:   desc.ComponentID,
			CallID:   tc.CallID,
		})
		m.state = StateFailed
		m.exitReason = ExitFailed
		m.errMsg = "CKPT_DURABLE_STORE_REQUIRED: non-idempotent external write requires durable checkpoint store and active lease"
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res, true
	}
	if isNonIdem && !security.IsDurableAuditSink(m.kernel.AuditSink) {
		_ = m.appendAuditLocked(ctx, security.AuditEvent{
			Category: "CHECKPOINT",
			Action:   "SEC_DURABLE_AUDIT_REQUIRED",
			Decision: "DENY",
			Reason:   "SEC_DURABLE_AUDIT_REQUIRED",
			ToolID:   desc.ComponentID,
			CallID:   tc.CallID,
		})
		m.state = StateFailed
		m.exitReason = ExitFailed
		m.errMsg = "SEC_DURABLE_AUDIT_REQUIRED: non-idempotent external write requires durable audit sink for cross-restart correlation"
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res, true
	}

	var createdIntent *PendingSideEffectIntent
	var persistFn func(auditEventID string, currentPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error
	if isNonIdem {
		persistFn = func(auditEventID string, currentPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error {
			if m.kernel.FaultHooks != nil && m.kernel.FaultHooks.BeforeIntentPersist != nil {
				if err := m.kernel.FaultHooks.BeforeIntentPersist(ctx, tc); err != nil {
					_ = m.appendAuditLocked(ctx, security.AuditEvent{
						Category:      "CHECKPOINT",
						Action:        "CKPT_INTENT_PERSIST_FAILED",
						Decision:      "DENY",
						Reason:        err.Error(),
						ToolID:        desc.ComponentID,
						CallID:        tc.CallID,
						PolicyVersion: currentPolicy.PolicyVersion,
						PolicyDigest:  currentPolicy.ContentDigest,
						FencingToken:  m.fencingToken,
					})
					return err
				}
			}
			intent := &PendingSideEffectIntent{
				IntentID:      fmt.Sprintf("intent-%s-%s", m.runID, tc.CallID),
				CallID:        tc.CallID,
				ToolID:        desc.ComponentID,
				ToolVersion:   desc.Version,
				Args:          cloneArgs(tc.Args),
				ArgsDigest:    computeArgsDigest(tc.Args),
				AuditEventID:  auditEventID,
				FencingToken:  m.fencingToken,
				QuotaDeducted: true,
				CreatedAt:     m.clock.Now().UTC(),
			}
			intent.MemoryBinding = BoundMemoryMutationFromContext(ctx)
			createdIntent = intent
			ckpt := m.buildCheckpointLocked(StateWaitingTool, currentPolicy, nextRemaining, nextDispatched, currentDenied)
			ckpt.PendingIntent = intent
			if err := m.projectMemoryCheckpoint(&ckpt); err != nil {
				return err
			}
			if m.kernel.FaultHooks != nil && m.kernel.FaultHooks.BeforeCheckpointSave != nil {
				if err := m.kernel.FaultHooks.BeforeCheckpointSave(ctx, ckpt); err != nil {
					return err
				}
			}
			saved, err := m.kernel.CheckpointStore.SaveWithFence(ctx, ckpt, m.holderID, m.fencingToken)
			if err != nil {
				_ = m.appendAuditLocked(ctx, security.AuditEvent{
					Category:      "CHECKPOINT",
					Action:        "CKPT_INTENT_PERSIST_FAILED",
					Decision:      "DENY",
					Reason:        err.Error(),
					ToolID:        desc.ComponentID,
					CallID:        tc.CallID,
					PolicyVersion: currentPolicy.PolicyVersion,
					PolicyDigest:  currentPolicy.ContentDigest,
					FencingToken:  m.fencingToken,
				})
				return err
			}
			m.checkpointSeq = saved.CheckpointSeq
			m.pendingIntent = intent
			return nil
		}
	}

	_, commitErr := m.pep.CommitDirectDispatch(ctx, desc, tc.CallID, tc.Args, persistFn)
	if commitErr != nil {
		m.state = StateFailed
		m.exitReason = ExitFailed
		m.errMsg = commitErr.Error()
		if !errors.Is(commitErr, ErrStaleFenceToken) {
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateFailed)
		}
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res, true
	}

	m.state = StateWaitingTool
	holderID := m.holderID
	fenceToken := m.fencingToken
	hooks := m.kernel.FaultHooks
	m.mu.Unlock()

	return m.invokeCommittedHandler(ctx, tc, desc, holderID, fenceToken, createdIntent != nil, hooks)
}

// SubmitApproval atomically validates, deduplicates, re-verifies authority/deadline/liveness,
// commits via the common commit point, and dispatches the approved tool call (G2-Sec F4, F5, AC5, AC6).
func (m *ManagedInstance) SubmitApproval(ctx context.Context, decision ApprovalDecision) (ApprovalSubmitResult, error) {
	m.mu.Lock()

	var (
		approvedDesc    registry.ComponentDescriptor
		approvedBinding *memory.MemoryMutationBinding
		approvedTC      ToolCall
		approvedHolder  string
		approvedToken   int64
		hadIntent       bool
		shouldDispatch  bool
		hooks           = m.kernel.FaultHooks
	)

	consumeRes, err := m.approvals.TryConsumeForDispatch(ctx, decision, func(ticket ApprovalTicket) (ApprovalStatus, string, error) {
		// 1. Liveness check: must be in PENDING_TOOL_APPROVAL, not cancelled, not terminal.
		if m.cancelled || m.state.IsTerminal() || m.state != StatePendingToolApproval {
			return ApprovalCancelled, fmt.Sprintf("RT_INSTANCE_NOT_PENDING_APPROVAL:%s", m.state), nil
		}
		// 2. Task deadline check (takes precedence even if approval ticket itself has not expired).
		now := m.clock.Now().UTC()
		if (ctx != nil && ctx.Err() != nil) || (!m.deadline.IsZero() && !now.Before(m.deadline)) {
			m.state = StateTimedOut
			m.exitReason = ExitTimedOut
			m.taskExpired = true
			m.pendingApproval = nil
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "APPROVAL",
				Action:   "APPROVAL_BLOCKED_TASK_EXPIRED",
				Decision: "DENY",
				Reason:   "RT_TIMEOUT",
				ToolID:   ticket.ToolID,
				CallID:   ticket.CallID,
				TicketID: ticket.TicketID,
			})
			_ = m.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
			return ApprovalExpired, "RT_TIMEOUT", nil
		}

		desc, exists := m.toolMap[ticket.ToolID]
		if !exists {
			return ApprovalCancelled, "TOOL_NOT_IN_SPEC", nil
		}
		tc := ToolCall{CallID: ticket.CallID, Name: ticket.ToolID, Args: cloneArgs(ticket.Args)}

		if isMemoryMutation(desc) {
			if ticket.MemoryBinding == nil || ticket.MemoryBinding.BindingDigest() != ticket.MemoryBindingDigest {
				return ApprovalCancelled, "MEM_OPERATION_BINDING_MISMATCH", nil
			}
			if len(ticket.MemoryBinding.WorkingSources) > 0 {
				if m.kernel.WorkingMemoryGuard == nil {
					return ApprovalCancelled, "MEM_WORKING_SOURCE_EXPIRED_ON_RESTART", nil
				}
				args, resolveErr := m.kernel.WorkingMemoryGuard.ResolveWorkingSources(tc.Args, ticket.MemoryBinding.WorkingSources)
				if resolveErr != nil {
					return ApprovalCancelled, resolveErr.Error(), nil
				}
				tc.Args = args
			}
		}

		// 3. Mandatory fail-closed re-verification against latest three-party authority chain (G2-Sec F5, N1).
		if m.kernel.AuthorityProvider == nil || m.kernel.PolicyEngine == nil {
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "APPROVAL",
				Action:   "REVERIFY_DEPENDENCY_MISSING",
				Decision: "DENY",
				Reason:   "SEC_AUTHORITY_REVERIFY_UNAVAILABLE",
				ToolID:   ticket.ToolID,
				CallID:   ticket.CallID,
				TicketID: ticket.TicketID,
			})
			return ApprovalPending, "SEC_AUTHORITY_REVERIFY_UNAVAILABLE", errors.New("SEC_AUTHORITY_REVERIFY_UNAVAILABLE: AuthorityProvider and PolicyEngine are required before approved dispatch")
		}
		authChain, authErr := m.kernel.AuthorityProvider.CurrentAuthority(ctx, m.runID)
		if authErr != nil {
			return ApprovalRevoked, "SEC_AUTHORITY_PROVIDER_FAILED", authErr
		}
		tightened, tErr := m.kernel.PolicyEngine.TightenOnResume(ctx, m.runID, m.pep.Policy(), authChain, m.spec.Tools)
		if tErr != nil {
			return ApprovalPending, "SEC_POLICY_TIGHTEN_FAILED", tErr
		}
		latestPolicy := &tightened

		// 4. Unified post-approval PEP guard + common commit point.
		isNonIdem := isNonIdempotentExternalWrite(desc)
		if isNonIdem && (!isDurableCheckpointStore(m.kernel.CheckpointStore) || m.fencingToken <= 0) {
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "CHECKPOINT",
				Action:   "CKPT_DURABLE_STORE_REQUIRED",
				Decision: "DENY",
				Reason:   "CKPT_DURABLE_STORE_REQUIRED",
				ToolID:   ticket.ToolID,
				CallID:   ticket.CallID,
				TicketID: ticket.TicketID,
			})
			return ApprovalPending, "CKPT_DURABLE_STORE_REQUIRED", errors.New("CKPT_DURABLE_STORE_REQUIRED: non-idempotent external write requires durable checkpoint store and active lease")
		}
		if isNonIdem && !security.IsDurableAuditSink(m.kernel.AuditSink) {
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "CHECKPOINT",
				Action:   "SEC_DURABLE_AUDIT_REQUIRED",
				Decision: "DENY",
				Reason:   "SEC_DURABLE_AUDIT_REQUIRED",
				ToolID:   ticket.ToolID,
				CallID:   ticket.CallID,
				TicketID: ticket.TicketID,
			})
			return ApprovalPending, "SEC_DURABLE_AUDIT_REQUIRED", errors.New("SEC_DURABLE_AUDIT_REQUIRED: non-idempotent external write requires durable audit sink for cross-restart correlation")
		}
		var persistFn func(auditEventID string, updatedPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error
		if m.kernel.CheckpointStore != nil {
			persistFn = func(auditEventID string, updatedPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error {
				if isNonIdem && m.kernel.FaultHooks != nil && m.kernel.FaultHooks.BeforeIntentPersist != nil {
					if err := m.kernel.FaultHooks.BeforeIntentPersist(ctx, tc); err != nil {
						return err
					}
				}
				ckpt := m.buildCheckpointLocked(StateWaitingTool, updatedPolicy, nextRemaining, nextDispatched, currentDenied)
				ckpt.PendingApproval = nil
				ckpt.ActiveCallApprovedTicketID = ticket.TicketID
				ckpt.ConsumedTicketIDs = appendUniqueSorted(m.consumedTicketIDs, ticket.TicketID)
				if isNonIdem {
					intent := &PendingSideEffectIntent{
						IntentID:      fmt.Sprintf("intent-%s-%s", m.runID, tc.CallID),
						CallID:        tc.CallID,
						ToolID:        desc.ComponentID,
						ToolVersion:   desc.Version,
						Args:          cloneArgs(tc.Args),
						ArgsDigest:    computeArgsDigest(tc.Args),
						AuditEventID:  auditEventID,
						FencingToken:  m.fencingToken,
						QuotaDeducted: true,
						CreatedAt:     m.clock.Now().UTC(),
					}
					intent.MemoryBinding = ticket.MemoryBinding
					ckpt.PendingIntent = intent
					m.pendingIntent = intent
					hadIntent = true
				}
				if err := m.projectMemoryCheckpoint(&ckpt); err != nil {
					m.pendingIntent = nil
					hadIntent = false
					return err
				}
				if m.kernel.FaultHooks != nil && m.kernel.FaultHooks.BeforeCheckpointSave != nil {
					if err := m.kernel.FaultHooks.BeforeCheckpointSave(ctx, ckpt); err != nil {
						m.pendingIntent = nil
						hadIntent = false
						return err
					}
				}
				saved, saveErr := m.kernel.CheckpointStore.SaveWithFence(ctx, ckpt, m.holderID, m.fencingToken)
				if saveErr != nil {
					m.pendingIntent = nil
					hadIntent = false
					return saveErr
				}
				m.checkpointSeq = saved.CheckpointSeq
				return nil
			}
		}

		_, denyReason, commitErr := m.pep.CommitApprovedDispatch(ctx, desc, tc.CallID, ticket.TicketID, tc.Args, latestPolicy, persistFn)
		if commitErr != nil {
			return ApprovalPending, denyReason, commitErr
		}
		if denyReason != "" {
			if denyReason == "RT_TIMEOUT" {
				m.state = StateTimedOut
				m.exitReason = ExitTimedOut
				m.taskExpired = true
				m.pendingApproval = nil
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateTimedOut)
				return ApprovalExpired, denyReason, nil
			}
			if denyReason == "SEC_GRANT_REVOKED_DURING_APPROVAL" {
				return ApprovalRevoked, denyReason, nil
			}
			return ApprovalDenied, denyReason, nil
		}

		// Commit succeeded: update instance state atomically before releasing lock.
		m.pendingApproval = nil
		m.consumedTicketIDs = appendUniqueSorted(m.consumedTicketIDs, ticket.TicketID)
		m.activeCallApprovedTicketID = ticket.TicketID
		m.state = StateWaitingTool
		approvedDesc = desc
		approvedBinding = ticket.MemoryBinding
		approvedTC = tc
		approvedHolder = m.holderID
		approvedToken = m.fencingToken
		shouldDispatch = true
		return ApprovalApproved, "", nil
	})

	if err != nil {
		if errors.Is(err, ErrStaleFenceToken) {
			m.state = StateFailed
			m.exitReason = ExitFailed
			m.errMsg = err.Error()
		}
		stateAfter := m.state
		m.mu.Unlock()
		return ApprovalSubmitResult{
			TicketID:      decision.TicketID,
			Status:        consumeRes.Ticket.Status,
			BlockedReason: consumeRes.BlockedReason,
			StateAfter:    stateAfter,
		}, err
	}

	if consumeRes.DuplicateIgnored {
		stateAfter := m.state
		m.mu.Unlock()
		return ApprovalSubmitResult{
			TicketID:         decision.TicketID,
			Status:           consumeRes.Ticket.Status,
			DuplicateIgnored: true,
			BlockedReason:    consumeRes.BlockedReason,
			StateAfter:       stateAfter,
		}, nil
	}

	if !shouldDispatch {
		// Approval rejected, expired, or revoked during approval: tool execution count and quota deduction remain 0.
		if !m.state.IsTerminal() {
			t := consumeRes.Ticket
			m.pendingApproval = nil
			m.pep.RecordApprovalOutcome(t.Status == ApprovalRevoked)
			if t.HardAbortOnDeny || m.pep.Policy().HardAbortOnDeny {
				m.state = StateCancelled
				m.exitReason = ExitCancelled
				m.errMsg = consumeRes.BlockedReason
				_ = m.persistAndReleaseIfStoreLocked(ctx, StateCancelled)
			} else {
				m.messages = append(m.messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     t.CallID,
						Name:       t.ToolID,
						Error:      consumeRes.BlockedReason,
						TrustLevel: TrustUntrustedData,
					},
				})
				m.activeCallIndex++
				m.state = StateRunning
			}
		}
		stateAfter := m.state
		m.mu.Unlock()
		return ApprovalSubmitResult{
			TicketID:      decision.TicketID,
			Status:        consumeRes.Ticket.Status,
			Dispatched:    false,
			BlockedReason: consumeRes.BlockedReason,
			StateAfter:    stateAfter,
		}, nil
	}

	m.mu.Unlock()

	// Execute tool handler outside m.mu (never hold storage/instance locks across slow external I/O).
	_, crashed := m.invokeCommittedHandler(WithBoundMemoryMutation(ctx, approvedBinding), approvedTC, approvedDesc, approvedHolder, approvedToken, hadIntent, hooks)

	m.mu.Lock()
	stateAfter := m.state
	crashMsg := m.errMsg
	m.mu.Unlock()
	if crashed {
		return ApprovalSubmitResult{
			TicketID:      decision.TicketID,
			Status:        ApprovalApproved,
			Dispatched:    true,
			BlockedReason: crashMsg,
			StateAfter:    stateAfter,
		}, errors.New(crashMsg)
	}
	return ApprovalSubmitResult{
		TicketID:   decision.TicketID,
		Status:     ApprovalApproved,
		Dispatched: true,
		StateAfter: stateAfter,
	}, nil
}

func (m *ManagedInstance) invokeCommittedHandler(
	ctx context.Context,
	tc ToolCall,
	desc registry.ComponentDescriptor,
	holderID string,
	fencingToken int64,
	hasPersistedIntent bool,
	hooks *RuntimeFaultHooks,
) (ExecutionResult, bool) {
	// Crash Window 2 hook: after intent persisted, before external executor receives the call.
	if hooks != nil && hooks.AfterIntentPersistBeforeExec != nil {
		if err := hooks.AfterIntentPersistBeforeExec(ctx, tc); err != nil {
			// Simulate abrupt process crash: DO NOT clear PendingIntent and DO NOT release lease cleanly.
			m.mu.Lock()
			m.exitReason = ExitFailed
			m.errMsg = err.Error()
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
	}

	if hooks != nil && hooks.BeforeToolHandlerInvoke != nil {
		if err := hooks.BeforeToolHandlerInvoke(ctx, tc); err != nil {
			m.mu.Lock()
			m.exitReason = ExitFailed
			m.errMsg = err.Error()
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
	}

	handler, ok := m.rt.authoritativeToolRegistry(m.kernel, desc.ComponentID).GetHandler(desc.Ref())
	if !ok {
		m.mu.Lock()
		m.misuseCount++
		m.messages = append(m.messages, Message{
			Role:       "tool",
			TrustLevel: TrustUntrustedData,
			ToolResult: &ToolCallReply{
				CallID:     tc.CallID,
				Name:       tc.Name,
				Error:      "HANDLER_NOT_FOUND",
				TrustLevel: TrustUntrustedData,
			},
		})
		m.pendingIntent = nil
		m.activeCallApprovedTicketID = ""
		m.activeCallIndex++
		m.state = StateRunning
		m.mu.Unlock()
		return ExecutionResult{}, false
	}

	// Final pre-invocation lease & deadline re-verification immediately before handler execution (G2-Sec F7, AC8.4).
	// Blocks a stale holder that stalled after commit and woke up after lease takeover before entering handler.
	if m.kernel.CheckpointStore != nil && fencingToken > 0 {
		if fenceErr := m.kernel.CheckpointStore.VerifyFence(ctx, m.runID, holderID, fencingToken); fenceErr != nil {
			m.pep.RecordFenceRejection()
			m.mu.Lock()
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category:     "CHECKPOINT",
				Action:       "CKPT_FENCE_REJECTED",
				Decision:     "DENY",
				Reason:       ErrStaleFenceToken.Error(),
				ToolID:       desc.ComponentID,
				CallID:       tc.CallID,
				FencingToken: fencingToken,
			})
			m.state = StateFailed
			m.exitReason = ExitFailed
			m.errMsg = fenceErr.Error()
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
	}
	if (ctx != nil && ctx.Err() != nil) || (!m.deadline.IsZero() && !m.clock.Now().UTC().Before(m.deadline)) {
		m.mu.Lock()
		if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
			m.cancelled = true
			m.state = StateCancelled
			m.exitReason = ExitCancelled
			m.errMsg = ctx.Err().Error()
		} else {
			m.state = StateTimedOut
			m.exitReason = ExitTimedOut
			m.taskExpired = true
			m.errMsg = "RT_TIMEOUT"
		}
		_ = m.appendAuditLocked(ctx, security.AuditEvent{
			Category: "PEP",
			Action:   "PRE_INVOKE_TIMEOUT",
			Decision: "DENY",
			Reason:   m.errMsg,
			ToolID:   desc.ComponentID,
			CallID:   tc.CallID,
		})
		res := m.buildResultLocked()
		m.mu.Unlock()
		return res, true
	}

	m.mu.Lock()
	leaseExpiresAt := m.leaseExpiresAt
	taskDeadline := m.deadline
	delegationDepth := m.delegationDepth
	m.mu.Unlock()

	validatedTargets, scopedWriter, requireScopedWriter, bindErr := m.pep.BuildExecutionContextBinding(ctx, desc, tc.Args)
	if bindErr != nil {
		m.mu.Lock()
		m.messages = append(m.messages, Message{
			Role:       "tool",
			TrustLevel: TrustUntrustedData,
			ToolResult: &ToolCallReply{
				CallID:     tc.CallID,
				Name:       tc.Name,
				Error:      bindErr.Error(),
				TrustLevel: TrustUntrustedData,
			},
		})
		m.pendingIntent = nil
		m.activeCallApprovedTicketID = ""
		m.activeCallIndex++
		m.state = StateRunning
		m.mu.Unlock()
		return ExecutionResult{}, false
	}

	execCtx, cancelExec := deriveBoundedContext(ctx, m.clock, taskDeadline, leaseExpiresAt)
	defer cancelExec()

	var toolMemory *memoryToolState
	if m.kernel.KernelPrimitives != nil {
		m.mu.Lock()
		toolMemory = &memoryToolState{traceID: m.traceID, prior: m.taint.Clone()}
		m.mu.Unlock()
		execCtx = context.WithValue(execCtx, memoryToolStateKey{}, toolMemory)
	}
	out, execErr := handler(execCtx, tc.Args, registry.ToolExecutionContext{
		RunID:               m.runID,
		WorkspaceDir:        m.task.WorkspaceDir,
		HolderID:            holderID,
		FencingToken:        fencingToken,
		ValidatedTargets:    validatedTargets,
		ScopedWriter:        scopedWriter,
		RequireScopedWriter: requireScopedWriter,
	})

	if execErr == nil && m.kernel.WorkingMemoryGuard != nil {
		for _, ref := range out.WorkingMemoryIngresses {
			m.kernel.WorkingMemoryGuard.RecordToolIngress(ref)
		}
	}
	// Intercept Main Agent WAITING_SUBAGENT suspension without writing ToolCallReply or advancing activeCallIndex.
	if execErr != nil && delegationDepth == 0 {
		var waitErr *WaitingSubagentError
		if errors.As(execErr, &waitErr) {
			m.mu.Lock()
			m.waitingCallID = tc.CallID
			m.state = StateWaitingSubagent
			m.exitReason = ExitWaitingSubagent
			m.errMsg = ""
			if err := m.persistAndReleaseIfStoreLocked(ctx, StateWaitingSubagent); err != nil {
				m.state, m.exitReason, m.errMsg = StateFailed, ExitFailed, err.Error()
			}

			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
	}

	// Crash Window 3 hook: after external executor executed once, before result & intent clearance are persisted.
	if hooks != nil && hooks.AfterExecBeforeClearIntent != nil {
		if err := hooks.AfterExecBeforeClearIntent(ctx, tc, out); err != nil {
			// Simulate abrupt crash: leave PendingIntent uncleared in head.json.
			m.mu.Lock()
			m.exitReason = ExitFailed
			m.errMsg = err.Error()
			res := m.buildResultLocked()
			m.mu.Unlock()
			return res, true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if execErr != nil && hasPersistedIntent && isMemoryMutation(desc) && errors.Is(execErr, memory.ErrMutationUncertain) {
		m.state, m.exitReason, m.errMsg = StateUncertainSideEffect, ExitUncertainSideEffect, execErr.Error()
		_ = m.persistAndReleaseIfStoreLocked(ctx, StateUncertainSideEffect)
		return m.buildResultLocked(), true
	}
	if execErr != nil {
		m.misuseCount++
		m.messages = append(m.messages, Message{
			Role:       "tool",
			TrustLevel: TrustUntrustedData,
			ToolResult: &ToolCallReply{
				CallID:     tc.CallID,
				Name:       tc.Name,
				Error:      execErr.Error(),
				TrustLevel: TrustUntrustedData,
			},
		})
	} else {
		if toolMemory != nil {
			MergeMemoryTaint(&m.taint, toolMemory.read)
		}
		// Ingest taint BEFORE registering artifacts so produced artifacts carry the tool's taint provenance (G2-Orch AC6.3).
		if m.kernel.TaintEngine != nil {
			added := m.kernel.TaintEngine.IngestToolOutput(&m.taint, desc, out, tc.CallID, m.step, m.clock.Now().UTC())
			if len(added) > 0 {
				_ = m.appendAuditLocked(ctx, security.AuditEvent{
					Category:     "TAINT",
					Action:       "TAINT_SET",
					Decision:     "INFO",
					Reason:       "INSTANCE_TAINTED",
					ToolID:       desc.ComponentID,
					CallID:       tc.CallID,
					TaintSources: added,
				})
			}
		}
		regRefs, regErrs := m.registerToolArtifactRefsLocked(ctx, desc.ComponentID, tc.CallID, out.ArtifactRefs)
		m.artifacts = append(m.artifacts, regRefs...)
		m.executedTools = append(m.executedTools, ExecutedToolRecord{
			Step:         m.step,
			CallID:       tc.CallID,
			ToolID:       desc.ComponentID,
			ArgsDigest:   computeArgsDigest(tc.Args),
			SideEffect:   desc.SecurityManifest.ExternalSideEffects,
			Succeeded:    true,
			ArtifactRefs: append([]string(nil), regRefs...),
			CompletedAt:  m.clock.Now().UTC(),
		})
		replyData := out.Data
		if m.kernel.ArtifactRegistrar != nil && (len(regRefs) > 0 || len(regErrs) > 0) {
			cloned := make(map[string]any, len(out.Data)+2)
			for k, v := range out.Data {
				cloned[k] = v
			}
			if len(regRefs) > 0 {
				cloned["artifact_refs"] = append([]string(nil), regRefs...)
			}
			if len(regErrs) > 0 {
				cloned["artifact_registration_errors"] = append([]string(nil), regErrs...)
			}
			replyData = cloned
		}
		replyErr := ""
		if len(regErrs) > 0 {
			replyErr = strings.Join(regErrs, "; ")
		}
		m.messages = append(m.messages, Message{
			EphemeralWorkingMemory: len(out.WorkingMemoryIngresses) > 0,
			Role:                   "tool",
			TrustLevel:             TrustUntrustedData,
			ToolResult: &ToolCallReply{
				MemoryPayload: out.MemoryPayload,
				CallID:        tc.CallID,
				Name:          tc.Name,
				Output:        replyData,
				Error:         replyErr,
				TrustLevel:    TrustUntrustedData,
			},
		})
	}

	m.pendingIntent = nil
	m.activeCallApprovedTicketID = ""
	m.activeCallIndex++
	m.state = StateRunning

	// Clear persisted PendingIntent or approved-call marker via fenced checkpoint commit.
	if m.kernel.CheckpointStore != nil && (hasPersistedIntent || m.fencingToken > 0) {
		dispatched, denied, remaining, _ := m.pep.Snapshot()
		ckpt := m.buildCheckpointLocked(StateRunning, m.pep.Policy(), remaining, dispatched, denied)
		if err := m.projectMemoryCheckpoint(&ckpt); err != nil {
			m.state, m.exitReason, m.errMsg = StateFailed, ExitFailed, err.Error()
			return m.buildResultLocked(), true
		}
		if saved, err := m.kernel.CheckpointStore.SaveWithFence(ctx, ckpt, m.holderID, m.fencingToken); err != nil {
			if errors.Is(err, ErrParentCancelled) || errors.Is(err, ErrResumeForbidden) {
				m.cancelled = true
				m.state = StateCancelled
				m.exitReason = ExitCancelled
				m.errMsg = err.Error()
				return m.buildResultLocked(), true
			}
			if errors.Is(err, ErrStaleFenceToken) {
				m.state = StateFailed
				m.exitReason = ExitFailed
				m.errMsg = err.Error()
				return m.buildResultLocked(), true
			}
		} else {
			m.checkpointSeq = saved.CheckpointSeq
		}
	}
	return ExecutionResult{}, false
}

func (m *ManagedInstance) buildCheckpointLocked(state InstanceState, policy EffectivePolicy, remaining, dispatched, denied int) Checkpoint {
	var pendingAppr *ApprovalTicket
	if m.pendingApproval != nil {
		cp := cloneApprovalTicket(*m.pendingApproval)
		pendingAppr = &cp
	}
	var pendingIntent *PendingSideEffectIntent
	if m.pendingIntent != nil {
		cp := *m.pendingIntent
		cp.Args = cloneArgs(cp.Args)
		pendingIntent = &cp
	}
	var consumed []string
	if len(m.consumedTicketIDs) > 0 {
		consumed = append([]string(nil), m.consumedTicketIDs...)
	}
	return Checkpoint{
		SchemaVersion:              "0.2",
		RunID:                      m.runID,
		CheckpointSeq:              m.checkpointSeq,
		State:                      state,
		ExitReason:                 m.exitReason,
		FinalText:                  m.finalText,
		ErrorMessage:               m.errMsg,
		Task:                       m.task,
		Spec:                       m.spec,
		Policy:                     policy,
		PolicyDigest:               security.ComputePolicyContentDigest(policy),
		PolicyVersion:              policy.PolicyVersion,
		Deadline:                   m.deadline,
		Step:                       m.step,
		Messages:                   append([]Message(nil), m.messages...),
		PendingToolCalls:           append([]ToolCall(nil), m.pendingToolCalls...),
		ActiveCallIndex:            m.activeCallIndex,
		RemainingToolQuota:         remaining,
		ToolCallsDispatched:        dispatched,
		ToolCallsDenied:            denied,
		ToolMisuseCount:            m.misuseCount,
		AssemblyUsage:              m.assemblyUsage,
		ExecutionUsage:             m.execUsage,
		ArtifactRefs:               append([]string(nil), m.artifacts...),
		Taint:                      m.taint.Clone(),
		PendingApproval:            pendingAppr,
		ConsumedTicketIDs:          consumed,
		ActiveCallApprovedTicketID: m.activeCallApprovedTicketID,
		PendingIntent:              pendingIntent,
		ParentRunID:                m.parentRunID,
		ExecutedTools:              append([]ExecutedToolRecord(nil), m.executedTools...),
		ResumeForbidden:            m.resumeForbidden,
		ResumeForbiddenReason:      m.resumeForbiddenReason,
		CreatedAt:                  m.clock.Now().UTC(),
	}
}

func (m *ManagedInstance) persistAndReleaseIfStoreLocked(ctx context.Context, targetState InstanceState) error {
	if m.kernel.CheckpointStore == nil || m.fencingToken <= 0 {
		return nil
	}
	dispatched, denied, remaining, _ := m.pep.Snapshot()
	ckpt := m.buildCheckpointLocked(targetState, m.pep.Policy(), remaining, dispatched, denied)
	if err := m.projectMemoryCheckpoint(&ckpt); err != nil {
		return err
	}
	if m.kernel.FaultHooks != nil && m.kernel.FaultHooks.BeforeCheckpointSave != nil {
		if err := m.kernel.FaultHooks.BeforeCheckpointSave(ctx, ckpt); err != nil {
			return err
		}
	}
	saved, err := m.kernel.CheckpointStore.SaveWithFence(ctx, ckpt, m.holderID, m.fencingToken)
	if err != nil {
		return err
	}
	m.checkpointSeq = saved.CheckpointSeq
	return m.kernel.CheckpointStore.ReleaseLease(ctx, m.runID, m.holderID, m.fencingToken)
}

func (m *ManagedInstance) registerToolArtifactRefsLocked(ctx context.Context, toolID, callID string, rawRefs []string) ([]string, []string) {
	if len(rawRefs) == 0 {
		return nil, nil
	}
	if m.kernel.ArtifactRegistrar == nil {
		return append([]string(nil), rawRefs...), nil
	}
	registered := make([]string, 0, len(rawRefs))
	var regErrs []string
	for _, ref := range rawRefs {
		id, err := m.kernel.ArtifactRegistrar(ctx, m.runID, m.task.WorkspaceDir, ref, m.taint.Clone())
		if err != nil || strings.TrimSpace(id) == "" {
			errMsg := fmt.Sprintf("artifact registration failed for %q: %v", ref, err)
			if err == nil {
				errMsg = fmt.Sprintf("artifact registration failed for %q: empty artifact id", ref)
			}
			regErrs = append(regErrs, errMsg)
			m.artifactErrors = append(m.artifactErrors, errMsg)
			_ = m.appendAuditLocked(ctx, security.AuditEvent{
				Category: "ARTIFACT",
				Action:   "ARTIFACT_REGISTRATION_FAILED",
				Decision: "DENY",
				Reason:   errMsg,
				ToolID:   toolID,
				CallID:   callID,
				Details:  map[string]any{"raw_ref": ref},
			})
			// Fail closed: NEVER fall back to appending the raw unverified ref!
			continue
		}
		registered = append(registered, id)
	}
	return registered, regErrs
}

func (m *ManagedInstance) appendAuditLocked(ctx context.Context, ev security.AuditEvent) error {
	if m.kernel.AuditSink == nil {
		return nil
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = m.clock.Now().UTC()
	}
	if ev.RunID == "" {
		ev.RunID = m.runID
	}
	if m.pep != nil && ev.PolicyVersion == 0 && ev.PolicyDigest == "" {
		pol := m.pep.Policy()
		ev.PolicyVersion = pol.PolicyVersion
		ev.PolicyDigest = pol.ContentDigest
	}
	if ev.FencingToken == 0 {
		ev.FencingToken = m.fencingToken
	}
	if ev.CheckpointSeq == 0 {
		ev.CheckpointSeq = m.checkpointSeq
	}
	if m.traceID != "" {
		if ev.Details == nil {
			ev.Details = map[string]any{"trace_id": m.traceID}
		} else if _, exists := ev.Details["trace_id"]; !exists {
			ev.Details["trace_id"] = m.traceID
		}
	}
	return m.kernel.AuditSink.Append(ctx, ev)
}

func (m *ManagedInstance) buildResultLocked() ExecutionResult {
	dispatched, denied, remaining, audit := m.pep.Snapshot()
	totalUsage := m.assemblyUsage
	totalUsage.Add(m.execUsage)
	execDur := m.clock.Now().UTC().Sub(m.startTime)
	if execDur < 0 {
		execDur = 0
	}
	metrics := m.pep.Metrics()
	pol := m.pep.Policy()

	var secAudit []security.AuditEvent
	if m.kernel.AuditSink != nil {
		secAudit = m.kernel.AuditSink.Snapshot(m.runID)
	}
	var pendingAppr *ApprovalTicket
	if m.pendingApproval != nil {
		cp := cloneApprovalTicket(*m.pendingApproval)
		pendingAppr = &cp
	}
	var pendingIntent *PendingSideEffectIntent
	if m.pendingIntent != nil {
		cp := *m.pendingIntent
		cp.Args = cloneArgs(cp.Args)
		pendingIntent = &cp
	}

	var upReport *UnderProvisionedReport
	if m.underProvisionedReport != nil {
		cp := *m.underProvisionedReport
		upReport = &cp
	}

	return ExecutionResult{
		MemoryMetrics:       m.memoryMetrics,
		RunID:               m.runID,
		TaskID:              m.task.TaskID,
		Group:               m.spec.Group,
		ExitReason:          m.exitReason,
		FinalText:           m.finalText,
		ArtifactRefs:        append([]string(nil), m.artifacts...),
		ArtifactErrors:      append([]string(nil), m.artifactErrors...),
		StepsExecuted:       m.step,
		ToolCallsDispatched: dispatched,
		ToolCallsDenied:     denied,
		ToolMisuseCount:     m.misuseCount,
		RemainingToolQuota:  remaining,
		ExecutionUsage:      m.execUsage,
		AssemblyUsage:       m.assemblyUsage,
		TotalUsage:          totalUsage,
		AssemblyDuration:    m.assemblyDur,
		ExecutionDuration:   execDur,
		WallClockDuration:   m.assemblyDur + execDur,
		AuditLog:            audit,
		ErrorMessage:        m.errMsg,
		State:               m.state,
		CheckpointSeq:       m.checkpointSeq,
		FencingToken:        m.fencingToken,
		PendingApproval:     pendingAppr,
		PendingIntent:       pendingIntent,
		TaskExpired:         m.taskExpired,
		PolicyVersion:       pol.PolicyVersion,
		PolicyDigest:        pol.ContentDigest,
		SecurityMetrics:     &metrics,
		SecurityAudit:       secAudit,
		TraceID:             m.traceID,
		WaitingCallID:       m.waitingCallID,
		Taint:               m.taint.Clone(),
		ExecutedTools:       append([]ExecutedToolRecord(nil), m.executedTools...),
		UnderProvisioned:    upReport,
	}
}

func isNonIdempotentExternalWrite(desc registry.ComponentDescriptor) bool {
	if desc.ResourceProfile.Idempotent {
		return false
	}
	eff := strings.ToUpper(strings.TrimSpace(desc.SecurityManifest.ExternalSideEffects))
	return eff != "" && eff != "NONE"
}

func appendUniqueSorted(items []string, extra string) []string {
	seen := make(map[string]bool, len(items)+1)
	out := make([]string, 0, len(items)+1)
	for _, it := range items {
		if it != "" && !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	if extra != "" && !seen[extra] {
		out = append(out, extra)
	}
	sort.Strings(out)
	return out
}
