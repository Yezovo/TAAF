package orchestrator

import (
	"context"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

type delegatedMemoryAuthority struct {
	root  runtime.AuthorityProvider
	grant registry.AuthorizationScope
}

func (p delegatedMemoryAuthority) narrow(chain security.AuthorityChain) security.AuthorityChain {
	memoryScope := security.IntersectMemoryScopes(chain.ParentDelegatable, p.grant)
	out := registry.AuthorizationScope{}
	for _, grant := range chain.ParentDelegatable.Grants {
		if grant.Domain != security.DomainMemory {
			out.Grants = append(out.Grants, grant)
		}
	}
	out.Grants = append(out.Grants, memoryScope.Grants...)
	chain.ParentDelegatable = security.NormalizeScope(out)
	return chain
}
func (p delegatedMemoryAuthority) CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error) {
	chain, err := p.root.CurrentAuthority(ctx, runID)
	return p.narrow(chain), err
}
func (p delegatedMemoryAuthority) WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error {
	return withMemoryAuthority(ctx, p.root, runID, func(chain security.AuthorityChain) error { return fn(p.narrow(chain)) })
}
func (s *OrchestrationSession) subtaskMemoryAuthority(br *subtaskBranch) runtime.AuthorityProvider {
	return delegatedMemoryAuthority{root: s.rootAuthorityProvider(), grant: security.FilterMemoryScope(br.spec.MemoryGrant)}
}

func (s *OrchestrationSession) memoryRun(authority runtime.AuthorityProvider, logicalID string, deadline time.Time) memoryRun {
	return memoryRun{session: s.mem, auth: authority, audit: s.cfg.AuditSink, store: s.cfg.CheckpointStore, deadline: deadline, logicalID: logicalID}
}
func (run memoryRun) configure(kernel *runtime.SecurityKernelConfig, catalog *runtime.ModelProviderCatalog, requirements memory.ModelTierRequirements) ([]registry.ComponentDescriptor, error) {
	if catalog != nil {
		requirements.MinContextWindow = max(1, requirements.MinContextWindow)
		kernel.ModelProviderSelector = catalog.Selector(requirements)
	}
	if run.session == nil || run.session.work == nil {
		return nil, nil
	}
	reg, descs, err := run.registry()
	if err != nil {
		return nil, err
	}
	kernel.KernelPrimitives = reg
	kernel.WorkingMemoryGuard = run.session.guard
	kernel.MemoryMutationBinder = run.bind
	kernel.VerifyMemoryResolution = run.verifyResolution
	kernel.MemoryContextInjector = run.inject
	kernel.MemoryContextPlanner = run.plan
	kernel.MemoryContextTokenCap = run.session.cfg.ContextBudget
	kernel.OnMemoryInjection = func() { run.session.injections.Add(1) }
	kernel.AuthorityProvider = run.auth
	return descs, nil
}

func (s *OrchestrationSession) armMemoryDeadline() {
	// FakeClock can fire synchronously when the deadline was already reached.
	stop := runtime.AfterDeadline(s.clock(), s.deadline, s.onRootMemoryDeadline)
	s.mu.Lock()
	if !s.workingClosing {
		s.rootDeadlineStop = stop
		stop = nil
	}
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (s *OrchestrationSession) onRootMemoryDeadline() {
	s.mu.Lock()
	if s.workingClosing {
		s.mu.Unlock()
		return
	}
	s.rootExpired = true
	s.cancelling = true
	s.mem.stop()
	s.mu.Unlock()
	s.rootCancel()
	s.expiryMgr.StopAll()
	s.closeWorkingMemory()
	// CancelSession waits for active segments. A virtual-clock callback must not block
	// the caller that advances the same clock to the cancellation grace deadline.
	go s.cancel(context.Background(), "ROOT_TASK_DEADLINE_EXCEEDED")
}

func (s *OrchestrationSession) closeWorkingMemory() {
	if s.mem == nil || s.mem.work == nil {
		return
	}
	s.mu.Lock()
	s.workingClosing = true
	s.mem.stop()
	stop := s.rootDeadlineStop
	s.rootDeadlineStop = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.purgeWorkingIfIdle()
}

func (s *OrchestrationSession) purgeWorkingIfIdle() {
	if s.mem == nil || s.mem.work == nil {
		return
	}
	s.mu.Lock()
	purge := s.workingClosing && !s.workingPurged && len(s.activeRuns) == 0 && !s.mainActive
	if purge {
		s.workingPurged = true
		s.mem.purge()
	}
	s.mu.Unlock()
	if purge {
		_ = s.recordAudit(context.Background(), security.AuditEvent{Category: "MEMORY", Action: "MEM_WORKING_PURGED", Decision: "INFO"})
	}
}

func (o *DefaultOrchestrator) ResolvePendingMemoryMutation(ctx context.Context, req ResolvePendingMemoryMutationRequest) (memory.MutationOutcome, error) {
	s, ok := o.getSession(req.SessionID)
	if !ok || s.mem == nil {
		return memory.MutationOutcome{}, memory.ErrMemoryUnauthorized
	}
	return s.mem.resolve(ctx, s.cfg.CheckpointStore, s.cfg.AuditSink, req)
}

type mainMemoryAuthority struct{ root runtime.AuthorityProvider }

func (p mainMemoryAuthority) extend(chain security.AuthorityChain) security.AuthorityChain {
	extend := func(scope registry.AuthorizationScope) registry.AuthorizationScope {
		copy := security.CloneScope(scope)
		copy.Grants = append(copy.Grants, registry.PermissionGrant{Domain: DomainArtifact, Action: "read"}, registry.PermissionGrant{Domain: DomainOrchestration, Action: "dispatch_subagent"})
		return security.NormalizeScope(copy)
	}
	return security.AuthorityChain{ParentDelegatable: extend(chain.ParentDelegatable), UserGrant: extend(chain.UserGrant), SystemCeiling: extend(chain.SystemCeiling)}
}

func (p mainMemoryAuthority) CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error) {
	chain, err := p.root.CurrentAuthority(ctx, runID)
	return p.extend(chain), err
}
func (p mainMemoryAuthority) WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error {
	return withMemoryAuthority(ctx, p.root, runID, func(chain security.AuthorityChain) error { return fn(p.extend(chain)) })
}

func (s *OrchestrationSession) restoreSubtaskMemoryKernel(br *subtaskBranch, kernel runtime.SecurityKernelConfig) runtime.SecurityKernelConfig {
	s.mu.Lock()
	previous := br.memoryKernel
	s.mu.Unlock()
	kernel.KernelPrimitives = previous.KernelPrimitives
	kernel.WorkingMemoryGuard = previous.WorkingMemoryGuard
	kernel.MemoryMutationBinder = previous.MemoryMutationBinder
	kernel.VerifyMemoryResolution = previous.VerifyMemoryResolution
	kernel.MemoryContextInjector = previous.MemoryContextInjector
	kernel.MemoryContextPlanner = previous.MemoryContextPlanner
	kernel.MemoryContextTokenCap = previous.MemoryContextTokenCap
	kernel.OnMemoryInjection = previous.OnMemoryInjection
	kernel.ModelProviderSelector = previous.ModelProviderSelector
	return kernel
}

// SubmitMainMemoryApproval uses the same durable approval intake as child runs.
func (o *DefaultOrchestrator) SubmitMainMemoryApproval(ctx context.Context, sessionID string, decision runtime.ApprovalDecision) (OrchestrationResult, error) {
	s, ok := o.getSession(sessionID)
	if !ok {
		return OrchestrationResult{}, memory.ErrMemoryUnauthorized
	}
	if err := ctx.Err(); err != nil {
		return OrchestrationResult{}, err
	}
	s.mu.Lock()
	if s.mainActive || s.cancelling || s.cancelled || s.rootExpired || s.mainRes.State != runtime.StatePendingToolApproval ||
		s.mainRes.PendingApproval == nil || s.mainRes.PendingApproval.TicketID != decision.TicketID || s.mainRuntime == nil {
		s.mu.Unlock()
		return OrchestrationResult{}, memory.ErrMemoryUnauthorized
	}
	previousSeq := s.mainRes.CheckpointSeq
	s.expiryMgr.Cancel(s.rootApprovalTimerID())
	s.mainActive = true
	s.mu.Unlock()
	result := s.mainRuntime.ResumeFromCheckpoint(s.rootCtx, runtime.ResumeRequest{
		RunID: s.rootRunID, ExpectedSeq: previousSeq, TraceID: s.traceID, ModelBudgetGuard: s.ledger.MainModelGuard(),
		ApprovalDecision: &decision, Kernel: s.mainKernel,
		OnHydrated: func(inst *runtime.ManagedInstance) { s.mu.Lock(); s.mainInst = inst; s.mu.Unlock() },
	})
	s.finishMainSegment(result, 0)
	return s.finalizeResult(result), nil
}

func (s *OrchestrationSession) finishMainSegment(result runtime.ExecutionResult, elapsed time.Duration) {
	s.mu.Lock()
	s.mainExecDuration += elapsed
	s.mainRes = result
	s.mainActive = false
	s.mainTerminated = result.State.IsTerminal()
	s.mu.Unlock()
	s.purgeWorkingIfIdle()
	if result.State.IsTerminal() {
		s.expiryMgr.StopAll()
	} else if result.PendingApproval != nil {
		s.armMainMemoryApproval(*result.PendingApproval)
	}
}

func (s *OrchestrationSession) rootApprovalTimerID() string { return "\x00main-memory-approval" }

func (s *OrchestrationSession) armMainMemoryApproval(ticket runtime.ApprovalTicket) {
	if s.mem == nil || ticket.MemoryBinding == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelling || s.cancelled || s.rootExpired || s.workingClosing || s.mainActive ||
		s.mainRes.PendingApproval == nil || s.mainRes.PendingApproval.TicketID != ticket.TicketID {
		return
	}
	s.expiryMgr.Arm(s.rootApprovalTimerID(), ticket.TicketID, ticket.ExpiresAt, func(_, id string) {
		_, _ = s.orch.SubmitMainMemoryApproval(s.rootCtx, s.sessionID, runtime.ApprovalDecision{TicketID: id, Approved: false, DecidedBy: "system-timeout"})
	})
}
