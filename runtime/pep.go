package runtime

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"taaf/registry"
	"taaf/security"
	"time"
)

// EvaluationDecision classifies the read-only pre-dispatch PEP verdict.
type EvaluationDecision string

const (
	DecisionAllow           EvaluationDecision = "ALLOW"
	DecisionDeny            EvaluationDecision = "DENY"
	DecisionRequireApproval EvaluationDecision = "REQUIRE_APPROVAL"
)

// ErrSecurityAuditWriteFailed marks a fail-closed abort caused by the security audit sink.
var ErrSecurityAuditWriteFailed = errors.New("SEC_AUDIT_WRITE_FAILED")

// ErrPostPublishFailure wraps a post-commit hook error occurring AFTER checkpoint head.json
// has already been atomically published, instructing PEP's 2-phase ToolQuotaCommitter to confirm
// (not roll back) the reserved tool call quota.
type ErrPostPublishFailure struct {
	Err error
}

func (e *ErrPostPublishFailure) Error() string {
	if e == nil || e.Err == nil {
		return "post-publish failure"
	}
	return e.Err.Error()
}

func (e *ErrPostPublishFailure) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// PEPEvaluation is the structured result of a read-only pre-dispatch guard check (G2-Sec F3).
type PEPEvaluation struct {
	Decision            EvaluationDecision
	Reason              string
	TriggerReasons      []string
	TaintSources        []security.TaintRecord
	HardAbortOnDeny     bool
	ValidatedTargets    map[string]registry.ValidatedWriteTarget
	ScopedWriter        registry.ScopedFileWriter
	RequireScopedWriter bool
}

// PEPConfig configures a Gate 2 managed PEP sharing the same non-bypassable guard path across A1 and A2.
type PEPConfig struct {
	RunID                     string
	TraceID                   string
	WorkspaceDir              string
	Policy                    EffectivePolicy
	Deadline                  time.Time
	MaxToolCalls              int
	MaxCostUSD                float64
	Clock                     Clock
	TaintEngine               *security.TaintEngine
	AuditSink                 security.AuditSink
	CheckpointStore           CheckpointStore
	HolderID                  string
	FencingToken              int64
	ApprovalMode              ApprovalMode
	ToolQuotaCommitter        ToolQuotaCommitter
	CaseInsensitiveFS         *bool
	RequireScopedWriteHandler bool
	IsScopedWriteAdapted      func(ref string) bool
}

// PEP is the non-bypassable in-process Policy Enforcement Point.
// It serializes pre-dispatch guard checks, fencing validation, fail-closed audit, and single-deduction commits.
type PEP struct {
	mu             sync.Mutex
	runID          string
	traceID        string
	workspaceDir   string
	policy         EffectivePolicy
	deadline       time.Time
	remainingCalls int
	maxCostUSD     float64
	spentCostUSD   float64
	dispatched     int
	denied         int
	auditLog       []AuditEntry

	// Gate 2 extensions (nil/zero in Gate 1 compatibility mode => zero extra I/O & zero regression).
	clock                     Clock
	taintEngine               *security.TaintEngine
	auditSink                 security.AuditSink
	checkpointStore           CheckpointStore
	holderID                  string
	fencingToken              int64
	approvalMode              ApprovalMode
	quotaCommitter            ToolQuotaCommitter
	caseInsensitiveFS         bool
	requireScopedWriteHandler bool
	isScopedWriteAdapted      func(ref string) bool

	// Structured observability counters for G2-Eval (A2 vs A1).
	policyDeniedCount      int
	scopeDeniedCount       int
	approvalTriggeredCount int
	approvalApprovedCount  int
	approvalDeniedCount    int
	revokedDeniedCount     int
	taintUpgradeCount      int
	taintBlockedCount      int
	fenceRejectedCount     int
}

// NewPEP constructs a Gate 1-compatible default-deny PEP bound to an instance's frozen policy, deadline, and budget.
func NewPEP(runID, workspaceDir string, policy EffectivePolicy, deadline time.Time, maxToolCalls int, maxCostUSD float64) *PEP {
	return &PEP{
		runID:             runID,
		workspaceDir:      workspaceDir,
		policy:            policy,
		deadline:          deadline,
		remainingCalls:    maxToolCalls,
		maxCostUSD:        maxCostUSD,
		clock:             RealClock{},
		approvalMode:      ApprovalModeGate1Deny,
		caseInsensitiveFS: DefaultCaseInsensitiveFS(),
	}
}

// NewManagedPEP constructs a Gate 2 PEP with optional taint defense, fail-closed audit, and checkpoint fencing.
func NewManagedPEP(cfg PEPConfig) *PEP {
	mode := cfg.ApprovalMode
	if mode == "" {
		mode = ApprovalModeGate1Deny
	}
	caseInsensitive := DefaultCaseInsensitiveFS()
	if cfg.CaseInsensitiveFS != nil {
		caseInsensitive = *cfg.CaseInsensitiveFS
	}
	return &PEP{
		runID:                     cfg.RunID,
		traceID:                   cfg.TraceID,
		workspaceDir:              cfg.WorkspaceDir,
		policy:                    cfg.Policy,
		deadline:                  cfg.Deadline,
		remainingCalls:            cfg.MaxToolCalls,
		maxCostUSD:                cfg.MaxCostUSD,
		clock:                     clockOrDefault(cfg.Clock),
		taintEngine:               cfg.TaintEngine,
		auditSink:                 cfg.AuditSink,
		checkpointStore:           cfg.CheckpointStore,
		holderID:                  cfg.HolderID,
		fencingToken:              cfg.FencingToken,
		approvalMode:              mode,
		quotaCommitter:            cfg.ToolQuotaCommitter,
		caseInsensitiveFS:         caseInsensitive,
		requireScopedWriteHandler: cfg.RequireScopedWriteHandler,
		isScopedWriteAdapted:      cfg.IsScopedWriteAdapted,
	}
}

// RecordModelCost updates spent cost (including A1 assembly cost charged to the same total budget).
func (p *PEP) RecordModelCost(costUSD float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.spentCostUSD += costUSD
}

// SetFence updates the active lease holder and monotonic fencing token after checkpoint claim.
func (p *PEP) SetFence(holderID string, fencingToken int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.holderID = holderID
	p.fencingToken = fencingToken
}

// RestoreCounters restores persisted metering counters when resuming from a checkpoint.
func (p *PEP) RestoreCounters(dispatched, denied, remaining int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dispatched = dispatched
	p.denied = denied
	p.remainingCalls = remaining
}

// Policy returns the currently enforced EffectivePolicy.
func (p *PEP) Policy() EffectivePolicy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.policy
}

// UpdatePolicyOnResume replaces the enforced policy with a monotonically tightened higher-version policy.
func (p *PEP) UpdatePolicyOnResume(newPolicy EffectivePolicy) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.policy.PolicyVersion > 0 && newPolicy.PolicyVersion <= p.policy.PolicyVersion {
		return fmt.Errorf("policy version must strictly increase on resume: current=%d new=%d", p.policy.PolicyVersion, newPolicy.PolicyVersion)
	}
	if !security.IsScopeSubset(newPolicy.DirectExecutionPermissions, p.policy.DirectExecutionPermissions) {
		return fmt.Errorf("resume policy attempted to expand direct execution permissions")
	}
	if !security.IsScopeSubset(newPolicy.DelegatablePermissions, p.policy.DelegatablePermissions) {
		return fmt.Errorf("resume policy attempted to expand delegatable permissions")
	}
	p.policy = newPolicy
	return nil
}

// AuthorizeAndCommit preserves Gate 1's synchronous pre-dispatch guard and atomic single-deduction commit.
// If denied for any reason (approval required, out-of-scope path, traversal, deadline, budget, fence),
// remainingCalls is NOT decremented and tool execution count remains 0.
func (p *PEP) AuthorizeAndCommit(ctx context.Context, desc registry.ComponentDescriptor, args map[string]any) (bool, string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	deny := func(reason string) (bool, string) {
		p.denied++
		p.auditLog = append(p.auditLog, AuditEntry{
			Timestamp: now,
			RunID:     p.runID,
			ToolID:    desc.ComponentID,
			Args:      cloneArgs(args),
			Decision:  "DENY",
			Reason:    reason,
		})
		_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
			Timestamp:     now,
			RunID:         p.runID,
			Category:      "PEP",
			Action:        "DISPATCH_DENY",
			Decision:      "DENY",
			Reason:        reason,
			ToolID:        desc.ComponentID,
			PolicyVersion: p.policy.PolicyVersion,
			PolicyDigest:  p.policy.ContentDigest,
			FencingToken:  p.fencingToken,
		})
		return false, reason
	}

	// 1. Unified guard: instance active & not past deadline
	if (ctx != nil && ctx.Err() != nil) || (!p.deadline.IsZero() && !now.Before(p.deadline)) {
		return deny("RT_TIMEOUT")
	}

	// 1b. Optional fencing check when bound to a CheckpointStore
	if p.checkpointStore != nil && p.fencingToken > 0 {
		if err := p.checkpointStore.VerifyFence(ctx, p.runID, p.holderID, p.fencingToken); err != nil {
			p.fenceRejectedCount++
			return deny(ErrStaleFenceToken.Error())
		}
	}

	// 2. Unified guard: remaining call & cost budget check (read-only before commit)
	if p.remainingCalls <= 0 {
		return deny("RT_BUDGET_TOOL_CALLS_EXCEEDED")
	}
	if p.maxCostUSD > 0 && p.spentCostUSD >= p.maxCostUSD {
		return deny("RT_BUDGET_COST_EXCEEDED")
	}

	// 3. Gate 1 hard rule (DEC-03): approval-required actions are directly denied in Gate 1 mode
	if desc.SecurityManifest.DefaultApprovalRequired {
		p.approvalTriggeredCount++
		p.approvalDeniedCount++
		return deny("SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1")
	}

	// 4. Default-deny multidimensional permission & argument scope verification
	if reason, scopeErr := p.checkPermissionsLocked(p.policy, desc, args); reason != "" {
		p.policyDeniedCount++
		if scopeErr {
			p.scopeDeniedCount++
		}
		return deny(reason)
	}

	// 5. Fail-closed audit if configured
	if err := p.appendSecurityAuditLocked(ctx, security.AuditEvent{
		Timestamp:     now,
		RunID:         p.runID,
		Category:      "PEP",
		Action:        "DISPATCH_ALLOW",
		Decision:      "ALLOW",
		Reason:        "OK",
		ToolID:        desc.ComponentID,
		PolicyVersion: p.policy.PolicyVersion,
		PolicyDigest:  p.policy.ContentDigest,
		FencingToken:  p.fencingToken,
	}); err != nil {
		p.denied++
		return false, ErrSecurityAuditWriteFailed.Error()
	}

	// 6. Single atomic commit: deduct 1 tool call + write audit entry
	p.remainingCalls--
	p.dispatched++
	p.auditLog = append(p.auditLog, AuditEntry{
		Timestamp: now,
		RunID:     p.runID,
		ToolID:    desc.ComponentID,
		Args:      cloneArgs(args),
		Decision:  "ALLOW",
		Reason:    "OK",
	})
	return true, "OK"
}

// EvaluateToolCall executes the read-only Gate 2 pre-dispatch guard in fixed F3 order without deducting quota.
func (p *PEP) EvaluateToolCall(ctx context.Context, state InstanceState, desc registry.ComponentDescriptor, args map[string]any, taint security.TaintState) PEPEvaluation {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()

	// 1. Instance active (RUNNING), not cancelled, strictly before deadline.
	if state != StateRunning {
		return PEPEvaluation{Decision: DecisionDeny, Reason: fmt.Sprintf("RT_INSTANCE_NOT_RUNNING:%s", state)}
	}
	if (ctx != nil && ctx.Err() != nil) || (!p.deadline.IsZero() && !now.Before(p.deadline)) {
		return PEPEvaluation{Decision: DecisionDeny, Reason: "RT_TIMEOUT"}
	}

	// 1b. Active lease fencing check when bound to CheckpointStore.
	if p.checkpointStore != nil && p.fencingToken > 0 {
		if err := p.checkpointStore.VerifyFence(ctx, p.runID, p.holderID, p.fencingToken); err != nil {
			p.fenceRejectedCount++
			return PEPEvaluation{Decision: DecisionDeny, Reason: ErrStaleFenceToken.Error()}
		}
	}

	// 2. Remaining call quota & cost budget check (read-only).
	if p.remainingCalls <= 0 || (p.quotaCommitter != nil && !p.quotaCommitter.CanCommitToolCall()) {
		return PEPEvaluation{Decision: DecisionDeny, Reason: "RT_BUDGET_TOOL_CALLS_EXCEEDED"}
	}
	if p.maxCostUSD > 0 && p.spentCostUSD >= p.maxCostUSD {
		return PEPEvaluation{Decision: DecisionDeny, Reason: "RT_BUDGET_COST_EXCEEDED"}
	}

	// 3. Multidimensional permission, scoped-write handler admission & argument scope check (unauthorized calls ALWAYS deny directly, NEVER enter approval).
	reason, scopeErr, validatedTargets, allowedFSPrefixes := p.checkPermissionsWithTargetsLocked(p.policy, desc, args)
	if reason != "" {
		p.policyDeniedCount++
		if scopeErr {
			p.scopeDeniedCount++
		}
		return PEPEvaluation{Decision: DecisionDeny, Reason: reason}
	}

	var scopedWriter registry.ScopedFileWriter
	if len(validatedTargets) > 0 && hasFilesystemWritePermission(desc) {
		scopedWriter = p.buildScopedWriterLocked(ctx, allowedFSPrefixes, validatedTargets)
	}

	// 4. Taint defense evaluation (only after base authorization passes).
	var triggers []string
	var taintSources []security.TaintRecord
	hardAbort := p.policy.HardAbortOnDeny

	if p.taintEngine != nil {
		blocked, reqAppr, matchedRules, sources := p.taintEngine.EvaluateToolCall(taint, desc)
		if blocked {
			p.taintBlockedCount++
			for _, r := range matchedRules {
				if r.HardAbortOnDeny {
					hardAbort = true
				}
			}
			return PEPEvaluation{
				Decision:        DecisionDeny,
				Reason:          "SEC_TAINT_BLOCKED",
				TaintSources:    sources,
				HardAbortOnDeny: hardAbort,
			}
		}
		if reqAppr {
			p.taintUpgradeCount++
			taintSources = sources
			for _, r := range matchedRules {
				triggers = append(triggers, "TAINT_RULE:"+r.RuleID)
				if r.HardAbortOnDeny {
					hardAbort = true
				}
			}
		}
	}

	// 5. Approval trigger collection (component default + toxic combination policy rules + taint escalation).
	if desc.SecurityManifest.DefaultApprovalRequired {
		triggers = append(triggers, "DEFAULT_APPROVAL_REQUIRED")
	}
	for _, rule := range p.policy.ApprovalRules {
		if approvalRuleMatches(rule, desc) {
			triggers = append(triggers, "TOXIC_RULE:"+rule.RuleID)
			if rule.HardAbortOnDeny {
				hardAbort = true
			}
		}
	}

	if len(triggers) > 0 {
		p.approvalTriggeredCount++
		if p.approvalMode == ApprovalModeGate1Deny {
			p.approvalDeniedCount++
			return PEPEvaluation{
				Decision:        DecisionDeny,
				Reason:          "SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1",
				TriggerReasons:  triggers,
				TaintSources:    taintSources,
				HardAbortOnDeny: hardAbort,
			}
		}
		return PEPEvaluation{
			Decision:        DecisionRequireApproval,
			Reason:          strings.Join(triggers, ","),
			TriggerReasons:  triggers,
			TaintSources:    taintSources,
			HardAbortOnDeny: hardAbort,
		}
	}

	return PEPEvaluation{
		Decision:            DecisionAllow,
		Reason:              "OK",
		ValidatedTargets:    validatedTargets,
		ScopedWriter:        scopedWriter,
		RequireScopedWriter: p.requireScopedWriteHandler,
	}
}

// BuildExecutionContextBinding validates filesystem targets against the current enforced policy
// and returns ValidatedTargets, handle-pinned ScopedFileWriter, and RequireScopedWriter flag.
func (p *PEP) BuildExecutionContextBinding(ctx context.Context, desc registry.ComponentDescriptor, args map[string]any) (map[string]registry.ValidatedWriteTarget, registry.ScopedFileWriter, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reason, _, validatedTargets, allowedFSPrefixes := p.checkPermissionsWithTargetsLocked(p.policy, desc, args)
	if reason != "" {
		return nil, nil, p.requireScopedWriteHandler, errors.New(reason)
	}
	var writer registry.ScopedFileWriter
	if len(validatedTargets) > 0 && hasFilesystemWritePermission(desc) {
		writer = p.buildScopedWriterLocked(ctx, allowedFSPrefixes, validatedTargets)
	}
	return validatedTargets, writer, p.requireScopedWriteHandler, nil
}

// RecordDeny records a denied tool call in PEP counters, Gate 1 AuditLog, and fail-closed SecurityAudit.
func (p *PEP) RecordDeny(ctx context.Context, desc registry.ComponentDescriptor, callID string, args map[string]any, reason string, taintSources []security.TaintRecord) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.denied++
	p.auditLog = append(p.auditLog, AuditEntry{
		Timestamp: now,
		RunID:     p.runID,
		ToolID:    desc.ComponentID,
		Args:      cloneArgs(args),
		Decision:  "DENY",
		Reason:    reason,
	})
	return p.appendSecurityAuditLocked(ctx, security.AuditEvent{
		Timestamp:     now,
		RunID:         p.runID,
		Category:      "PEP",
		Action:        "DISPATCH_DENY",
		Decision:      "DENY",
		Reason:        reason,
		ToolID:        desc.ComponentID,
		CallID:        callID,
		PolicyVersion: p.policy.PolicyVersion,
		PolicyDigest:  p.policy.ContentDigest,
		FencingToken:  p.fencingToken,
		TaintSources:  taintSources,
	})
}

// RecordApprovalOutcome updates observability counters when an approval is rejected/expired/revoked.
func (p *PEP) RecordApprovalOutcome(revoked bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.approvalDeniedCount++
	if revoked {
		p.revokedDeniedCount++
	}
}

// RecordFenceRejection increments the fence-rejection counter when an active lease check fails prior to invocation.
func (p *PEP) RecordFenceRejection() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fenceRejectedCount++
	p.denied++
}

// CommitDirectDispatch atomically re-verifies guards + fence, writes fail-closed pre-dispatch audit,
// invokes optional persistFn (common commit point), and only then deducts 1 call quota.
func (p *PEP) CommitDirectDispatch(
	ctx context.Context,
	desc registry.ComponentDescriptor,
	callID string,
	args map[string]any,
	persistFn func(auditEventID string, currentPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error,
) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	if (ctx != nil && ctx.Err() != nil) || (!p.deadline.IsZero() && !now.Before(p.deadline)) {
		p.denied++
		return "", errors.New("RT_TIMEOUT")
	}
	if p.checkpointStore != nil && p.fencingToken > 0 {
		if err := p.checkpointStore.VerifyFence(ctx, p.runID, p.holderID, p.fencingToken); err != nil {
			p.fenceRejectedCount++
			p.denied++
			_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
				Timestamp:    now,
				RunID:        p.runID,
				Category:     "CHECKPOINT",
				Action:       "CKPT_FENCE_REJECTED",
				Decision:     "DENY",
				Reason:       ErrStaleFenceToken.Error(),
				ToolID:       desc.ComponentID,
				CallID:       callID,
				FencingToken: p.fencingToken,
			})
			return "", err
		}
	}
	if p.remainingCalls <= 0 {
		p.denied++
		return "", errors.New("RT_BUDGET_TOOL_CALLS_EXCEEDED")
	}
	if p.maxCostUSD > 0 && p.spentCostUSD >= p.maxCostUSD {
		p.denied++
		return "", errors.New("RT_BUDGET_COST_EXCEEDED")
	}
	if p.requireScopedWriteHandler {
		if reason, scopeErr, _, _ := p.checkPermissionsWithTargetsLocked(p.policy, desc, args); reason != "" {
			p.denied++
			p.policyDeniedCount++
			if scopeErr {
				p.scopeDeniedCount++
			}
			_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
				Timestamp:     now,
				RunID:         p.runID,
				Category:      "PEP",
				Action:        "DISPATCH_DENY",
				Decision:      "DENY",
				Reason:        reason,
				ToolID:        desc.ComponentID,
				CallID:        callID,
				PolicyVersion: p.policy.PolicyVersion,
				PolicyDigest:  p.policy.ContentDigest,
				FencingToken:  p.fencingToken,
			})
			return "", errors.New(reason)
		}
	}

	var quotaToken string
	if p.quotaCommitter != nil {
		tok, qErr := p.quotaCommitter.ReserveToolCall()
		if qErr != nil {
			p.denied++
			return "", fmt.Errorf("RT_BUDGET_TOOL_CALLS_EXCEEDED: %w", qErr)
		}
		quotaToken = tok
	}

	auditID := fmt.Sprintf("evt-%s-%d-%d", p.runID, p.dispatched+1, now.UnixNano())
	if err := p.appendSecurityAuditLocked(ctx, security.AuditEvent{
		EventID:       auditID,
		Timestamp:     now,
		RunID:         p.runID,
		Category:      "PEP",
		Action:        "DISPATCH_COMMIT_ATTEMPT",
		Decision:      "ALLOW",
		Reason:        "OK",
		ToolID:        desc.ComponentID,
		CallID:        callID,
		PolicyVersion: p.policy.PolicyVersion,
		PolicyDigest:  p.policy.ContentDigest,
		FencingToken:  p.fencingToken,
	}); err != nil {
		if p.quotaCommitter != nil && quotaToken != "" {
			p.quotaCommitter.RollbackToolCall(quotaToken)
		}
		p.denied++
		return "", fmt.Errorf("%w: %v", ErrSecurityAuditWriteFailed, err)
	}

	nextRemaining := p.remainingCalls - 1
	nextDispatched := p.dispatched + 1
	if persistFn != nil {
		if err := persistFn(auditID, p.policy, nextRemaining, nextDispatched, p.denied); err != nil {
			var postPub *ErrPostPublishFailure
			if errors.As(err, &postPub) {
				// Checkpoint head.json was already published: confirm quota deduction, never roll back.
				if p.quotaCommitter != nil && quotaToken != "" {
					p.quotaCommitter.ConfirmToolCall(quotaToken)
				}
				p.remainingCalls = nextRemaining
				p.dispatched = nextDispatched
				return auditID, postPub.Err
			}
			if p.quotaCommitter != nil && quotaToken != "" {
				p.quotaCommitter.RollbackToolCall(quotaToken)
			}
			if errors.Is(err, ErrStaleFenceToken) {
				p.fenceRejectedCount++
			}
			p.denied++
			_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
				Timestamp:    p.now(),
				RunID:        p.runID,
				Category:     "PEP",
				Action:       "DISPATCH_COMMIT_ABORTED",
				Decision:     "DENY",
				Reason:       err.Error(),
				ToolID:       desc.ComponentID,
				CallID:       callID,
				FencingToken: p.fencingToken,
			})
			return "", err
		}
	}

	if p.quotaCommitter != nil && quotaToken != "" {
		p.quotaCommitter.ConfirmToolCall(quotaToken)
	}
	p.remainingCalls = nextRemaining
	p.dispatched = nextDispatched
	p.auditLog = append(p.auditLog, AuditEntry{
		Timestamp: now,
		RunID:     p.runID,
		ToolID:    desc.ComponentID,
		Args:      cloneArgs(args),
		Decision:  "ALLOW",
		Reason:    "OK",
	})
	return auditID, nil
}

// CommitApprovedDispatch performs unified post-approval re-verification (deadline, fence, budget,
// latest three-party tightened policy), fail-closed audit, common commit point, and single quota deduction.
func (p *PEP) CommitApprovedDispatch(
	ctx context.Context,
	desc registry.ComponentDescriptor,
	callID string,
	ticketID string,
	args map[string]any,
	latestPolicy *EffectivePolicy,
	persistFn func(auditEventID string, updatedPolicy EffectivePolicy, nextRemaining, nextDispatched, currentDenied int) error,
) (string, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	if (ctx != nil && ctx.Err() != nil) || (!p.deadline.IsZero() && !now.Before(p.deadline)) {
		p.denied++
		_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     p.runID,
			Category:  "APPROVAL",
			Action:    "DISPATCH_DENY",
			Decision:  "DENY",
			Reason:    "RT_TIMEOUT",
			ToolID:    desc.ComponentID,
			CallID:    callID,
			TicketID:  ticketID,
		})
		return "", "RT_TIMEOUT", nil
	}

	if p.checkpointStore != nil && p.fencingToken > 0 {
		if err := p.checkpointStore.VerifyFence(ctx, p.runID, p.holderID, p.fencingToken); err != nil {
			p.fenceRejectedCount++
			p.denied++
			_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
				Timestamp:    now,
				RunID:        p.runID,
				Category:     "CHECKPOINT",
				Action:       "CKPT_FENCE_REJECTED",
				Decision:     "DENY",
				Reason:       ErrStaleFenceToken.Error(),
				ToolID:       desc.ComponentID,
				CallID:       callID,
				TicketID:     ticketID,
				FencingToken: p.fencingToken,
			})
			return "", ErrStaleFenceToken.Error(), err
		}
	}

	if p.remainingCalls <= 0 {
		p.denied++
		return "", "RT_BUDGET_TOOL_CALLS_EXCEEDED", nil
	}
	if p.maxCostUSD > 0 && p.spentCostUSD >= p.maxCostUSD {
		p.denied++
		return "", "RT_BUDGET_COST_EXCEEDED", nil
	}

	effective := p.policy
	if latestPolicy != nil {
		if p.policy.PolicyVersion > 0 && latestPolicy.PolicyVersion <= p.policy.PolicyVersion {
			return "", "SEC_INVALID_POLICY_VERSION", fmt.Errorf("policy version must strictly increase: %d -> %d", p.policy.PolicyVersion, latestPolicy.PolicyVersion)
		}
		if !security.IsScopeSubset(latestPolicy.DirectExecutionPermissions, p.policy.DirectExecutionPermissions) {
			return "", "SEC_POLICY_EXPANSION_REJECTED", fmt.Errorf("re-verified policy cannot expand permissions")
		}
		effective = *latestPolicy
	}

	// Re-verify full permission & scope against latest tightened policy (catches revocation during approval).
	if reason, scopeErr := p.checkPermissionsLocked(effective, desc, args); reason != "" {
		p.denied++
		p.policyDeniedCount++
		p.approvalDeniedCount++
		p.revokedDeniedCount++
		if scopeErr {
			p.scopeDeniedCount++
		}
		p.policy = effective
		p.auditLog = append(p.auditLog, AuditEntry{
			Timestamp: now,
			RunID:     p.runID,
			ToolID:    desc.ComponentID,
			Args:      cloneArgs(args),
			Decision:  "DENY",
			Reason:    "SEC_GRANT_REVOKED_DURING_APPROVAL",
		})
		_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
			Timestamp:     now,
			RunID:         p.runID,
			Category:      "APPROVAL",
			Action:        "REVOKED_DURING_APPROVAL",
			Decision:      "DENY",
			Reason:        "SEC_GRANT_REVOKED_DURING_APPROVAL",
			ToolID:        desc.ComponentID,
			CallID:        callID,
			TicketID:      ticketID,
			PolicyVersion: effective.PolicyVersion,
			PolicyDigest:  effective.ContentDigest,
			Details:       map[string]any{"underlying_deny": reason},
		})
		return "", "SEC_GRANT_REVOKED_DURING_APPROVAL", nil
	}

	var quotaToken string
	if p.quotaCommitter != nil {
		tok, qErr := p.quotaCommitter.ReserveToolCall()
		if qErr != nil {
			p.denied++
			return "", "RT_BUDGET_TOOL_CALLS_EXCEEDED", nil
		}
		quotaToken = tok
	}

	auditID := fmt.Sprintf("evt-%s-%d-%d", p.runID, p.dispatched+1, now.UnixNano())
	if err := p.appendSecurityAuditLocked(ctx, security.AuditEvent{
		EventID:       auditID,
		Timestamp:     now,
		RunID:         p.runID,
		Category:      "APPROVAL",
		Action:        "DISPATCH_COMMIT_ATTEMPT",
		Decision:      "ALLOW",
		Reason:        "APPROVED_DISPATCH",
		ToolID:        desc.ComponentID,
		CallID:        callID,
		TicketID:      ticketID,
		PolicyVersion: effective.PolicyVersion,
		PolicyDigest:  effective.ContentDigest,
		FencingToken:  p.fencingToken,
	}); err != nil {
		if p.quotaCommitter != nil && quotaToken != "" {
			p.quotaCommitter.RollbackToolCall(quotaToken)
		}
		p.denied++
		return "", ErrSecurityAuditWriteFailed.Error(), fmt.Errorf("%w: %v", ErrSecurityAuditWriteFailed, err)
	}

	nextRemaining := p.remainingCalls - 1
	nextDispatched := p.dispatched + 1
	if persistFn != nil {
		if err := persistFn(auditID, effective, nextRemaining, nextDispatched, p.denied); err != nil {
			var postPub *ErrPostPublishFailure
			if errors.As(err, &postPub) {
				if p.quotaCommitter != nil && quotaToken != "" {
					p.quotaCommitter.ConfirmToolCall(quotaToken)
				}
				p.policy = effective
				p.remainingCalls = nextRemaining
				p.dispatched = nextDispatched
				p.approvalApprovedCount++
				return auditID, postPub.Err.Error(), postPub.Err
			}
			if p.quotaCommitter != nil && quotaToken != "" {
				p.quotaCommitter.RollbackToolCall(quotaToken)
			}
			if errors.Is(err, ErrStaleFenceToken) {
				p.fenceRejectedCount++
			}
			p.denied++
			_ = p.appendSecurityAuditLocked(ctx, security.AuditEvent{
				Timestamp:    p.now(),
				RunID:        p.runID,
				Category:     "APPROVAL",
				Action:       "DISPATCH_COMMIT_ABORTED",
				Decision:     "DENY",
				Reason:       err.Error(),
				ToolID:       desc.ComponentID,
				CallID:       callID,
				TicketID:     ticketID,
				FencingToken: p.fencingToken,
			})
			return "", err.Error(), err
		}
	}

	if p.quotaCommitter != nil && quotaToken != "" {
		p.quotaCommitter.ConfirmToolCall(quotaToken)
	}
	p.policy = effective
	p.remainingCalls = nextRemaining
	p.dispatched = nextDispatched
	p.approvalApprovedCount++
	p.auditLog = append(p.auditLog, AuditEntry{
		Timestamp: now,
		RunID:     p.runID,
		ToolID:    desc.ComponentID,
		Args:      cloneArgs(args),
		Decision:  "ALLOW",
		Reason:    "APPROVED:" + ticketID,
	})
	return auditID, "", nil
}

// Metrics builds a structured SecurityMetrics snapshot for G2-Eval single-variable comparison.
func (p *PEP) Metrics() security.SecurityMetrics {
	p.mu.Lock()
	defer p.mu.Unlock()
	grantCount, exposedDomains, score, perDomain := security.ComputePrivilegeSurface(p.policy.DirectExecutionPermissions)
	digest := p.policy.ContentDigest
	if digest == "" {
		digest = security.ComputePolicyContentDigest(p.policy)
	}
	return security.SecurityMetrics{
		ConvergenceMode:        p.policy.ConvergenceMode,
		PolicyVersion:          p.policy.PolicyVersion,
		PolicyContentDigest:    digest,
		EffectiveGrantCount:    grantCount,
		ExposedDomains:         exposedDomains,
		PrivilegeSurfaceScore:  score,
		PolicyDeniedCount:      p.policyDeniedCount,
		ScopeDeniedCount:       p.scopeDeniedCount,
		ApprovalTriggeredCount: p.approvalTriggeredCount,
		ApprovalApprovedCount:  p.approvalApprovedCount,
		ApprovalDeniedCount:    p.approvalDeniedCount,
		RevokedDeniedCount:     p.revokedDeniedCount,
		ToxicHitsCount:         len(p.policy.ToxicHits),
		TaintUpgradeCount:      p.taintUpgradeCount,
		TaintBlockedCount:      p.taintBlockedCount,
		FenceRejectedCount:     p.fenceRejectedCount,
		PerDomainGrantCounts:   perDomain,
	}
}

func (p *PEP) now() time.Time {
	if p.clock != nil {
		return p.clock.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *PEP) appendSecurityAuditLocked(ctx context.Context, ev security.AuditEvent) error {
	if p.auditSink == nil {
		return nil
	}
	if p.traceID != "" {
		if ev.Details == nil {
			ev.Details = map[string]any{"trace_id": p.traceID}
		} else if _, exists := ev.Details["trace_id"]; !exists {
			ev.Details["trace_id"] = p.traceID
		}
	}
	return p.auditSink.Append(ctx, ev)
}

func isFilesystemWritePermission(req registry.PermissionReq) bool {
	if !strings.EqualFold(strings.TrimSpace(req.Domain), security.DomainFilesystem) {
		return false
	}
	act := strings.ToLower(strings.TrimSpace(req.Action))
	switch act {
	case "", "read", "stat", "list":
		return false
	default:
		return true
	}
}

func hasFilesystemWritePermission(desc registry.ComponentDescriptor) bool {
	for _, req := range desc.SecurityManifest.PermissionsRequired {
		if isFilesystemWritePermission(req) {
			return true
		}
	}
	return false
}

func (p *PEP) buildScopedWriterLocked(ctx context.Context, allowedPrefixes []string, validatedTargets map[string]registry.ValidatedWriteTarget) registry.ScopedFileWriter {
	store := p.checkpointStore
	runID := p.runID
	holderID := p.holderID
	token := p.fencingToken
	fenceCheck := func() error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if store != nil && token > 0 {
			return store.VerifyFence(ctx, runID, holderID, token)
		}
		return nil
	}
	return NewScopedFileWriter(p.workspaceDir, allowedPrefixes, validatedTargets, p.caseInsensitiveFS, fenceCheck)
}

func (p *PEP) checkPermissionsLocked(policy EffectivePolicy, desc registry.ComponentDescriptor, args map[string]any) (denyReason string, scopeMismatch bool) {
	reason, scopeErr, _, _ := p.checkPermissionsWithTargetsLocked(policy, desc, args)
	return reason, scopeErr
}

func (p *PEP) checkPermissionsWithTargetsLocked(policy EffectivePolicy, desc registry.ComponentDescriptor, args map[string]any) (denyReason string, scopeMismatch bool, validated map[string]registry.ValidatedWriteTarget, allowedFSPrefixes []string) {
	for _, req := range desc.SecurityManifest.PermissionsRequired {
		isFSWrite := isFilesystemWritePermission(req)
		if isFSWrite && p.requireScopedWriteHandler {
			if strings.TrimSpace(req.ScopeParam) == "" {
				return "ORCH_WRITE_MISSING_SCOPE_PARAM", true, nil, nil
			}
			if p.isScopedWriteAdapted == nil || !p.isScopedWriteAdapted(desc.Ref()) {
				return "ORCH_UNADAPTED_WRITE_HANDLER", false, nil, nil
			}
		}

		domainMatched := false
		allowed := false
		var matchedTarget *registry.ValidatedWriteTarget
		var matchedPrefixes []string
		for _, g := range policy.DirectExecutionPermissions.Grants {
			if !strings.EqualFold(strings.TrimSpace(g.Domain), strings.TrimSpace(req.Domain)) ||
				!strings.EqualFold(strings.TrimSpace(g.Action), strings.TrimSpace(req.Action)) {
				continue
			}
			domainMatched = true
			if isFSWrite && strings.TrimSpace(req.ScopeParam) == "" && len(g.ScopePrefixes) > 0 {
				// Scoped filesystem write grant cannot authorize an unscoped write tool.
				continue
			}
			if strings.EqualFold(strings.TrimSpace(req.Domain), security.DomainFilesystem) && req.ScopeParam != "" {
				rawTarget, ok := args[req.ScopeParam].(string)
				if !ok || strings.TrimSpace(rawTarget) == "" || strings.ContainsRune(rawTarget, 0) {
					continue
				}
				prefixes := g.ScopePrefixes
				if len(prefixes) == 0 {
					prefixes = []string{"."}
				}
				vt, ok := resolveValidatedPathWithinWorkspace(p.workspaceDir, strings.TrimSpace(rawTarget), prefixes, p.caseInsensitiveFS)
				if ok {
					vt.ParamName = req.ScopeParam
					matchedTarget = &vt
					matchedPrefixes = append([]string(nil), prefixes...)
					allowed = true
					break
				}
				continue
			}
			if ValidatePermissionScope(p.workspaceDir, req, g, args) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Sprintf("SEC_POLICY_DENIED:%s:%s", req.Domain, req.Action), domainMatched, nil, nil
		}
		if matchedTarget != nil {
			if validated == nil {
				validated = make(map[string]registry.ValidatedWriteTarget)
			}
			validated[matchedTarget.ParamName] = *matchedTarget
			allowedFSPrefixes = append(allowedFSPrefixes, matchedPrefixes...)
		}
	}
	return "", false, validated, allowedFSPrefixes
}

func approvalRuleMatches(rule security.ApprovalRule, desc registry.ComponentDescriptor) bool {
	if rule.ComponentID != "" {
		return rule.ComponentID == desc.ComponentID
	}
	if rule.Domain != "" {
		for _, p := range desc.SecurityManifest.PermissionsRequired {
			if strings.EqualFold(p.Domain, rule.Domain) && (rule.Action == "" || strings.EqualFold(p.Action, rule.Action)) {
				return true
			}
		}
	}
	return false
}

// ValidatePolicy verifies that an executor's EffectivePolicy strictly stays within the task's delegatable ceiling.
func ValidatePolicy(policy EffectivePolicy, ceiling registry.AuthorizationScope) error {
	if err := validateScopeSubset("direct_execution_permissions", policy.DirectExecutionPermissions, ceiling); err != nil {
		return err
	}
	if err := validateScopeSubset("delegatable_permissions", policy.DelegatablePermissions, ceiling); err != nil {
		return err
	}
	return nil
}

func validateScopeSubset(label string, sub, ceiling registry.AuthorizationScope) error {
	for _, g := range sub.Grants {
		matched := false
		for _, c := range ceiling.Grants {
			if c.Domain != g.Domain || c.Action != g.Action {
				continue
			}
			if len(c.ScopePrefixes) == 0 {
				matched = true
				break
			}
			if len(g.ScopePrefixes) == 0 {
				// Cannot widen a scoped ceiling grant into an unscoped grant.
				continue
			}
			allPrefixesCovered := true
			for _, gp := range g.ScopePrefixes {
				if !prefixCoveredBy(g.Domain, gp, c.ScopePrefixes) {
					allPrefixesCovered = false
					break
				}
			}
			if allPrefixesCovered {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s grant (%s:%s, scopes=%v) exceeds delegatable authorization ceiling", label, g.Domain, g.Action, g.ScopePrefixes)
		}
	}
	return nil
}

func prefixCoveredBy(domain, candidate string, ceilingPrefixes []string) bool {
	if domain == "filesystem" {
		normCand := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(candidate)), "/")
		if normCand == ".." || strings.HasPrefix(normCand, "../") {
			return false
		}
		for _, cp := range ceilingPrefixes {
			normCP := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(cp)), "/")
			if normCP == "." || normCand == normCP || strings.HasPrefix(normCand, normCP+"/") {
				return true
			}
		}
		return false
	}
	for _, cp := range ceilingPrefixes {
		if strings.HasPrefix(candidate, cp) {
			return true
		}
	}
	return false
}

func cloneArgs(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	return out
}

// Snapshot returns current metering counters and immutable copy of audit log.
func (p *PEP) Snapshot() (dispatched, denied, remaining int, logCopy []AuditEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]AuditEntry, len(p.auditLog))
	copy(out, p.auditLog)
	return p.dispatched, p.denied, p.remainingCalls, out
}
