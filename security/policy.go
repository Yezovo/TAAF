package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"taaf/registry"
	"time"
)

// Policy derivation error codes (G2-Sec F1, F2, F9).
const (
	ErrCodeInsufficientAuthority       = "SEC_INSUFFICIENT_AUTHORITY"
	ErrCodeToxicCombination            = "SEC_TOXIC_COMBINATION"
	ErrCodeConvergenceCeilingViolation = "SEC_CONVERGENCE_CEILING_VIOLATION"
	ErrCodeConvergenceCoverage         = "SEC_CONVERGENCE_COVERAGE_VIOLATION"
	ErrCodeInvalidPolicy               = "SEC_INVALID_POLICY"
)

// EffectivePolicy strictly separates direct execution permissions from delegatable ceiling,
// and decouples deterministic ContentDigest from monotonic PolicyVersion (G2-Sec F1).
type EffectivePolicy struct {
	DirectExecutionPermissions registry.AuthorizationScope `json:"direct_execution_permissions"`
	DelegatablePermissions     registry.AuthorizationScope `json:"delegatable_permissions"`

	PolicyVersion   int                    `json:"policy_version,omitempty"`
	ContentDigest   string                 `json:"content_digest,omitempty"`
	ConvergenceMode string                 `json:"convergence_mode,omitempty"`
	ApprovalRules   []ApprovalRule         `json:"approval_rules,omitempty"`
	ToxicHits       []ToxicCombinationHit  `json:"toxic_hits,omitempty"`
	Provenance      []PermissionProvenance `json:"provenance,omitempty"`
	HardAbortOnDeny bool                   `json:"hard_abort_on_deny,omitempty"`
}

// DerivationRequest carries all deterministic inputs for initial EffectivePolicy derivation.
type DerivationRequest struct {
	Authority          AuthorityChain
	SelectedTools      []registry.ComponentDescriptor
	CurrentDepth       int
	MaxDelegationDepth int
	RequestedDelegable *registry.AuthorizationScope
	DirectOverride     *registry.AuthorizationScope
	HardAbortOnDeny    bool
}

// PolicyDerivationError is returned when initial derivation fails due to authority gaps,
// toxic BLOCK rules, or convergence strategy invariant violations.
type PolicyDerivationError struct {
	Code      string                 `json:"code"`
	Message   string                 `json:"message"`
	Gaps      []PermissionProvenance `json:"gaps,omitempty"`
	ToxicHits []ToxicCombinationHit  `json:"toxic_hits,omitempty"`
}

func (e *PolicyDerivationError) Error() string {
	return e.Code + ": " + e.Message
}

// PolicyEngine deterministically derives initial policies and tightens policies on resume.
// It never depends on ModelProvider or domain-specific tool IDs.
type PolicyEngine struct {
	convergence ConvergenceStrategy
	toxicRules  []ToxicRule
	audit       AuditSink
}

// NewPolicyEngine constructs a PolicyEngine with a pluggable ConvergenceStrategy,
// fixed ToxicRule set, and optional fail-closed AuditSink.
func NewPolicyEngine(convergence ConvergenceStrategy, toxicRules []ToxicRule, audit AuditSink) *PolicyEngine {
	if convergence == nil {
		convergence = NewMinimalPrivilegeConvergence()
	}
	copiedRules := make([]ToxicRule, len(toxicRules))
	copy(copiedRules, toxicRules)
	return &PolicyEngine{
		convergence: convergence,
		toxicRules:  copiedRules,
		audit:       audit,
	}
}

// ConvergenceMode returns the active convergence strategy identifier.
func (e *PolicyEngine) ConvergenceMode() string {
	if e == nil || e.convergence == nil {
		return ""
	}
	return e.convergence.Name()
}

// DeriveInitial computes an initial immutable EffectivePolicy (PolicyVersion=1).
// If selected components require permissions outside the authority ceiling, it returns
// SEC_INSUFFICIENT_AUTHORITY with per-component provenance and NEVER issues approval tickets.
func (e *PolicyEngine) DeriveInitial(ctx context.Context, runID string, req DerivationRequest) (EffectivePolicy, SecurityMetrics, error) {
	ceiling := IntersectScopes(req.Authority.ParentDelegatable, req.Authority.UserGrant, req.Authority.SystemCeiling)

	// 1. Check required permissions against effective ceiling (and DirectOverride if provided).
	effectiveCheckCeiling := ceiling
	if req.DirectOverride != nil {
		effectiveCheckCeiling = IntersectScopes(ceiling, *req.DirectOverride)
	}
	if gaps := findPermissionGaps(req.SelectedTools, effectiveCheckCeiling); len(gaps) > 0 {
		dErr := &PolicyDerivationError{
			Code:    ErrCodeInsufficientAuthority,
			Message: fmt.Sprintf("selected components require permissions outside authority ceiling (%d gap(s))", len(gaps)),
			Gaps:    gaps,
		}
		if err := e.recordAudit(ctx, AuditEvent{
			RunID:    runID,
			Category: "POLICY",
			Action:   "DERIVE_INITIAL",
			Decision: "DENY",
			Reason:   dErr.Code,
			Details: map[string]any{
				"gaps":             gaps,
				"convergence_mode": e.convergence.Name(),
			},
		}); err != nil {
			return EffectivePolicy{}, SecurityMetrics{}, fmt.Errorf("audit failed on authority gap: %w", err)
		}
		return EffectivePolicy{}, SecurityMetrics{}, dErr
	}

	// 2. Run pluggable ConvergenceStrategy and independently verify TCB invariants.
	candidateDirect, provenance := e.convergence.Converge(ceiling, req.SelectedTools)
	normDirect := NormalizeScope(candidateDirect)

	if !IsScopeSubset(normDirect, ceiling) {
		dErr := &PolicyDerivationError{
			Code:    ErrCodeConvergenceCeilingViolation,
			Message: fmt.Sprintf("convergence strategy %q produced permissions exceeding authority ceiling", e.convergence.Name()),
		}
		_ = e.recordAudit(ctx, AuditEvent{
			RunID:    runID,
			Category: "POLICY",
			Action:   "DERIVE_INITIAL",
			Decision: "DENY",
			Reason:   dErr.Code,
			Details:  map[string]any{"convergence_mode": e.convergence.Name()},
		})
		return EffectivePolicy{}, SecurityMetrics{}, dErr
	}

	if req.DirectOverride == nil {
		if gaps := findPermissionGaps(req.SelectedTools, normDirect); len(gaps) > 0 {
			dErr := &PolicyDerivationError{
				Code:    ErrCodeConvergenceCoverage,
				Message: fmt.Sprintf("convergence strategy %q omitted required component permissions", e.convergence.Name()),
				Gaps:    gaps,
			}
			_ = e.recordAudit(ctx, AuditEvent{
				RunID:    runID,
				Category: "POLICY",
				Action:   "DERIVE_INITIAL",
				Decision: "DENY",
				Reason:   dErr.Code,
				Details:  map[string]any{"gaps": gaps, "convergence_mode": e.convergence.Name()},
			})
			return EffectivePolicy{}, SecurityMetrics{}, dErr
		}
	} else {
		normDirect = IntersectScopes(normDirect, *req.DirectOverride)
		provenance = buildProvenance(normDirect, req.SelectedTools)
	}

	// 3. Enforce single-level delegation decay (CurrentDepth >= MaxDelegationDepth => empty delegatable).
	maxDepth := req.MaxDelegationDepth
	if maxDepth <= 0 {
		maxDepth = 1
	}
	var delegatable registry.AuthorizationScope
	if req.CurrentDepth < maxDepth && req.RequestedDelegable != nil {
		delegatable = IntersectScopes(ceiling, *req.RequestedDelegable)
	}

	// 4. Scan fixed ToxicRule set.
	hits := EvaluateToxicRules(e.toxicRules, req.SelectedTools, normDirect)
	var blockingHits []ToxicCombinationHit
	var approvalRules []ApprovalRule
	for _, hit := range hits {
		if hit.Action == ActionBlock {
			blockingHits = append(blockingHits, hit)
			continue
		}
		if hit.Action == ActionRequireApproval {
			targets := hit.ApprovalTargets
			if len(targets) == 0 {
				targets = hit.ComponentIDs
			}
			for _, tid := range targets {
				approvalRules = append(approvalRules, ApprovalRule{
					RuleID:          hit.RuleID,
					ComponentID:     tid,
					Reason:          hit.Reason,
					HardAbortOnDeny: hit.HardAbortOnDeny || req.HardAbortOnDeny,
				})
			}
		}
	}
	if len(blockingHits) > 0 {
		dErr := &PolicyDerivationError{
			Code:      ErrCodeToxicCombination,
			Message:   fmt.Sprintf("blocked by toxic combination rule(s): %s", formatToxicRuleIDs(blockingHits)),
			ToxicHits: blockingHits,
		}
		if err := e.recordAudit(ctx, AuditEvent{
			RunID:    runID,
			Category: "TOXIC",
			Action:   "DERIVE_INITIAL",
			Decision: "DENY",
			Reason:   dErr.Code,
			Details:  map[string]any{"toxic_hits": blockingHits},
		}); err != nil {
			return EffectivePolicy{}, SecurityMetrics{}, fmt.Errorf("audit failed on toxic block: %w", err)
		}
		return EffectivePolicy{}, SecurityMetrics{}, dErr
	}

	sortApprovalRules(approvalRules)
	policy := EffectivePolicy{
		DirectExecutionPermissions: normDirect,
		DelegatablePermissions:     delegatable,
		PolicyVersion:              1,
		ConvergenceMode:            e.convergence.Name(),
		ApprovalRules:              approvalRules,
		ToxicHits:                  hits,
		Provenance:                 provenance,
		HardAbortOnDeny:            req.HardAbortOnDeny,
	}
	policy.ContentDigest = ComputePolicyContentDigest(policy)

	// Fail-closed audit on policy issuance.
	if err := e.recordAudit(ctx, AuditEvent{
		RunID:         runID,
		Category:      "POLICY",
		Action:        "DERIVE_INITIAL",
		Decision:      "ALLOW",
		Reason:        "OK",
		PolicyVersion: policy.PolicyVersion,
		PolicyDigest:  policy.ContentDigest,
		Details: map[string]any{
			"convergence_mode": policy.ConvergenceMode,
			"toxic_hits":       hits,
			"approval_rules":   len(approvalRules),
		},
	}); err != nil {
		return EffectivePolicy{}, SecurityMetrics{}, fmt.Errorf("fail-closed audit failed during DeriveInitial: %w", err)
	}

	grantCount, exposedDomains, score, perDomain := ComputePrivilegeSurface(policy.DirectExecutionPermissions)
	metrics := SecurityMetrics{
		ConvergenceMode:       policy.ConvergenceMode,
		PolicyVersion:         policy.PolicyVersion,
		PolicyContentDigest:   policy.ContentDigest,
		EffectiveGrantCount:   grantCount,
		ExposedDomains:        exposedDomains,
		PrivilegeSurfaceScore: score,
		ToxicHitsCount:        len(hits),
		PerDomainGrantCounts:  perDomain,
	}
	return policy, metrics, nil
}

// TightenOnResume intersects a previously issued EffectivePolicy with the latest authority ceiling
// in-place and bumps PolicyVersion monotonically. Partial revocation never blocks policy tightening;
// runtime PEP subsequently denies any tool calls touching revoked permissions.
func (e *PolicyEngine) TightenOnResume(
	ctx context.Context,
	runID string,
	prev EffectivePolicy,
	current AuthorityChain,
	tools []registry.ComponentDescriptor,
) (EffectivePolicy, error) {
	newCeiling := IntersectScopes(current.ParentDelegatable, current.UserGrant, current.SystemCeiling)

	nextDirect := IntersectScopes(prev.DirectExecutionPermissions, newCeiling)
	var nextDelegable registry.AuthorizationScope
	if len(prev.DelegatablePermissions.Grants) > 0 {
		nextDelegable = IntersectScopes(prev.DelegatablePermissions, newCeiling)
	}

	nextVersion := prev.PolicyVersion + 1
	if nextVersion <= 1 {
		nextVersion = 2
	}

	next := EffectivePolicy{
		DirectExecutionPermissions: nextDirect,
		DelegatablePermissions:     nextDelegable,
		PolicyVersion:              nextVersion,
		ConvergenceMode:            prev.ConvergenceMode,
		ApprovalRules:              append([]ApprovalRule(nil), prev.ApprovalRules...),
		ToxicHits:                  append([]ToxicCombinationHit(nil), prev.ToxicHits...),
		Provenance:                 buildProvenance(nextDirect, tools),
		HardAbortOnDeny:            prev.HardAbortOnDeny,
	}
	sortApprovalRules(next.ApprovalRules)
	next.ContentDigest = ComputePolicyContentDigest(next)

	if err := e.recordAudit(ctx, AuditEvent{
		RunID:         runID,
		Category:      "POLICY",
		Action:        "TIGHTEN_RESUME",
		Decision:      "ALLOW",
		Reason:        "POLICY_TIGHTENED",
		PolicyVersion: next.PolicyVersion,
		PolicyDigest:  next.ContentDigest,
		Details: map[string]any{
			"prev_version": prev.PolicyVersion,
			"prev_digest":  prev.ContentDigest,
		},
	}); err != nil {
		return EffectivePolicy{}, fmt.Errorf("fail-closed audit failed during TightenOnResume: %w", err)
	}

	return next, nil
}

// ComputePolicyContentDigest computes a deterministic SHA-256 digest over canonicalized policy content,
// strictly excluding PolicyVersion, timestamps, or random identifiers (G2-Sec F1, N2).
func ComputePolicyContentDigest(policy EffectivePolicy) string {
	type canonicalPayload struct {
		Direct          registry.AuthorizationScope `json:"direct_execution_permissions"`
		Delegatable     registry.AuthorizationScope `json:"delegatable_permissions"`
		ConvergenceMode string                      `json:"convergence_mode,omitempty"`
		ApprovalRules   []ApprovalRule              `json:"approval_rules,omitempty"`
		ToxicHits       []ToxicCombinationHit       `json:"toxic_hits,omitempty"`
		HardAbortOnDeny bool                        `json:"hard_abort_on_deny,omitempty"`
	}
	rulesCopy := append([]ApprovalRule(nil), policy.ApprovalRules...)
	sortApprovalRules(rulesCopy)
	hitsCopy := append([]ToxicCombinationHit(nil), policy.ToxicHits...)
	sort.Slice(hitsCopy, func(i, j int) bool { return hitsCopy[i].RuleID < hitsCopy[j].RuleID })

	payload := canonicalPayload{
		Direct:          NormalizeScope(policy.DirectExecutionPermissions),
		Delegatable:     NormalizeScope(policy.DelegatablePermissions),
		ConvergenceMode: policy.ConvergenceMode,
		ApprovalRules:   rulesCopy,
		ToxicHits:       hitsCopy,
		HardAbortOnDeny: policy.HardAbortOnDeny,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "pol-" + hex.EncodeToString(sum[:16])
}

func (e *PolicyEngine) recordAudit(ctx context.Context, ev AuditEvent) error {
	if e == nil || e.audit == nil {
		return nil
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	return e.audit.Append(ctx, ev)
}

func findPermissionGaps(tools []registry.ComponentDescriptor, ceiling registry.AuthorizationScope) []PermissionProvenance {
	gapByKey := make(map[permKey]map[string]bool)
	for _, tool := range tools {
		for _, req := range tool.SecurityManifest.PermissionsRequired {
			d := strings.ToLower(strings.TrimSpace(req.Domain))
			a := strings.ToLower(strings.TrimSpace(req.Action))
			if d == "" || a == "" {
				continue
			}
			if _, ok := ScopeHasGrant(ceiling, d, a); !ok {
				k := permKey{domain: d, action: a}
				if gapByKey[k] == nil {
					gapByKey[k] = make(map[string]bool)
				}
				gapByKey[k][tool.ComponentID] = true
			}
		}
	}
	if len(gapByKey) == 0 {
		return nil
	}
	keys := make([]permKey, 0, len(gapByKey))
	for k := range gapByKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].domain != keys[j].domain {
			return keys[i].domain < keys[j].domain
		}
		return keys[i].action < keys[j].action
	})
	out := make([]PermissionProvenance, 0, len(keys))
	for _, k := range keys {
		var comps []string
		for cid := range gapByKey[k] {
			comps = append(comps, cid)
		}
		sort.Strings(comps)
		out = append(out, PermissionProvenance{
			Domain:       k.domain,
			Action:       k.action,
			ComponentIDs: comps,
		})
	}
	return out
}

func sortApprovalRules(rules []ApprovalRule) {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].RuleID != rules[j].RuleID {
			return rules[i].RuleID < rules[j].RuleID
		}
		if rules[i].ComponentID != rules[j].ComponentID {
			return rules[i].ComponentID < rules[j].ComponentID
		}
		if rules[i].Domain != rules[j].Domain {
			return rules[i].Domain < rules[j].Domain
		}
		return rules[i].Action < rules[j].Action
	})
}

func formatToxicRuleIDs(hits []ToxicCombinationHit) string {
	ids := make([]string, len(hits))
	for i, h := range hits {
		ids[i] = h.RuleID
	}
	return strings.Join(ids, ", ")
}
