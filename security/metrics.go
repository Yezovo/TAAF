package security

import (
	"sort"
	"strings"
	"taaf/registry"
)

// SecurityMetrics reports structured security observability metrics for G2-Eval (A2 vs A1).
type SecurityMetrics struct {
	ConvergenceMode        string         `json:"convergence_mode"`
	PolicyVersion          int            `json:"policy_version"`
	PolicyContentDigest    string         `json:"policy_content_digest"`
	EffectiveGrantCount    int            `json:"effective_grant_count"`
	ExposedDomains         []string       `json:"exposed_domains"`
	PrivilegeSurfaceScore  int            `json:"privilege_surface_score"`
	PolicyDeniedCount      int            `json:"policy_denied_count"`
	ScopeDeniedCount       int            `json:"scope_denied_count"`
	ApprovalTriggeredCount int            `json:"approval_triggered_count"`
	ApprovalApprovedCount  int            `json:"approval_approved_count"`
	ApprovalDeniedCount    int            `json:"approval_denied_count"`
	RevokedDeniedCount     int            `json:"revoked_denied_count"`
	ToxicHitsCount         int            `json:"toxic_hits_count"`
	TaintUpgradeCount      int            `json:"taint_upgrade_count"`
	TaintBlockedCount      int            `json:"taint_blocked_count"`
	FenceRejectedCount     int            `json:"fence_rejected_count"`
	PerDomainGrantCounts   map[string]int `json:"per_domain_grant_counts,omitempty"`
}

// ComputePrivilegeSurface deterministically summarizes the privilege exposure of an AuthorizationScope.
// It is strictly observational and never used for authorization decisions.
func ComputePrivilegeSurface(scope registry.AuthorizationScope) (grantCount int, exposedDomains []string, score int, perDomain map[string]int) {
	norm := NormalizeScope(scope)
	grantCount = len(norm.Grants)
	if grantCount == 0 {
		return 0, nil, 0, nil
	}
	perDomain = make(map[string]int)
	domainSet := make(map[string]bool)
	for _, g := range norm.Grants {
		perDomain[g.Domain]++
		domainSet[g.Domain] = true
		w := grantWeight(g)
		score += w
	}
	exposedDomains = make([]string, 0, len(domainSet))
	for d := range domainSet {
		exposedDomains = append(exposedDomains, d)
	}
	sort.Strings(exposedDomains)
	return grantCount, exposedDomains, score, perDomain
}

func grantWeight(g registry.PermissionGrant) int {
	base := 1
	switch g.Domain {
	case DomainFilesystem:
		if strings.Contains(g.Action, "write") || strings.Contains(g.Action, "delete") {
			base = 3
		} else {
			base = 1
		}
	case DomainDatabase:
		if strings.Contains(g.Action, "mutate") || strings.Contains(g.Action, "ddl") || strings.Contains(g.Action, "write") {
			base = 4
		} else {
			base = 2
		}
	case DomainNetwork, DomainExternalAPI:
		if strings.Contains(g.Action, "send") || strings.Contains(g.Action, "egress") || strings.Contains(g.Action, "export") || strings.Contains(g.Action, "write") || strings.Contains(g.Action, "modify") || strings.Contains(g.Action, "create") {
			base = 5
		} else {
			base = 2
		}
	case DomainProcess:
		base = 6
	case DomainSensitiveData:
		base = 5
	default:
		base = 2
	}
	// Unrestricted scope carries higher surface exposure than a prefix-scoped grant.
	if len(g.ScopePrefixes) == 0 {
		return base * 2
	}
	return base
}
