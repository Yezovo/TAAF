package security

import (
	"sort"
	"strings"
	"taaf/registry"
)

// ConvergenceStrategy defines the pluggable task-level authorization convergence strategy
// used for single-variable A1 vs A2 comparison (G2-Sec F9).
type ConvergenceStrategy interface {
	Name() string
	Converge(ceiling registry.AuthorizationScope, tools []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance)
}

// WideBaselineConvergence retains the full normalized authorization ceiling (A1 baseline).
type WideBaselineConvergence struct{}

// NewWideBaselineConvergence constructs the A1 wide baseline convergence strategy.
func NewWideBaselineConvergence() ConvergenceStrategy {
	return WideBaselineConvergence{}
}

func (WideBaselineConvergence) Name() string {
	return "wide_baseline"
}

func (WideBaselineConvergence) Converge(ceiling registry.AuthorizationScope, tools []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance) {
	normCeiling := NormalizeScope(ceiling)
	provenance := buildProvenance(normCeiling, tools)
	return normCeiling, provenance
}

// MinimalPrivilegeConvergence narrows direct execution permissions strictly to the subset
// of the authorization ceiling required by the selected components (A2 treatment).
type MinimalPrivilegeConvergence struct{}

// NewMinimalPrivilegeConvergence constructs the A2 task-level minimal privilege convergence strategy.
func NewMinimalPrivilegeConvergence() ConvergenceStrategy {
	return MinimalPrivilegeConvergence{}
}

func (MinimalPrivilegeConvergence) Name() string {
	return "minimal_privilege"
}

func (MinimalPrivilegeConvergence) Converge(ceiling registry.AuthorizationScope, tools []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance) {
	normCeiling := NormalizeScope(ceiling)
	requiredKeys := make(map[permKey]bool)
	for _, tool := range tools {
		for _, req := range tool.SecurityManifest.PermissionsRequired {
			k := permKey{
				domain: strings.ToLower(strings.TrimSpace(req.Domain)),
				action: strings.ToLower(strings.TrimSpace(req.Action)),
			}
			if k.domain != "" && k.action != "" {
				requiredKeys[k] = true
			}
		}
	}

	var kept []registry.PermissionGrant
	for _, g := range normCeiling.Grants {
		if requiredKeys[permKey{domain: g.Domain, action: g.Action}] {
			kept = append(kept, cloneGrant(g))
		}
	}
	direct := NormalizeScope(registry.AuthorizationScope{Grants: kept})
	provenance := buildProvenance(direct, tools)
	return direct, provenance
}

func buildProvenance(scope registry.AuthorizationScope, tools []registry.ComponentDescriptor) []PermissionProvenance {
	compByKey := make(map[permKey]map[string]bool)
	for _, tool := range tools {
		for _, req := range tool.SecurityManifest.PermissionsRequired {
			k := permKey{
				domain: strings.ToLower(strings.TrimSpace(req.Domain)),
				action: strings.ToLower(strings.TrimSpace(req.Action)),
			}
			if k.domain == "" || k.action == "" {
				continue
			}
			if compByKey[k] == nil {
				compByKey[k] = make(map[string]bool)
			}
			compByKey[k][tool.ComponentID] = true
		}
	}

	out := make([]PermissionProvenance, 0, len(scope.Grants))
	for _, g := range scope.Grants {
		k := permKey{domain: g.Domain, action: g.Action}
		var compIDs []string
		for cid := range compByKey[k] {
			compIDs = append(compIDs, cid)
		}
		sort.Strings(compIDs)
		out = append(out, PermissionProvenance{
			Domain:        g.Domain,
			Action:        g.Action,
			ScopePrefixes: append([]string(nil), g.ScopePrefixes...),
			ComponentIDs:  compIDs,
		})
	}
	return out
}
