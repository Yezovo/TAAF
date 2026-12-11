package security

import (
	"path/filepath"
	"sort"
	"strings"
	"taaf/registry"
)

// Six-dimensional permission domain constants (G2-Sec F1).
const (
	DomainFilesystem    = "filesystem"
	DomainNetwork       = "network"
	DomainProcess       = "process"
	DomainDatabase      = "database"
	DomainExternalAPI   = "external_api"
	DomainSensitiveData = "sensitive_data"
	DomainMemory        = "memory"

	ActionMemoryWorkingRead     = "working_read"
	ActionMemoryWorkingWrite    = "working_write"
	ActionMemoryPersistentRead  = "persistent_read"
	ActionMemoryPersistentWrite = "persistent_write"
	ActionMemoryPersistentDel   = "persistent_delete"
	ActionMemoryPersistentPurge = "persistent_purge"
)

// AuthorityChain holds the three non-bypassable upper bounds used to derive or tighten EffectivePolicy.
// Any empty scope means zero permissions (default deny).
type AuthorityChain struct {
	ParentDelegatable registry.AuthorizationScope `json:"parent_delegatable"`
	UserGrant         registry.AuthorizationScope `json:"user_grant"`
	SystemCeiling     registry.AuthorizationScope `json:"system_ceiling"`
}

// PermissionProvenance traces an effective grant or missing permission gap back to component declarations.
type PermissionProvenance struct {
	Domain        string   `json:"domain"`
	Action        string   `json:"action"`
	ScopePrefixes []string `json:"scope_prefixes,omitempty"`
	ComponentIDs  []string `json:"component_ids"`
}

type permKey struct {
	domain string
	action string
}

// NormalizeScope canonicalizes grants by merging duplicate (domain, action) entries,
// cleaning filesystem prefixes, deduplicating, and sorting deterministically.
// A grant that explicitly listed non-empty scope prefixes whose entries are all invalid
// is dropped rather than widened to an unrestricted (empty) prefix list.
func NormalizeScope(scope registry.AuthorizationScope) registry.AuthorizationScope {
	type merged struct {
		unrestricted bool
		prefixes     map[string]bool
	}
	byKey := make(map[permKey]*merged, len(scope.Grants))
	for _, g := range scope.Grants {
		domain := strings.ToLower(strings.TrimSpace(g.Domain))
		action := strings.ToLower(strings.TrimSpace(g.Action))
		if domain == "" || action == "" {
			continue
		}
		k := permKey{domain: domain, action: action}
		if domain == DomainMemory && (!validMemoryAction(action) || len(g.ScopePrefixes) == 0) {
			continue
		}
		if len(g.ScopePrefixes) == 0 {
			m, ok := byKey[k]
			if !ok {
				m = &merged{prefixes: make(map[string]bool)}
				byKey[k] = m
			}
			m.unrestricted = true
			continue
		}
		var cleaned []string
		for _, raw := range g.ScopePrefixes {
			norm, ok := normalizePrefix(domain, raw)
			if ok {
				cleaned = append(cleaned, norm)
			}
		}
		if len(cleaned) == 0 {
			// Explicitly scoped grant with only invalid prefixes must not widen to unrestricted.
			continue
		}
		m, ok := byKey[k]
		if !ok {
			m = &merged{prefixes: make(map[string]bool)}
			byKey[k] = m
		}
		for _, p := range cleaned {
			if p == "*" && domain != DomainFilesystem && domain != DomainMemory {
				m.unrestricted = true
				continue
			}
			m.prefixes[p] = true
		}
	}

	keys := make([]permKey, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].domain != keys[j].domain {
			return keys[i].domain < keys[j].domain
		}
		return keys[i].action < keys[j].action
	})

	grants := make([]registry.PermissionGrant, 0, len(keys))
	for _, k := range keys {
		m := byKey[k]
		if m.unrestricted {
			grants = append(grants, registry.PermissionGrant{
				Domain: k.domain,
				Action: k.action,
			})
			continue
		}
		prefixes := make([]string, 0, len(m.prefixes))
		for p := range m.prefixes {
			prefixes = append(prefixes, p)
		}
		sort.Strings(prefixes)
		grants = append(grants, registry.PermissionGrant{
			Domain:        k.domain,
			Action:        k.action,
			ScopePrefixes: prefixes,
		})
	}
	return registry.AuthorizationScope{Grants: grants}
}

func normalizePrefix(domain, raw string) (string, bool) {
	if domain == DomainMemory {
		raw = strings.TrimSpace(raw)
		if raw == "." || raw == "*" {
			return "*", true
		}
		return NormalizeMemoryKey(strings.TrimSuffix(raw, "/"))
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", false
	}
	if domain == DomainFilesystem {
		if filepath.IsAbs(trimmed) || filepath.VolumeName(trimmed) != "" || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
			return "", false
		}
		cleaned := filepath.ToSlash(filepath.Clean(trimmed))
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return "", false
		}
		cleaned = strings.TrimSuffix(cleaned, "/")
		if cleaned == "" {
			cleaned = "."
		}
		return cleaned, true
	}
	return trimmed, true
}

// ScopePrefixCoveredBy reports whether candidate is covered by at least one prefix in allowedPrefixes.
func ScopePrefixCoveredBy(domain, candidate string, allowedPrefixes []string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	normCand, ok := normalizePrefix(domain, candidate)
	if !ok {
		return false
	}
	for _, rawAllowed := range allowedPrefixes {
		normAllowed, ok := normalizePrefix(domain, rawAllowed)
		if !ok {
			continue
		}
		if singlePrefixCovers(domain, normAllowed, normCand) {
			return true
		}
	}
	return false
}

func singlePrefixCovers(domain, allowed, candidate string) bool {
	switch domain {
	case DomainMemory:
		return allowed == "*" || candidate == allowed || strings.HasPrefix(candidate, allowed+"/")
	case DomainFilesystem:
		if allowed == "." {
			return true
		}
		return candidate == allowed || strings.HasPrefix(candidate, allowed+"/")
	case DomainNetwork, DomainExternalAPI:
		if allowed == "*" {
			return true
		}
		al := strings.ToLower(allowed)
		cl := strings.ToLower(candidate)
		if al == cl {
			return true
		}
		// Subdomain suffix pattern: ".example.com" covers "api.example.com" and ".sub.example.com".
		if strings.HasPrefix(al, ".") {
			return strings.HasSuffix(cl, al)
		}
		// Email domain suffix pattern: "@example.com" covers "user@example.com".
		if strings.HasPrefix(al, "@") {
			return strings.HasSuffix(cl, al)
		}
		// URL or path prefix: "https://api.example.com/" covers "https://api.example.com/v1".
		if strings.Contains(al, "://") {
			if strings.HasSuffix(al, "/") {
				return strings.HasPrefix(cl, al)
			}
			return strings.HasPrefix(cl, al+"/") || strings.HasPrefix(cl, al)
		}
		return strings.HasPrefix(cl, al)
	default:
		if allowed == "*" {
			return true
		}
		if candidate == allowed {
			return true
		}
		if strings.HasSuffix(allowed, ":") || strings.HasSuffix(allowed, "/") || strings.HasSuffix(allowed, ".") {
			return strings.HasPrefix(candidate, allowed)
		}
		return strings.HasPrefix(candidate, allowed+"/") || strings.HasPrefix(candidate, allowed+":") || strings.HasPrefix(candidate, allowed+".")
	}
}

// NormalizeMemoryKey validates a slash-delimited, case-sensitive memory key.
func NormalizeMemoryKey(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\\*\x00") {
		return "", false
	}
	for _, part := range strings.Split(raw, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
	}
	return raw, true
}

func validMemoryAction(action string) bool {
	switch action {
	case ActionMemoryWorkingRead, ActionMemoryWorkingWrite, ActionMemoryPersistentRead,
		ActionMemoryPersistentWrite, ActionMemoryPersistentDel, ActionMemoryPersistentPurge:
		return true
	}
	return false
}

// FilterMemoryScope normalizes the grants in the dedicated memory domain.
func FilterMemoryScope(scope registry.AuthorizationScope) registry.AuthorizationScope {
	var memoryScope registry.AuthorizationScope
	for _, grant := range scope.Grants {
		if strings.EqualFold(strings.TrimSpace(grant.Domain), DomainMemory) {
			memoryScope.Grants = append(memoryScope.Grants, grant)
		}
	}
	return NormalizeScope(memoryScope)
}

// IntersectMemoryScopes applies the common authority intersection to memory grants only.
func IntersectMemoryScopes(scopes ...registry.AuthorizationScope) registry.AuthorizationScope {
	return FilterMemoryScope(IntersectScopes(scopes...))
}

// ScopeAllowsMemoryAction checks a key or namespace; "*" names the entire scope.
func ScopeAllowsMemoryAction(scope registry.AuthorizationScope, action, key string) bool {
	grant, ok := ScopeHasGrant(FilterMemoryScope(scope), DomainMemory, action)
	return ok && ScopePrefixCoveredBy(DomainMemory, key, grant.ScopePrefixes)
}

// MemoryRevocationDiff describes privileges lost for one memory action.
// Retained prefixes are exceptions to a revoked parent prefix or wildcard.
type MemoryRevocationDiff struct {
	Action               string   `json:"action"`
	WholeScope           bool     `json:"whole_scope,omitempty"`
	RevokedPrefixes      []string `json:"revoked_prefixes,omitempty"`
	UnrestrictedNarrowed bool     `json:"unrestricted_narrowed,omitempty"`
	RetainedPrefixes     []string `json:"retained_prefixes,omitempty"`
}

func DiffRevokedMemoryGrants(oldEff, newEff registry.AuthorizationScope) []MemoryRevocationDiff {
	oldMemory, newMemory := FilterMemoryScope(oldEff), FilterMemoryScope(newEff)
	var changes []MemoryRevocationDiff
	for _, grant := range oldMemory.Grants {
		retained, _ := ScopeHasGrant(newMemory, DomainMemory, grant.Action)
		change := MemoryRevocationDiff{Action: grant.Action}
		for _, prefix := range grant.ScopePrefixes {
			if ScopePrefixCoveredBy(DomainMemory, prefix, retained.ScopePrefixes) {
				continue
			}
			if prefix == "*" {
				change.WholeScope = len(retained.ScopePrefixes) == 0
				change.UnrestrictedNarrowed = !change.WholeScope
			} else {
				change.RevokedPrefixes = append(change.RevokedPrefixes, prefix)
			}
		}
		if change.WholeScope || change.UnrestrictedNarrowed || len(change.RevokedPrefixes) > 0 {
			change.RetainedPrefixes = retained.ScopePrefixes
			changes = append(changes, change)
		}
	}
	return changes
}

// IsScopeSubset checks whether every grant in sub is strictly contained within ceiling.
// Widening a scoped ceiling grant into an unrestricted (empty ScopePrefixes) grant returns false.
func IsScopeSubset(sub, ceiling registry.AuthorizationScope) bool {
	normSub := NormalizeScope(sub)
	normCeil := NormalizeScope(ceiling)

	ceilMap := make(map[permKey]registry.PermissionGrant, len(normCeil.Grants))
	for _, g := range normCeil.Grants {
		ceilMap[permKey{domain: g.Domain, action: g.Action}] = g
	}

	for _, sg := range normSub.Grants {
		cg, ok := ceilMap[permKey{domain: sg.Domain, action: sg.Action}]
		if !ok {
			return false
		}
		if len(cg.ScopePrefixes) == 0 {
			continue
		}
		if len(sg.ScopePrefixes) == 0 {
			// Cannot widen a scoped ceiling grant into an unrestricted grant.
			return false
		}
		for _, sp := range sg.ScopePrefixes {
			if !ScopePrefixCoveredBy(sg.Domain, sp, cg.ScopePrefixes) {
				return false
			}
		}
	}
	return true
}

// IntersectScopes computes the deterministic intersection of one or more AuthorizationScopes.
// Critical invariant: when two grants share (domain, action) with non-empty ScopePrefixes whose
// intersection is empty (e.g., ["dir_a"] ∩ ["dir_b"]), the entire grant MUST be deleted rather
// than kept with empty ScopePrefixes (which would erroneously widen to unrestricted).
func IntersectScopes(scopes ...registry.AuthorizationScope) registry.AuthorizationScope {
	if len(scopes) == 0 {
		return registry.AuthorizationScope{}
	}
	acc := NormalizeScope(scopes[0])
	if len(acc.Grants) == 0 {
		return registry.AuthorizationScope{}
	}
	for _, next := range scopes[1:] {
		acc = intersectTwoScopes(acc, NormalizeScope(next))
		if len(acc.Grants) == 0 {
			return registry.AuthorizationScope{}
		}
	}
	return acc
}

func intersectTwoScopes(a, b registry.AuthorizationScope) registry.AuthorizationScope {
	bMap := make(map[permKey]registry.PermissionGrant, len(b.Grants))
	for _, g := range b.Grants {
		bMap[permKey{domain: g.Domain, action: g.Action}] = g
	}

	var result []registry.PermissionGrant
	for _, ga := range a.Grants {
		gb, ok := bMap[permKey{domain: ga.Domain, action: ga.Action}]
		if !ok {
			continue
		}
		if len(ga.ScopePrefixes) == 0 {
			result = append(result, cloneGrant(gb))
			continue
		}
		if len(gb.ScopePrefixes) == 0 {
			result = append(result, cloneGrant(ga))
			continue
		}
		inter := intersectPrefixLists(ga.Domain, ga.ScopePrefixes, gb.ScopePrefixes)
		if len(inter) == 0 {
			// Disjoint non-empty scope prefixes: drop the entire grant to avoid widening to unrestricted.
			continue
		}
		result = append(result, registry.PermissionGrant{
			Domain:        ga.Domain,
			Action:        ga.Action,
			ScopePrefixes: inter,
		})
	}
	return NormalizeScope(registry.AuthorizationScope{Grants: result})
}

func intersectPrefixLists(domain string, a, b []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, pa := range a {
		if ScopePrefixCoveredBy(domain, pa, b) && !seen[pa] {
			seen[pa] = true
			out = append(out, pa)
		}
	}
	for _, pb := range b {
		if ScopePrefixCoveredBy(domain, pb, a) && !seen[pb] {
			seen[pb] = true
			out = append(out, pb)
		}
	}
	sort.Strings(out)
	return out
}

func cloneGrant(g registry.PermissionGrant) registry.PermissionGrant {
	out := registry.PermissionGrant{
		Domain: g.Domain,
		Action: g.Action,
	}
	if len(g.ScopePrefixes) > 0 {
		out.ScopePrefixes = append([]string(nil), g.ScopePrefixes...)
	}
	return out
}

// CloneScope returns a deep copy of an AuthorizationScope.
func CloneScope(s registry.AuthorizationScope) registry.AuthorizationScope {
	if len(s.Grants) == 0 {
		return registry.AuthorizationScope{}
	}
	out := make([]registry.PermissionGrant, len(s.Grants))
	for i, g := range s.Grants {
		out[i] = cloneGrant(g)
	}
	return registry.AuthorizationScope{Grants: out}
}

// ScopeHasGrant checks whether a normalized scope contains a grant matching (domain, action).
func ScopeHasGrant(scope registry.AuthorizationScope, domain, action string) (registry.PermissionGrant, bool) {
	d := strings.ToLower(strings.TrimSpace(domain))
	a := strings.ToLower(strings.TrimSpace(action))
	for _, g := range scope.Grants {
		if strings.ToLower(strings.TrimSpace(g.Domain)) == d && strings.ToLower(strings.TrimSpace(g.Action)) == a {
			return g, true
		}
	}
	return registry.PermissionGrant{}, false
}
