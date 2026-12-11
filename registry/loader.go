package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Registry holds human-reviewed descriptors and their versioned executable handlers.
type Registry struct {
	SnapshotID          string
	descriptors         map[string]ComponentDescriptor // keyed by component_id
	handlers            map[string]ToolHandler         // keyed by component_id@version
	scopedWriteHandlers map[string]bool                // keyed by component_id@version; excluded from SnapshotID
}

// NewRegistry creates a validated, immutable registry snapshot from descriptors and handler bindings.
// Handlers registered via NewRegistry default to ScopedWriteAdapted=false (fail-closed in G2-Orch).
func NewRegistry(descs []ComponentDescriptor, handlers map[string]ToolHandler) (*Registry, error) {
	bindings := make(map[string]HandlerBinding, len(handlers))
	for ref, h := range handlers {
		bindings[ref] = HandlerBinding{Handler: h}
	}
	return NewRegistryWithBindings(descs, bindings)
}

// NewRegistryWithBindings creates an immutable registry snapshot preserving per-handler execution metadata
// without modifying ComponentDescriptor or SnapshotID calculation.
func NewRegistryWithBindings(descs []ComponentDescriptor, bindings map[string]HandlerBinding) (*Registry, error) {
	r := &Registry{
		descriptors:         make(map[string]ComponentDescriptor, len(descs)),
		handlers:            make(map[string]ToolHandler, len(bindings)),
		scopedWriteHandlers: make(map[string]bool, len(bindings)),
	}
	for _, d := range descs {
		if err := validateDescriptor(d); err != nil {
			return nil, fmt.Errorf("invalid descriptor %q: %w", d.ComponentID, err)
		}
		if _, exists := r.descriptors[d.ComponentID]; exists {
			return nil, fmt.Errorf("duplicate component_id %q", d.ComponentID)
		}
		r.descriptors[d.ComponentID] = d
	}
	for ref, b := range bindings {
		if b.Handler == nil {
			return nil, fmt.Errorf("nil handler for %q", ref)
		}
		r.handlers[ref] = b.Handler
		if b.ScopedWriteAdapted {
			r.scopedWriteHandlers[ref] = true
		}
	}
	r.SnapshotID = computeSnapshotHash(descs)
	return r, nil
}

func validateDescriptor(d ComponentDescriptor) error {
	if strings.TrimSpace(d.ComponentID) == "" || strings.TrimSpace(d.Version) == "" {
		return fmt.Errorf("component_id and version are required")
	}
	if d.Type == ComponentTypeTool {
		if d.SecurityManifest.ExternalSideEffects == "" || d.SecurityManifest.RiskLevel == "" {
			return fmt.Errorf("tool missing security_manifest fields")
		}
		if d.IOContract.InputSchema == nil {
			return fmt.Errorf("tool missing io_contract.input_schema")
		}
	}
	return nil
}

func computeSnapshotHash(descs []ComponentDescriptor) string {
	sorted := append([]ComponentDescriptor(nil), descs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ComponentID < sorted[j].ComponentID })
	b, _ := json.Marshal(sorted)
	sum := sha256.Sum256(b)
	return "reg-" + hex.EncodeToString(sum[:8])
}

// GetDescriptor returns a descriptor by component_id.
func (r *Registry) GetDescriptor(id string) (ComponentDescriptor, bool) {
	d, ok := r.descriptors[id]
	return d, ok
}

// GetHandler returns the executable handler bound to component_id@version.
func (r *Registry) GetHandler(ref string) (ToolHandler, bool) {
	h, ok := r.handlers[ref]
	return h, ok
}

// IsScopedWriteAdapted reports whether the handler bound to component_id@version
// has been migrated to execute filesystem writes exclusively via ToolExecutionContext.ScopedWriter.
func (r *Registry) IsScopedWriteAdapted(ref string) bool {
	if r == nil {
		return false
	}
	return r.scopedWriteHandlers[ref]
}

// Filter returns a deterministic, read-only snapshot of ACTIVE tools permitted by environment and delegatable ceiling.
func (r *Registry) Filter(envCaps []string, delegatable AuthorizationScope) *Registry {
	envSet := make(map[string]bool, len(envCaps))
	for _, c := range envCaps {
		envSet[c] = true
	}

	var allowed []ComponentDescriptor
	allowedBindings := make(map[string]HandlerBinding)
	for _, d := range r.descriptors {
		if d.Type != ComponentTypeTool || d.Status != StatusActive {
			continue
		}
		if !envSatisfied(d.Preconditions.EnvCapabilities, envSet) {
			continue
		}
		if !permissionsWithinCeiling(d.SecurityManifest.PermissionsRequired, delegatable) {
			continue
		}
		allowed = append(allowed, d)
		if h, ok := r.handlers[d.Ref()]; ok {
			allowedBindings[d.Ref()] = HandlerBinding{
				Handler:            h,
				ScopedWriteAdapted: r.scopedWriteHandlers[d.Ref()],
			}
		}
	}
	sort.Slice(allowed, func(i, j int) bool { return allowed[i].ComponentID < allowed[j].ComponentID })
	filtered, _ := NewRegistryWithBindings(allowed, allowedBindings)
	return filtered
}

func envSatisfied(required []string, available map[string]bool) bool {
	for _, req := range required {
		if !available[req] {
			return false
		}
	}
	return true
}

func permissionsWithinCeiling(reqs []PermissionReq, ceiling AuthorizationScope) bool {
	for _, p := range reqs {
		if !ceiling.AllowsPermission(p.Domain, p.Action) {
			return false
		}
	}
	return true
}

// ListAll returns all descriptors sorted deterministically by component_id.
func (r *Registry) ListAll() []ComponentDescriptor {
	out := make([]ComponentDescriptor, 0, len(r.descriptors))
	for _, d := range r.descriptors {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ComponentID < out[j].ComponentID })
	return out
}

// ListCapabilities returns the deduplicated, sorted capability vocabulary exposed by this snapshot.
func (r *Registry) ListCapabilities() []string {
	seen := make(map[string]bool)
	var out []string
	for _, d := range r.descriptors {
		for _, c := range d.Capabilities {
			trimmed := strings.TrimSpace(c)
			if trimmed != "" && !seen[trimmed] {
				seen[trimmed] = true
				out = append(out, trimmed)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ListEffectiveCapabilities returns the deduplicated, sorted capability vocabulary including
// audited permission-derived implicit capabilities.
func (r *Registry) ListEffectiveCapabilities() []string {
	seen := make(map[string]bool)
	var out []string
	for _, d := range r.descriptors {
		for _, c := range d.EffectiveCapabilities() {
			trimmed := strings.TrimSpace(c)
			if trimmed != "" && !seen[trimmed] {
				seen[trimmed] = true
				out = append(out, trimmed)
			}
		}
	}
	sort.Strings(out)
	return out
}

// RecallTopK ranks tools by capability tag overlap and keyword match, returning both raw Top-K and complement-expanded lists.
func (r *Registry) RecallTopK(requiredCaps []string, intentText string, topK int) RecallResult {
	all := r.ListAll()
	type scored struct {
		desc  ComponentDescriptor
		score int
	}
	intentLower := strings.ToLower(intentText)
	intentTokens := filterRecallTokens(tokenize(intentLower))

	capSet := make(map[string]bool, len(requiredCaps))
	for _, c := range requiredCaps {
		if norm := strings.ToLower(strings.TrimSpace(c)); norm != "" {
			capSet[norm] = true
		}
	}

	scoredList := make([]scored, 0, len(all))
	for _, d := range all {
		s := 0
		for _, c := range d.Capabilities {
			cl := strings.ToLower(c)
			if capSet[cl] {
				s += 10
			} else {
				for reqCap := range capSet {
					if strings.Contains(cl, reqCap) || strings.Contains(reqCap, cl) {
						s += 4
					}
				}
			}
			capToks := tokenize(cl)
			for _, tok := range intentTokens {
				for _, ct := range capToks {
					if ct == tok {
						s += 4
					} else if len(tok) >= 4 && len(ct) >= 4 && (strings.HasPrefix(ct, tok) || strings.HasPrefix(tok, ct)) {
						s += 2
					}
				}
			}
		}
		docTokens := filterRecallTokens(tokenize(strings.ToLower(d.Summary + " " + d.ComponentID + " " + strings.Join(d.InputArgNames(), " "))))
		docSet := make(map[string]bool, len(docTokens))
		for _, dt := range docTokens {
			docSet[dt] = true
		}
		for _, tok := range intentTokens {
			if docSet[tok] {
				s += 2
				continue
			}
			if len(tok) >= 4 {
				for dt := range docSet {
					if len(dt) >= 4 && (strings.HasPrefix(dt, tok) || strings.HasPrefix(tok, dt)) {
						s += 1
						break
					}
				}
			}
		}
		scoredList = append(scoredList, scored{desc: d, score: s})
	}

	// Deterministic tie-breaking by component_id.
	sort.Slice(scoredList, func(i, j int) bool {
		if scoredList[i].score != scoredList[j].score {
			return scoredList[i].score > scoredList[j].score
		}
		return scoredList[i].desc.ComponentID < scoredList[j].desc.ComponentID
	})

	if topK <= 0 || topK > len(scoredList) {
		topK = len(scoredList)
	}

	fullRanked := make([]string, len(scoredList))
	for i, item := range scoredList {
		fullRanked[i] = item.desc.ComponentID
	}

	rawTopK := make([]string, 0, topK)
	seen := make(map[string]bool, topK)
	expanded := make([]ComponentDescriptor, 0, topK+4)
	for i := 0; i < topK; i++ {
		d := scoredList[i].desc
		rawTopK = append(rawTopK, d.ComponentID)
		seen[d.ComponentID] = true
		expanded = append(expanded, d)
	}

	// Append complements strictly from within this (already filtered) registry snapshot.
	for _, id := range rawTopK {
		d := r.descriptors[id]
		for _, compID := range d.Relations.Complements {
			if !seen[compID] {
				if compDesc, ok := r.descriptors[compID]; ok {
					seen[compID] = true
					expanded = append(expanded, compDesc)
				}
			}
		}
	}

	expandedIDs := make([]string, len(expanded))
	for i, d := range expanded {
		expandedIDs[i] = d.ComponentID
	}

	return RecallResult{
		FullRankedIDs: fullRanked,
		RawTopKIDs:    rawTopK,
		ExpandedIDs:   expandedIDs,
		Candidates:    expanded,
	}
}

func tokenize(s string) []string {
	replacer := strings.NewReplacer(
		",", " ", ".", " ", "/", " ", "_", " ", "-", " ", ":", " ", ";", " ",
		"(", " ", ")", " ", "[", " ", "]", " ", "{", " ", "}", " ", "\"", " ", "'", " ",
		"，", " ", "。", " ", "、", " ",
	)
	fields := strings.Fields(replacer.Replace(s))
	return fields
}

var recallStopwords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true, "of": true, "to": true,
	"in": true, "on": true, "at": true, "by": true, "for": true, "with": true, "from": true,
	"as": true, "is": true, "are": true, "be": true, "it": true, "its": true, "if": true,
	"do": true, "no": true, "not": true, "this": true, "that": true, "into": true, "only": true,
	"all": true, "use": true, "each": true, "both": true, "then": true, "than": true, "set": true,
	"return": true, "value": true, "given": true, "using": true, "same": true, "order": true,
}

func filterRecallTokens(tokens []string) []string {
	seen := make(map[string]bool, len(tokens))
	out := make([]string, 0, len(tokens))
	add := func(t string) {
		if len(t) < 2 || recallStopwords[t] || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, t := range tokens {
		add(t)
		if t == "txt" {
			add("text")
		}
	}
	return out
}
