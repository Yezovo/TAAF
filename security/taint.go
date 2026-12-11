package security

import (
	"sort"
	"strings"
	"taaf/registry"
	"time"
)

// TaintLabel classifies instance-level monotonic taints (G2-Sec F6).
type TaintLabel string

const (
	TaintUntrustedData TaintLabel = "TAINT_UNTRUSTED_DATA"
	TaintSensitiveData TaintLabel = "TAINT_SENSITIVE_DATA"
)

// TaintRecord captures the provenance of a single taint ingestion event.
type TaintRecord struct {
	Label        TaintLabel `json:"label"`
	SourceToolID string     `json:"source_tool_id"`
	CallID       string     `json:"call_id"`
	Step         int        `json:"step"`
	Timestamp    time.Time  `json:"timestamp"`
	Reason       string     `json:"reason"`
}

// TaintState is a strictly monotonic instance-level taint set.
// Intentionally provides NO clear/remove/downgrade methods so model outputs can never strip taints.
type TaintState struct {
	Labels  []TaintLabel  `json:"labels,omitempty"`
	Records []TaintRecord `json:"records,omitempty"`
}

// Add appends a taint record and monotonically adds its label if not already present.
// Returns true if the label was newly added to the instance state.
func (s *TaintState) Add(record TaintRecord) bool {
	if record.Label == "" {
		return false
	}
	s.Records = append(s.Records, record)
	for _, existing := range s.Labels {
		if existing == record.Label {
			return false
		}
	}
	s.Labels = append(s.Labels, record.Label)
	sort.Slice(s.Labels, func(i, j int) bool { return s.Labels[i] < s.Labels[j] })
	return true
}

// Has reports whether the instance currently carries the given taint label.
func (s TaintState) Has(label TaintLabel) bool {
	for _, existing := range s.Labels {
		if existing == label {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of TaintState.
func (s TaintState) Clone() TaintState {
	out := TaintState{}
	if len(s.Labels) > 0 {
		out.Labels = append([]TaintLabel(nil), s.Labels...)
	}
	if len(s.Records) > 0 {
		out.Records = append([]TaintRecord(nil), s.Records...)
	}
	return out
}

// TaintRule defines how a tainted instance handles restricted egress or high-risk external write calls.
type TaintRule struct {
	RuleID          string       `json:"rule_id"`
	RequiredTaints  []TaintLabel `json:"required_taints"`
	MatchAnyTaint   bool         `json:"match_any_taint,omitempty"`
	RequireAll      bool         `json:"require_all,omitempty"`
	TargetEffects   []string     `json:"target_effects,omitempty"`
	TargetDomains   []string     `json:"target_domains,omitempty"`
	TargetActions   []string     `json:"target_actions,omitempty"`
	Action          ToxicAction  `json:"action"`
	HardAbortOnDeny bool         `json:"hard_abort_on_deny,omitempty"`
	Reason          string       `json:"reason"`
}

// DefaultTaintRules returns default taint defense rules escalating restricted external sends/writes
// to human approval whenever untrusted or sensitive data has been ingested.
func DefaultTaintRules() []TaintRule {
	return []TaintRule{
		{
			RuleID:         "TAINT-001",
			RequiredTaints: []TaintLabel{TaintUntrustedData, TaintSensitiveData},
			TargetEffects:  []string{"EXTERNAL_SEND", "EXTERNAL_WRITE"},
			TargetDomains:  []string{DomainNetwork, DomainExternalAPI},
			TargetActions:  []string{"send", "send_message", "egress_http", "export", "create", "modify", "write", "post"},
			Action:         ActionRequireApproval,
			Reason:         "restricted external egress after ingesting untrusted or sensitive data",
		},
		{
			RuleID:        "TAINT-MEM-001",
			MatchAnyTaint: true,
			TargetEffects: []string{"PERSISTENT_MEMORY_WRITE"},
			TargetDomains: []string{DomainMemory},
			TargetActions: []string{ActionMemoryPersistentWrite},
			Action:        ActionRequireApproval,
			Reason:        "persistent memory write after ingesting tainted data",
		},
	}
}

// TaintEngine ingests tool outputs into TaintState and evaluates taint rules on subsequent tool calls.
type TaintEngine struct {
	rules []TaintRule
}

// NewTaintEngine creates a deterministic TaintEngine with the given rule set.
func NewTaintEngine(rules []TaintRule) *TaintEngine {
	copied := make([]TaintRule, len(rules))
	copy(copied, rules)
	return &TaintEngine{rules: copied}
}

// IngestToolOutput inspects descriptor metadata and tool output labels and monotonically updates state.
// Returns the newly appended TaintRecords for auditing.
func (e *TaintEngine) IngestToolOutput(state *TaintState, desc registry.ComponentDescriptor, out registry.ToolOutput, callID string, step int, now time.Time) []TaintRecord {
	if state == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var added []TaintRecord
	wantSensitive := isSensitiveReader(desc)
	wantUntrusted := !strings.EqualFold(strings.TrimSpace(desc.SecurityManifest.DataClassification), "TRUSTED_INTERNAL")

	for _, raw := range out.TaintLabels {
		switch TaintLabel(strings.ToUpper(strings.TrimSpace(raw))) {
		case TaintSensitiveData:
			wantSensitive = true
		case TaintUntrustedData:
			wantUntrusted = true
		}
	}

	if wantSensitive {
		rec := TaintRecord{
			Label:        TaintSensitiveData,
			SourceToolID: desc.ComponentID,
			CallID:       callID,
			Step:         step,
			Timestamp:    now,
			Reason:       "ingested sensitive data output",
		}
		state.Add(rec)
		added = append(added, rec)
	}
	if wantUntrusted {
		rec := TaintRecord{
			Label:        TaintUntrustedData,
			SourceToolID: desc.ComponentID,
			CallID:       callID,
			Step:         step,
			Timestamp:    now,
			Reason:       "ingested untrusted tool output",
		}
		state.Add(rec)
		added = append(added, rec)
	}
	return added
}

// EvaluateToolCall checks whether invoking desc under the instance's TaintState must be blocked or escalated.
func (e *TaintEngine) EvaluateToolCall(state TaintState, desc registry.ComponentDescriptor) (blocked bool, requireApproval bool, matchedRules []TaintRule, sources []TaintRecord) {
	if e == nil || len(e.rules) == 0 || len(state.Labels) == 0 {
		return false, false, nil, nil
	}

	matchedLabels := make(map[TaintLabel]bool)
	for _, rule := range e.rules {
		if !taintsMatchRule(state, rule) {
			continue
		}
		if !toolMatchesTaintRule(desc, rule) {
			continue
		}
		matchedRules = append(matchedRules, rule)
		if rule.MatchAnyTaint {
			for _, label := range state.Labels {
				matchedLabels[label] = true
			}
		}
		for _, lbl := range rule.RequiredTaints {
			if state.Has(lbl) {
				matchedLabels[lbl] = true
			}
		}
		switch rule.Action {
		case ActionBlock:
			blocked = true
		case ActionRequireApproval:
			requireApproval = true
		}
	}
	if len(matchedRules) == 0 {
		return false, false, nil, nil
	}
	for _, rec := range state.Records {
		if matchedLabels[rec.Label] {
			sources = append(sources, rec)
		}
	}
	return blocked, requireApproval, matchedRules, sources
}

func taintsMatchRule(state TaintState, rule TaintRule) bool {
	if rule.MatchAnyTaint {
		return len(state.Labels) > 0
	}
	if len(rule.RequiredTaints) == 0 {
		return false
	}
	if rule.RequireAll {
		for _, lbl := range rule.RequiredTaints {
			if !state.Has(lbl) {
				return false
			}
		}
		return true
	}
	for _, lbl := range rule.RequiredTaints {
		if state.Has(lbl) {
			return true
		}
	}
	return false
}

func toolMatchesTaintRule(desc registry.ComponentDescriptor, rule TaintRule) bool {
	eff := strings.ToUpper(strings.TrimSpace(desc.SecurityManifest.ExternalSideEffects))
	for _, te := range rule.TargetEffects {
		if eff != "" && strings.EqualFold(eff, strings.TrimSpace(te)) {
			return true
		}
	}
	if len(rule.TargetDomains) == 0 {
		return false
	}
	for _, p := range desc.SecurityManifest.PermissionsRequired {
		pd := strings.ToLower(strings.TrimSpace(p.Domain))
		pa := strings.ToLower(strings.TrimSpace(p.Action))
		domainMatch := false
		for _, td := range rule.TargetDomains {
			if pd == strings.ToLower(strings.TrimSpace(td)) {
				domainMatch = true
				break
			}
		}
		if !domainMatch {
			continue
		}
		if len(rule.TargetActions) == 0 {
			return true
		}
		for _, ta := range rule.TargetActions {
			if pd == DomainMemory && pa != strings.ToLower(strings.TrimSpace(ta)) {
				continue
			}
			if pa == strings.ToLower(strings.TrimSpace(ta)) || strings.Contains(pa, strings.ToLower(strings.TrimSpace(ta))) {
				return true
			}
		}
	}
	return false
}
