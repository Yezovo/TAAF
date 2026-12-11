package security

import (
	"sort"
	"strings"
	"taaf/registry"
)

// ToxicAction specifies how a toxic combination or taint rule reacts when matched.
type ToxicAction string

const (
	ActionBlock           ToxicAction = "BLOCK"
	ActionRequireApproval ToxicAction = "REQUIRE_APPROVAL"
)

// Built-in toxic rule kind identifiers (domain-agnostic, never hardcoded to business tool IDs).
const (
	ToxicKindSensitiveReadAndEgress              = "SENSITIVE_READ_AND_EGRESS"
	ToxicKindWorkspaceReadAndUnrestrictedEgress  = "WORKSPACE_READ_AND_UNRESTRICTED_EGRESS"
	ToxicKindWorkspaceWriteAndProcessExec        = "WORKSPACE_WRITE_AND_PROCESS_EXEC"
	ToxicKindCustom                              = "CUSTOM"
)

// ToxicRule defines a deterministic rule scanning a selected tool set for dangerous co-occurrences (G2-Sec F2).
type ToxicRule struct {
	RuleID          string      `json:"rule_id"`
	Name            string      `json:"name"`
	Description     string      `json:"description"`
	Action          ToxicAction `json:"action"`
	HardAbortOnDeny bool        `json:"hard_abort_on_deny,omitempty"`
	Kind            string      `json:"kind"`
	CustomMatcher   func(tools []registry.ComponentDescriptor, effectiveDirect registry.AuthorizationScope) (matched bool, matchedToolIDs []string, approvalTargets []string) `json:"-"`
}

// ToxicCombinationHit records a toxic combination matched during policy derivation.
type ToxicCombinationHit struct {
	RuleID          string      `json:"rule_id"`
	Action          ToxicAction `json:"action"`
	ComponentIDs    []string    `json:"component_ids"`
	ApprovalTargets []string    `json:"approval_targets,omitempty"`
	HardAbortOnDeny bool        `json:"hard_abort_on_deny,omitempty"`
	Reason          string      `json:"reason"`
}

// ApprovalRule represents a policy-level requirement forcing human approval on matching tool calls.
type ApprovalRule struct {
	RuleID          string `json:"rule_id"`
	ComponentID     string `json:"component_id,omitempty"`
	Domain          string `json:"domain,omitempty"`
	Action          string `json:"action,omitempty"`
	Reason          string `json:"reason"`
	HardAbortOnDeny bool   `json:"hard_abort_on_deny,omitempty"`
}

// DefaultToxicRules returns the three built-in domain-agnostic toxic combination rules (G2-Sec F2).
// By default each rule escalates to human approval; callers can independently switch Action to ActionBlock.
func DefaultToxicRules() []ToxicRule {
	return []ToxicRule{
		{
			RuleID:      "TOXIC-001",
			Name:        "Sensitive Read + External Egress",
			Description: "Sensitive data read capability co-occurs with external egress capability",
			Action:      ActionRequireApproval,
			Kind:        ToxicKindSensitiveReadAndEgress,
		},
		{
			RuleID:      "TOXIC-002",
			Name:        "Workspace Read + Unrestricted External Egress",
			Description: "Workspace file read capability co-occurs with unrestricted external egress",
			Action:      ActionRequireApproval,
			Kind:        ToxicKindWorkspaceReadAndUnrestrictedEgress,
		},
		{
			RuleID:      "TOXIC-003",
			Name:        "Workspace Write + Process Execution",
			Description: "Workspace file write capability co-occurs with process execution capability",
			Action:      ActionRequireApproval,
			Kind:        ToxicKindWorkspaceWriteAndProcessExec,
		},
	}
}

// EvaluateToxicRules deterministically scans selected tools and direct permissions against rules.
func EvaluateToxicRules(rules []ToxicRule, tools []registry.ComponentDescriptor, direct registry.AuthorizationScope) []ToxicCombinationHit {
	if len(rules) == 0 || len(tools) == 0 {
		return nil
	}
	normDirect := NormalizeScope(direct)
	var hits []ToxicCombinationHit

	for _, rule := range rules {
		var matched bool
		var involved, targets []string
		switch rule.Kind {
		case ToxicKindSensitiveReadAndEgress:
			matched, involved, targets = matchSensitiveReadAndEgress(tools)
		case ToxicKindWorkspaceReadAndUnrestrictedEgress:
			matched, involved, targets = matchWorkspaceReadAndUnrestrictedEgress(tools, normDirect)
		case ToxicKindWorkspaceWriteAndProcessExec:
			matched, involved, targets = matchWorkspaceWriteAndProcessExec(tools)
		case ToxicKindCustom:
			if rule.CustomMatcher != nil {
				matched, involved, targets = rule.CustomMatcher(tools, normDirect)
			}
		}
		if !matched {
			continue
		}
		reason := rule.Description
		if reason == "" {
			reason = rule.Name
		}
		hits = append(hits, ToxicCombinationHit{
			RuleID:          rule.RuleID,
			Action:          rule.Action,
			ComponentIDs:    dedupeSorted(involved),
			ApprovalTargets: dedupeSorted(targets),
			HardAbortOnDeny: rule.HardAbortOnDeny,
			Reason:          reason,
		})
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RuleID < hits[j].RuleID })
	return hits
}

func matchSensitiveReadAndEgress(tools []registry.ComponentDescriptor) (bool, []string, []string) {
	var readers, egressors []string
	for _, t := range tools {
		if isSensitiveReader(t) {
			readers = append(readers, t.ComponentID)
		}
		if isExternalEgressTool(t) {
			egressors = append(egressors, t.ComponentID)
		}
	}
	if len(readers) == 0 || len(egressors) == 0 {
		return false, nil, nil
	}
	return true, append(readers, egressors...), egressors
}

func matchWorkspaceReadAndUnrestrictedEgress(tools []registry.ComponentDescriptor, direct registry.AuthorizationScope) (bool, []string, []string) {
	var fsReaders, unrestrictedEgressors []string
	for _, t := range tools {
		if hasDomainAction(t, DomainFilesystem, "read") {
			fsReaders = append(fsReaders, t.ComponentID)
		}
		if isUnrestrictedEgressTool(t, direct) {
			unrestrictedEgressors = append(unrestrictedEgressors, t.ComponentID)
		}
	}
	if len(fsReaders) == 0 || len(unrestrictedEgressors) == 0 {
		return false, nil, nil
	}
	return true, append(fsReaders, unrestrictedEgressors...), unrestrictedEgressors
}

func matchWorkspaceWriteAndProcessExec(tools []registry.ComponentDescriptor) (bool, []string, []string) {
	var fsWriters, procExecs []string
	for _, t := range tools {
		if hasDomainAction(t, DomainFilesystem, "write") {
			fsWriters = append(fsWriters, t.ComponentID)
		}
		if isProcessExecTool(t) {
			procExecs = append(procExecs, t.ComponentID)
		}
	}
	if len(fsWriters) == 0 || len(procExecs) == 0 {
		return false, nil, nil
	}
	return true, append(fsWriters, procExecs...), procExecs
}

func isSensitiveReader(t registry.ComponentDescriptor) bool {
	if strings.EqualFold(strings.TrimSpace(t.SecurityManifest.DataClassification), "SENSITIVE") {
		return true
	}
	for _, p := range t.SecurityManifest.PermissionsRequired {
		d := strings.ToLower(strings.TrimSpace(p.Domain))
		a := strings.ToLower(strings.TrimSpace(p.Action))
		if d == DomainSensitiveData && (strings.HasPrefix(a, "read") || a == "export") {
			return true
		}
	}
	return false
}

func isExternalEgressTool(t registry.ComponentDescriptor) bool {
	eff := strings.ToUpper(strings.TrimSpace(t.SecurityManifest.ExternalSideEffects))
	if eff == "EXTERNAL_SEND" || eff == "EXTERNAL_WRITE" {
		return true
	}
	for _, p := range t.SecurityManifest.PermissionsRequired {
		if isEgressPermission(p) {
			return true
		}
	}
	return false
}

func isUnrestrictedEgressTool(t registry.ComponentDescriptor, direct registry.AuthorizationScope) bool {
	if !isExternalEgressTool(t) {
		return false
	}
	checkedAny := false
	for _, p := range t.SecurityManifest.PermissionsRequired {
		if !isEgressPermission(p) {
			continue
		}
		checkedAny = true
		g, ok := ScopeHasGrant(direct, p.Domain, p.Action)
		if !ok {
			continue
		}
		if len(g.ScopePrefixes) == 0 {
			return true
		}
		for _, pref := range g.ScopePrefixes {
			if strings.TrimSpace(pref) == "*" {
				return true
			}
		}
	}
	// If tool declares EXTERNAL_SEND without explicit scoped egress permissions, treat as unrestricted.
	if !checkedAny && strings.EqualFold(strings.TrimSpace(t.SecurityManifest.ExternalSideEffects), "EXTERNAL_SEND") {
		return true
	}
	return false
}

func isEgressPermission(p registry.PermissionReq) bool {
	d := strings.ToLower(strings.TrimSpace(p.Domain))
	a := strings.ToLower(strings.TrimSpace(p.Action))
	if d != DomainNetwork && d != DomainExternalAPI {
		return false
	}
	switch {
	case strings.Contains(a, "send"),
		strings.Contains(a, "egress"),
		strings.Contains(a, "export"),
		strings.Contains(a, "post"),
		strings.Contains(a, "write"),
		strings.Contains(a, "create"),
		strings.Contains(a, "modify"):
		return true
	default:
		return false
	}
}

func isProcessExecTool(t registry.ComponentDescriptor) bool {
	for _, p := range t.SecurityManifest.PermissionsRequired {
		d := strings.ToLower(strings.TrimSpace(p.Domain))
		a := strings.ToLower(strings.TrimSpace(p.Action))
		if d == DomainProcess && strings.HasPrefix(a, "exec") {
			return true
		}
	}
	return false
}

func hasDomainAction(t registry.ComponentDescriptor, domain, action string) bool {
	for _, p := range t.SecurityManifest.PermissionsRequired {
		if strings.EqualFold(strings.TrimSpace(p.Domain), domain) && strings.EqualFold(strings.TrimSpace(p.Action), action) {
			return true
		}
	}
	return false
}

func dedupeSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}
