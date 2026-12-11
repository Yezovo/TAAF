package runtime

import (
	"fmt"
	"sort"
	"strings"
	"taaf/registry"
)

// UnderProvisionedPrimitiveID is the kernel-reserved zero-side-effect primitive mounted on dynamic SubAgents
// when UnderProvisionedConfig.Enabled == true. It is NEVER registered in the frozen 30-tool business registry.
const UnderProvisionedPrimitiveID = "sys.runtime.report_under_provisioned"

func underProvisionedPrimitiveDescriptor() registry.ComponentDescriptor {
	return registry.ComponentDescriptor{
		SchemaVersion: "0.2",
		ComponentID:   UnderProvisionedPrimitiveID,
		Version:       "1.0.0",
		Type:          registry.ComponentTypeTool,
		Status:        registry.StatusActive,
		Summary:       "Report verified missing capabilities when mounted tools cannot satisfy the assigned subtask.",
		Capabilities:  []string{"runtime.report_under_provisioned"},
		IOContract: registry.IOContract{
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"missing_capabilities", "reason"},
				"properties": map[string]any{
					"missing_capabilities": map[string]any{
						"type":  "array",
						"items": map[string]any{"type": "string"},
					},
					"reason": map[string]any{"type": "string"},
					"artifact_refs": map[string]any{
						"type":  "array",
						"items": map[string]any{"type": "string"},
					},
					"summary": map[string]any{"type": "string"},
				},
			},
		},
		Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 120, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired:     nil,
			ExternalSideEffects:     "NONE",
			DefaultApprovalRequired: false,
			RiskLevel:               "LOW",
		},
	}
}

// evaluateUnderProvisionedReport executes deterministic kernel verification for sys.runtime.report_under_provisioned
// WITHOUT holding any runtime lock (Spec F7 / AC8):
//  1. Trusted task capability constraints (never degrades to model free-text reason);
//  2. ArtifactVerifier ownership and SHA-256 integrity checks;
//  3. Per-capability union set difference against all mounted business tools' EffectiveCapabilities().
func evaluateUnderProvisionedReport(
	cfg *UnderProvisionedConfig,
	mountedBusinessTools []registry.ComponentDescriptor,
	objectiveExecuted []ExecutedToolRecord,
	args map[string]any,
) (*UnderProvisionedReport, string) {
	if cfg == nil || !cfg.Enabled {
		return nil, "UNDER_PROVISIONED_DISABLED"
	}

	rawCaps := extractStringSliceArg(args["missing_capabilities"])
	if len(rawCaps) == 0 {
		return nil, "UNDER_PROVISIONED_REJECTED: missing_capabilities must be non-empty"
	}

	reason, _ := args["reason"].(string)
	reason = strings.TrimSpace(reason)

	// Normalize and deduplicate declared missing capabilities.
	seen := make(map[string]bool, len(rawCaps))
	declared := make([]string, 0, len(rawCaps))
	for _, raw := range rawCaps {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" || !isValidCapabilityTag(norm) {
			return nil, fmt.Sprintf("UNDER_PROVISIONED_REJECTED: invalid capability tag %q", raw)
		}
		if !seen[norm] {
			seen[norm] = true
			declared = append(declared, norm)
		}
	}
	sort.Strings(declared)

	// Verification 1: Trusted task capability constraints (rejects noisy/unconstrained tags regardless of reason text).
	expectedSet := make(map[string]bool, len(cfg.TaskExpectedCapabilities))
	for _, c := range cfg.TaskExpectedCapabilities {
		if norm := strings.ToLower(strings.TrimSpace(c)); norm != "" {
			expectedSet[norm] = true
		}
	}
	prefixes := make([]string, 0, len(cfg.AllowedCapabilityPrefixes))
	for _, p := range cfg.AllowedCapabilityPrefixes {
		if norm := strings.ToLower(strings.TrimSpace(p)); norm != "" {
			prefixes = append(prefixes, norm)
		}
	}
	vocab := make(map[string]bool, len(cfg.RegistryCapabilityVocab))
	for c, ok := range cfg.RegistryCapabilityVocab {
		if ok {
			vocab[strings.ToLower(strings.TrimSpace(c))] = true
		}
	}

	var validCaps []string
	var matchedConstraints []string
	var rejectedTags []string
	for _, c := range declared {
		if expectedSet[c] {
			validCaps = append(validCaps, c)
			matchedConstraints = append(matchedConstraints, "expected:"+c)
			continue
		}
		matchedPrefix := ""
		for _, p := range prefixes {
			if strings.HasPrefix(c, p) {
				matchedPrefix = p
				break
			}
		}
		if matchedPrefix != "" && (len(vocab) == 0 || vocab[c]) {
			validCaps = append(validCaps, c)
			matchedConstraints = append(matchedConstraints, "prefix:"+matchedPrefix)
			continue
		}
		rejectedTags = append(rejectedTags, c)
	}
	if len(validCaps) == 0 {
		return nil, fmt.Sprintf("UNDER_PROVISIONED_REJECTED: declared capabilities %v lack trusted task relevance constraints", rejectedTags)
	}

	// Verification 2: Verify ownership & integrity of any handed-off artifacts (no lock held).
	artifactRefs := extractStringSliceArg(args["artifact_refs"])
	var verifiedArtifacts []string
	seenArt := make(map[string]bool, len(artifactRefs))
	for _, ref := range artifactRefs {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" || seenArt[trimmed] {
			continue
		}
		seenArt[trimmed] = true
		if cfg.ArtifactVerifier != nil {
			if err := cfg.ArtifactVerifier.VerifyOwnedArtifact(cfg.LogicalSubtaskID, trimmed); err != nil {
				return nil, fmt.Sprintf("UNDER_PROVISIONED_REJECTED: artifact %q failed verification: %v", trimmed, err)
			}
		}
		verifiedArtifacts = append(verifiedArtifacts, trimmed)
	}

	// Verification 3: Per-capability set difference against union of all mounted business tools' EffectiveCapabilities.
	mountedCaps := make(map[string][]string) // cap -> []toolID
	for _, tool := range mountedBusinessTools {
		if tool.ComponentID == UnderProvisionedPrimitiveID {
			continue
		}
		for _, capTag := range tool.EffectiveCapabilities() {
			norm := strings.ToLower(strings.TrimSpace(capTag))
			if norm != "" {
				mountedCaps[norm] = append(mountedCaps[norm], tool.ComponentID)
			}
		}
	}

	var delta []string
	var covered []string
	coveringTools := make(map[string]bool)
	for _, c := range validCaps {
		if tools, ok := mountedCaps[c]; ok && len(tools) > 0 {
			covered = append(covered, c)
			for _, tid := range tools {
				coveringTools[tid] = true
			}
		} else {
			delta = append(delta, c)
		}
	}
	if len(delta) == 0 {
		toolNames := make([]string, 0, len(coveringTools))
		for tid := range coveringTools {
			toolNames = append(toolNames, tid)
		}
		sort.Strings(toolNames)
		return nil, fmt.Sprintf("UNDER_PROVISIONED_REJECTED: declared capabilities %v are already covered by mounted tools %v", covered, toolNames)
	}

	summary, _ := args["summary"].(string)
	execCopy := make([]ExecutedToolRecord, len(objectiveExecuted))
	copy(execCopy, objectiveExecuted)

	return &UnderProvisionedReport{
		VerifiedMissingCapabilities: delta,
		AlreadyCoveredCapabilities:  covered,
		MatchedTaskConstraints:      matchedConstraints,
		TaskRelevanceReason:         reason,
		VerifiedArtifactRefs:        verifiedArtifacts,
		ObjectiveExecutedTools:      execCopy,
		ModelAdvisorySummary:        strings.TrimSpace(summary),
	}, ""
}

func extractStringSliceArg(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func isValidCapabilityTag(tag string) bool {
	if len(tag) == 0 || len(tag) > 128 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		ch := tag[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' || ch == ':' {
			continue
		}
		return false
	}
	return true
}
