package registry

import (
	"context"
	"os"
	"sort"
	"strings"
)

// ComponentType identifies the pluggable component category.
type ComponentType string

const (
	ComponentTypeTool ComponentType = "TOOL"
)

// ComponentStatus tracks review lifecycle status.
type ComponentStatus string

const (
	StatusActive     ComponentStatus = "ACTIVE"
	StatusDeprecated ComponentStatus = "DEPRECATED"
	StatusPending    ComponentStatus = "PENDING_REVIEW"
)

// PermissionReq declares a single fine-grained permission required by a tool.
type PermissionReq struct {
	Domain     string `json:"domain"`      // filesystem | network | external_api | process
	Action     string `json:"action"`      // read | write | send | exec
	ScopeParam string `json:"scope_param"` // argument key carrying path/target, if any
}

// SecurityManifest is the human-reviewed security declaration of a component.
type SecurityManifest struct {
	PermissionsRequired     []PermissionReq `json:"permissions_required"`
	ExternalSideEffects     string          `json:"external_side_effects"`
	DefaultApprovalRequired bool            `json:"default_approval_required"`
	RiskLevel               string          `json:"risk_level"`                    // LOW | MEDIUM | HIGH | CRITICAL
	DataClassification      string          `json:"data_classification,omitempty"` // TRUSTED_INTERNAL | UNTRUSTED | SENSITIVE
}

// ToolRelations models deterministic graph relationships between tools.
type ToolRelations struct {
	Requires      []string `json:"requires,omitempty"`
	Complements   []string `json:"complements,omitempty"`
	Alternatives  []string `json:"alternatives,omitempty"`
	ConflictsWith []string `json:"conflicts_with,omitempty"`
}

// Preconditions defines static environment and model capability requirements.
type Preconditions struct {
	EnvCapabilities      []string `json:"env_capabilities,omitempty"`
	MinModelCapabilities []string `json:"min_model_capabilities,omitempty"`
}

// ResourceProfile estimates schema token cost and idempotency.
type ResourceProfile struct {
	SchemaTokenCost int  `json:"schema_token_cost"`
	Idempotent      bool `json:"idempotent"`
}

// IOContract carries JSON Schema maps for tool arguments and outputs.
type IOContract struct {
	InputSchema  map[string]any `json:"input_schema"`
	OutputSchema map[string]any `json:"output_schema,omitempty"`
}

// ComponentDescriptor is the immutable, human-reviewed contract of a registered component.
type ComponentDescriptor struct {
	SchemaVersion    string           `json:"schema_version"`
	ComponentID      string           `json:"component_id"`
	Version          string           `json:"version"`
	Type             ComponentType    `json:"type"`
	Status           ComponentStatus  `json:"status"`
	Summary          string           `json:"summary"`
	Capabilities     []string         `json:"capabilities"`
	IOContract       IOContract       `json:"io_contract"`
	Relations        ToolRelations    `json:"relations"`
	Preconditions    Preconditions    `json:"preconditions"`
	ResourceProfile  ResourceProfile  `json:"resource_profile"`
	SecurityManifest SecurityManifest `json:"security_manifest"`
}

// Ref returns the canonical versioned reference "component_id@version".
func (d ComponentDescriptor) Ref() string {
	return d.ComponentID + "@" + d.Version
}

// ToolSummary is the lightweight view exposed during Stage-2/3 candidate selection (no full I/O Schema).
type ToolSummary struct {
	ComponentID     string   `json:"component_id"`
	Version         string   `json:"version"`
	Summary         string   `json:"summary"`
	Capabilities    []string `json:"capabilities"`
	ArgNames        []string `json:"arg_names,omitempty"`
	RiskLevel       string   `json:"risk_level"`
	SchemaTokenCost int      `json:"schema_token_cost"`
}

// ToSummary projects a full descriptor into its lightweight summary view.
func (d ComponentDescriptor) ToSummary() ToolSummary {
	return ToolSummary{
		ComponentID:     d.ComponentID,
		Version:         d.Version,
		Summary:         d.Summary,
		Capabilities:    append([]string(nil), d.Capabilities...),
		ArgNames:        d.InputArgNames(),
		RiskLevel:       d.SecurityManifest.RiskLevel,
		SchemaTokenCost: d.ResourceProfile.SchemaTokenCost,
	}
}

// InputArgNames returns the sorted parameter names declared in io_contract.input_schema.properties.
func (d ComponentDescriptor) InputArgNames() []string {
	props, ok := d.IOContract.InputSchema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil
	}
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// EffectiveCapabilities returns declared capabilities plus audited permission-derived implicit
// capabilities (e.g. filesystem read/write) without altering the frozen descriptor hash.
func (d ComponentDescriptor) EffectiveCapabilities() []string {
	seen := make(map[string]bool, len(d.Capabilities)+2)
	out := make([]string, 0, len(d.Capabilities)+2)
	add := func(capTag string) {
		trimmed := strings.TrimSpace(capTag)
		if trimmed == "" {
			return
		}
		lower := strings.ToLower(trimmed)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, trimmed)
		}
	}
	for _, c := range d.Capabilities {
		add(c)
	}
	// Derive file.read / file.write from audited filesystem permissions, excluding pure metadata tools (file.list / file.stat).
	isMetadataOnly := len(d.Capabilities) > 0
	for _, c := range d.Capabilities {
		cl := strings.ToLower(strings.TrimSpace(c))
		if cl != "file.list" && cl != "file.stat" {
			isMetadataOnly = false
			break
		}
	}
	for _, perm := range d.SecurityManifest.PermissionsRequired {
		if perm.Domain != "filesystem" {
			continue
		}
		if perm.Action == "read" && !isMetadataOnly {
			add("file.read")
		}
		if perm.Action == "write" {
			add("file.write")
		}
	}
	return out
}

// ValidatedWriteTarget holds immutable canonical target info verified by PEP before dispatch.
type ValidatedWriteTarget struct {
	ParamName    string
	CanonicalRel string
	CanonicalKey string
	AbsRealPath  string
}

// ScopedFileWriter binds directory walk, read-only open, temp file creation, and atomic replace
// to OS kernel directory/file handles so handlers cannot drift from PEP-validated paths.
type ScopedFileWriter interface {
	WriteFileAtomic(paramName string, data []byte, perm os.FileMode) error
	OpenValidatedReadOnly(paramName string) (*os.File, error)
}

// HandlerBinding binds an executable ToolHandler with non-descriptor execution metadata.
// It is excluded from ComponentDescriptor serialization and frozen snapshot hashing.
type HandlerBinding struct {
	Handler            ToolHandler
	ScopedWriteAdapted bool
}

// ToolExecutionContext carries scoped workspace, trace, and lease fencing metadata into a tool handler.
type ToolExecutionContext struct {
	RunID               string
	WorkspaceDir        string
	HolderID            string
	FencingToken        int64
	ValidatedTargets    map[string]ValidatedWriteTarget
	ScopedWriter        ScopedFileWriter
	RequireScopedWriter bool
}

// ToolOutput is the structured result returned by an executable tool handler.
// Runtime always marks tool outputs as UNTRUSTED_DATA before feeding back to the model.
type ToolOutput struct {
	MemoryPayload          bool                      `json:"-"`
	Data                   map[string]any            `json:"data"`
	ArtifactRefs           []string                  `json:"artifact_refs,omitempty"`
	TaintLabels            []string                  `json:"taint_labels,omitempty"`
	WorkingMemoryIngresses []WorkingMemoryIngressRef `json:"-"`
}

// WorkingMemoryIngressRef carries ephemeral source information within a tool result.
type WorkingMemoryIngressRef struct {
	Channel, WorkingKey, ContentSHA256, ProcessNonce string
	WorkingVersion                                   int64
	PlaintextLiterals                                []string `json:"-"`
}

// ToolHandler is the executable function bound to a registered component_id@version.
type ToolHandler func(ctx context.Context, args map[string]any, execCtx ToolExecutionContext) (ToolOutput, error)

// PermissionGrant represents a single allowed (domain, action, scopePrefixes) tuple.
type PermissionGrant struct {
	Domain        string   `json:"domain"`
	Action        string   `json:"action"`
	ScopePrefixes []string `json:"scope_prefixes,omitempty"` // relative to workspace root, e.g. ["dir_a", "data"]
}

// AuthorizationScope is the delegatable permission ceiling for filtering and policy derivation.
type AuthorizationScope struct {
	Grants []PermissionGrant `json:"grants"`
}

// AllowsPermission checks whether the authorization scope permits a required (domain, action).
func (a AuthorizationScope) AllowsPermission(domain, action string) bool {
	for _, g := range a.Grants {
		if g.Domain == domain && g.Action == action {
			return true
		}
	}
	return false
}

// RecallResult preserves both raw Top-K ranking and the complement-expanded display list (for HYP-02b).
type RecallResult struct {
	FullRankedIDs []string              `json:"full_ranked_ids"`
	RawTopKIDs    []string              `json:"raw_top_k_ids"`
	ExpandedIDs   []string              `json:"expanded_ids"`
	Candidates    []ComponentDescriptor `json:"candidates"`
}
