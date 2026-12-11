package assembly

import (
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"time"
)

// AgentRequirements is the abstract capability request inferred by the LLM (no concrete component IDs).
type AgentRequirements struct {
	RequiredCapabilities []string `json:"required_capabilities"`
	Constraints          []string `json:"constraints,omitempty"`
	IntentSummary        string   `json:"intent_summary"`
}

// ErrorCode enumerates deterministic assembly rejection reasons (spec.md v0.1.6).
type ErrorCode string

const (
	ErrInsufficientTools  ErrorCode = "ASM_INSUFFICIENT_TOOLS"
	ErrConflict           ErrorCode = "ASM_CONFLICT"
	ErrToolBudgetExceeded ErrorCode = "ASM_TOOL_BUDGET_EXCEEDED"
	ErrIncompatibleModel  ErrorCode = "ASM_INCOMPATIBLE_MODEL"
	ErrModelInference     ErrorCode = "ASM_MODEL_ERROR"
	ErrPolicyDenied       ErrorCode = "SEC_POLICY_DENIED"
)

// AssemblyError is returned on any rejected assembly path, always linked with AssemblyDecisionTrace.
type AssemblyError struct {
	Code                  ErrorCode             `json:"code"`
	Message               string                `json:"message"`
	MissingCapabilities   []string              `json:"missing_capabilities,omitempty"`
	MissingDependencies   []string              `json:"missing_dependencies,omitempty"`
	ConflictingComponents [][2]string           `json:"conflicting_components,omitempty"`
	OffendingTools        []string              `json:"offending_tools,omitempty"`
	BudgetDeltaTokens     int                   `json:"budget_delta_tokens,omitempty"`
	Trace                 AssemblyDecisionTrace `json:"trace"`
}

func (e *AssemblyError) Error() string {
	return string(e.Code) + ": " + e.Message
}

// AssemblyDecisionTrace records every step of an assembly attempt (both success and rejection).
// Production code intentionally omits feasibility_scope or ground-truth attribution (handled offline in bench/report).
type AssemblyDecisionTrace struct {
	ModelSelection              *memory.ModelSelectionDecision `json:"model_selection,omitempty"`
	AssemblyModelSelection      *memory.ModelSelectionDecision `json:"assembly_model_selection,omitempty"`
	Variant                     string                         `json:"variant,omitempty"`
	RegistrySnapshotID          string                         `json:"registry_snapshot_id"`
	AllowedPoolIDs              []string                       `json:"allowed_pool_ids"`
	Requirements                AgentRequirements              `json:"requirements"`
	FullRankedIDs               []string                       `json:"full_ranked_ids"`
	RawTopKIDs                  []string                       `json:"raw_top_k_ids"`
	DisplayedCandidates         []string                       `json:"displayed_candidates"`
	LLMPickIDs                  []string                       `json:"llm_pick_ids"`
	LLMPickReason               string                         `json:"llm_pick_reason,omitempty"`
	AutoAddedRequires           []string                       `json:"auto_added_requires,omitempty"`
	AutoAddedCoverage           []string                       `json:"auto_added_coverage,omitempty"`
	UnmatchedCapabilityWarnings []string                       `json:"unmatched_capability_warnings,omitempty"`
	FinalToolIDs                []string                       `json:"final_tool_ids,omitempty"`
	TotalSchemaTokens           int                            `json:"total_schema_tokens"`
	StepFinishReasons           map[string]string              `json:"step_finish_reasons,omitempty"`
	Retries                     int                            `json:"retries,omitempty"`
	FailedStage                 string                         `json:"failed_stage,omitempty"`
	RejectionReason             string                         `json:"rejection_reason,omitempty"`
	AssemblyUsage               runtime.UsageMetrics           `json:"assembly_usage"`
	AssemblyDuration            time.Duration                  `json:"assembly_duration"`
}

// AssemblyOutcome holds either a frozen AgentSpec + EffectivePolicy or a structured AssemblyError.
type AssemblyOutcome struct {
	Spec   *runtime.AgentSpec
	Policy *runtime.EffectivePolicy
	Trace  AssemblyDecisionTrace
	Err    *AssemblyError
}

// LLMPick is the structured JSON output returned by the selector model.
type LLMPick struct {
	ToolIDs []string `json:"tool_ids"`
	Reason  string   `json:"reason"`
}

// CandidateView helper for prompt serialization.
type CandidateView struct {
	Tools []registry.ToolSummary `json:"tools"`
}
