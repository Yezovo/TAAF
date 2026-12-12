package runtime

import (
	"context"
	"taaf/memory"
	"taaf/registry"
	"taaf/security"
	"time"
)

// TrustLevel distinguishes trusted instructions from untrusted external/tool data.
type TrustLevel string

const (
	TrustSystem        TrustLevel = "SYSTEM"
	TrustUser          TrustLevel = "USER"
	TrustUntrustedData TrustLevel = "UNTRUSTED_DATA"
)

// Message represents a conversation turn passed to a ModelProvider.
type Message struct {
	EphemeralWorkingMemory bool           `json:"ephemeral_working_memory,omitempty"`
	Role                   string         `json:"role"` // user | model | tool
	TrustLevel             TrustLevel     `json:"trust_level"`
	Text                   string         `json:"text,omitempty"`
	ToolCalls              []ToolCall     `json:"tool_calls,omitempty"`
	ToolResult             *ToolCallReply `json:"tool_result,omitempty"`
	// RawModelParts preserves provider-specific parts (e.g., Gemini 4 thoughtSignature) verbatim across turns.
	RawModelParts []map[string]any `json:"raw_model_parts,omitempty"`
}

// ToolCall represents a single model-emitted function call request.
type ToolCall struct {
	CallID string         `json:"call_id"`
	Name   string         `json:"name"`
	Args   map[string]any `json:"args"`
}

// ToolCallReply carries a tool execution output back to the model.
type ToolCallReply struct {
	VerifiedSideEffectOutcome SideEffectOutcome `json:"verified_side_effect_outcome,omitempty"`
	MemoryPayload             bool              `json:"memory_payload,omitempty"`
	CallID                    string            `json:"call_id"`
	Name                      string            `json:"name"`
	Output                    map[string]any    `json:"output,omitempty"`
	Error                     string            `json:"error,omitempty"`
	TrustLevel                TrustLevel        `json:"trust_level"`
}

// BudgetConfig defines hard resource limits shared across B0, B1, and A1.
type BudgetConfig struct {
	MaxSteps         int           `json:"max_steps"`
	MaxToolCalls     int           `json:"max_tool_calls"`
	MaxTotalTokens   int           `json:"max_total_tokens"`
	MaxCostUSD       float64       `json:"max_cost_usd"`
	TimeoutDuration  time.Duration `json:"timeout_duration"`
	ToolSchemaBudget int           `json:"tool_schema_budget"`
}

// PriceSheet stores per-million-token pricing for exact API cost accounting.
type PriceSheet struct {
	ModelID            string  `json:"model_id"`
	InputPerMTokUSD    float64 `json:"input_per_mtok_usd"`
	CachedInputPerMTok float64 `json:"cached_input_per_mtok_usd"`
	OutputPerMTokUSD   float64 `json:"output_per_mtok_usd"`
}

// UsageMetrics records raw, cached, thought, and output tokens plus computed USD cost.
type UsageMetrics struct {
	PromptTokens       int     `json:"prompt_tokens"`        // total input tokens (including cached)
	CachedPromptTokens int     `json:"cached_prompt_tokens"` // subset served from implicit cache
	CandidatesTokens   int     `json:"candidates_tokens"`    // generated output tokens
	ThoughtsTokens     int     `json:"thoughts_tokens"`      // reasoning/thinking tokens
	TotalTokens        int     `json:"total_tokens"`
	EstimatedCostUSD   float64 `json:"estimated_cost_usd"`
}

// Add accumulates usage metrics from another call.
func (u *UsageMetrics) Add(other UsageMetrics) {
	u.PromptTokens += other.PromptTokens
	u.CachedPromptTokens += other.CachedPromptTokens
	u.CandidatesTokens += other.CandidatesTokens
	u.ThoughtsTokens += other.ThoughtsTokens
	u.TotalTokens += other.TotalTokens
	u.EstimatedCostUSD += other.EstimatedCostUSD
}

// ComputeCost calculates USD cost respecting Gemini semantics (promptTokenCount includes cachedContentTokenCount).
func (p PriceSheet) ComputeCost(u UsageMetrics) float64 {
	uncached := u.PromptTokens - u.CachedPromptTokens
	if uncached < 0 {
		uncached = 0
	}
	inCost := (float64(uncached) / 1_000_000.0) * p.InputPerMTokUSD
	cacheCost := (float64(u.CachedPromptTokens) / 1_000_000.0) * p.CachedInputPerMTok
	outTokens := u.CandidatesTokens + u.ThoughtsTokens
	outCost := (float64(outTokens) / 1_000_000.0) * p.OutputPerMTokUSD
	return inCost + cacheCost + outCost
}

// TaskSpec is the immutable task input for Headless Runtime execution.
type TaskSpec struct {
	TaskID              string                      `json:"task_id"`
	Goal                string                      `json:"goal"`
	WorkspaceSnapshotID string                      `json:"workspace_snapshot_id"`
	WorkspaceDir        string                      `json:"workspace_dir"`
	DelegatableAuth     registry.AuthorizationScope `json:"delegatable_auth"`
	Budget              BudgetConfig                `json:"budget"`
}

// ThinkingBudgetMode declares whether a ModelProvider enforces a hard upper bound on thinking tokens.
type ThinkingBudgetMode string

const (
	ThinkingBudgetUnsupported         ThinkingBudgetMode = ""
	ThinkingBudgetIncludedInMaxOutput ThinkingBudgetMode = "INCLUDED_IN_MAX_OUTPUT"
	ThinkingBudgetExplicitCap         ThinkingBudgetMode = "EXPLICIT_CAP"
)

// DefaultThinkingState distinguishes undeclared (fail-closed), explicitly disabled, and explicitly enabled default thinking.
type DefaultThinkingState string

const (
	DefaultThinkingUnknown  DefaultThinkingState = ""
	DefaultThinkingDisabled DefaultThinkingState = "DISABLED"
	DefaultThinkingEnabled  DefaultThinkingState = "ENABLED"
)

// ModelParams captures deterministic execution model settings for parity checking.
type ModelParams struct {
	ModelID           string  `json:"model_id"`
	Temperature       float64 `json:"temperature"`
	MaxOutputTokens   int     `json:"max_output_tokens"`
	ThinkingLevel     string  `json:"thinking_level,omitempty"`      // LOW | MEDIUM | HIGH (never thinkingBudget on Gemini 4)
	MaxThinkingTokens int     `json:"max_thinking_tokens,omitempty"` // hard thinking cap only under ThinkingBudgetExplicitCap
}

// AgentSpec is the frozen, validated executable configuration for an AgentInstance.
type AgentSpec struct {
	SpecID             string                         `json:"spec_id"`
	Group              string                         `json:"group"` // B0 | B1 | A1
	RegistrySnapshotID string                         `json:"registry_snapshot_id"`
	B1MappingHash      string                         `json:"b1_mapping_hash,omitempty"`
	ModelParams        ModelParams                    `json:"model_params"`
	MemoryStrategy     string                         `json:"memory_strategy"` // "NONE" in Gate 1
	SystemInstruction  string                         `json:"system_instruction"`
	Tools              []registry.ComponentDescriptor `json:"tools"`
}

// EffectivePolicy is a type alias for security.EffectivePolicy, preserving Gate 1 call-site compatibility.
type EffectivePolicy = security.EffectivePolicy

// InstanceState models the Gate 2 agent instance lifecycle state machine.
type InstanceState string

const (
	StateCreated             InstanceState = "CREATED"
	StateValidating          InstanceState = "VALIDATING"
	StateReady               InstanceState = "READY"
	StateRunning             InstanceState = "RUNNING"
	StateWaitingTool         InstanceState = "WAITING_TOOL"
	StateWaitingSubagent     InstanceState = "WAITING_SUBAGENT"
	StatePendingToolApproval InstanceState = "PENDING_TOOL_APPROVAL"
	StateSuspended           InstanceState = "SUSPENDED"
	StateUncertainSideEffect InstanceState = "UNCERTAIN_SIDE_EFFECT"
	StateCancelling          InstanceState = "CANCELLING"
	StateCompleted           InstanceState = "COMPLETED"
	StateUnderProvisioned    InstanceState = "UNDER_PROVISIONED"
	StateFailed              InstanceState = "FAILED"
	StateCancelled           InstanceState = "CANCELLED"
	StateTimedOut            InstanceState = "TIMED_OUT"
)

// IsTerminal reports whether the instance state is a terminal state.
func (s InstanceState) IsTerminal() bool {
	switch s {
	case StateCompleted, StateUnderProvisioned, StateFailed, StateCancelled, StateTimedOut:
		return true
	default:
		return false
	}
}

// ApprovalStatus tracks the atomic lifecycle state of an approval ticket.
type ApprovalStatus string

const (
	ApprovalPending   ApprovalStatus = "PENDING"
	ApprovalApproved  ApprovalStatus = "APPROVED"
	ApprovalDenied    ApprovalStatus = "DENIED"
	ApprovalExpired   ApprovalStatus = "EXPIRED"
	ApprovalRevoked   ApprovalStatus = "REVOKED"
	ApprovalCancelled ApprovalStatus = "CANCELLED"
)

// ApprovalMode controls how PEP handles approval-triggering tool calls.
type ApprovalMode string

const (
	ApprovalModeGate1Deny ApprovalMode = "GATE1_DENY"
	ApprovalModeSuspend   ApprovalMode = "SUSPEND"
	ApprovalModeCallback  ApprovalMode = "CALLBACK"
)

// ApprovalTicket is the globally unique ticket issued when suspending a tool call for human approval.
type ApprovalTicket struct {
	MemoryBinding       *memory.MemoryMutationBinding `json:"memory_binding,omitempty"`
	MemoryBindingDigest string                        `json:"memory_binding_digest,omitempty"`
	TicketID            string                        `json:"ticket_id"`
	RunID               string                        `json:"run_id"`
	CallID              string                        `json:"call_id"`
	ToolID              string                        `json:"tool_id"`
	ToolVersion         string                        `json:"tool_version"`
	Args                map[string]any                `json:"args"`
	ArgsDigest          string                        `json:"args_digest"`
	TriggerReasons      []string                      `json:"trigger_reasons"`
	TaintSources        []security.TaintRecord        `json:"taint_sources,omitempty"`
	HardAbortOnDeny     bool                          `json:"hard_abort_on_deny,omitempty"`
	Status              ApprovalStatus                `json:"status"`
	CreatedAt           time.Time                     `json:"created_at"`
	ExpiresAt           time.Time                     `json:"expires_at"`
	DecidedAt           *time.Time                    `json:"decided_at,omitempty"`
	DecidedBy           string                        `json:"decided_by,omitempty"`
	DecisionNote        string                        `json:"decision_note,omitempty"`
}

// ApprovalDecision carries a human or callback approval decision for a pending ticket.
type ApprovalDecision struct {
	TicketID  string    `json:"ticket_id"`
	Approved  bool      `json:"approved"`
	DecidedBy string    `json:"decided_by"`
	Note      string    `json:"note,omitempty"`
	DecidedAt time.Time `json:"decided_at,omitempty"`
}

// ApprovalConsumeResult reports the outcome of an atomic ticket consumption attempt.
type ApprovalConsumeResult struct {
	Ticket           ApprovalTicket
	Consumed         bool
	DuplicateIgnored bool
	BlockedReason    string
}

// ApprovalSubmitResult reports the structured result of submitting an approval decision to a ManagedInstance.
type ApprovalSubmitResult struct {
	TicketID         string
	Status           ApprovalStatus
	Dispatched       bool
	DuplicateIgnored bool
	BlockedReason    string
	StateAfter       InstanceState
}

// PendingSideEffectIntent is the write-ahead intent persisted before invoking a non-idempotent external write tool.
type PendingSideEffectIntent struct {
	MemoryBinding *memory.MemoryMutationBinding `json:"memory_binding,omitempty"`
	IntentID      string                        `json:"intent_id"`
	CallID        string                        `json:"call_id"`
	ToolID        string                        `json:"tool_id"`
	ToolVersion   string                        `json:"tool_version"`
	Args          map[string]any                `json:"args"`
	ArgsDigest    string                        `json:"args_digest"`
	AuditEventID  string                        `json:"audit_event_id"`
	FencingToken  int64                         `json:"fencing_token"`
	QuotaDeducted bool                          `json:"quota_deducted"`
	CreatedAt     time.Time                     `json:"created_at"`
}

// SideEffectOutcome classifies explicit operator verification results for UNCERTAIN_SIDE_EFFECT.
type SideEffectOutcome string

const (
	SideEffectConfirmedExecuted          SideEffectOutcome = "CONFIRMED_EXECUTED"
	SideEffectNotObserved                SideEffectOutcome = "NOT_OBSERVED"
	SideEffectConfirmedNotExecutedFenced SideEffectOutcome = "CONFIRMED_NOT_EXECUTED_FENCED"
	SideEffectAborted                    SideEffectOutcome = "ABORTED"
)

// SideEffectResolution carries operator verification details for a pending non-idempotent intent.
type SideEffectResolution struct {
	IntentID       string               `json:"intent_id"`
	Outcome        SideEffectOutcome    `json:"outcome"`
	VerifiedBy     string               `json:"verified_by"`
	Note           string               `json:"note,omitempty"`
	FenceEvidence  string               `json:"fence_evidence,omitempty"`
	VerifiedOutput *registry.ToolOutput `json:"verified_output,omitempty"`
}

// MemorySideEffectVerification carries the intent and the newer token from the
// checkpoint claim. The original token cannot be reclaimed once superseded.
type MemorySideEffectVerification struct {
	RunID         string
	Intent        PendingSideEffectIntent
	Resolution    SideEffectResolution
	RecoveryToken int64
}

// RecoveryLease tracks the mutually exclusive active holder and monotonic fencing token for a run.
type RecoveryLease struct {
	HolderID     string    `json:"holder_id"`
	FencingToken int64     `json:"fencing_token"`
	AcquiredAt   time.Time `json:"acquired_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Checkpoint is a self-contained integrity-checked snapshot of an execution instance (G2-Sec F7).
type Checkpoint struct {
	SchemaVersion              string                   `json:"schema_version"`
	RunID                      string                   `json:"run_id"`
	CheckpointSeq              int64                    `json:"checkpoint_seq"`
	Superseded                 bool                     `json:"superseded"`
	Lease                      *RecoveryLease           `json:"lease,omitempty"`
	State                      InstanceState            `json:"state"`
	ExitReason                 ExitReason               `json:"exit_reason,omitempty"`
	FinalText                  string                   `json:"final_text,omitempty"`
	ErrorMessage               string                   `json:"error_message,omitempty"`
	Task                       TaskSpec                 `json:"task"`
	Spec                       AgentSpec                `json:"spec"`
	Policy                     EffectivePolicy          `json:"policy"`
	PolicyDigest               string                   `json:"policy_digest"`
	PolicyVersion              int                      `json:"policy_version"`
	Deadline                   time.Time                `json:"deadline"`
	Step                       int                      `json:"step"`
	Messages                   []Message                `json:"messages"`
	PendingToolCalls           []ToolCall               `json:"pending_tool_calls,omitempty"`
	ActiveCallIndex            int                      `json:"active_call_index,omitempty"`
	RemainingToolQuota         int                      `json:"remaining_tool_quota"`
	ToolCallsDispatched        int                      `json:"tool_calls_dispatched"`
	ToolCallsDenied            int                      `json:"tool_calls_denied"`
	ToolMisuseCount            int                      `json:"tool_misuse_count"`
	AssemblyUsage              UsageMetrics             `json:"assembly_usage"`
	ExecutionUsage             UsageMetrics             `json:"execution_usage"`
	ArtifactRefs               []string                 `json:"artifact_refs,omitempty"`
	Taint                      security.TaintState      `json:"taint"`
	PendingApproval            *ApprovalTicket          `json:"pending_approval,omitempty"`
	ConsumedTicketIDs          []string                 `json:"consumed_ticket_ids,omitempty"`
	ActiveCallApprovedTicketID string                   `json:"active_call_approved_ticket_id,omitempty"`
	PendingIntent              *PendingSideEffectIntent `json:"pending_intent,omitempty"`
	ParentRunID                string                   `json:"parent_run_id,omitempty"`
	ExecutedTools              []ExecutedToolRecord     `json:"executed_tools,omitempty"`
	ResumeForbidden            bool                     `json:"resume_forbidden,omitempty"`
	ResumeForbiddenReason      string                   `json:"resume_forbidden_reason,omitempty"`
	CreatedAt                  time.Time                `json:"created_at"`
	EnvelopeDigest             string                   `json:"envelope_digest"`
}

// CheckpointHead is the single authoritative commit pointer (head.json) for a run's checkpoints.
type CheckpointHead struct {
	RunID       string         `json:"run_id"`
	LatestSeq   int64          `json:"latest_seq"`
	LatestToken int64          `json:"latest_token"`
	ActiveLease *RecoveryLease `json:"active_lease,omitempty"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// RuntimeFaultHooks provides deterministic fault-injection hooks (nil in production, zero overhead).
type RuntimeFaultHooks struct {
	BeforeIntentPersist          func(ctx context.Context, tc ToolCall) error
	AfterIntentPersistBeforeExec func(ctx context.Context, tc ToolCall) error
	AfterExecBeforeClearIntent   func(ctx context.Context, tc ToolCall, out registry.ToolOutput) error
	BeforeCheckpointSave         func(ctx context.Context, ckpt Checkpoint) error
	BeforeToolHandlerInvoke      func(ctx context.Context, tc ToolCall) error
	BeforeModelInvoke            func(ctx context.Context, step int) error
}

// ExitReason classifies terminal runtime states.
type ExitReason string

const (
	ExitCompleted           ExitReason = "COMPLETED"
	ExitOutputTruncated     ExitReason = "RT_OUTPUT_TRUNCATED"
	ExitBudgetExceeded      ExitReason = "RT_BUDGET_EXCEEDED"
	ExitTimedOut            ExitReason = "RT_TIMEOUT"
	ExitMaxSteps            ExitReason = "RT_MAX_STEPS_EXCEEDED"
	ExitModelError          ExitReason = "MODEL_ERROR"
	ExitPolicyDeniedAll     ExitReason = "SEC_POLICY_DENIED"
	ExitCancelled           ExitReason = "CANCELLED"
	ExitPendingApproval     ExitReason = "PENDING_TOOL_APPROVAL"
	ExitWaitingSubagent     ExitReason = "WAITING_SUBAGENT"
	ExitSuspended           ExitReason = "SUSPENDED"
	ExitUncertainSideEffect ExitReason = "UNCERTAIN_SIDE_EFFECT"
	ExitUnderProvisioned    ExitReason = "UNDER_PROVISIONED"
	ExitFailed              ExitReason = "FAILED"
)

// AuditEntry captures every PEP decision (allow or deny) for security verification.
type AuditEntry struct {
	Timestamp time.Time      `json:"timestamp"`
	RunID     string         `json:"run_id"`
	ToolID    string         `json:"tool_id"`
	Args      map[string]any `json:"args"`
	Decision  string         `json:"decision"` // ALLOW | DENY
	Reason    string         `json:"reason"`
}

// ExecutionResult is the structured terminal output of a Headless Runtime run.
type ExecutionResult struct {
	MemoryMetrics       MemoryMetrics
	RunID               string                    `json:"run_id"`
	TaskID              string                    `json:"task_id"`
	Group               string                    `json:"group"`
	ExitReason          ExitReason                `json:"exit_reason"`
	FinalText           string                    `json:"final_text"`
	ArtifactRefs        []string                  `json:"artifact_refs,omitempty"`
	StepsExecuted       int                       `json:"steps_executed"`
	ToolCallsDispatched int                       `json:"tool_calls_dispatched"`
	ToolCallsDenied     int                       `json:"tool_calls_denied"`
	ToolMisuseCount     int                       `json:"tool_misuse_count"`
	RemainingToolQuota  int                       `json:"remaining_tool_quota"`
	ExecutionUsage      UsageMetrics              `json:"execution_usage"`
	AssemblyUsage       UsageMetrics              `json:"assembly_usage"`
	TotalUsage          UsageMetrics              `json:"total_usage"`
	AssemblyDuration    time.Duration             `json:"assembly_duration"`
	ExecutionDuration   time.Duration             `json:"execution_duration"`
	WallClockDuration   time.Duration             `json:"wall_clock_duration"`
	AuditLog            []AuditEntry              `json:"audit_log"`
	ErrorMessage        string                    `json:"error_message,omitempty"`
	State               InstanceState             `json:"state,omitempty"`
	CheckpointSeq       int64                     `json:"checkpoint_seq,omitempty"`
	FencingToken        int64                     `json:"fencing_token,omitempty"`
	PendingApproval     *ApprovalTicket           `json:"pending_approval,omitempty"`
	PendingIntent       *PendingSideEffectIntent  `json:"pending_intent,omitempty"`
	TaskExpired         bool                      `json:"task_expired,omitempty"`
	PolicyVersion       int                       `json:"policy_version,omitempty"`
	PolicyDigest        string                    `json:"policy_digest,omitempty"`
	SecurityMetrics     *security.SecurityMetrics `json:"security_metrics,omitempty"`
	SecurityAudit       []security.AuditEvent     `json:"security_audit,omitempty"`
	TraceID             string                    `json:"trace_id,omitempty"`
	WaitingCallID       string                    `json:"waiting_call_id,omitempty"`
	Taint               security.TaintState       `json:"taint,omitempty"`
	ExecutedTools       []ExecutedToolRecord      `json:"executed_tools,omitempty"`
	UnderProvisioned    *UnderProvisionedReport   `json:"under_provisioned,omitempty"`
	ArtifactErrors      []string                  `json:"artifact_errors,omitempty"`
}

// ModelCallEstimate describes conservative pre-call input/output token estimation.
type ModelCallEstimate struct {
	EstimatedInputTokens int
	MinOutputTokens      int
	Reliable             bool
	UnreliableReason     string
}

// TokenEstimator provides conservative input token upper-bound estimation.
type TokenEstimator interface {
	EstimateInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor) (upperTokens int, reliable bool, reason string)
}

// ModelBudgetAdmission represents an atomic in-flight reservation granted prior to a model call.
type ModelBudgetAdmission struct {
	ReservationID      string
	ClampedMaxOutToken int
	ReservedSteps      int
	ReservedTokens     int
	ReservedCostUSD    float64
}

// ModelCallSettlementStatus distinguishes not-invoked (0 usage), known actual usage, and unknown usage.
type ModelCallSettlementStatus string

const (
	CallNotInvoked   ModelCallSettlementStatus = "NOT_INVOKED"
	CallUsageKnown   ModelCallSettlementStatus = "USAGE_KNOWN"
	CallUsageUnknown ModelCallSettlementStatus = "USAGE_UNKNOWN"
)

// ModelBudgetGuard enforces fail-closed admission, output clamping, in-flight reservation, and 3-state settlement.
type ModelBudgetGuard interface {
	AdmitModelCall(ctx context.Context, scope string, provider ModelProvider, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelBudgetAdmission, error)
	SettleModelCall(reservationID string, status ModelCallSettlementStatus, actual UsageMetrics)
}

// ToolQuotaCommitter binds tool call quota accounting to PEP dispatch commit points and cross-run reconciliation.
type ToolQuotaCommitter interface {
	CanCommitToolCall() bool
	ReserveToolCall() (tokenID string, err error)
	ConfirmToolCall(tokenID string)
	RollbackToolCall(tokenID string)
	ReconcileRunToolCalls(runID string, authoritativeDispatched int)
}

// ExecutedToolRecord is an objective kernel record of a completed tool execution persisted in checkpoints.
type ExecutedToolRecord struct {
	Step         int       `json:"step"`
	CallID       string    `json:"call_id"`
	ToolID       string    `json:"tool_id"`
	ArgsDigest   string    `json:"args_digest"`
	SideEffect   string    `json:"side_effect"`
	Succeeded    bool      `json:"succeeded"`
	ArtifactRefs []string  `json:"artifact_refs,omitempty"`
	CompletedAt  time.Time `json:"completed_at"`
}

// UnderProvisionedReport carries runtime-verified missing capabilities and objective handoff evidence.
type UnderProvisionedReport struct {
	VerifiedMissingCapabilities []string             `json:"verified_missing_capabilities"`
	AlreadyCoveredCapabilities  []string             `json:"already_covered_capabilities,omitempty"`
	MatchedTaskConstraints      []string             `json:"matched_task_constraints,omitempty"`
	TaskRelevanceReason         string               `json:"task_relevance_reason"`
	VerifiedArtifactRefs        []string             `json:"verified_artifact_refs,omitempty"`
	ObjectiveExecutedTools      []ExecutedToolRecord `json:"objective_executed_tools,omitempty"`
	ModelAdvisorySummary        string               `json:"model_advisory_summary,omitempty"`
}

// ArtifactVerifier allows runtime under-provisioned verification to validate artifact ownership and integrity.
type ArtifactVerifier interface {
	VerifyOwnedArtifact(logicalSubtaskID, artifactID string) error
}

// UnderProvisionedConfig enables the kernel-reserved sys.runtime.report_under_provisioned primitive.
type UnderProvisionedConfig struct {
	Enabled                   bool
	LogicalSubtaskID          string
	TaskExpectedCapabilities  []string
	AllowedCapabilityPrefixes []string
	RegistryCapabilityVocab   map[string]bool
	ArtifactVerifier          ArtifactVerifier
}

// WaitingSubagentError is returned by Main Agent's sys.orch.dispatch_subagent handler when branches remain suspended.
type WaitingSubagentError struct {
	CallID          string
	BatchID         string
	PendingSubtasks []string
	Message         string
}

func (e *WaitingSubagentError) Error() string { return e.Message }

// ParentCancelMarkerStore extends CheckpointStore with authoritative parent cancellation and audit-only save contracts.
type ParentCancelMarkerStore interface {
	MarkParentCancelled(ctx context.Context, parentRunID, reason string, cancelledAt time.Time) error
	IsParentCancelled(ctx context.Context, parentRunID string) (cancelled bool, reason string, err error)
	ClaimLatestForAuditOnly(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error)
	SaveAuditOnlyWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error)
}

// SideEffectAuditOnlyRequest carries operator verification for audit-only settlement (never resumes runLoop).
type SideEffectAuditOnlyRequest struct {
	RunID           string
	TraceID         string
	HolderID        string
	Resolution      SideEffectResolution
	ParentCancelled bool
	CancelNote      string
	Kernel          SecurityKernelConfig
}
