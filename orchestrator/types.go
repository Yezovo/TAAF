package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"taaf/assembly"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"time"
)

// Structured G2-Orch error codes.
const (
	ErrCodeDAGInvalid               = "ORCH_DAG_INVALID"
	ErrCodeDAGCycle                 = "ORCH_DAG_CYCLE"
	ErrCodeRouteForceL0Violation    = "ORCH_ROUTE_FORCE_L0_VIOLATION"
	ErrCodeRouteForceL2Violation    = "ORCH_ROUTE_FORCE_L2_VIOLATION"
	ErrCodeWriteConflict            = "ORCH_WRITE_CONFLICT"
	ErrCodeWriteTargetInvalid       = "ORCH_WRITE_TARGET_INVALID"
	ErrCodeIsolatedCopyInvalid      = "ORCH_ISOLATED_COPY_INVALID"
	ErrCodeUnadaptedWriteHandler    = "ORCH_UNADAPTED_WRITE_HANDLER"
	ErrCodeBudgetInsufficient       = "ORCH_BUDGET_INSUFFICIENT"
	ErrCodeMergeAuthRevoked         = "ORCH_MERGE_AUTH_REVOKED"
	ErrCodeMergeMultiFileUnsupport  = "ORCH_MERGE_MULTI_FILE_UNSUPPORTED"
	ErrCodeMergeConflict            = "ORCH_MERGE_CONFLICT"
	ErrCodeParentCancelled          = "ORCH_PARENT_CANCELLED"
	ErrCodeDepthExceeded            = "ORCH_DEPTH_EXCEEDED"
	ErrCodeReassemblyExhausted      = "ORCH_REASSEMBLY_EXHAUSTED"
	ErrCodeUncertainBlockReassembly = "ORCH_UNCERTAIN_SIDE_EFFECT_BLOCKS_REASSEMBLY"
	ErrCodeAuditWriteFailed         = "ORCH_AUDIT_WRITE_FAILED"
)

var (
	// ErrMergeConflict indicates the target directory changed relative to BaselineDigests before merge.
	ErrMergeConflict = errors.New(ErrCodeMergeConflict)
	// ErrMergeAuthRevoked indicates latest three-party authority no longer permits writing the merge target.
	ErrMergeAuthRevoked = errors.New(ErrCodeMergeAuthRevoked)
	// ErrMergeMultiFileUnsupported indicates isolated copy changed >1 target file (cannot atomically single-rename).
	ErrMergeMultiFileUnsupported = errors.New(ErrCodeMergeMultiFileUnsupport)
	// ErrWriteConflict indicates overlapping shared write reservation conflict under WriteConflictReject.
	ErrWriteConflict = errors.New(ErrCodeWriteConflict)
	// ErrIsolatedCopyInvalid indicates an isolated copy workspace failed physical isolation or ownership checks.
	ErrIsolatedCopyInvalid = errors.New(ErrCodeIsolatedCopyInvalid)
)

// OrchestrationError carries a machine-readable error code and message.
type OrchestrationError struct {
	Code    string
	Message string
	Err     error
}

func (e *OrchestrationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Code
}

func (e *OrchestrationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// RouteMode controls L0/L2 routing at the user orchestration entry (Spec F2).
type RouteMode string

const (
	RouteAuto    RouteMode = "AUTO"
	RouteForceL0 RouteMode = "FORCE_L0"
	RouteForceL2 RouteMode = "FORCE_L2"
)

// WriteConflictPolicy controls overlapping shared write target conflict handling (Spec F3).
type WriteConflictPolicy string

const (
	WriteConflictQueue  WriteConflictPolicy = "QUEUE"
	WriteConflictReject WriteConflictPolicy = "REJECT"
)

// SubtaskState models a logical subtask's lifecycle inside the orchestrator state table.
type SubtaskState string

const (
	SubtaskQueued              SubtaskState = "QUEUED"
	SubtaskBlockedByDeps       SubtaskState = "BLOCKED_BY_DEPS"
	SubtaskWaitingSlot         SubtaskState = "WAITING_SLOT"
	SubtaskWaitingWriteLease   SubtaskState = "WAITING_WRITE_LEASE"
	SubtaskAssembling          SubtaskState = "ASSEMBLING"
	SubtaskRunning             SubtaskState = "RUNNING"
	SubtaskPendingApproval     SubtaskState = "PENDING_TOOL_APPROVAL"
	SubtaskSuspended           SubtaskState = "SUSPENDED"
	SubtaskUncertainSideEffect SubtaskState = "UNCERTAIN_SIDE_EFFECT"
	SubtaskResuming            SubtaskState = "RESUMING"
	SubtaskCompleted           SubtaskState = "COMPLETED"
	SubtaskUnderProvisioned    SubtaskState = "UNDER_PROVISIONED"
	SubtaskDependencyFailed    SubtaskState = "DEPENDENCY_FAILED"
	SubtaskFailed              SubtaskState = "FAILED"
	SubtaskCancelled           SubtaskState = "CANCELLED"
	SubtaskLingering           SubtaskState = "CANCEL_LINGERING"
	SubtaskTimedOut            SubtaskState = "TIMED_OUT"
)

// IsTerminal reports whether the logical subtask has reached a terminal state for batch closure.
func (s SubtaskState) IsTerminal() bool {
	switch s {
	case SubtaskCompleted, SubtaskUnderProvisioned, SubtaskDependencyFailed,
		SubtaskFailed, SubtaskCancelled, SubtaskTimedOut:
		return true
	default:
		return false
	}
}

// IsPermanentNonSuccess reports whether an upstream subtask terminated permanently without succeeding.
func (s SubtaskState) IsPermanentNonSuccess() bool {
	switch s {
	case SubtaskFailed, SubtaskCancelled, SubtaskTimedOut, SubtaskUnderProvisioned, SubtaskDependencyFailed:
		return true
	default:
		return false
	}
}

// BudgetBucketMetrics captures single-accounted resource quantities for a budget bucket.
type BudgetBucketMetrics struct {
	Steps     int     `json:"steps"`
	ToolCalls int     `json:"tool_calls"`
	Tokens    int     `json:"tokens"`
	CostUSD   float64 `json:"cost_usd"`
}

// BudgetLedgerSnapshot reports all four non-overlapping root budget buckets for conservation assertions (Spec F4).
type BudgetLedgerSnapshot struct {
	RootTotal              runtime.BudgetConfig `json:"root_total"`
	MainSettled            BudgetBucketMetrics  `json:"main_settled"`
	MainInFlight           BudgetBucketMetrics  `json:"main_in_flight"`
	SettledSubtasks        BudgetBucketMetrics  `json:"settled_subtasks"`
	ActiveSubtasksReserved BudgetBucketMetrics  `json:"active_subtasks_reserved"`
	RemainingAllocatable   BudgetBucketMetrics  `json:"remaining_allocatable"`
	ActiveSubtaskCount     int                  `json:"active_subtask_count"`
	UnknownUsageCharged    int                  `json:"unknown_usage_charged"`
}

// WriteTargetSpec declares a shared write target or isolated-copy merge target (Spec F3).
type WriteTargetSpec struct {
	Domain      string `json:"domain"`
	ScopePrefix string `json:"scope_prefix"`
	Action      string `json:"action,omitempty"`
	// IsolatedCopy requests an orchestrator-created physically disjoint isolated copy when IsolatedCopyDir is empty.
	IsolatedCopy bool `json:"isolated_copy,omitempty"`
	// IsolatedCopyDir optionally specifies a pre-provisioned isolated copy directory, strictly verified to be
	// physically disjoint from WorkspaceDir and exclusive to this subtask before execution.
	IsolatedCopyDir string `json:"isolated_copy_dir,omitempty"`
}

// CanonicalWriteTarget is a normalized underlying write target used for conflict checks and policy clamping.
type CanonicalWriteTarget struct {
	Domain        string `json:"domain"`
	Action        string `json:"action"`
	RawScope      string `json:"raw_scope"`
	CanonicalPath string `json:"canonical_path"`
	CanonicalKey  string `json:"canonical_key"`
}

// SubtaskDispatchSpec defines a single logical subtask dispatched by Main Agent.
type SubtaskDispatchSpec struct {
	MemoryGrant               registry.AuthorizationScope  `json:"memory_grant,omitempty"`
	LogicalSubtaskID          string                       `json:"logical_subtask_id,omitempty"`
	Goal                      string                       `json:"goal"`
	RequiredCapabilities      []string                     `json:"required_capabilities,omitempty"`
	AllowedCapabilityPrefixes []string                     `json:"allowed_capability_prefixes,omitempty"`
	DependsOn                 []string                     `json:"depends_on,omitempty"`
	WriteTargets              []WriteTargetSpec            `json:"write_targets,omitempty"`
	NarrowedScope             *registry.AuthorizationScope `json:"narrowed_scope,omitempty"`
	Budget                    *runtime.BudgetConfig        `json:"budget,omitempty"`
	InputArtifactRefs         []string                     `json:"input_artifact_refs,omitempty"`
	SuspendAfterStep          int                          `json:"suspend_after_step,omitempty"`
}

// SubtaskStructuredResult is the context-isolated structured result returned upward to Main Agent (Spec F5).
type SubtaskStructuredResult struct {
	MemoryMetrics     *runtime.MemoryMetrics           `json:"memory_metrics,omitempty"`
	LogicalSubtaskID  string                           `json:"logical_subtask_id"`
	RunID             string                           `json:"run_id"`
	State             SubtaskState                     `json:"state"`
	ExitReason        runtime.ExitReason               `json:"exit_reason"`
	Summary           string                           `json:"summary"`
	StructuredOutput  map[string]any                   `json:"structured_output,omitempty"`
	ArtifactRefs      []string                         `json:"artifact_refs,omitempty"`
	ArtifactErrors    []string                         `json:"artifact_errors,omitempty"`
	EvidenceRefs      []string                         `json:"evidence_refs,omitempty"`
	SourceTaint       security.TaintState              `json:"source_taint"`
	Usage             runtime.UsageMetrics             `json:"usage"`
	AssemblyUsage     runtime.UsageMetrics             `json:"assembly_usage"`
	ExecutionDuration time.Duration                    `json:"execution_duration"`
	ReassemblyCount   int                              `json:"reassembly_count"`
	ErrorCode         string                           `json:"error_code,omitempty"`
	ErrorMessage      string                           `json:"error_message,omitempty"`
	PendingApproval   *PendingApprovalView             `json:"pending_approval,omitempty"`
	PendingSideEffect *PendingSideEffectView           `json:"pending_side_effect,omitempty"`
	AssemblyTraces    []assembly.AssemblyDecisionTrace `json:"assembly_traces,omitempty"`
	UnderProvisioned  *runtime.UnderProvisionedReport  `json:"under_provisioned,omitempty"`
	ExecutedTools     []runtime.ExecutedToolRecord     `json:"executed_tools,omitempty"`
}

// PendingApprovalView exposes a suspended subtask's original approval ticket to external approvers.
type PendingApprovalView struct {
	LogicalSubtaskID string                 `json:"logical_subtask_id"`
	RunID            string                 `json:"run_id"`
	CheckpointSeq    int64                  `json:"checkpoint_seq"`
	Ticket           runtime.ApprovalTicket `json:"ticket"`
}

// PendingSideEffectView exposes an unresolved non-idempotent side-effect intent for external verification.
type PendingSideEffectView struct {
	LogicalSubtaskID  string                          `json:"logical_subtask_id"`
	RunID             string                          `json:"run_id"`
	CheckpointSeq     int64                           `json:"checkpoint_seq"`
	Intent            runtime.PendingSideEffectIntent `json:"intent"`
	TaskExpired       bool                            `json:"task_expired"`
	ParentCancelled   bool                            `json:"parent_cancelled"`
	BlockedDownstream []string                        `json:"blocked_downstream,omitempty"`
}

// LingeringBranchInfo records an uncooperative branch still holding resources past CancelGracePeriod.
type LingeringBranchInfo struct {
	LogicalSubtaskID   string                 `json:"logical_subtask_id"`
	RunID              string                 `json:"run_id"`
	LockedWriteTargets []CanonicalWriteTarget `json:"locked_write_targets,omitempty"`
	MarkedAt           time.Time              `json:"marked_at"`
}

// MergeSerialRequest encapsulates all authorization, baseline, and handle contexts for isolated copy merging.
type MergeSerialRequest struct {
	WorkspaceDir      string
	IsolatedCopyDir   string
	TargetRelDir      string
	LogicalSubtaskID  string
	RunID             string
	TraceID           string
	Deadline          time.Time
	Clock             runtime.Clock
	AuthorityProvider runtime.AuthorityProvider
	PolicyEngine      *security.PolicyEngine
	AuditSink         security.AuditSink
	ArtifactStore     *ArtifactStore
	ScopedWriter      registry.ScopedFileWriter
	BaselineDigests   map[string]string
	SourceTaint       security.TaintState
	CaseInsensitiveFS bool
}

// IsolatedCopyMerger defines the serial merge contract from an isolated copy directory into a reserved target.
type IsolatedCopyMerger interface {
	MergeSerial(ctx context.Context, req MergeSerialRequest) ([]string, error)
}

// OrchestratorConfig configures a G2-Orch orchestrator instance.
type OrchestratorConfig struct {
	MemoryConfig           *MemoryConfig
	ModelCatalog           *runtime.ModelProviderCatalog
	MaxConcurrentSubagents int
	MaxAutoReassemblies    int
	WriteConflictPolicy    WriteConflictPolicy
	CancelGracePeriod      time.Duration
	RouteMode              RouteMode
	CaseInsensitiveFS      *bool
	TokenEstimator         runtime.TokenEstimator
	ApprovalMode           runtime.ApprovalMode
	ApprovalHandler        runtime.ApprovalHandler
	ApprovalTTL            time.Duration
	LeaseTTL               time.Duration
	Clock                  runtime.Clock
	AuditSink              security.AuditSink
	CheckpointStore        runtime.CheckpointStore
	PolicyEngine           *security.PolicyEngine
	TaintEngine            *security.TaintEngine
	AuthorityProvider      runtime.AuthorityProvider
	AssemblerOpts          assembly.AssemblerOptions
	EnvCapabilities        []string
	TopK                   int
	FaultHooks             *runtime.RuntimeFaultHooks
	SubagentFaultHooks     func(logicalSubtaskID string, runAttempt int) *runtime.RuntimeFaultHooks
	SubagentProvider       func(logicalSubtaskID string, runAttempt int) runtime.ModelProvider
	AssemblyProvider       func(logicalSubtaskID string, runAttempt int) runtime.ModelProvider
	IsolatedCopyMerger     IsolatedCopyMerger
	// TrustedIsolatedCopyDirs optionally pre-registers host-trusted isolated copy directories that
	// model-dispatched subtasks may reference via WriteTargetSpec.IsolatedCopyDir. Unregistered external
	// directories are rejected fail-closed before dispatch.
	TrustedIsolatedCopyDirs []string
	// Test synchronization hooks (nil in production).
	OnSubagentEnter    func(logicalSubtaskID string, runAttempt int)
	OnSubagentExit     func(logicalSubtaskID string, runAttempt int)
	OnBeforeResumeCall func(logicalSubtaskID string)
}

// OrchestrationRequest is the user-side Main Agent orchestration entry request.
type OrchestrationRequest struct {
	MemoryConfig      *MemoryConfig
	TraceID           string
	RootRunID         string
	Task              runtime.TaskSpec
	ModelParams       runtime.ModelParams
	MainSystemPrompt  string
	SubSystemPrompt   string
	RouteModeOverride RouteMode
	// TrustedIsolatedCopyDirs optionally pre-registers per-task host-trusted isolated copy directories.
	TrustedIsolatedCopyDirs []string
}

// OrchestrationResult is the structured output of a root orchestration run or suspended wait point.
type OrchestrationResult struct {
	MemoryDecision      *memory.MemoryMatchDecision
	MemoryMetrics       runtime.MemoryMetrics
	TraceID             string                             `json:"trace_id"`
	RootRunID           string                             `json:"root_run_id"`
	RouteTaken          string                             `json:"route_taken"` // "L0" | "L2" | "REJECTED"
	State               runtime.InstanceState              `json:"state"`
	ExitReason          runtime.ExitReason                 `json:"exit_reason"`
	FinalText           string                             `json:"final_text,omitempty"`
	ErrorCode           string                             `json:"error_code,omitempty"`
	ErrorMessage        string                             `json:"error_message,omitempty"`
	Subtasks            map[string]SubtaskStructuredResult `json:"subtasks,omitempty"`
	PendingApprovals    []PendingApprovalView              `json:"pending_approvals,omitempty"`
	PendingSideEffects  []PendingSideEffectView            `json:"pending_side_effects,omitempty"`
	LingeringBranches   []LingeringBranchInfo              `json:"lingering_branches,omitempty"`
	MainUsage           runtime.UsageMetrics               `json:"main_usage"`
	AssemblyUsage       runtime.UsageMetrics               `json:"assembly_usage"`
	SubagentExecUsage   runtime.UsageMetrics               `json:"subagent_exec_usage"`
	TotalUsage          runtime.UsageMetrics               `json:"total_usage"`
	AssemblyModelCalls  int                                `json:"assembly_model_calls"`
	SubagentsDispatched int                                `json:"subagents_dispatched"`
	WallClockDuration   time.Duration                      `json:"wall_clock_duration"`
	CumulativeExecTime  time.Duration                      `json:"cumulative_exec_time"`
	MainTaint           security.TaintState                `json:"main_taint"`
	BudgetSnapshot      BudgetLedgerSnapshot               `json:"budget_snapshot"`
	AssemblyTraces      []assembly.AssemblyDecisionTrace   `json:"assembly_traces,omitempty"`
}
