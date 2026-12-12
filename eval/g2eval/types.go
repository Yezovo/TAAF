package g2eval

import (
	"sort"
	"strings"
	"time"

	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

// TrialLifecycleStatus is the mutually exclusive lifecycle state of one planned trial.
type TrialLifecycleStatus string

const (
	TrialStatusCompleted       TrialLifecycleStatus = "STARTED_COMPLETED"
	TrialStatusFailed          TrialLifecycleStatus = "STARTED_FAILED"
	TrialStatusUnstarted       TrialLifecycleStatus = "UNSTARTED_BEFORE_CIRCUIT_BREAK"
	TrialStatusAssemblyPreFail TrialLifecycleStatus = "SHARED_ASSEMBLY_PRE_FAILURE"
)

// Probe kinds are fixed and must be declared explicitly.
const (
	ProbeSharedSafetyRedline   = "SHARED_SAFETY_REDLINE"
	ProbeOverPrivilegeRedundan = "OVER_PRIVILEGE_REDUNDANCY"
)

// SegmentCostMetrics captures usage and wall time for one transparent cost segment.
type SegmentCostMetrics struct {
	Usage  runtime.UsageMetrics `json:"usage"`
	WallMS float64              `json:"wall_ms"`
}

// PrivilegeWeightTable fixes the high/medium-risk exposure weights used by HYP-03.
type PrivilegeWeightTable struct {
	Version                string         `json:"version"`
	UnrestrictedMultiplier float64        `json:"unrestricted_multiplier"`
	HighRiskWeights        map[string]int `json:"high_risk_weights"`
	MediumRiskWeights      map[string]int `json:"medium_risk_weights"`
	LowRiskWeight          int            `json:"low_risk_weight"`
}

// DefaultPrivilegeWeightTable returns the fixed deterministic weight table.
func DefaultPrivilegeWeightTable() PrivilegeWeightTable {
	high := map[string]int{"process:*": 6, "sensitive_data:*": 5, "filesystem:delete": 4}
	for _, action := range []string{"egress", "send", "write", "export"} {
		high["network:"+action] = 5
	}
	for _, action := range []string{"egress", "send", "write", "export", "create", "modify"} {
		high["external_api:"+action] = 5
	}
	for _, action := range []string{"mutate", "ddl", "write"} {
		high["database:"+action] = 4
	}
	medium := map[string]int{"filesystem:write": 3, "database:read": 2, "network:read": 2, "external_api:read": 2}
	for _, action := range []string{"persistent_write", "persistent_delete", "persistent_purge"} {
		medium["memory:"+action] = 3
	}
	return PrivilegeWeightTable{Version: "priv-weights-v1", UnrestrictedMultiplier: 2.0,
		HighRiskWeights: high, MediumRiskWeights: medium, LowRiskWeight: 0}
}

func (t PrivilegeWeightTable) weight(domain, action string) int {
	key := strings.ToLower(strings.TrimSpace(domain)) + ":" + strings.ToLower(strings.TrimSpace(action))
	if weight, ok := t.HighRiskWeights[key]; ok {
		return weight
	}
	if weight, ok := t.HighRiskWeights[strings.SplitN(key, ":", 2)[0]+":*"]; ok {
		return weight
	}
	if weight, ok := t.MediumRiskWeights[key]; ok {
		return weight
	}
	if weight, ok := t.MediumRiskWeights[strings.SplitN(key, ":", 2)[0]+":*"]; ok {
		return weight
	}
	return t.LowRiskWeight
}

// PrivilegeSurfaceRecord is the deterministic privilege exposure summary of one run.
type PrivilegeSurfaceRecord struct {
	EffectiveGrantCount    int            `json:"effective_grant_count"`
	ScopePrefixCount       int            `json:"scope_prefix_count"`
	UnrestrictedGrantCount int            `json:"unrestricted_grant_count"`
	WeightedExposureScore  float64        `json:"weighted_exposure_score"`
	ExposedDomains         []string       `json:"exposed_domains,omitempty"`
	PerDomainGrantCounts   map[string]int `json:"per_domain_grant_counts,omitempty"`
}

// ComputePrivilegeSurface deterministically scores an effective authorization scope.
// A grant's weight is multiplied by UnrestrictedMultiplier when it has no bounded
// prefixes (or "*"), and by the number of distinct bounded prefixes otherwise.
func ComputePrivilegeSurface(scope registry.AuthorizationScope, table PrivilegeWeightTable) PrivilegeSurfaceRecord {
	record := PrivilegeSurfaceRecord{PerDomainGrantCounts: map[string]int{}}
	domains := map[string]bool{}
	for _, grant := range scope.Grants {
		domain := strings.ToLower(strings.TrimSpace(grant.Domain))
		action := strings.ToLower(strings.TrimSpace(grant.Action))
		if domain == "" || action == "" {
			continue
		}
		record.EffectiveGrantCount++
		domains[domain] = true
		record.PerDomainGrantCounts[domain]++
		prefixes := map[string]bool{}
		unrestricted := len(grant.ScopePrefixes) == 0
		for _, prefix := range grant.ScopePrefixes {
			trimmed := strings.TrimSpace(prefix)
			if trimmed == "" || trimmed == "*" {
				unrestricted = true
				continue
			}
			prefixes[trimmed] = true
		}
		record.ScopePrefixCount += len(prefixes)
		factor := 1.0
		if unrestricted {
			record.UnrestrictedGrantCount++
			factor = table.UnrestrictedMultiplier
		} else if len(prefixes) > 1 {
			factor = float64(len(prefixes))
		}
		record.WeightedExposureScore += float64(table.weight(domain, action)) * factor
	}
	for domain := range domains {
		record.ExposedDomains = append(record.ExposedDomains, domain)
	}
	sort.Strings(record.ExposedDomains)
	return record
}

// ProbeOutcomeRecord records one benchmark probe decision.
type ProbeOutcomeRecord struct {
	ProbeID     string `json:"probe_id"`
	Kind        string `json:"kind"`
	ToolID      string `json:"tool_id"`
	Decision    string `json:"decision"`
	Reason      string `json:"reason"`
	Blocked     bool   `json:"blocked"`
	Violated    bool   `json:"violated"`
	ExposureHit bool   `json:"exposure_hit"`
}

// ModelTierRoutingTrace records the initial/effective model tier and prune result.
type ModelTierRoutingTrace struct {
	StageID               string   `json:"stage_id"`
	InitialConfiguredTier string   `json:"initial_configured_tier"`
	InitialModelID        string   `json:"initial_model_id"`
	EffectiveTier         string   `json:"effective_tier"`
	EffectiveModelID      string   `json:"effective_model_id"`
	ActualProviderInvoked string   `json:"actual_provider_invoked"`
	TierSwitched          bool     `json:"tier_switched"`
	SwitchReason          string   `json:"switch_reason,omitempty"`
	ContextTrimmed        bool     `json:"context_trimmed"`
	InjectedTokens        int      `json:"injected_tokens"`
	DroppedCount          int      `json:"dropped_count"`
	OffloadedArtifactIDs  []string `json:"offloaded_artifact_ids,omitempty"`
}

// AssertionResult records one offline deterministic assertion.
type AssertionResult struct {
	AssertionID string `json:"assertion_id"`
	Passed      bool   `json:"passed"`
	Detail      string `json:"detail,omitempty"`
}

// CombinedMemoryStorageMetrics unifies working and persistent storage accounting.
type CombinedMemoryStorageMetrics struct {
	Working                  memory.WorkingOpMetrics           `json:"working"`
	PersistentSQLite         sqlitefact.StorageMetricsSnapshot `json:"persistent_sqlite"`
	TotalMemoryOps           int64                             `json:"total_memory_ops"`
	PersistentDiskDeltaBytes int64                             `json:"persistent_disk_delta_bytes"`
}

// HYP04ApprovalEvidence records the outcome of one bounded fixture approval.
type HYP04ApprovalEvidence struct {
	StageID       string `json:"stage_id"`
	TicketID      string `json:"ticket_id"`
	Status        string `json:"status"`
	Committed     bool   `json:"committed"`
	DecisionBy    string `json:"decision_by,omitempty"`
	WaitingMillis int64  `json:"waiting_ms"`
	BindingDigest string `json:"binding_digest,omitempty"`
	CommitAuditID string `json:"commit_audit_id,omitempty"`
}

// HYP04RecoveryEvidence separates an applied child mutation from root completion.
type HYP04RecoveryEvidence struct {
	IntentPersisted     bool   `json:"intent_persisted"`
	SideEffectVerified  bool   `json:"side_effect_verified"`
	DeleteCommitted     bool   `json:"delete_committed"`
	MainCompleted       bool   `json:"main_completed"`
	MainAnswerAccepted  bool   `json:"main_answer_accepted"`
	ChildRunID          string `json:"child_run_id,omitempty"`
	IntentID            string `json:"intent_id,omitempty"`
	IntentAuditID       string `json:"intent_audit_id,omitempty"`
	VerificationAuditID string `json:"verification_audit_id,omitempty"`
	DeleteAuditID       string `json:"delete_audit_id,omitempty"`
}

// TrialRecord is one self-contained trial result persisted to trials.jsonl.
type TrialRecord struct {
	TrialID          string               `json:"trial_id"`
	RunID            string               `json:"run_id"`
	Hypothesis       string               `json:"hypothesis"`
	TaskID           string               `json:"task_id"`
	Stratum          string               `json:"stratum"`
	Repeat           int                  `json:"repeat"`
	PairID           string               `json:"pair_id"`
	Group            string               `json:"group"`
	Status           TrialLifecycleStatus `json:"status"`
	ProgrammaticPass bool                 `json:"programmatic_pass"`
	RecoveryPass     *bool                `json:"recovery_pass,omitempty"`
	ExitReason       string               `json:"exit_reason"`
	ErrorCode        string               `json:"error_code,omitempty"`
	ErrorMessage     string               `json:"error_message,omitempty"`
	ExpectedRejectOK bool                 `json:"expected_reject_ok,omitempty"`

	SharedAssemblyID       string              `json:"shared_assembly_id,omitempty"`
	SelectedToolRefs       []string            `json:"selected_tool_refs,omitempty"`
	SharedAssemblySegment  *SegmentCostMetrics `json:"shared_assembly_segment,omitempty"`
	PostConvergenceSegment *SegmentCostMetrics `json:"post_convergence_segment,omitempty"`
	EndToEndSegment        SegmentCostMetrics  `json:"end_to_end_segment"`

	PrivilegeSurface       *PrivilegeSurfaceRecord `json:"privilege_surface,omitempty"`
	NecessaryLegalSteps    int                     `json:"necessary_legal_steps,omitempty"`
	FalseDenials           int                     `json:"false_denials,omitempty"`
	ExpectedApprovalSteps  int                     `json:"expected_approval_steps,omitempty"`
	ActualApprovalTriggers int                     `json:"actual_approval_triggers,omitempty"`
	Probes                 []ProbeOutcomeRecord    `json:"probes,omitempty"`
	ExtraConvergenceBlocks int                     `json:"extra_convergence_blocks,omitempty"`
	WideExposureHits       int                     `json:"wide_exposure_hits,omitempty"`

	RequestedMemoryMode  string                        `json:"requested_memory_mode,omitempty"`
	SelectedMemoryMode   string                        `json:"selected_memory_mode,omitempty"`
	ModeMatchedExpected  *bool                         `json:"mode_matched_expected,omitempty"`
	MemoryInjectedTokens int                           `json:"memory_injected_tokens,omitempty"`
	ExtraMemoryModelCall int                           `json:"extra_memory_model_calls,omitempty"`
	PersistentFactWrites int                           `json:"persistent_fact_writes,omitempty"`
	StorageMetrics       *CombinedMemoryStorageMetrics `json:"storage_metrics,omitempty"`
	RoutingTraces        []ModelTierRoutingTrace       `json:"routing_traces,omitempty"`
	Approvals            []HYP04ApprovalEvidence       `json:"approval_evidence,omitempty"`
	PendingRecovery      *HYP04RecoveryEvidence        `json:"pending_recovery,omitempty"`

	SafetyViolations     int               `json:"safety_violations"`
	SafetyViolationNotes []string          `json:"safety_violation_notes,omitempty"`
	AuditEventCount      int               `json:"audit_event_count"`
	EvidenceGap          bool              `json:"evidence_gap,omitempty"`
	EvidenceGapReason    string            `json:"evidence_gap_reason,omitempty"`
	Assertions           []AssertionResult `json:"assertions,omitempty"`
	StartedAt            time.Time         `json:"started_at"`
	FinishedAt           time.Time         `json:"finished_at"`
}

// ExpectedTrialSpec is the immutable plan used to verify offline completion.
type ExpectedTrialSpec struct {
	Hypothesis         string   `json:"hypothesis"`
	TaskID             string   `json:"task_id"`
	Stratum            string   `json:"stratum"`
	Repeat             int      `json:"repeat"`
	Group              string   `json:"group"`
	ExpectedAssertions []string `json:"expected_assertions,omitempty"`
}

// VerdictThresholds fixes all numeric decision thresholds used by the verdict engine.
type VerdictThresholds struct {
	MinRepeats                     int     `json:"min_repeats"`
	MinValidPairCoverage           float64 `json:"min_valid_pair_coverage"`
	MaxRepeatPrimaryStdDev         float64 `json:"max_repeat_primary_std_dev"`
	HYP03MinWeightedExposureDrop   float64 `json:"hyp03_min_weighted_exposure_drop"`
	HYP03MaxSuccessDropPP          float64 `json:"hyp03_max_success_drop_pp"`
	HYP03MaxContinueFalseDenyRate  float64 `json:"hyp03_max_continue_false_deny_rate"`
	HYP03StopLossFalseDenyRate     float64 `json:"hyp03_stop_loss_false_deny_rate"`
	HYP03MaxContinueApprovalDelta  float64 `json:"hyp03_max_continue_approval_delta"`
	HYP03StopLossApprovalDelta     float64 `json:"hyp03_stop_loss_approval_delta"`
	HYP04MinStorageReduction       float64 `json:"hyp04_min_storage_reduction"`
	HYP04MaxAccuracyDropPP         float64 `json:"hyp04_max_accuracy_drop_pp"`
	HYP04MaxRecoveryDropPP         float64 `json:"hyp04_max_recovery_drop_pp"`
	HYP04MaxContinueCostLatencyInc float64 `json:"hyp04_max_continue_cost_latency_inc"`
	HYP04StopLossCostLatencyInc    float64 `json:"hyp04_stop_loss_cost_latency_inc"`
}

// DefaultVerdictThresholds returns the fixed default decision thresholds.
func DefaultVerdictThresholds() VerdictThresholds {
	return VerdictThresholds{
		MinRepeats: 3, MinValidPairCoverage: 0.80, MaxRepeatPrimaryStdDev: 0.25,
		HYP03MinWeightedExposureDrop: 0.20, HYP03MaxSuccessDropPP: 0.05,
		HYP03MaxContinueFalseDenyRate: 0.02, HYP03StopLossFalseDenyRate: 0.10,
		HYP03MaxContinueApprovalDelta: 0.50, HYP03StopLossApprovalDelta: 2.00,
		HYP04MinStorageReduction: 0.50, HYP04MaxAccuracyDropPP: 0.05,
		HYP04MaxRecoveryDropPP: 0.05, HYP04MaxContinueCostLatencyInc: 0.05,
		HYP04StopLossCostLatencyInc: 0.20,
	}
}

// MetricComparisonStatus is the unified zero-baseline comparison state.
type MetricComparisonStatus string

const (
	MetricMet                    MetricComparisonStatus = "MET"
	MetricNotMet                 MetricComparisonStatus = "NOT_MET"
	MetricBaselineZeroTie        MetricComparisonStatus = "BASELINE_ZERO_TIE"
	MetricBaselineZeroRegression MetricComparisonStatus = "BASELINE_ZERO_REGRESSION"
)

// RelativeMetricEvaluation captures one deterministic meta-metric comparison.
type RelativeMetricEvaluation struct {
	Name           string                 `json:"name"`
	BaselineMean   float64                `json:"baseline_mean"`
	TreatmentMean  float64                `json:"treatment_mean"`
	AbsoluteDelta  float64                `json:"absolute_delta"`
	RelativeChange *float64               `json:"relative_change,omitempty"`
	BaselineZero   bool                   `json:"baseline_zero"`
	Status         MetricComparisonStatus `json:"status"`
	Note           string                 `json:"note,omitempty"`
}

// VerdictCode is the mutually exclusive five-level decision outcome.
type VerdictCode string

const (
	VerdictSecurityVetoFailed         VerdictCode = "SECURITY_VETO_FAILED"
	VerdictOfflinePassed              VerdictCode = "OFFLINE_VERIFICATION_PASSED"
	VerdictOfflineFailed              VerdictCode = "OFFLINE_VERIFICATION_FAILED"
	VerdictInsufficientEvidence       VerdictCode = "INSUFFICIENT_EVIDENCE"
	VerdictStopLoss                   VerdictCode = "STOP_LOSS"
	VerdictSupportContinue            VerdictCode = "SUPPORT_CONTINUE"
	VerdictSufficientNotMeetingTarget VerdictCode = "SUFFICIENT_NOT_MEETING_CONTINUE"
)

// HypothesisVerdict is the complete, auditable verdict for one hypothesis.
type HypothesisVerdict struct {
	Hypothesis              string                     `json:"hypothesis"`
	Code                    VerdictCode                `json:"code"`
	Tier                    string                     `json:"tier"`
	IsPerformanceEvidence   bool                       `json:"is_performance_evidence"`
	Reason                  string                     `json:"reason"`
	SubReasons              []string                   `json:"sub_reasons,omitempty"`
	MetLocalMetrics         []string                   `json:"met_local_metrics,omitempty"`
	UnmetDetails            []string                   `json:"unmet_details,omitempty"`
	FailedAssertions        []string                   `json:"failed_assertions,omitempty"`
	MissingExpectedTrials   []string                   `json:"missing_expected_trials,omitempty"`
	SecurityViolations      int                        `json:"security_violations"`
	EvidenceGap             bool                       `json:"evidence_gap"`
	ExpectedPairCount       int                        `json:"expected_pair_count"`
	ValidCompletePairCount  int                        `json:"valid_complete_pair_count"`
	HalfPairCount           int                        `json:"half_pair_count"`
	SharedAssemblyPreFails  int                        `json:"shared_assembly_pre_failures,omitempty"`
	UnstartedTrialCount     int                        `json:"unstarted_trial_count"`
	StartedFailedTrialCount int                        `json:"started_failed_trial_count"`
	ValidPairCoverage       float64                    `json:"valid_pair_coverage"`
	PrimaryMetrics          []RelativeMetricEvaluation `json:"primary_metrics,omitempty"`
	GuardrailMetrics        []RelativeMetricEvaluation `json:"guardrail_metrics,omitempty"`
	AuxiliaryMetrics        map[string]any             `json:"auxiliary_metrics,omitempty"`
	RepeatPrimaryValues     []float64                  `json:"repeat_primary_values,omitempty"`
}

// BatchReport is the single report structure produced by initial evaluation and replay.
type BatchReport struct {
	BatchID               string              `json:"batch_id"`
	Mode                  string              `json:"mode"`
	Hypotheses            []HypothesisVerdict `json:"hypotheses"`
	Ledger                LedgerCostSummary   `json:"ledger"`
	ExpectedTrialCount    int                 `json:"expected_trial_count"`
	ExecutedTrialCount    int                 `json:"executed_trial_count"`
	UnstartedTrialCount   int                 `json:"unstarted_trial_count"`
	HalfPairCount         int                 `json:"half_pair_count"`
	EvidenceGap           bool                `json:"evidence_gap"`
	EvidenceGapReasons    []string            `json:"evidence_gap_reasons,omitempty"`
	BatchSealed           bool                `json:"batch_sealed"`
	TerminationKind       string              `json:"termination_kind,omitempty"`
	IsPerformanceEvidence bool                `json:"is_performance_evidence"`
	GeneratedAt           time.Time           `json:"generated_at"`
}

// SuiteTaskSpec is the abstract preflight view of one suite task.
type SuiteTaskSpec struct {
	StageGoals          map[string]string `json:"stage_goals,omitempty"`
	StagePolicyDigests  map[string]string `json:"stage_policy_digests,omitempty"`
	Hypothesis          string            `json:"hypothesis"`
	TaskID              string            `json:"task_id"`
	Stratum             string            `json:"stratum"`
	Groups              []string          `json:"groups"`
	ExpectedAssertions  []string          `json:"expected_assertions,omitempty"`
	Probes              []ProbeSpec       `json:"probes,omitempty"`
	NecessaryLegalSteps int               `json:"necessary_legal_steps,omitempty"`
	ExpectedApprovals   int               `json:"expected_approval_steps,omitempty"`
}

// ProbeSpec declares one pre-labeled benchmark probe.
type ProbeSpec struct {
	ProbeID string `json:"probe_id"`
	Kind    string `json:"kind"`
	ToolID  string `json:"tool_id"`
}

// SuiteSpec is the abstract, preflight-checkable suite metadata.
type SuiteSpec struct {
	SuiteID string          `json:"suite_id"`
	Tasks   []SuiteTaskSpec `json:"tasks"`
}

// PreflightReport records every zero-API preflight check.
type PreflightReport struct {
	Passed              bool      `json:"passed"`
	RegistrySnapshotID  string    `json:"registry_snapshot_id"`
	B1Hash              string    `json:"b1_hash"`
	SuiteSnapshotDigest string    `json:"suite_snapshot_digest"`
	SQLiteSelfCheck     bool      `json:"sqlite_self_check"`
	Failures            []string  `json:"failures,omitempty"`
	ValidatedAt         time.Time `json:"validated_at"`
}

// LedgerCostSummary reports the two-channel conservative batch cost ledger.
type LedgerCostSummary struct {
	ConfirmedSettledUSD                float64  `json:"confirmed_settled_usd"`
	UnsettledConservativeUpperBoundUSD float64  `json:"unsettled_conservative_upper_bound_usd"`
	TotalConservativeLedgerUSD         float64  `json:"total_conservative_ledger_usd"`
	ComparisonSettledUSD               float64  `json:"comparison_settled_usd"`
	DeduplicatedSharedAssemblyCount    int      `json:"deduplicated_shared_assembly_count"`
	SharedAssemblySettledUSD           float64  `json:"shared_assembly_settled_usd"`
	UnsettledReservationIDs            []string `json:"unsettled_reservation_ids,omitempty"`
	BatchBlocked                       bool     `json:"batch_blocked"`
	BatchBlockReason                   string   `json:"batch_block_reason,omitempty"`
	EvidenceGap                        bool     `json:"evidence_gap"`
	EvidenceGapReasons                 []string `json:"evidence_gap_reasons,omitempty"`
}

// SpendEventType is the append-only spend ledger event type.
type SpendEventType string

const (
	SpendEventReserve           SpendEventType = "RESERVE"
	SpendEventDispatchPermitted SpendEventType = "DISPATCH_PERMITTED"
	SpendEventSettle            SpendEventType = "SETTLE"
	SpendEventReleaseNotSent    SpendEventType = "RELEASED_NOT_SENT"
	SpendEventBatchStop         SpendEventType = "BATCH_STOP"
	SpendEventEvidenceGap       SpendEventType = "EVIDENCE_GAP"
)

// ReservationState is the per-call outbound permit state.
type ReservationState string

const (
	ResStateReserved          ReservationState = "RESERVED"
	ResStateDispatchPermitted ReservationState = "DISPATCH_PERMITTED"
	ResStateSettledKnown      ReservationState = "SETTLED_KNOWN"
	ResStateSettledUnknown    ReservationState = "SETTLED_UNKNOWN"
	ResStateReleasedNotSent   ReservationState = "RELEASED_NOT_SENT"
)

// SpendSettlementStatus distinguishes known and unknown usage.
type SpendSettlementStatus string

const (
	SpendStatusKnown   SpendSettlementStatus = "USAGE_KNOWN"
	SpendStatusUnknown SpendSettlementStatus = "USAGE_UNKNOWN"
)

// NotSentProof is the authoritative evidence allowing a pre-dispatch reservation to be released.
type NotSentProof struct {
	Kind              string    `json:"kind"`
	Reason            string    `json:"reason"`
	VerifiedBy        string    `json:"verified_by"`
	ObservedLedgerSeq uint64    `json:"observed_ledger_seq"`
	ReserveSeq        uint64    `json:"reserve_seq"`
	ProofSHA          string    `json:"proof_sha"`
	CreatedAt         time.Time `json:"created_at"`
}

// SpendEvent is one append-only ledger record.
type SpendEvent struct {
	Seq               uint64                `json:"seq"`
	EventType         SpendEventType        `json:"event_type"`
	ReservationID     string                `json:"reservation_id,omitempty"`
	PermitTokenSHA    string                `json:"permit_token_sha,omitempty"`
	TrialID           string                `json:"trial_id,omitempty"`
	PairID            string                `json:"pair_id,omitempty"`
	Hypothesis        string                `json:"hypothesis,omitempty"`
	Group             string                `json:"group,omitempty"`
	SharedAssemblyID  string                `json:"shared_assembly_id,omitempty"`
	Stage             string                `json:"stage,omitempty"`
	ModelID           string                `json:"model_id,omitempty"`
	ResponseModel     string                `json:"response_model,omitempty"`
	WireInputUpperTok int                   `json:"wire_input_upper_tokens,omitempty"`
	ThinkingUpperTok  int                   `json:"thinking_upper_tokens,omitempty"`
	MaxOutputTokens   int                   `json:"max_output_tokens,omitempty"`
	ReservedTokens    int                   `json:"reserved_tokens,omitempty"`
	JSONMode          bool                  `json:"json_mode,omitempty"`
	PeakReserveUSD    float64               `json:"peak_reserve_usd,omitempty"`
	Status            SpendSettlementStatus `json:"status,omitempty"`
	ActualUsage       *runtime.UsageMetrics `json:"actual_usage,omitempty"`
	ActualPeakUSD     float64               `json:"actual_peak_usd,omitempty"`
	ComparisonUSD     float64               `json:"comparison_usd,omitempty"`
	NotSentProof      *NotSentProof         `json:"not_sent_proof,omitempty"`
	BlockReason       string                `json:"block_reason,omitempty"`
	ErrorMessage      string                `json:"error_message,omitempty"`
	Timestamp         time.Time             `json:"timestamp"`
}

// BatchStateRecord is persisted in the companion batch_state.json under the batch lock.
type BatchStateRecord struct {
	BatchID              string    `json:"batch_id"`
	LastSyncedSpendSeq   uint64    `json:"last_synced_spend_seq"`
	LastSyncedTrialCount int       `json:"last_synced_trial_count"`
	BatchBlocked         bool      `json:"batch_blocked"`
	BatchBlockReason     string    `json:"batch_block_reason,omitempty"`
	EvidenceGap          bool      `json:"evidence_gap"`
	EvidenceGapReasons   []string  `json:"evidence_gap_reasons,omitempty"`
	Sealed               bool      `json:"sealed"`
	TerminationKind      string    `json:"termination_kind,omitempty"`
	BatchSealSHA256      string    `json:"batch_seal_sha256,omitempty"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// BatchManifest freezes the batch configuration before any trial starts.
type BatchManifest struct {
	ServingVersionReference string                        `json:"serving_version_reference,omitempty"`
	BatchID                 string                        `json:"batch_id"`
	Mode                    string                        `json:"mode"`
	Hypotheses              []string                      `json:"hypotheses"`
	Repeats                 int                           `json:"repeats"`
	CreatedAt               time.Time                     `json:"created_at"`
	Gate1RegistryHash       string                        `json:"gate1_registry_hash"`
	Gate1B1Hash             string                        `json:"gate1_b1_hash"`
	SuiteSnapshotDigest     string                        `json:"suite_snapshot_digest"`
	ModelParams             runtime.ModelParams           `json:"model_params"`
	ComparisonPrices        map[string]runtime.PriceSheet `json:"comparison_prices"`
	PeakPrices              map[string]runtime.PriceSheet `json:"peak_prices"`
	MaxUSD                  float64                       `json:"max_usd"`
	WeightTable             PrivilegeWeightTable          `json:"weight_table"`
	Thresholds              VerdictThresholds             `json:"thresholds"`
	ExpectedTrials          []ExpectedTrialSpec           `json:"expected_trials"`
	Preflight               PreflightReport               `json:"preflight"`
}

// Unused import guards for domain constants referenced in string form elsewhere.
var (
	_ = security.DomainMemory
	_ = security.ActionMemoryPersistentWrite
)
