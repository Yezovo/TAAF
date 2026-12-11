package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"taaf/registry"
	"taaf/security"
	"time"
)

type Clock interface {
	Now() time.Time
}

type MemoryMode string

const (
	ModeNone       MemoryMode = "NONE"
	ModeWorking    MemoryMode = "WORKING"
	ModePersistent MemoryMode = "PERSISTENT"
)

type ModeSelectionPolicy string

const (
	SelectAdaptive        ModeSelectionPolicy = "ADAPTIVE"
	SelectExplicit        ModeSelectionPolicy = "EXPLICIT"
	SelectFixedPersistent ModeSelectionPolicy = "FIXED_PERSISTENT" // G2-Eval A3 control
)

type MemoryRequirements struct {
	NeedsInTaskScratchpad bool          `json:"needs_in_task_scratchpad,omitempty"`
	NeedsSubtaskSharing   bool          `json:"needs_subtask_sharing,omitempty"`
	NeedsCrossTaskFacts   bool          `json:"needs_cross_task_facts,omitempty"`
	RequestedTTL          time.Duration `json:"requested_ttl,omitempty"`
	Justification         string        `json:"justification,omitempty"`
}

type MemoryMatchRequest struct {
	Policy                ModeSelectionPolicy `json:"policy"`
	ExplicitMode          MemoryMode          `json:"explicit_mode,omitempty"`
	AllowPersistentMemory bool                `json:"allow_persistent_memory"` // default false
	Requirements          MemoryRequirements  `json:"requirements"`
}

type MemoryMatchDecision struct {
	SelectedMode        MemoryMode `json:"selected_mode"`
	WorkingEnabled      bool       `json:"working_enabled"`
	PersistentEnabled   bool       `json:"persistent_enabled"`
	BackendClass        string     `json:"backend_class"` // "none" | "in_memory_working" | "local_file_transactional"
	Reason              string     `json:"reason"`
	DowngradedFromCross bool       `json:"downgraded_from_cross,omitempty"`
}

type PersistentScope struct {
	PrincipalID        string `json:"principal_id"`
	RawWorkspaceDir    string `json:"raw_workspace_dir,omitempty"`
	CanonicalWorkspace string `json:"canonical_workspace"`
	ScopeKey           string `json:"scope_key"` // sha256(principal + "\x00" + canonicalWorkspace)
}

type StructuredFact struct {
	Key                string              `json:"key"`
	Value              map[string]any      `json:"value"`
	Version            int64               `json:"version"`
	ScopeEpoch         int64               `json:"scope_epoch"`
	CreatedMutationSeq uint64              `json:"created_mutation_seq"`
	UpdatedMutationSeq uint64              `json:"updated_mutation_seq"`
	SourceTaskID       string              `json:"source_task_id"`
	SourceRunID        string              `json:"source_run_id"`
	SourceTraceID      string              `json:"source_trace_id"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
	ExpiresAt          *time.Time          `json:"expires_at,omitempty"`
	SourceTaint        security.TaintState `json:"source_taint"`
	ContentSHA256      string              `json:"content_sha256"`
}

type FactReadSnapshot struct {
	Fact              StructuredFact `json:"fact"`
	ReadRevocationSeq uint64         `json:"read_revocation_seq"`
}

// WorkingMemoryIngress is emitted by ALL three working-memory ingresses:
// (1) explicit sys.mem.working_read, (2) MemoryContextInjector auto-injection, (3) wmart-* artifact read.
// Consumed directly by runtime.WorkingMemoryCheckpointGuard (never persisted to disk, P1-2).
type WorkingMemoryIngress struct {
	Channel           string   `json:"channel"` // "working_read" | "auto_inject" | "working_artifact"
	WorkingKey        string   `json:"working_key"`
	WorkingVersion    int64    `json:"working_version"`
	ContentSHA256     string   `json:"content_sha256"`
	ProcessNonce      string   `json:"process_nonce"`
	PlaintextLiterals []string `json:"-"` // in-memory only, never serialized!
}

type WorkingMemorySourceRef struct {
	Placeholder   string `json:"placeholder,omitempty"`
	FieldName     string `json:"field_name"`
	WorkingKey    string `json:"working_key"`
	WorkingVer    int64  `json:"working_version"`
	ContentSHA256 string `json:"content_sha256"`
	ProcessNonce  string `json:"process_nonce"`
}

// MutationPayloadBinding captures the exact store-verifiable mutation parameters.
// Both InitiatedAtSeq (anti-resurrection barrier) and absolute ExpiresAt MUST be fixed at initiation/registration
// time and included in PayloadDigest(). Phase 2 ALWAYS recomputes PayloadDigest() from the actual request fields
// instead of trusting caller-supplied digests.
type MutationPayloadBinding struct {
	ScopeKey        string     `json:"scope_key"`
	Action          string     `json:"action"` // persistent_write | persistent_delete | persistent_purge
	OperationID     string     `json:"operation_id"`
	Key             string     `json:"key,omitempty"`
	ContentSHA256   string     `json:"content_sha256,omitempty"` // canonical JSON SHA-256 of Value (write only)
	ExpectedVersion *int64     `json:"expected_version,omitempty"`
	ExpectedEpoch   *int64     `json:"expected_epoch,omitempty"`
	InitiatedAtSeq  uint64     `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration; blocks stale-write resurrection tampering
	PurgeCutoffSeq  *uint64    `json:"purge_cutoff_seq,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
}

type MemoryMutationBinding struct {
	InitiatedAt     time.Time
	ScopeKey        string                   `json:"scope_key"`
	Action          string                   `json:"action"` // persistent_write | persistent_delete | persistent_purge
	Key             string                   `json:"key,omitempty"`
	ContentSHA256   string                   `json:"content_sha256,omitempty"`
	ExpectedVersion *int64                   `json:"expected_version,omitempty"`
	ExpectedEpoch   *int64                   `json:"expected_epoch,omitempty"`
	InitiatedAtSeq  uint64                   `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration
	PurgeCutoffSeq  *uint64                  `json:"purge_cutoff_seq,omitempty"`
	ExpiresAt       *time.Time               `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
	WorkingSources  []WorkingMemorySourceRef `json:"working_sources,omitempty"`
	OperationID     string                   `json:"operation_id"`
}

// PayloadBinding projects the store-verifiable core fields and recomputes PayloadDigest().
// BindingDigest returns the canonical SHA-256 hex digest of the full MemoryMutationBinding (including WorkingSources, InitiatedAtSeq & ExpiresAt).
// AuthorityComponent identifies which single component of the 3-way authority chain is being updated.
type AuthorityComponent string

const (
	AuthorityComponentParent AuthorityComponent = "parent"
	AuthorityComponentUser   AuthorityComponent = "user"
	AuthorityComponentSystem AuthorityComponent = "system"
)

// ScopeAuthorityState is persisted inside <scope>/state-<N>.json under L3 scopeLock so ALL processes
// share ONE authoritative 3-way DomainMemory state. Updating one component merges against the latest
// persisted other two components so a stale process can NEVER resurrect a revoked permission (P1-1).
type ScopeAuthorityState struct {
	Initialized     bool                        `json:"initialized"`
	AuthoritySeq    uint64                      `json:"authority_seq"`
	ParentMemory    registry.AuthorizationScope `json:"parent_memory"`
	UserMemory      registry.AuthorizationScope `json:"user_memory"`
	SystemMemory    registry.AuthorizationScope `json:"system_memory"`
	EffectiveMemory registry.AuthorizationScope `json:"effective_memory"` // Intersect(ParentMemory, UserMemory, SystemMemory)
	UpdatedAt       time.Time                   `json:"updated_at"`
}

// AuthoritySyncRequest updates ONLY the targeted component on top of the latest persisted 3-way state.
type AuthoritySyncRequest struct {
	InitializeOnly         bool
	WithLocalAuthorityLock func(func() error) error
	Scope                  PersistentScope
	Component              AuthorityComponent
	NewComponentMemory     registry.AuthorizationScope
	InitialParentMemory    registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	InitialUserMemory      registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	InitialSystemMemory    registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	ExpectedAuthoritySeq   *uint64                     // optional strict CAS guard against stale authority seq
	Reason                 string
	ApplyLocalAuthFn       func(updated ScopeAuthorityState) error // executes under L4 auth.mu.Lock to refresh local memory view
}

// ScopeHeadPointer is the sole authoritative pointer stored in <scope>/head.json.
// Each publish attempt allocates a unique PublishID -> state-<StateSeq>-<PublishID>.json and .head.tmp-<PublishID>.
// LocalFileFactStore loads authoritative state ONLY via head.json -> StateFile (verified by StateSHA256),
// never by directory filename scanning, preventing orphan snapshot collisions on pre-publish abort (P1-3).
type ScopeHeadPointer struct {
	StateSeq    uint64 `json:"state_seq"`
	StateFile   string `json:"state_file"`   // e.g. "state-5-9f3a...e1.json"
	StateSHA256 string `json:"state_sha256"` // integrity digest verified on load
}

// AtomicCommitGuard wraps the final head.json atomic rename (publishFn) inside ALL upstream authoritative
// locks (L4 authority read lock -> L5 checkpoint runLock -> L5 parentCancelLock) while L3 scopeLock is held.
// Both the candidate snapshot AND the staged temporary pointer file (.head.tmp-<PublishID>) are written and
// Sync()'d BEFORE entering CommitGuard. CommitGuard supplies the authoritative task/run deadline (authTaskDeadline,
// read strictly from the authoritative session/run record & ctx.Deadline, NEVER from a mutable request field)
// into publishFn, where only final clock re-check + single os.Rename execute.
type AtomicCommitGuard func(ctx context.Context, persistedAuth ScopeAuthorityState, publishFn func(authTaskDeadline *time.Time) error) error

// KeyReadAuthorizer executes inside L3 scopeLock -> L4 auth.RLock for each candidate key,
// enforcing localChain ∩ persistedAuth before any fact content leaves the store (P1-1).
type KeyReadAuthorizer func(ctx context.Context, key string, persistedAuth ScopeAuthorityState) error

// ReadAuthorityGuard keeps a single local authorization snapshot locked while
// the store checks all source keys and durably audits the result.
type ReadAuthorityGuard func(ctx context.Context, use func(KeyReadAuthorizer) error) error

// ReadAuditFunc executes inside L3 scopeLock -> L6 AuditSink BEFORE returning content to caller;
// returning an error blocks content release fail-closed (0 bytes returned, Spec F7).
type ReadAuditFunc func(ctx context.Context, keys []string, taint security.TaintState, allowed bool, reason string) error

type FactReadRequest struct {
	ReadGuard    ReadAuthorityGuard
	Scope        PersistentScope
	Key          string
	AuthorizeKey KeyReadAuthorizer
	AuditRead    ReadAuditFunc
}

type FactQueryRequest struct {
	ReadGuard    ReadAuthorityGuard
	Scope        PersistentScope
	KeyPrefix    string
	Limit        int
	AuthorizeKey KeyReadAuthorizer
	AuditRead    ReadAuditFunc
}

// PendingMutationRecord is durably persisted inside scope state BEFORE phase-2 commit.
// Blocks conflicting mutations from ANY other root task/reopened store AND freezes same-OperationID retries.
type PendingMutationRecord struct {
	FencingToken   int64
	OperationID    string     `json:"operation_id"`
	BindingDigest  string     `json:"binding_digest"`             // full MemoryMutationBinding digest
	PayloadDigest  string     `json:"payload_digest"`             // authoritative store-verified MutationPayloadBinding.PayloadDigest()
	Action         string     `json:"action"`                     // persistent_write | persistent_delete | persistent_purge
	Key            string     `json:"key,omitempty"`              // non-empty for write/delete; empty for scope_purge
	InitiatedAtSeq uint64     `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration; verified in Phase 2
	CutoffSeq      uint64     `json:"cutoff_seq,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
	RunID          string     `json:"run_id"`
	TraceID        string     `json:"trace_id"`
	AuditEventID   string     `json:"audit_event_id"` // retrievable MEM_MUTATION_INTENT audit event ID
	CreatedAt      time.Time  `json:"created_at"`
}

type PendingMutationResolutionKind string

const (
	ResolutionConfirmCommitted  PendingMutationResolutionKind = "CONFIRM_COMMITTED"
	ResolutionAbortNotApplied   PendingMutationResolutionKind = "ABORT_NOT_APPLIED"
	ResolutionAbortUnregistered PendingMutationResolutionKind = "ABORT_UNREGISTERED"
)

// PendingMutationToken is returned ONLY to the original caller whose BeginPendingMutation newly registered
// PendingMutations[OperationID]. Never returned by InspectOperation or ListPendingMutations, ensuring ONLY
// the original execution segment can advance Phase 2 publication (P1-2).
type PendingMutationToken struct {
	OperationID    string
	BindingDigest  string
	ExecutionToken string
}

// PendingMutationResolution carries mandatory verifiable evidence to unfreeze a PendingMutationRecord (P1-2).
// NOTE: ExpectedFactSHA is deliberately NOT accepted — CONFIRM_COMMITTED ONLY accepts an authoritative
// CommittedOps[OperationID] record matching (OperationID, BindingDigest).
type PendingMutationResolution struct {
	OperationID       string                                                   `json:"operation_id"`
	BindingDigest     string                                                   `json:"binding_digest"`
	PayloadDigest     string                                                   `json:"payload_digest,omitempty"`
	Kind              PendingMutationResolutionKind                            `json:"kind"`
	VerifiedBy        string                                                   `json:"verified_by"`
	FenceEvidence     string                                                   `json:"fence_evidence,omitempty"` // explicit evidence for ABORT_NOT_APPLIED
	VerifyFenceDeadFn func(ctx context.Context) error                          // authoritative L5 check proving original run is terminal/cancelled/fenced-out
	AuditResolveFn    func(ctx context.Context, outcome MutationOutcome) error // fail-closed audit before releasing lock
}

type FactWriteRequest struct {
	Scope              PersistentScope
	OperationID        string
	BindingDigest      string // MUST match PendingMutations[OperationID].BindingDigest
	ExecutionToken     string // MUST match the unexposed ExecutionToken minted by BeginPendingMutation
	Key                string
	Value              map[string]any
	ExpectedVersion    *int64
	ExpectedEpoch      *int64
	InitiatedAtSeq     uint64     // fixed at initiation/registration; MUST match PendingMutations[opID].InitiatedAtSeq & recomputed PayloadDigest
	EffectiveExpiresAt *time.Time // fixed UTC absolute expiry bound at registration; verified by recomputed PayloadDigest
	SourceTaskID       string
	SourceRunID        string
	SourceTraceID      string
	SourceTaint        security.TaintState
	CommitGuard        AtomicCommitGuard // supplies authoritative task deadline from session/run record (never from mutable request field)
}

type FactDeleteRequest struct {
	Scope           PersistentScope
	OperationID     string
	BindingDigest   string
	ExecutionToken  string // MUST match ExecutionToken minted by BeginPendingMutation
	Key             string
	ExpectedVersion *int64
	InitiatedAtSeq  uint64            // fixed at initiation/registration; MUST match PendingMutations[opID].InitiatedAtSeq & recomputed PayloadDigest
	CommitGuard     AtomicCommitGuard // supplies authoritative task deadline from session/run record
}

type ScopePurgeRequest struct {
	Scope          PersistentScope
	OperationID    string
	BindingDigest  string
	ExecutionToken string            // MUST match ExecutionToken minted by BeginPendingMutation
	CutoffSeq      uint64            // verified by recomputed PayloadDigest
	CommitGuard    AtomicCommitGuard // supplies authoritative task deadline from session/run record
}

type PersistentFactStore interface {
	IsDurable() bool
	CurrentStateMeta(ctx context.Context, scope PersistentScope) (mutationSeq uint64, scopeEpoch int64, readRevSeq uint64, authState ScopeAuthorityState, err error)

	// Proof-carrying reads enforcing L3 scopeLock -> L4 auth.RLock (localChain ∩ ScopeAuthorityState) -> L6 AuditRead.
	ReadFactWithProof(ctx context.Context, req FactReadRequest) (FactReadSnapshot, bool, error)
	QueryFactsWithProof(ctx context.Context, req FactQueryRequest) ([]FactReadSnapshot, uint64, error)

	// Phase 1: Register durable PendingMutationRecord under L3 -> L4 -> L5 after MEM_MUTATION_INTENT audit.
	// Returns PendingMutationToken ONLY to the original registering segment; same-ID retry receives MEM_MUTATION_UNCERTAIN (P1-2).
	BeginPendingMutation(ctx context.Context, scope PersistentScope, rec PendingMutationRecord, guard AtomicCommitGuard) (PendingMutationToken, error)

	// Phase 2: Atomic commit requiring valid ExecutionToken, wrapped by AtomicCommitGuard with boundary TTL/deadline re-check.
	WriteFact(ctx context.Context, req FactWriteRequest) (MutationOutcome, error)
	DeleteFact(ctx context.Context, req FactDeleteRequest) (MutationOutcome, error)
	PurgeScope(ctx context.Context, req ScopePurgeRequest) (MutationOutcome, error)

	// Phase 4/5: Inspection (never exposes ExecutionToken) & authoritative evidence-backed resolution.
	ListPendingMutations(ctx context.Context, scope PersistentScope) ([]PendingMutationRecord, error)
	InspectOperation(ctx context.Context, scope PersistentScope, operationID string) (MutationOutcome, *PendingMutationRecord, bool, error)
	ResolvePendingMutation(ctx context.Context, scope PersistentScope, res PendingMutationResolution) (MutationOutcome, error)

	// Cross-process component-level authority sync under L3 -> L4 (merges single component against latest persisted 3-way state, P1-1).
	SyncAuthorityUpdate(ctx context.Context, req AuthoritySyncRequest) ([]RevocationEvent, ScopeAuthorityState, error)

	// Durable persistent-fact-sourced artifact storage (Spec F6/AC6).

}

type MemoryArtifactStore interface {
	PutMemoryArtifact(ctx context.Context, req MemoryArtifactPutRequest) (MemoryArtifactRecord, error)
	ReadMemoryArtifact(ctx context.Context, req MemoryArtifactReadRequest) ([]byte, MemoryArtifactRecord, error)
}

type MutationOutcome struct {
	OperationID   string
	BindingDigest string
	PayloadDigest string
	Committed     bool
	Deduplicated  bool
	Aborted       bool
	Fact          *StructuredFact
	DeletedKeys   []string
	MutationSeq   uint64
	ScopeEpoch    int64
}

type RevocationEvent struct {
	security.MemoryRevocationDiff
	Seq       uint64
	RevokedAt time.Time
	Reason    string
}

func (e RevocationEvent) CoversKey(key string) bool {
	if security.ScopePrefixCoveredBy(security.DomainMemory, key, e.RetainedPrefixes) {
		return false
	}
	return e.WholeScope || e.UnrestrictedNarrowed || security.ScopePrefixCoveredBy(security.DomainMemory, key, e.RevokedPrefixes)
}

type MemoryArtifactSource struct {
	Key                    string
	Version                int64
	ScopeEpoch             int64
	ContentSHA256          string
	BoundReadRevocationSeq uint64
}

type MemoryArtifactRecord struct {
	ArtifactID       string
	ScopeKey         string
	LogicalSubtaskID string
	RunID            string
	ContentSHA256    string
	SizeBytes        int
	Sources          []MemoryArtifactSource
	SourceTaint      security.TaintState
	CreatedAt        time.Time
}

type MemoryArtifactPutRequest struct {
	ReadGuard        ReadAuthorityGuard
	Scope            PersistentScope
	LogicalSubtaskID string
	RunID            string
	Content          []byte
	Sources          []MemoryArtifactSource
	AuthorizeKey     KeyReadAuthorizer
}

type MemoryArtifactReadRequest struct {
	ReadGuard    ReadAuthorityGuard
	Scope        PersistentScope
	ArtifactID   string
	AuthorizeKey KeyReadAuthorizer
	AuditRead    ReadAuditFunc
}

type ModelCapabilityProfile struct {
	ModelID          string
	Tier             string
	CostRank         int
	ToolCalling      bool
	StructuredOutput bool
	MaxContextTokens int
}

type ModelTierRequirements struct {
	PreferredTier      string
	AllowedTiers       []string
	RequireToolCalling bool
	RequireJSONMode    bool
	MinContextWindow   int
}

type ModelElimination struct {
	ModelID string
	Reason  string
}

type ModelSelectionDecision struct {
	SelectedModelID   string
	SelectedTier      string
	Candidates        []string
	EliminatedReasons []ModelElimination
	Reason            string
}

type ErrorCode string

const ErrMemoryUnauthorized ErrorCode = "MEM_AUTHORIZATION_DENIED"

func (e ErrorCode) Error() string { return string(e) }

const (
	ErrPersistentDisabled          ErrorCode = "MEM_PERSISTENT_DISABLED"
	ErrInvalidScope                ErrorCode = "MEM_INVALID_SCOPE"
	ErrWorkingAccessStopped        ErrorCode = "MEM_WORKING_ACCESS_STOPPED"
	ErrWorkingSourceExpired        ErrorCode = "MEM_WORKING_SOURCE_EXPIRED_ON_RESTART"
	ErrVersionConflict             ErrorCode = "MEM_VERSION_CONFLICT"
	ErrBindingMismatch             ErrorCode = "MEM_OPERATION_BINDING_MISMATCH"
	ErrTokenInvalid                ErrorCode = "MEM_MUTATION_TOKEN_INVALID"
	ErrMutationUncertain           ErrorCode = "MEM_MUTATION_UNCERTAIN"
	ErrPendingConflict             ErrorCode = "MEM_PENDING_MUTATION_CONFLICT"
	ErrOperationAborted            ErrorCode = "MEM_OPERATION_ABORTED"
	ErrConfirmUnverified           ErrorCode = "MEM_CONFIRM_COMMITTED_UNVERIFIED"
	ErrAuthorityVersion            ErrorCode = "MEM_AUTHORITY_VERSION_CONFLICT"
	ErrStaleWrite                  ErrorCode = "MEM_STALE_WRITE_BLOCKED"
	ErrTTLExpired                  ErrorCode = "MEM_TTL_EXPIRED"
	ErrFactExpired                 ErrorCode = "MEM_FACT_EXPIRED"
	ErrTaskDeadline                ErrorCode = "MEM_TASK_DEADLINE_EXCEEDED"
	ErrArtifactRevoked             ErrorCode = "MEM_ARTIFACT_REVOKED"
	ErrArtifactStale               ErrorCode = "MEM_ARTIFACT_STALE"
	ErrNoEligibleModel             ErrorCode = "MEM_NO_ELIGIBLE_MODEL_TIER"
	ErrFileLockUnsupportedPlatform ErrorCode = "MEM_FILE_LOCK_UNSUPPORTED_PLATFORM"
)

func SHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func CanonicalJSONSHA256(value map[string]any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return SHA256(raw), nil
}

func (p MutationPayloadBinding) PayloadDigest() string {
	if p.ExpiresAt != nil {
		value := p.ExpiresAt.UTC()
		p.ExpiresAt = &value
	}
	raw, _ := json.Marshal(p)
	return SHA256(raw)
}

func (b MemoryMutationBinding) PayloadBinding() MutationPayloadBinding {
	return MutationPayloadBinding{
		ScopeKey: b.ScopeKey, Action: b.Action, OperationID: b.OperationID, Key: b.Key,
		ContentSHA256: b.ContentSHA256, ExpectedVersion: b.ExpectedVersion, ExpectedEpoch: b.ExpectedEpoch,
		InitiatedAtSeq: b.InitiatedAtSeq, PurgeCutoffSeq: b.PurgeCutoffSeq, ExpiresAt: b.ExpiresAt,
	}
}

func (b MemoryMutationBinding) BindingDigest() string {
	if b.ExpiresAt != nil {
		value := b.ExpiresAt.UTC()
		b.ExpiresAt = &value
	}
	raw, _ := json.Marshal(b)
	return SHA256(raw)
}
