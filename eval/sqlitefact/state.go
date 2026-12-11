package sqlitefact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"taaf/memory"
	"taaf/security"
)

// scopeState is the authoritative in-memory projection of one SQLite scope row set.
// All mutations are validated against this state and persisted in a single transaction.
type scopeState struct {
	StateSeq          uint64
	MutationSeq       uint64
	ScopeEpoch        int64
	Facts             map[string]memory.StructuredFact
	Tombstones        map[string]tombstone
	PurgeBarriers     []purgeBarrier
	AuthorityState    memory.ScopeAuthorityState
	RevocationEvents  []memory.RevocationEvent
	PendingMutations  map[string]memory.PendingMutationRecord
	PendingExecTokens map[string]string // digest of the execution token
	CommittedOps      map[string]memory.MutationOutcome
	AbortedOps        map[string]memory.MutationOutcome
	Artifacts         map[string]memory.MemoryArtifactRecord
	ArtifactBlobs     map[string][]byte
}

type tombstone struct {
	Seq       uint64
	Version   int64
	ExpiresAt *time.Time
}

type purgeBarrier struct {
	InitiatedThrough uint64
	PublishedAt      uint64
}

func newScopeState() scopeState {
	return scopeState{
		Facts: make(map[string]memory.StructuredFact), Tombstones: make(map[string]tombstone),
		PendingMutations: make(map[string]memory.PendingMutationRecord), PendingExecTokens: make(map[string]string),
		CommittedOps: make(map[string]memory.MutationOutcome), AbortedOps: make(map[string]memory.MutationOutcome),
		Artifacts: make(map[string]memory.MemoryArtifactRecord), ArtifactBlobs: make(map[string][]byte),
	}
}

func decodeObjectUseNumber(encoded []byte) map[string]any {
	var object map[string]any
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	_ = decoder.Decode(&object)
	return object
}

func valueJSON(value map[string]any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func formatTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}

func parseTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}

func parseTimePtr(raw *string) (*time.Time, error) {
	if raw == nil || *raw == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, *raw)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

func requireMutationAuthority(state scopeState, action, key string) error {
	switch action {
	case security.ActionMemoryPersistentPurge:
		if key != "" {
			return memory.ErrBindingMismatch
		}
		key = "*"
	case security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel:
		if _, err := memory.NormalizeMemoryKey(key); err != nil {
			return err
		}
	default:
		return memory.ErrMemoryUnauthorized
	}
	if !state.AuthorityState.Initialized || !security.ScopeAllowsMemoryAction(state.AuthorityState.EffectiveMemory, action, key) {
		return memory.ErrMemoryUnauthorized
	}
	return nil
}

func checkCommitTime(ctx context.Context, current time.Time, deadline, requestExpiry, factExpiry *time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if expired(current, deadline) {
		return memory.ErrTaskDeadline
	}
	if expired(current, requestExpiry) {
		return memory.ErrTTLExpired
	}
	if expired(current, factExpiry) {
		return memory.ErrFactExpired
	}
	return nil
}

func checkMutationCondition(state scopeState, payload memory.MutationPayloadBinding, pending memory.PendingMutationRecord, old memory.StructuredFact, current time.Time) error {
	if pending.Action != payload.Action || pending.Key != payload.Key {
		return memory.ErrBindingMismatch
	}
	if payload.Action == security.ActionMemoryPersistentPurge {
		if payload.PurgeCutoffSeq == nil || *payload.PurgeCutoffSeq != pending.CutoffSeq || pending.CutoffSeq > state.MutationSeq {
			return memory.ErrBindingMismatch
		}
		return nil
	}
	if mark, ok := state.Tombstones[payload.Key]; ok {
		if mark.ExpiresAt != nil && pending.CreatedAt.Before(*mark.ExpiresAt) {
			return memory.ErrFactExpired
		}
		if mark.ExpiresAt == nil && pending.InitiatedAtSeq < mark.Seq {
			return memory.ErrStaleWrite
		}
	}
	for _, barrier := range state.PurgeBarriers {
		if pending.InitiatedAtSeq <= barrier.InitiatedThrough && pending.InitiatedAtSeq < barrier.PublishedAt {
			return memory.ErrStaleWrite
		}
	}
	if old.Key != "" && old.UpdatedMutationSeq > pending.InitiatedAtSeq {
		return memory.ErrVersionConflict
	}
	if old.Key != "" && expired(current, old.ExpiresAt) &&
		(pending.CreatedAt.Before(*old.ExpiresAt) || (payload.ExpectedVersion != nil && *payload.ExpectedVersion != 0)) {
		return memory.ErrFactExpired
	}
	if payload.ExpectedEpoch != nil && *payload.ExpectedEpoch != state.ScopeEpoch {
		return memory.ErrVersionConflict
	}
	actualVersion := old.Version
	if expired(current, old.ExpiresAt) {
		actualVersion = 0
	}
	if payload.ExpectedVersion != nil && *payload.ExpectedVersion != actualVersion {
		return memory.ErrVersionConflict
	}
	return nil
}

func deleteFactFromState(state *scopeState, key string) {
	version := max(state.Facts[key].Version, state.Tombstones[key].Version)
	state.Tombstones[key] = tombstone{Seq: state.MutationSeq, Version: version}
	delete(state.Facts, key)
}

func expired(now time.Time, limit *time.Time) bool { return limit != nil && !now.Before(*limit) }

func mergeTaint(target *security.TaintState, incoming security.TaintState) {
	for _, label := range incoming.Labels {
		if !target.Has(label) {
			target.Labels = append(target.Labels, label)
		}
	}
	for _, record := range incoming.Records {
		if !slices.Contains(target.Records, record) {
			target.Add(record)
		}
	}
}

func withinReadAuthority(ctx context.Context, authorize memory.KeyReadAuthorizer, guard memory.ReadAuthorityGuard, use func(memory.KeyReadAuthorizer) error) error {
	if guard != nil {
		return guard(ctx, use)
	}
	if authorize == nil {
		return memory.ErrMemoryUnauthorized
	}
	return use(authorize)
}

func sortIDs[T any](items []T, key func(T) string) {
	sort.Slice(items, func(i, j int) bool { return key(items[i]) < key(items[j]) })
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func scopeValid(scope memory.PersistentScope) error {
	if scope.PrincipalID == "" || scope.CanonicalWorkspace == "" ||
		scope.ScopeKey != memory.SHA256([]byte(scope.PrincipalID+"\x00"+scope.CanonicalWorkspace)) {
		return memory.ErrInvalidScope
	}
	return nil
}

func joinUncertain(err error, cause error) error {
	if err == nil {
		err = cause
	}
	return errors.Join(memory.ErrMutationUncertain, err)
}

func pendingConflictError(pending memory.PendingMutationRecord) error {
	return fmt.Errorf("%w: operation=%q run=%q trace=%q event=%q", memory.ErrPendingConflict,
		pending.OperationID, pending.RunID, pending.TraceID, pending.AuditEventID)
}

func normalizeAction(raw string) string { return strings.TrimSpace(raw) }
