package memory

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"taaf/security"
)

const ErrOperationCommitted ErrorCode = "MEM_OPERATION_ALREADY_COMMITTED"

type FactStoreHooks struct {
	BeforeScopeLock         func()
	BeforeCommitGuard       func()
	BeforeFinalRename       func()
	AfterHeadBeforeResponse func() error
}

type LocalFileFactStore struct {
	baseDir string
	clock   Clock
	hooks   FactStoreHooks
}

var _ PersistentFactStore = (*LocalFileFactStore)(nil)

type tombstone struct {
	Seq       uint64
	Version   int64
	ExpiresAt *time.Time
}

type purgeBarrier struct {
	InitiatedThrough uint64
	PublishedAt      uint64
}

type scopeState struct {
	StateSeq          uint64
	MutationSeq       uint64
	ScopeEpoch        int64
	Facts             map[string]StructuredFact
	Tombstones        map[string]tombstone
	PurgeBarriers     []purgeBarrier
	AuthorityState    ScopeAuthorityState
	RevocationEvents  []RevocationEvent
	PendingMutations  map[string]PendingMutationRecord
	PendingExecTokens map[string]string // only the digest of the execution token
	CommittedOps      map[string]MutationOutcome
	AbortedOps        map[string]MutationOutcome
	Artifacts         map[string]MemoryArtifactRecord
}

func NewLocalFileFactStore(baseDir string, clock Clock) (*LocalFileFactStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, ErrInvalidScope
	}
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, err
	}
	return &LocalFileFactStore{baseDir: base, clock: clock}, nil
}

func (s *LocalFileFactStore) IsDurable() bool { return true }

// SetFaultHooks configures test synchronization points before concurrent use.
func (s *LocalFileFactStore) SetFaultHooks(hooks FactStoreHooks) { s.hooks = hooks }

func newScopeState() scopeState {
	return scopeState{
		Facts: make(map[string]StructuredFact), Tombstones: make(map[string]tombstone),
		PendingMutations: make(map[string]PendingMutationRecord), PendingExecTokens: make(map[string]string),
		CommittedOps: make(map[string]MutationOutcome), AbortedOps: make(map[string]MutationOutcome),
		Artifacts: make(map[string]MemoryArtifactRecord),
	}
}

func (s *LocalFileFactStore) withState(ctx context.Context, scope PersistentScope, fn func(dir string, state scopeState, head ScopeHeadPointer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if scope.PrincipalID == "" || scope.CanonicalWorkspace == "" ||
		scope.ScopeKey != SHA256([]byte(scope.PrincipalID+"\x00"+scope.CanonicalWorkspace)) {
		return ErrInvalidScope
	}
	dir := filepath.Join(s.baseDir, "scopes", scope.ScopeKey)
	unlock, err := acquireOSFileLock(ctx, filepath.Join(dir, ".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	state, head, err := loadScopeState(dir)
	if err != nil {
		return err
	}
	return fn(dir, state, head)
}

func loadScopeState(dir string) (scopeState, ScopeHeadPointer, error) {
	state := newScopeState()
	head, err := loadHead(dir)
	if errors.Is(err, os.ErrNotExist) {
		return state, ScopeHeadPointer{}, nil
	}
	if err != nil {
		return state, head, err
	}
	data, err := os.ReadFile(filepath.Join(dir, head.StateFile))
	if err != nil {
		return state, head, err
	}
	if SHA256(data) != head.StateSHA256 {
		return state, head, fmt.Errorf("memory scope snapshot checksum mismatch")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&state); err != nil {
		return state, head, err
	}
	if state.StateSeq != head.StateSeq {
		return state, head, fmt.Errorf("memory scope snapshot version mismatch")
	}
	return state, head, nil
}

func loadHead(dir string) (ScopeHeadPointer, error) {
	var head ScopeHeadPointer
	data, err := os.ReadFile(filepath.Join(dir, "head.json"))
	if err != nil {
		return head, err
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return head, err
	}
	prefix := fmt.Sprintf("state-%d-", head.StateSeq)
	id := strings.TrimSuffix(strings.TrimPrefix(head.StateFile, prefix), ".json")
	if head.StateFile != prefix+id+".json" || len(id) != 32 {
		return head, fmt.Errorf("invalid memory scope pointer")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return head, fmt.Errorf("invalid memory scope pointer: %w", err)
	}
	return head, nil
}

type stagedScope struct {
	head        ScopeHeadPointer
	pointerPath string
	dir         string
}

func stageScope(dir string, state scopeState) (stagedScope, error) {
	id := randomID()
	staged := stagedScope{dir: dir, pointerPath: filepath.Join(dir, ".head.tmp-"+id)}
	data, err := json.Marshal(state)
	if err != nil {
		return staged, err
	}
	staged.head = ScopeHeadPointer{StateSeq: state.StateSeq, StateFile: fmt.Sprintf("state-%d-%s.json", state.StateSeq, id), StateSHA256: SHA256(data)}
	if err := writeSyncedFile(filepath.Join(dir, staged.head.StateFile), data); err != nil {
		return staged, err
	}
	pointer, err := json.Marshal(staged.head)
	if err == nil {
		err = writeSyncedFile(staged.pointerPath, pointer)
	}
	if err != nil {
		_ = os.Remove(filepath.Join(dir, staged.head.StateFile))
		return staged, err
	}
	return staged, nil
}

func writeSyncedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	err = errors.Join(writeErr, syncErr, f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func (p stagedScope) publish() error {
	return os.Rename(p.pointerPath, filepath.Join(p.dir, "head.json"))
}

func (p stagedScope) discardUnlessPublished() bool {
	current, err := loadHead(p.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	if current.StateFile == p.head.StateFile {
		return false
	}
	_ = os.Remove(p.pointerPath)
	_ = os.Remove(filepath.Join(p.dir, p.head.StateFile))
	return true
}

func removePreviousState(dir string, previous ScopeHeadPointer) {
	if previous.StateFile != "" {
		_ = os.Remove(filepath.Join(dir, previous.StateFile))
	}
}

func publishScope(dir string, state scopeState, previous ScopeHeadPointer) error {
	state.StateSeq = previous.StateSeq + 1
	p, err := stageScope(dir, state)
	if err != nil {
		return err
	}
	if err := p.publish(); err != nil {
		p.discardUnlessPublished()
		return err
	}
	removePreviousState(dir, previous)
	return nil
}

func (s *LocalFileFactStore) CurrentStateMeta(ctx context.Context, scope PersistentScope) (seq uint64, epoch int64, rev uint64, auth ScopeAuthorityState, err error) {
	err = s.withState(ctx, scope, func(_ string, state scopeState, _ ScopeHeadPointer) error {
		seq, epoch, rev, auth = state.MutationSeq, state.ScopeEpoch, uint64(len(state.RevocationEvents)), state.AuthorityState
		return nil
	})
	return
}

func (s *LocalFileFactStore) SyncAuthorityUpdate(ctx context.Context, req AuthoritySyncRequest) (events []RevocationEvent, updated ScopeAuthorityState, err error) {
	err = s.withState(ctx, req.Scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		apply := func() error {
			old := state.AuthorityState
			updated = old
			if req.ExpectedAuthoritySeq != nil && *req.ExpectedAuthoritySeq != old.AuthoritySeq {
				return ErrAuthorityVersion
			}
			if !old.Initialized {
				updated.ParentMemory = security.FilterMemoryScope(req.InitialParentMemory)
				updated.UserMemory = security.FilterMemoryScope(req.InitialUserMemory)
				updated.SystemMemory = security.FilterMemoryScope(req.InitialSystemMemory)
				old.EffectiveMemory = security.IntersectMemoryScopes(updated.ParentMemory, updated.UserMemory, updated.SystemMemory)
			} else if req.InitializeOnly {
				if req.ApplyLocalAuthFn != nil {
					return req.ApplyLocalAuthFn(old)
				}
				return nil
			}
			component := security.FilterMemoryScope(req.NewComponentMemory)
			if !req.InitializeOnly {
				switch req.Component {
				case AuthorityComponentParent:
					updated.ParentMemory = component
				case AuthorityComponentUser:
					updated.UserMemory = component
				case AuthorityComponentSystem:
					updated.SystemMemory = component
				default:
					return ErrInvalidScope
				}
			}
			updated.Initialized = true
			updated.AuthoritySeq++
			updated.UpdatedAt = now(s.clock)
			updated.EffectiveMemory = security.IntersectMemoryScopes(updated.ParentMemory, updated.UserMemory, updated.SystemMemory)
			for _, diff := range security.DiffRevokedMemoryGrants(old.EffectiveMemory, updated.EffectiveMemory) {
				event := RevocationEvent{MemoryRevocationDiff: diff, Seq: uint64(len(state.RevocationEvents) + 1),
					RevokedAt: updated.UpdatedAt, Reason: req.Reason}
				events = append(events, event)
				state.RevocationEvents = append(state.RevocationEvents, event)
			}
			state.AuthorityState = updated
			if err := publishScope(dir, state, head); err != nil {
				return err
			}
			if req.ApplyLocalAuthFn != nil {
				return req.ApplyLocalAuthFn(updated)
			}
			return nil
		}
		if req.WithLocalAuthorityLock != nil {
			return req.WithLocalAuthorityLock(apply)
		}
		return apply()
	})
	return
}

func (s *LocalFileFactStore) ReadFactWithProof(ctx context.Context, req FactReadRequest) (FactReadSnapshot, bool, error) {
	key, err := NormalizeMemoryKey(req.Key)
	if err != nil {
		return FactReadSnapshot{}, false, err
	}
	items, _, err := s.readFacts(ctx, req.Scope, []string{key}, "", 1, req.AuthorizeKey, req.ReadGuard, req.AuditRead)
	if err != nil || len(items) == 0 {
		return FactReadSnapshot{}, false, err
	}
	return items[0], true, nil
}

func (s *LocalFileFactStore) QueryFactsWithProof(ctx context.Context, req FactQueryRequest) ([]FactReadSnapshot, uint64, error) {
	return s.readFacts(ctx, req.Scope, nil, req.KeyPrefix, req.Limit, req.AuthorizeKey, req.ReadGuard, req.AuditRead)
}

func (s *LocalFileFactStore) readFacts(ctx context.Context, scope PersistentScope, keys []string, prefix string, limit int,
	authorize KeyReadAuthorizer, guard ReadAuthorityGuard, audit ReadAuditFunc,
) (items []FactReadSnapshot, rev uint64, err error) {
	if (authorize == nil && guard == nil) || audit == nil {
		return nil, 0, ErrMemoryUnauthorized
	}
	err = s.withState(ctx, scope, func(_ string, state scopeState, _ ScopeHeadPointer) error {
		return withinReadAuthority(ctx, authorize, guard, func(authorize KeyReadAuthorizer) error {
			rev = uint64(len(state.RevocationEvents))
			single := keys != nil
			if !single {
				for key := range state.Facts {
					if MemoryKeyMatchesPrefix(key, prefix) {
						keys = append(keys, key)
					}
				}
				sort.Strings(keys)
			}
			var allowed []string
			var expiredCount int
			var taint security.TaintState
			for _, key := range keys {
				if !security.ScopeAllowsMemoryAction(state.AuthorityState.EffectiveMemory, security.ActionMemoryPersistentRead, key) ||
					authorize(ctx, key, state.AuthorityState) != nil {
					if single {
						return errors.Join(ErrMemoryUnauthorized, audit(ctx, []string{key}, taint, false, "read denied"))
					}
					continue
				}
				fact, ok := state.Facts[key]
				if !ok {
					continue
				}
				if expired(now(s.clock), fact.ExpiresAt) {
					expiredCount++
					continue
				}
				allowed = append(allowed, key)
				mergeTaint(&taint, fact.SourceTaint)
				items = append(items, FactReadSnapshot{Fact: fact, ReadRevocationSeq: rev})
				if limit > 0 && len(items) == limit {
					break
				}
			}
			reason := "read evaluated"
			if expiredCount > 0 {
				reason = "MEM_FACT_EXPIRED"
			}
			return audit(ctx, allowed, taint, true, reason)
		})
	})
	if err != nil {
		return nil, 0, err
	}
	return
}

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

func expired(now time.Time, limit *time.Time) bool { return limit != nil && !now.Before(*limit) }

func (s *LocalFileFactStore) BeginPendingMutation(ctx context.Context, scope PersistentScope, rec PendingMutationRecord, guard AtomicCommitGuard) (token PendingMutationToken, err error) {
	if rec.OperationID == "" || rec.BindingDigest == "" || rec.PayloadDigest == "" ||
		rec.RunID == "" || rec.AuditEventID == "" || guard == nil {
		return token, ErrBindingMismatch
	}
	err = s.withState(ctx, scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		if committed, ok := state.CommittedOps[rec.OperationID]; ok {
			if committed.BindingDigest != rec.BindingDigest || committed.PayloadDigest != rec.PayloadDigest {
				return ErrBindingMismatch
			}
			return ErrOperationCommitted
		}
		if _, ok := state.AbortedOps[rec.OperationID]; ok {
			return ErrOperationAborted
		}
		if pending, ok := state.PendingMutations[rec.OperationID]; ok {
			if pending.BindingDigest != rec.BindingDigest || pending.PayloadDigest != rec.PayloadDigest {
				return ErrBindingMismatch
			}
			return ErrMutationUncertain
		}
		for _, pending := range state.PendingMutations {
			if pending.Key == rec.Key || pending.Action == security.ActionMemoryPersistentPurge || rec.Action == security.ActionMemoryPersistentPurge {
				return fmt.Errorf("%w: operation=%q run=%q trace=%q event=%q", ErrPendingConflict,
					pending.OperationID, pending.RunID, pending.TraceID, pending.AuditEventID)
			}
		}
		if err := requireMutationAuthority(state, rec.Action, rec.Key); err != nil {
			return err
		}
		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = now(s.clock)
		}
		execToken := randomID()
		state.PendingMutations[rec.OperationID] = rec
		state.PendingExecTokens[rec.OperationID] = SHA256([]byte(execToken))
		state.StateSeq = head.StateSeq + 1
		staged, err := stageScope(dir, state)
		if err != nil {
			return err
		}
		published := false
		err = guard(ctx, state.AuthorityState, func(deadline *time.Time) error {
			if published {
				return ErrOperationCommitted
			}
			if err := checkCommitTime(ctx, now(s.clock), deadline, rec.ExpiresAt, nil); err != nil {
				return err
			}
			err := staged.publish()
			published = err == nil
			return err
		})
		if !published {
			if !staged.discardUnlessPublished() {
				return errors.Join(ErrMutationUncertain, err)
			}
			if err == nil {
				return ErrMemoryUnauthorized
			}
			return err
		}
		removePreviousState(dir, head)
		if err != nil {
			return errors.Join(ErrMutationUncertain, err)
		}
		token = PendingMutationToken{OperationID: rec.OperationID, BindingDigest: rec.BindingDigest, ExecutionToken: execToken}
		return nil
	})
	return
}

func requireMutationAuthority(state scopeState, action, key string) error {
	switch action {
	case security.ActionMemoryPersistentPurge:
		if key != "" {
			return ErrBindingMismatch
		}
		key = "*"
	case security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel:
		if _, err := NormalizeMemoryKey(key); err != nil {
			return err
		}
	default:
		return ErrMemoryUnauthorized
	}
	if !state.AuthorityState.Initialized || !security.ScopeAllowsMemoryAction(state.AuthorityState.EffectiveMemory, action, key) {
		return ErrMemoryUnauthorized
	}
	return nil
}

func checkCommitTime(ctx context.Context, current time.Time, deadline, requestExpiry, factExpiry *time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if expired(current, deadline) {
		return ErrTaskDeadline
	}
	if expired(current, requestExpiry) {
		return ErrTTLExpired
	}
	if expired(current, factExpiry) {
		return ErrFactExpired
	}
	return nil
}

func (s *LocalFileFactStore) WriteFact(ctx context.Context, req FactWriteRequest) (MutationOutcome, error) {
	if req.Value == nil {
		return MutationOutcome{}, ErrBindingMismatch
	}
	digest, err := CanonicalJSONSHA256(req.Value)
	if err != nil {
		return MutationOutcome{}, err
	}
	payload := MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: req.OperationID, Key: req.Key, ContentSHA256: digest, ExpectedVersion: req.ExpectedVersion,
		ExpectedEpoch: req.ExpectedEpoch, InitiatedAtSeq: req.InitiatedAtSeq, ExpiresAt: req.EffectiveExpiresAt}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, old StructuredFact, current time.Time, result *MutationOutcome) {
			encoded, _ := json.Marshal(req.Value)
			fact := StructuredFact{Key: req.Key, Value: decodeObject(encoded), Version: max(old.Version, state.Tombstones[req.Key].Version) + 1,
				ScopeEpoch: state.ScopeEpoch, CreatedMutationSeq: state.MutationSeq, UpdatedMutationSeq: state.MutationSeq,
				SourceTaskID: req.SourceTaskID, SourceRunID: req.SourceRunID, SourceTraceID: req.SourceTraceID,
				CreatedAt: current, UpdatedAt: current, ExpiresAt: req.EffectiveExpiresAt, SourceTaint: req.SourceTaint.Clone(), ContentSHA256: digest}
			if old.Key != "" && !expired(current, old.ExpiresAt) {
				fact.CreatedAt, fact.CreatedMutationSeq = old.CreatedAt, old.CreatedMutationSeq
			}
			state.Facts[req.Key] = fact
			result.Fact = &fact
		})
}

func (s *LocalFileFactStore) DeleteFact(ctx context.Context, req FactDeleteRequest) (MutationOutcome, error) {
	payload := MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentDel,
		OperationID: req.OperationID, Key: req.Key, ExpectedVersion: req.ExpectedVersion, InitiatedAtSeq: req.InitiatedAtSeq}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, old StructuredFact, _ time.Time, result *MutationOutcome) {
			if old.Key != "" {
				result.DeletedKeys = []string{req.Key}
			}
			deleteFactFromState(state, req.Key)
		})
}

func (s *LocalFileFactStore) PurgeScope(ctx context.Context, req ScopePurgeRequest) (MutationOutcome, error) {
	payload := MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentPurge,
		OperationID: req.OperationID, PurgeCutoffSeq: &req.CutoffSeq, InitiatedAtSeq: req.CutoffSeq}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, _ StructuredFact, _ time.Time, result *MutationOutcome) {
			for key, fact := range state.Facts {
				if fact.UpdatedMutationSeq <= req.CutoffSeq {
					deleteFactFromState(state, key)
					result.DeletedKeys = append(result.DeletedKeys, key)
				}
			}
			sort.Strings(result.DeletedKeys)
			state.ScopeEpoch++
			state.PurgeBarriers = append(state.PurgeBarriers, purgeBarrier{InitiatedThrough: req.CutoffSeq, PublishedAt: state.MutationSeq})
		})
}

func deleteFactFromState(state *scopeState, key string) {
	version := max(state.Facts[key].Version, state.Tombstones[key].Version)
	state.Tombstones[key] = tombstone{Seq: state.MutationSeq, Version: version}
	delete(state.Facts, key)
}

type applyFactMutation func(*scopeState, StructuredFact, time.Time, *MutationOutcome)

func (s *LocalFileFactStore) commit(ctx context.Context, scope PersistentScope, payload MutationPayloadBinding, binding, token string,
	guard AtomicCommitGuard, apply applyFactMutation,
) (outcome MutationOutcome, err error) {
	if s.hooks.BeforeScopeLock != nil {
		s.hooks.BeforeScopeLock()
	}
	err = s.withState(ctx, scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		op := payload.OperationID
		if _, ok := state.AbortedOps[op]; ok {
			return ErrOperationAborted
		}
		pending, exists := state.PendingMutations[op]
		if !exists || token == "" || state.PendingExecTokens[op] != SHA256([]byte(token)) {
			return ErrTokenInvalid
		}
		if pending.BindingDigest != binding || pending.InitiatedAtSeq != payload.InitiatedAtSeq ||
			pending.PayloadDigest != payload.PayloadDigest() {
			return ErrBindingMismatch
		}
		abort := func(cause error) error {
			result := MutationOutcome{OperationID: op, BindingDigest: binding, PayloadDigest: pending.PayloadDigest,
				Aborted: true, MutationSeq: state.MutationSeq, ScopeEpoch: state.ScopeEpoch}
			delete(state.PendingMutations, op)
			delete(state.PendingExecTokens, op)
			state.AbortedOps[op] = result
			if err := publishScope(dir, state, head); err != nil {
				return errors.Join(ErrMutationUncertain, cause, err)
			}
			outcome = result
			return cause
		}
		if guard == nil {
			return abort(ErrMemoryUnauthorized)
		}
		if err := requireMutationAuthority(state, payload.Action, payload.Key); err != nil {
			return abort(err)
		}
		old := state.Facts[payload.Key]
		current := now(s.clock)
		if err := checkMutationCondition(state, payload, pending, old, current); err != nil {
			return abort(err)
		}
		result := MutationOutcome{OperationID: op, BindingDigest: binding, PayloadDigest: pending.PayloadDigest, Committed: true}
		var next scopeState
		encoded, err := json.Marshal(state)
		if err != nil {
			return abort(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		if err := decoder.Decode(&next); err != nil {
			return abort(err)
		}
		next.StateSeq = head.StateSeq + 1
		next.MutationSeq++
		apply(&next, old, current, &result)
		result.MutationSeq, result.ScopeEpoch = next.MutationSeq, next.ScopeEpoch
		// Commit receipts carry status, never a detached copy of fact data.
		stored := result
		stored.Fact = nil
		next.CommittedOps[op] = stored
		delete(next.PendingMutations, op)
		delete(next.PendingExecTokens, op)
		staged, err := stageScope(dir, next)
		if err != nil {
			return abort(err)
		}
		if s.hooks.BeforeCommitGuard != nil {
			s.hooks.BeforeCommitGuard()
		}
		published := false
		err = guard(ctx, state.AuthorityState, func(deadline *time.Time) error {
			if published {
				return ErrOperationCommitted
			}
			if s.hooks.BeforeFinalRename != nil {
				s.hooks.BeforeFinalRename()
			}
			var existingExpiry *time.Time
			if old.Key != "" && !expired(current, old.ExpiresAt) {
				existingExpiry = old.ExpiresAt
			}
			if err := checkCommitTime(ctx, now(s.clock), deadline, pending.ExpiresAt, existingExpiry); err != nil {
				return err
			}
			err := staged.publish()
			published = err == nil
			return err
		})
		if !published {
			if !staged.discardUnlessPublished() {
				return errors.Join(ErrMutationUncertain, err)
			}
			if err == nil {
				err = ErrMemoryUnauthorized
			}
			return abort(err)
		}
		outcome = result
		removePreviousState(dir, head)
		if s.hooks.AfterHeadBeforeResponse != nil {
			return errors.Join(err, s.hooks.AfterHeadBeforeResponse())
		}
		return err
	})
	return
}

func checkMutationCondition(state scopeState, payload MutationPayloadBinding, pending PendingMutationRecord, old StructuredFact, current time.Time) error {
	if pending.Action != payload.Action || pending.Key != payload.Key {
		return ErrBindingMismatch
	}
	if payload.Action == security.ActionMemoryPersistentPurge {
		if payload.PurgeCutoffSeq == nil || *payload.PurgeCutoffSeq != pending.CutoffSeq || pending.CutoffSeq > state.MutationSeq {
			return ErrBindingMismatch
		}
		return nil
	}
	if mark, ok := state.Tombstones[payload.Key]; ok {
		if mark.ExpiresAt != nil && pending.CreatedAt.Before(*mark.ExpiresAt) {
			return ErrFactExpired
		}
		if mark.ExpiresAt == nil && pending.InitiatedAtSeq < mark.Seq {
			return ErrStaleWrite
		}
	}
	for _, barrier := range state.PurgeBarriers {
		if pending.InitiatedAtSeq <= barrier.InitiatedThrough && pending.InitiatedAtSeq < barrier.PublishedAt {
			return ErrStaleWrite
		}
	}
	if old.Key != "" && old.UpdatedMutationSeq > pending.InitiatedAtSeq {
		return ErrVersionConflict
	}
	if old.Key != "" && expired(current, old.ExpiresAt) &&
		(pending.CreatedAt.Before(*old.ExpiresAt) || (payload.ExpectedVersion != nil && *payload.ExpectedVersion != 0)) {
		return ErrFactExpired
	}
	if payload.ExpectedEpoch != nil && *payload.ExpectedEpoch != state.ScopeEpoch {
		return ErrVersionConflict
	}
	actualVersion := old.Version
	if expired(current, old.ExpiresAt) {
		actualVersion = 0
	}
	if payload.ExpectedVersion != nil && *payload.ExpectedVersion != actualVersion {
		return ErrVersionConflict
	}
	return nil
}

func (s *LocalFileFactStore) ListPendingMutations(ctx context.Context, scope PersistentScope) (out []PendingMutationRecord, err error) {
	err = s.withState(ctx, scope, func(_ string, state scopeState, _ ScopeHeadPointer) error {
		for _, pending := range state.PendingMutations {
			out = append(out, pending)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].OperationID < out[j].OperationID })
		return nil
	})
	return
}

func (s *LocalFileFactStore) InspectOperation(ctx context.Context, scope PersistentScope, id string) (result MutationOutcome, pending *PendingMutationRecord, found bool, err error) {
	err = s.withState(ctx, scope, func(_ string, state scopeState, _ ScopeHeadPointer) error {
		if result, found = state.CommittedOps[id]; found {
			return nil
		}
		if result, found = state.AbortedOps[id]; found {
			return nil
		}
		if rec, ok := state.PendingMutations[id]; ok {
			pending, found = &rec, true
		}
		return nil
	})
	return
}

func (s *LocalFileFactStore) ResolvePendingMutation(ctx context.Context, scope PersistentScope, req PendingMutationResolution) (result MutationOutcome, err error) {
	if req.VerifiedBy == "" || req.BindingDigest == "" || req.AuditResolveFn == nil {
		return result, ErrMemoryUnauthorized
	}
	err = s.withState(ctx, scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		id := req.OperationID
		committed, didCommit := state.CommittedOps[id]
		switch req.Kind {
		case ResolutionConfirmCommitted:
			if !didCommit || committed.BindingDigest != req.BindingDigest {
				return ErrConfirmUnverified
			}
			if err := req.AuditResolveFn(ctx, committed); err != nil {
				return err
			}
			result = committed
			return nil
		case ResolutionAbortNotApplied, ResolutionAbortUnregistered:
			pending, exists := state.PendingMutations[id]
			if didCommit || req.VerifyFenceDeadFn == nil {
				return ErrMutationUncertain
			}
			payloadDigest := pending.PayloadDigest
			if req.Kind == ResolutionAbortUnregistered {
				if exists || id == "" || req.PayloadDigest == "" {
					return ErrMutationUncertain
				}
				payloadDigest = req.PayloadDigest
				if aborted, ok := state.AbortedOps[id]; ok {
					if aborted.BindingDigest != req.BindingDigest || aborted.PayloadDigest != payloadDigest {
						return ErrBindingMismatch
					}
					result = aborted
					return nil
				}
			} else if !exists || pending.BindingDigest != req.BindingDigest {
				return ErrMutationUncertain
			}
			if err := req.VerifyFenceDeadFn(ctx); err != nil {
				return err
			}
			aborted := MutationOutcome{OperationID: id, BindingDigest: req.BindingDigest, PayloadDigest: payloadDigest,
				Aborted: true, MutationSeq: state.MutationSeq, ScopeEpoch: state.ScopeEpoch}
			if err := req.AuditResolveFn(ctx, aborted); err != nil {
				return err
			}
			delete(state.PendingMutations, id)
			delete(state.PendingExecTokens, id)
			state.AbortedOps[id] = aborted
			if err := publishScope(dir, state, head); err != nil {
				return err
			}
			result = aborted
			return nil
		default:
			return ErrMutationUncertain
		}
	})
	return
}

// SweepExpired removes expired fact data while retaining the version and expiry
// boundary needed to reject writes initiated before it expired.
func (s *LocalFileFactStore) SweepExpired(ctx context.Context, scope PersistentScope, audit func(context.Context, []string) error) (removed int, err error) {
	if audit == nil {
		return 0, ErrMemoryUnauthorized
	}
	err = s.withState(ctx, scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		current := now(s.clock)
		var keys []string
		for key, fact := range state.Facts {
			if expired(current, fact.ExpiresAt) {
				keys = append(keys, key)
			}
		}
		if len(keys) == 0 {
			return nil
		}
		sort.Strings(keys)
		if err := audit(ctx, keys); err != nil {
			return err
		}
		state.MutationSeq++
		for _, key := range keys {
			fact := state.Facts[key]
			state.Tombstones[key] = tombstone{Seq: state.MutationSeq, Version: fact.Version, ExpiresAt: fact.ExpiresAt}
			delete(state.Facts, key)
		}
		if err := publishScope(dir, state, head); err != nil {
			return err
		}
		removed = len(keys)
		return nil
	})
	return
}

func withinReadAuthority(ctx context.Context, authorize KeyReadAuthorizer, guard ReadAuthorityGuard, use func(KeyReadAuthorizer) error) error {
	if guard != nil {
		return guard(ctx, use)
	}
	if authorize == nil {
		return ErrMemoryUnauthorized
	}
	return use(authorize)
}
