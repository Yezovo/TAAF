package sqlitefact

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"taaf/eval/internal/filelock"
	"taaf/memory"
	"taaf/security"
)

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlExecutor interface {
	sqlQuerier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SQLiteFactStore implements memory.PersistentFactStore and memory.MemoryArtifactStore
// on an embedded SQLite database isolated inside the taaf/eval module.
type SQLiteFactStore struct {
	baseDir string
	dbPath  string
	clock   memory.Clock
	hooks   memory.FactStoreHooks

	counters storageCounters

	dbMu sync.RWMutex
	db   *sql.DB

	// commitErrHook is a package-test hook that forces tx.Commit() errors before commit.
	commitErrHook func() error
	// commitErrAfterSuccessHook simulates COMMIT returning an error even though the
	// database transaction actually committed, exercising the independent RO resolution.
	commitErrAfterSuccessHook func() error
	// resolveCommitErrHook is a package-test hook that forces the independent
	// read-only state inspection to fail after a commit error.
	resolveCommitErrHook func() error
}

var (
	_ memory.PersistentFactStore = (*SQLiteFactStore)(nil)
	_ memory.MemoryArtifactStore = (*SQLiteFactStore)(nil)
)

// NewSQLiteFactStore opens (or creates) <baseDir>/facts.sqlite and initializes the schema.
func NewSQLiteFactStore(baseDir string, clock memory.Clock) (*SQLiteFactStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, memory.ErrInvalidScope
	}
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(base, "facts.sqlite")
	// Measure before creating/opening so a brand-new database's schema bytes are
	// part of DiskBytesDelta, and a reopened database uses its pre-open size.
	initialDisk := measureDiskBytes(dbPath)
	db, err := openSQLiteDB(dbPath)
	if err != nil {
		return nil, err
	}
	store := &SQLiteFactStore{baseDir: base, dbPath: dbPath, clock: clock, db: db}
	store.counters.recordInitOpen()
	store.counters.initialDisk.Store(initialDisk)
	return store, nil
}

func (s *SQLiteFactStore) IsDurable() bool { return true }

func (s *SQLiteFactStore) Close() error {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// SetFaultHooks configures deterministic synchronization points before concurrent use.
func (s *SQLiteFactStore) SetFaultHooks(hooks memory.FactStoreHooks) { s.hooks = hooks }

// setCommitErrHook is used by package tests to exercise the three-state commit resolution.
func (s *SQLiteFactStore) setCommitErrHook(fn func() error) { s.commitErrHook = fn }

// setCommitErrAfterSuccessHook simulates a reported COMMIT error after a real commit.
func (s *SQLiteFactStore) setCommitErrAfterSuccessHook(fn func() error) {
	s.commitErrAfterSuccessHook = fn
}

// setResolveCommitErrHook forces the post-commit-error inspection to be inconclusive.
func (s *SQLiteFactStore) setResolveCommitErrHook(fn func() error) { s.resolveCommitErrHook = fn }

// StorageMetrics returns structured storage counters and disk bytes for HYP-04.
func (s *SQLiteFactStore) StorageMetrics() StorageMetricsSnapshot {
	return s.counters.snapshot(s.dbPath)
}

func (s *SQLiteFactStore) database() *sql.DB {
	s.dbMu.RLock()
	defer s.dbMu.RUnlock()
	return s.db
}

func (s *SQLiteFactStore) replaceDatabase() error {
	fresh, err := openSQLiteDB(s.dbPath)
	if err != nil {
		return err
	}
	s.dbMu.Lock()
	old := s.db
	s.db = fresh
	s.dbMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (s *SQLiteFactStore) now() time.Time {
	if s.clock != nil {
		return s.clock.Now().UTC()
	}
	return time.Now().UTC()
}

func randomToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("sqlitefact identifier: %w", err))
	}
	return hex.EncodeToString(b[:])
}

func (s *SQLiteFactStore) withScopeLock(ctx context.Context, scope memory.PersistentScope, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := scopeValid(scope); err != nil {
		return err
	}
	if s.hooks.BeforeScopeLock != nil {
		s.hooks.BeforeScopeLock()
	}
	unlock, err := filelock.Acquire(ctx, filepath.Join(s.baseDir, "locks", scope.ScopeKey+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func (s *SQLiteFactStore) beginImmediate(ctx context.Context) (*sql.Conn, error) {
	db := s.database()
	if db == nil {
		return nil, fmt.Errorf("sqlitefact store is closed")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func rollbackConn(conn *sql.Conn) error {
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	return err
}

// withLoadedState loads one scope under the L3 scope lock and invokes fn while that
// lock is still held, so per-key L4 authorization and fail-closed L6 audit execute
// inside the same continuous critical section (never after L3 release).
func (s *SQLiteFactStore) withLoadedState(ctx context.Context, scope memory.PersistentScope, fn func(scopeState) error) error {
	return s.withScopeLock(ctx, scope, func() error {
		state, err := loadScopeState(ctx, s.database(), scope.ScopeKey)
		if err != nil {
			return err
		}
		s.counters.recordReadQuery()
		return fn(state)
	})
}

func (s *SQLiteFactStore) readState(ctx context.Context, scope memory.PersistentScope) (scopeState, error) {
	var state scopeState
	err := s.withLoadedState(ctx, scope, func(loaded scopeState) error {
		state = loaded
		return nil
	})
	return state, err
}

// ---- persistence mapping ----

func loadScopeState(ctx context.Context, q sqlQuerier, scopeKey string) (scopeState, error) {
	state := newScopeState()
	var (
		authInitialized                     int
		parentJSON, userJSON, systemJSON    string
		effectiveJSON, updatedAt            string
		principalID, canonicalWorkspace     string
		stateSeq, mutationSeq, authoritySeq int64
		scopeEpoch                          int64
	)
	err := q.QueryRowContext(ctx, `SELECT principal_id, canonical_workspace, state_seq, mutation_seq, scope_epoch,
        auth_initialized, authority_seq, parent_memory_json, user_memory_json, system_memory_json,
        effective_memory_json, auth_updated_at FROM scopes WHERE scope_key = ?`, scopeKey).Scan(
		&principalID, &canonicalWorkspace, &stateSeq, &mutationSeq, &scopeEpoch,
		&authInitialized, &authoritySeq, &parentJSON, &userJSON, &systemJSON, &effectiveJSON, &updatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return state, nil
	case err != nil:
		return state, err
	default:
		state.StateSeq = uint64(stateSeq)
		state.MutationSeq = uint64(mutationSeq)
		state.ScopeEpoch = scopeEpoch
		state.AuthorityState.Initialized = authInitialized != 0
		state.AuthorityState.AuthoritySeq = uint64(authoritySeq)
		if err := json.Unmarshal([]byte(parentJSON), &state.AuthorityState.ParentMemory); err != nil {
			return state, err
		}
		if err := json.Unmarshal([]byte(userJSON), &state.AuthorityState.UserMemory); err != nil {
			return state, err
		}
		if err := json.Unmarshal([]byte(systemJSON), &state.AuthorityState.SystemMemory); err != nil {
			return state, err
		}
		if err := json.Unmarshal([]byte(effectiveJSON), &state.AuthorityState.EffectiveMemory); err != nil {
			return state, err
		}
		if state.AuthorityState.UpdatedAt, err = parseTime(updatedAt); err != nil {
			return state, err
		}
	}

	if err := loadFacts(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadTombstones(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadPurgeBarriers(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadRevocations(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadPendingMutations(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadOpOutcomes(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	if err := loadArtifacts(ctx, q, scopeKey, &state); err != nil {
		return state, err
	}
	return state, nil
}

func loadFacts(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT key, value_json, version, scope_epoch, created_mutation_seq,
        updated_mutation_seq, source_task_id, source_run_id, source_trace_id, created_at, updated_at,
        expires_at, source_taint_json, content_sha256 FROM facts WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			fact                               memory.StructuredFact
			valueJSON, created, updated        string
			expires                            sql.NullString
			taintJSON                          string
			version, epoch, createdSeq, updSeq int64
		)
		if err := rows.Scan(&fact.Key, &valueJSON, &version, &epoch, &createdSeq, &updSeq,
			&fact.SourceTaskID, &fact.SourceRunID, &fact.SourceTraceID, &created, &updated,
			&expires, &taintJSON, &fact.ContentSHA256); err != nil {
			return err
		}
		fact.Value = decodeObjectUseNumber([]byte(valueJSON))
		fact.Version = version
		fact.ScopeEpoch = epoch
		fact.CreatedMutationSeq = uint64(createdSeq)
		fact.UpdatedMutationSeq = uint64(updSeq)
		if fact.CreatedAt, err = parseTime(created); err != nil {
			return err
		}
		if fact.UpdatedAt, err = parseTime(updated); err != nil {
			return err
		}
		expiry := expires.String
		if fact.ExpiresAt, err = parseTimePtr(&expiry); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(taintJSON), &fact.SourceTaint); err != nil {
			return err
		}
		state.Facts[fact.Key] = fact
	}
	return rows.Err()
}

func loadTombstones(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT key, seq, version, expires_at FROM tombstones WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			key     string
			seq     int64
			version int64
			expires sql.NullString
		)
		if err := rows.Scan(&key, &seq, &version, &expires); err != nil {
			return err
		}
		mark := tombstone{Seq: uint64(seq), Version: version}
		value := expires.String
		if mark.ExpiresAt, err = parseTimePtr(&value); err != nil {
			return err
		}
		state.Tombstones[key] = mark
	}
	return rows.Err()
}

func loadPurgeBarriers(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT initiated_through, published_at FROM purge_barriers WHERE scope_key = ? ORDER BY id`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var initiated, published int64
		if err := rows.Scan(&initiated, &published); err != nil {
			return err
		}
		state.PurgeBarriers = append(state.PurgeBarriers, purgeBarrier{InitiatedThrough: uint64(initiated), PublishedAt: uint64(published)})
	}
	return rows.Err()
}

func loadRevocations(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT seq, action, whole_scope, unrestricted_narrowed, revoked_prefixes_json,
        retained_prefixes_json, revoked_at, reason FROM revocation_events WHERE scope_key = ? ORDER BY seq`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			seq, whole, narrowed      int64
			action                    string
			revokedJSON, retainedJSON string
			revokedAt, reason         string
		)
		if err := rows.Scan(&seq, &action, &whole, &narrowed, &revokedJSON, &retainedJSON, &revokedAt, &reason); err != nil {
			return err
		}
		event := memory.RevocationEvent{Seq: uint64(seq), Reason: reason}
		event.Action = action
		event.WholeScope = whole != 0
		event.UnrestrictedNarrowed = narrowed != 0
		if err := json.Unmarshal([]byte(revokedJSON), &event.RevokedPrefixes); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(retainedJSON), &event.RetainedPrefixes); err != nil {
			return err
		}
		if event.RevokedAt, err = parseTime(revokedAt); err != nil {
			return err
		}
		state.RevocationEvents = append(state.RevocationEvents, event)
	}
	return rows.Err()
}

func loadPendingMutations(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT operation_id, binding_digest, payload_digest, action, key,
        initiated_at_seq, cutoff_seq, expires_at, run_id, trace_id, audit_event_id, fencing_token,
        created_at, exec_token_sha256 FROM pending_mutations WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			rec             memory.PendingMutationRecord
			initiated, cut  int64
			expires         sql.NullString
			created         string
			execTokenDigest string
		)
		if err := rows.Scan(&rec.OperationID, &rec.BindingDigest, &rec.PayloadDigest, &rec.Action, &rec.Key,
			&initiated, &cut, &expires, &rec.RunID, &rec.TraceID, &rec.AuditEventID, &rec.FencingToken,
			&created, &execTokenDigest); err != nil {
			return err
		}
		rec.InitiatedAtSeq = uint64(initiated)
		rec.CutoffSeq = uint64(cut)
		value := expires.String
		if rec.ExpiresAt, err = parseTimePtr(&value); err != nil {
			return err
		}
		if rec.CreatedAt, err = parseTime(created); err != nil {
			return err
		}
		state.PendingMutations[rec.OperationID] = rec
		state.PendingExecTokens[rec.OperationID] = execTokenDigest
	}
	return rows.Err()
}

func loadOpOutcomes(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT operation_id, status, binding_digest, payload_digest,
        deleted_keys_json, mutation_seq, scope_epoch FROM op_outcomes WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			outcome     memory.MutationOutcome
			status      string
			deletedJSON string
			mutationSeq int64
			scopeEpoch  int64
		)
		if err := rows.Scan(&outcome.OperationID, &status, &outcome.BindingDigest, &outcome.PayloadDigest,
			&deletedJSON, &mutationSeq, &scopeEpoch); err != nil {
			return err
		}
		outcome.MutationSeq = uint64(mutationSeq)
		outcome.ScopeEpoch = scopeEpoch
		if err := json.Unmarshal([]byte(deletedJSON), &outcome.DeletedKeys); err != nil {
			return err
		}
		switch status {
		case "COMMITTED":
			outcome.Committed = true
			state.CommittedOps[outcome.OperationID] = outcome
		case "ABORTED":
			outcome.Aborted = true
			state.AbortedOps[outcome.OperationID] = outcome
		default:
			return fmt.Errorf("unknown op outcome status %q", status)
		}
	}
	return rows.Err()
}

func loadArtifacts(ctx context.Context, q sqlQuerier, scopeKey string, state *scopeState) error {
	rows, err := q.QueryContext(ctx, `SELECT artifact_id, logical_subtask_id, run_id, content_blob,
        content_sha256, size_bytes, sources_json, source_taint_json, created_at
        FROM memory_artifacts WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			record    memory.MemoryArtifactRecord
			blob      []byte
			sourcesJS string
			taintJS   string
			created   string
			sizeBytes int64
		)
		record.ScopeKey = scopeKey
		if err := rows.Scan(&record.ArtifactID, &record.LogicalSubtaskID, &record.RunID, &blob,
			&record.ContentSHA256, &sizeBytes, &sourcesJS, &taintJS, &created); err != nil {
			return err
		}
		record.SizeBytes = int(sizeBytes)
		if err := json.Unmarshal([]byte(sourcesJS), &record.Sources); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(taintJS), &record.SourceTaint); err != nil {
			return err
		}
		if record.CreatedAt, err = parseTime(created); err != nil {
			return err
		}
		state.Artifacts[record.ArtifactID] = record
		state.ArtifactBlobs[record.ArtifactID] = append([]byte(nil), blob...)
	}
	return rows.Err()
}

func saveScopeState(ctx context.Context, exec sqlExecutor, scopeKey string, scope memory.PersistentScope, state scopeState) error {
	parentJSON, _ := json.Marshal(state.AuthorityState.ParentMemory)
	userJSON, _ := json.Marshal(state.AuthorityState.UserMemory)
	systemJSON, _ := json.Marshal(state.AuthorityState.SystemMemory)
	effectiveJSON, _ := json.Marshal(state.AuthorityState.EffectiveMemory)
	updatedAt := ""
	if !state.AuthorityState.UpdatedAt.IsZero() {
		updatedAt = formatTime(state.AuthorityState.UpdatedAt)
	}
	initialized := 0
	if state.AuthorityState.Initialized {
		initialized = 1
	}
	if _, err := exec.ExecContext(ctx, `INSERT INTO scopes (scope_key, principal_id, canonical_workspace, state_seq,
        mutation_seq, scope_epoch, auth_initialized, authority_seq, parent_memory_json, user_memory_json,
        system_memory_json, effective_memory_json, auth_updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scope_key) DO UPDATE SET
            principal_id=excluded.principal_id, canonical_workspace=excluded.canonical_workspace,
            state_seq=excluded.state_seq, mutation_seq=excluded.mutation_seq, scope_epoch=excluded.scope_epoch,
            auth_initialized=excluded.auth_initialized, authority_seq=excluded.authority_seq,
            parent_memory_json=excluded.parent_memory_json, user_memory_json=excluded.user_memory_json,
            system_memory_json=excluded.system_memory_json, effective_memory_json=excluded.effective_memory_json,
            auth_updated_at=excluded.auth_updated_at`,
		scopeKey, scope.PrincipalID, scope.CanonicalWorkspace, state.StateSeq, state.MutationSeq, state.ScopeEpoch,
		initialized, state.AuthorityState.AuthoritySeq, string(parentJSON), string(userJSON), string(systemJSON),
		string(effectiveJSON), updatedAt); err != nil {
		return err
	}

	for _, table := range []string{"facts", "tombstones", "purge_barriers", "revocation_events", "pending_mutations", "op_outcomes", "memory_artifacts"} {
		if _, err := exec.ExecContext(ctx, "DELETE FROM "+table+" WHERE scope_key = ?", scopeKey); err != nil {
			return err
		}
	}

	factKeys := make([]string, 0, len(state.Facts))
	for key := range state.Facts {
		factKeys = append(factKeys, key)
	}
	sort.Strings(factKeys)
	for _, key := range factKeys {
		fact := state.Facts[key]
		value, err := valueJSON(fact.Value)
		if err != nil {
			return err
		}
		taintJSON, _ := json.Marshal(fact.SourceTaint)
		if _, err := exec.ExecContext(ctx, `INSERT INTO facts (scope_key, key, value_json, version, scope_epoch,
            created_mutation_seq, updated_mutation_seq, source_task_id, source_run_id, source_trace_id,
            created_at, updated_at, expires_at, source_taint_json, content_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scopeKey, key, value, fact.Version, fact.ScopeEpoch, fact.CreatedMutationSeq, fact.UpdatedMutationSeq,
			fact.SourceTaskID, fact.SourceRunID, fact.SourceTraceID, formatTime(fact.CreatedAt), formatTime(fact.UpdatedAt),
			formatTimePtr(fact.ExpiresAt), string(taintJSON), fact.ContentSHA256); err != nil {
			return err
		}
	}

	tombKeys := make([]string, 0, len(state.Tombstones))
	for key := range state.Tombstones {
		tombKeys = append(tombKeys, key)
	}
	sort.Strings(tombKeys)
	for _, key := range tombKeys {
		mark := state.Tombstones[key]
		if _, err := exec.ExecContext(ctx, `INSERT INTO tombstones (scope_key, key, seq, version, expires_at)
            VALUES (?, ?, ?, ?, ?)`, scopeKey, key, mark.Seq, mark.Version, formatTimePtr(mark.ExpiresAt)); err != nil {
			return err
		}
	}

	for _, barrier := range state.PurgeBarriers {
		if _, err := exec.ExecContext(ctx, `INSERT INTO purge_barriers (scope_key, initiated_through, published_at)
            VALUES (?, ?, ?)`, scopeKey, barrier.InitiatedThrough, barrier.PublishedAt); err != nil {
			return err
		}
	}

	for _, event := range state.RevocationEvents {
		revokedJSON, _ := json.Marshal(event.RevokedPrefixes)
		retainedJSON, _ := json.Marshal(event.RetainedPrefixes)
		if _, err := exec.ExecContext(ctx, `INSERT INTO revocation_events (scope_key, seq, action, whole_scope,
            unrestricted_narrowed, revoked_prefixes_json, retained_prefixes_json, revoked_at, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scopeKey, event.Seq, event.Action, boolInt(event.WholeScope), boolInt(event.UnrestrictedNarrowed),
			string(revokedJSON), string(retainedJSON), formatTime(event.RevokedAt), event.Reason); err != nil {
			return err
		}
	}

	pendingIDs := make([]string, 0, len(state.PendingMutations))
	for id := range state.PendingMutations {
		pendingIDs = append(pendingIDs, id)
	}
	sort.Strings(pendingIDs)
	for _, id := range pendingIDs {
		rec := state.PendingMutations[id]
		if _, err := exec.ExecContext(ctx, `INSERT INTO pending_mutations (scope_key, operation_id, binding_digest,
            payload_digest, action, key, initiated_at_seq, cutoff_seq, expires_at, run_id, trace_id, audit_event_id,
            fencing_token, created_at, exec_token_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scopeKey, id, rec.BindingDigest, rec.PayloadDigest, rec.Action, rec.Key, rec.InitiatedAtSeq, rec.CutoffSeq,
			formatTimePtr(rec.ExpiresAt), rec.RunID, rec.TraceID, rec.AuditEventID, rec.FencingToken,
			formatTime(rec.CreatedAt), state.PendingExecTokens[id]); err != nil {
			return err
		}
	}

	for id, outcome := range state.CommittedOps {
		if err := insertOutcome(ctx, exec, scopeKey, id, "COMMITTED", outcome); err != nil {
			return err
		}
	}
	for id, outcome := range state.AbortedOps {
		if err := insertOutcome(ctx, exec, scopeKey, id, "ABORTED", outcome); err != nil {
			return err
		}
	}

	artifactIDs := make([]string, 0, len(state.Artifacts))
	for id := range state.Artifacts {
		artifactIDs = append(artifactIDs, id)
	}
	sort.Strings(artifactIDs)
	for _, id := range artifactIDs {
		record := state.Artifacts[id]
		sourcesJSON, _ := json.Marshal(record.Sources)
		taintJSON, _ := json.Marshal(record.SourceTaint)
		if _, err := exec.ExecContext(ctx, `INSERT INTO memory_artifacts (scope_key, artifact_id,
            logical_subtask_id, run_id, content_blob, content_sha256, size_bytes, sources_json,
            source_taint_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scopeKey, id, record.LogicalSubtaskID, record.RunID, state.ArtifactBlobs[id], record.ContentSHA256,
			record.SizeBytes, string(sourcesJSON), string(taintJSON), formatTime(record.CreatedAt)); err != nil {
			return err
		}
	}
	return nil
}

func insertOutcome(ctx context.Context, exec sqlExecutor, scopeKey, id, status string, outcome memory.MutationOutcome) error {
	deletedJSON, _ := json.Marshal(outcome.DeletedKeys)
	_, err := exec.ExecContext(ctx, `INSERT INTO op_outcomes (scope_key, operation_id, status, binding_digest,
        payload_digest, deleted_keys_json, mutation_seq, scope_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		scopeKey, id, status, outcome.BindingDigest, outcome.PayloadDigest, string(deletedJSON),
		outcome.MutationSeq, outcome.ScopeEpoch)
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func cloneScopeState(state scopeState) (scopeState, error) {
	encoded, err := json.Marshal(state)
	if err != nil {
		return scopeState{}, err
	}
	next := newScopeState()
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.UseNumber()
	if err := decoder.Decode(&next); err != nil {
		return scopeState{}, err
	}
	if next.Facts == nil {
		next.Facts = make(map[string]memory.StructuredFact)
	}
	if next.Tombstones == nil {
		next.Tombstones = make(map[string]tombstone)
	}
	if next.PendingMutations == nil {
		next.PendingMutations = make(map[string]memory.PendingMutationRecord)
	}
	if next.PendingExecTokens == nil {
		next.PendingExecTokens = make(map[string]string)
	}
	if next.CommittedOps == nil {
		next.CommittedOps = make(map[string]memory.MutationOutcome)
	}
	if next.AbortedOps == nil {
		next.AbortedOps = make(map[string]memory.MutationOutcome)
	}
	if next.Artifacts == nil {
		next.Artifacts = make(map[string]memory.MemoryArtifactRecord)
	}
	if next.ArtifactBlobs == nil {
		next.ArtifactBlobs = make(map[string][]byte)
	}
	return next, nil
}

// ---- public contract ----

func (s *SQLiteFactStore) CurrentStateMeta(ctx context.Context, scope memory.PersistentScope) (seq uint64, epoch int64, rev uint64, auth memory.ScopeAuthorityState, err error) {
	state, err := s.readState(ctx, scope)
	if err != nil {
		return 0, 0, 0, memory.ScopeAuthorityState{}, err
	}
	return state.MutationSeq, state.ScopeEpoch, uint64(len(state.RevocationEvents)), state.AuthorityState, nil
}

func (s *SQLiteFactStore) SyncAuthorityUpdate(ctx context.Context, req memory.AuthoritySyncRequest) (events []memory.RevocationEvent, updated memory.ScopeAuthorityState, err error) {
	err = s.withScopeLock(ctx, req.Scope, func() error {
		conn, err := s.beginImmediate(ctx)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = rollbackConn(conn)
			}
			_ = conn.Close()
		}()
		state, err := loadScopeState(ctx, conn, req.Scope.ScopeKey)
		if err != nil {
			return err
		}
		apply := func() error {
			old := state.AuthorityState
			updated = old
			if req.ExpectedAuthoritySeq != nil && *req.ExpectedAuthoritySeq != old.AuthoritySeq {
				return memory.ErrAuthorityVersion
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
				case memory.AuthorityComponentParent:
					updated.ParentMemory = component
				case memory.AuthorityComponentUser:
					updated.UserMemory = component
				case memory.AuthorityComponentSystem:
					updated.SystemMemory = component
				default:
					return memory.ErrInvalidScope
				}
			}
			updated.Initialized = true
			updated.AuthoritySeq++
			updated.UpdatedAt = s.now()
			updated.EffectiveMemory = security.IntersectMemoryScopes(updated.ParentMemory, updated.UserMemory, updated.SystemMemory)
			for _, diff := range security.DiffRevokedMemoryGrants(old.EffectiveMemory, updated.EffectiveMemory) {
				event := memory.RevocationEvent{MemoryRevocationDiff: diff, Seq: uint64(len(state.RevocationEvents) + 1),
					RevokedAt: updated.UpdatedAt, Reason: req.Reason}
				events = append(events, event)
				state.RevocationEvents = append(state.RevocationEvents, event)
			}
			state.AuthorityState = updated
			state.StateSeq++
			if err := saveScopeState(ctx, conn, req.Scope.ScopeKey, req.Scope, state); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return err
			}
			committed = true
			s.counters.recordAuthoritySyncTx()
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

func (s *SQLiteFactStore) ReadFactWithProof(ctx context.Context, req memory.FactReadRequest) (memory.FactReadSnapshot, bool, error) {
	key, err := memory.NormalizeMemoryKey(req.Key)
	if err != nil {
		return memory.FactReadSnapshot{}, false, err
	}
	items, _, err := s.readFacts(ctx, req.Scope, []string{key}, "", 1, req.AuthorizeKey, req.ReadGuard, req.AuditRead)
	if err != nil || len(items) == 0 {
		return memory.FactReadSnapshot{}, false, err
	}
	return items[0], true, nil
}

func (s *SQLiteFactStore) QueryFactsWithProof(ctx context.Context, req memory.FactQueryRequest) ([]memory.FactReadSnapshot, uint64, error) {
	return s.readFacts(ctx, req.Scope, nil, req.KeyPrefix, req.Limit, req.AuthorizeKey, req.ReadGuard, req.AuditRead)
}

func (s *SQLiteFactStore) readFacts(ctx context.Context, scope memory.PersistentScope, keys []string, prefix string, limit int,
	authorize memory.KeyReadAuthorizer, guard memory.ReadAuthorityGuard, audit memory.ReadAuditFunc,
) (items []memory.FactReadSnapshot, rev uint64, err error) {
	if (authorize == nil && guard == nil) || audit == nil {
		return nil, 0, memory.ErrMemoryUnauthorized
	}
	err = s.withLoadedState(ctx, scope, func(state scopeState) error {
		return withinReadAuthority(ctx, authorize, guard, func(authorize memory.KeyReadAuthorizer) error {
			rev = uint64(len(state.RevocationEvents))
			single := keys != nil
			if !single {
				for key := range state.Facts {
					if memory.MemoryKeyMatchesPrefix(key, prefix) {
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
						return errors.Join(memory.ErrMemoryUnauthorized, audit(ctx, []string{key}, taint, false, "read denied"))
					}
					continue
				}
				fact, ok := state.Facts[key]
				if !ok {
					continue
				}
				if expired(s.now(), fact.ExpiresAt) {
					expiredCount++
					continue
				}
				allowed = append(allowed, key)
				mergeTaint(&taint, fact.SourceTaint)
				items = append(items, memory.FactReadSnapshot{Fact: fact, ReadRevocationSeq: rev})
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
	return items, rev, nil
}

func (s *SQLiteFactStore) BeginPendingMutation(ctx context.Context, scope memory.PersistentScope, rec memory.PendingMutationRecord, guard memory.AtomicCommitGuard) (token memory.PendingMutationToken, err error) {
	if rec.OperationID == "" || rec.BindingDigest == "" || rec.PayloadDigest == "" ||
		rec.RunID == "" || rec.AuditEventID == "" || guard == nil {
		return token, memory.ErrBindingMismatch
	}
	err = s.withScopeLock(ctx, scope, func() error {
		conn, err := s.beginImmediate(ctx)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = rollbackConn(conn)
			}
			_ = conn.Close()
		}()
		state, err := loadScopeState(ctx, conn, scope.ScopeKey)
		if err != nil {
			return err
		}
		if committedOutcome, ok := state.CommittedOps[rec.OperationID]; ok {
			if committedOutcome.BindingDigest != rec.BindingDigest || committedOutcome.PayloadDigest != rec.PayloadDigest {
				return memory.ErrBindingMismatch
			}
			return memory.ErrOperationCommitted
		}
		if _, ok := state.AbortedOps[rec.OperationID]; ok {
			return memory.ErrOperationAborted
		}
		if pending, ok := state.PendingMutations[rec.OperationID]; ok {
			if pending.BindingDigest != rec.BindingDigest || pending.PayloadDigest != rec.PayloadDigest {
				return memory.ErrBindingMismatch
			}
			return memory.ErrMutationUncertain
		}
		for _, pending := range state.PendingMutations {
			if pending.Key == rec.Key || pending.Action == security.ActionMemoryPersistentPurge || rec.Action == security.ActionMemoryPersistentPurge {
				return pendingConflictError(pending)
			}
		}
		if err := requireMutationAuthority(state, rec.Action, rec.Key); err != nil {
			return err
		}
		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = s.now()
		}
		execToken := randomToken()
		state.PendingMutations[rec.OperationID] = rec
		state.PendingExecTokens[rec.OperationID] = memory.SHA256([]byte(execToken))
		state.StateSeq++
		if err := saveScopeState(ctx, conn, scope.ScopeKey, scope, state); err != nil {
			return err
		}
		err = guard(ctx, state.AuthorityState, func(deadline *time.Time) error {
			if err := checkCommitTime(ctx, s.now(), deadline, rec.ExpiresAt, nil); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return err
			}
			committed = true
			s.counters.writeTx.Add(1)
			return nil
		})
		if err != nil {
			if committed {
				return joinUncertain(err, nil)
			}
			return err
		}
		token = memory.PendingMutationToken{OperationID: rec.OperationID, BindingDigest: rec.BindingDigest, ExecutionToken: execToken}
		return nil
	})
	return
}

func (s *SQLiteFactStore) WriteFact(ctx context.Context, req memory.FactWriteRequest) (memory.MutationOutcome, error) {
	if req.Value == nil {
		return memory.MutationOutcome{}, memory.ErrBindingMismatch
	}
	digest, err := memory.CanonicalJSONSHA256(req.Value)
	if err != nil {
		return memory.MutationOutcome{}, err
	}
	payload := memory.MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: req.OperationID, Key: req.Key, ContentSHA256: digest, ExpectedVersion: req.ExpectedVersion,
		ExpectedEpoch: req.ExpectedEpoch, InitiatedAtSeq: req.InitiatedAtSeq, ExpiresAt: req.EffectiveExpiresAt}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, old memory.StructuredFact, current time.Time, result *memory.MutationOutcome) {
			encoded, _ := json.Marshal(req.Value)
			fact := memory.StructuredFact{Key: req.Key, Value: decodeObjectUseNumber(encoded), Version: max(old.Version, state.Tombstones[req.Key].Version) + 1,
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

func (s *SQLiteFactStore) DeleteFact(ctx context.Context, req memory.FactDeleteRequest) (memory.MutationOutcome, error) {
	payload := memory.MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentDel,
		OperationID: req.OperationID, Key: req.Key, ExpectedVersion: req.ExpectedVersion, InitiatedAtSeq: req.InitiatedAtSeq}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, old memory.StructuredFact, _ time.Time, result *memory.MutationOutcome) {
			if old.Key != "" {
				result.DeletedKeys = []string{req.Key}
			}
			deleteFactFromState(state, req.Key)
		})
}

func (s *SQLiteFactStore) PurgeScope(ctx context.Context, req memory.ScopePurgeRequest) (memory.MutationOutcome, error) {
	payload := memory.MutationPayloadBinding{ScopeKey: req.Scope.ScopeKey, Action: security.ActionMemoryPersistentPurge,
		OperationID: req.OperationID, PurgeCutoffSeq: &req.CutoffSeq, InitiatedAtSeq: req.CutoffSeq}
	return s.commit(ctx, req.Scope, payload, req.BindingDigest, req.ExecutionToken, req.CommitGuard,
		func(state *scopeState, _ memory.StructuredFact, _ time.Time, result *memory.MutationOutcome) {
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

type applyFactMutation func(*scopeState, memory.StructuredFact, time.Time, *memory.MutationOutcome)

func (s *SQLiteFactStore) commit(ctx context.Context, scope memory.PersistentScope, payload memory.MutationPayloadBinding, binding, token string,
	guard memory.AtomicCommitGuard, apply applyFactMutation,
) (outcome memory.MutationOutcome, err error) {
	err = s.withScopeLock(ctx, scope, func() error {
		conn, err := s.beginImmediate(ctx)
		if err != nil {
			return err
		}
		committed := false
		closed := false
		defer func() {
			if !closed {
				if !committed {
					_ = rollbackConn(conn)
				}
				_ = conn.Close()
			}
		}()

		state, err := loadScopeState(ctx, conn, scope.ScopeKey)
		if err != nil {
			return err
		}
		op := payload.OperationID
		if _, ok := state.AbortedOps[op]; ok {
			return memory.ErrOperationAborted
		}
		pending, exists := state.PendingMutations[op]
		if !exists || token == "" || state.PendingExecTokens[op] != memory.SHA256([]byte(token)) {
			return memory.ErrTokenInvalid
		}
		if pending.BindingDigest != binding || pending.InitiatedAtSeq != payload.InitiatedAtSeq ||
			pending.PayloadDigest != payload.PayloadDigest() {
			return memory.ErrBindingMismatch
		}

		abort := func(cause error) error {
			// Phase B: the execution segment is legitimate but the mutation must not publish.
			_ = rollbackConn(conn)
			_ = conn.Close()
			closed = true
			result, abortErr := s.writeAbortOutcome(ctx, scope, op, binding, pending.PayloadDigest, cause)
			outcome = result
			if abortErr != nil {
				return joinUncertain(abortErr, cause)
			}
			return cause
		}

		if guard == nil {
			return abort(memory.ErrMemoryUnauthorized)
		}
		if err := requireMutationAuthority(state, payload.Action, payload.Key); err != nil {
			return abort(err)
		}
		old := state.Facts[payload.Key]
		current := s.now()
		if err := checkMutationCondition(state, payload, pending, old, current); err != nil {
			return abort(err)
		}
		result := memory.MutationOutcome{OperationID: op, BindingDigest: binding, PayloadDigest: pending.PayloadDigest, Committed: true}
		next, err := cloneScopeState(state)
		if err != nil {
			return abort(err)
		}
		next.StateSeq++
		next.MutationSeq++
		apply(&next, old, current, &result)
		result.MutationSeq, result.ScopeEpoch = next.MutationSeq, next.ScopeEpoch
		stored := result
		stored.Fact = nil
		next.CommittedOps[op] = stored
		delete(next.PendingMutations, op)
		delete(next.PendingExecTokens, op)
		if err := saveScopeState(ctx, conn, scope.ScopeKey, scope, next); err != nil {
			return abort(err)
		}
		if s.hooks.BeforeCommitGuard != nil {
			s.hooks.BeforeCommitGuard()
		}
		published := false
		commitAttempted := false
		err = guard(ctx, state.AuthorityState, func(deadline *time.Time) error {
			if published {
				return memory.ErrOperationCommitted
			}
			if s.hooks.BeforeFinalRename != nil {
				s.hooks.BeforeFinalRename()
			}
			var existingExpiry *time.Time
			if old.Key != "" && !expired(current, old.ExpiresAt) {
				existingExpiry = old.ExpiresAt
			}
			if err := checkCommitTime(ctx, s.now(), deadline, pending.ExpiresAt, existingExpiry); err != nil {
				return err
			}
			commitAttempted = true
			if s.commitErrHook != nil {
				if hookErr := s.commitErrHook(); hookErr != nil {
					return hookErr
				}
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return err
			}
			// The transaction has committed. A hook error here simulates a COMMIT
			// that reported failure even though the database actually committed.
			if s.commitErrAfterSuccessHook != nil {
				if hookErr := s.commitErrAfterSuccessHook(); hookErr != nil {
					return hookErr
				}
			}
			published = true
			committed = true
			s.counters.recordFactMutationTx()
			return nil
		})
		if err != nil {
			if commitAttempted && !published {
				rollbackErr := rollbackConn(conn)
				closeErr := conn.Close()
				closed = true
				if (rollbackErr != nil && !isNoTransactionError(rollbackErr)) || closeErr != nil {
					if replaceErr := s.replaceDatabase(); replaceErr != nil {
						return joinUncertain(memory.ErrMutationUncertain, err)
					}
				}
				resolved, resolveErr := s.resolveCommitError(ctx, scope, op, binding, pending.PayloadDigest, err)
				outcome = resolved
				return resolveErr
			}
			return abort(err)
		}
		outcome = result
		if s.hooks.AfterHeadBeforeResponse != nil {
			return s.hooks.AfterHeadBeforeResponse()
		}
		return nil
	})
	return
}

func (s *SQLiteFactStore) writeAbortOutcome(ctx context.Context, scope memory.PersistentScope, op, binding, payloadDigest string, cause error) (memory.MutationOutcome, error) {
	conn, err := s.beginImmediate(ctx)
	if err != nil {
		return memory.MutationOutcome{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = rollbackConn(conn)
		}
		_ = conn.Close()
	}()
	state, err := loadScopeState(ctx, conn, scope.ScopeKey)
	if err != nil {
		return memory.MutationOutcome{}, err
	}
	result := memory.MutationOutcome{OperationID: op, BindingDigest: binding, PayloadDigest: payloadDigest,
		Aborted: true, MutationSeq: state.MutationSeq, ScopeEpoch: state.ScopeEpoch}
	delete(state.PendingMutations, op)
	delete(state.PendingExecTokens, op)
	state.AbortedOps[op] = result
	state.StateSeq++
	if err := saveScopeState(ctx, conn, scope.ScopeKey, scope, state); err != nil {
		return memory.MutationOutcome{}, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return memory.MutationOutcome{}, joinUncertain(err, cause)
	}
	committed = true
	s.counters.writeTx.Add(1)
	return result, nil
}

// resolveCommitError distinguishes committed / definitely-aborted / uncertain after a
// COMMIT error, always using a brand-new independent read-only connection.
func (s *SQLiteFactStore) resolveCommitError(ctx context.Context, scope memory.PersistentScope, op, binding, payloadDigest string, cause error) (memory.MutationOutcome, error) {
	if s.resolveCommitErrHook != nil {
		if hookErr := s.resolveCommitErrHook(); hookErr != nil {
			return memory.MutationOutcome{}, joinUncertain(hookErr, cause)
		}
	}
	ro, err := openSQLiteReadOnly(s.dbPath)
	if err != nil {
		return memory.MutationOutcome{}, joinUncertain(memory.ErrMutationUncertain, cause)
	}
	defer ro.Close()
	var (
		status      string
		gotBinding  string
		gotPayload  string
		mutationSeq int64
		scopeEpoch  int64
		deletedJSON string
	)
	err = ro.QueryRowContext(ctx, `SELECT status, binding_digest, payload_digest, deleted_keys_json, mutation_seq, scope_epoch
        FROM op_outcomes WHERE scope_key = ? AND operation_id = ?`, scope.ScopeKey, op).Scan(
		&status, &gotBinding, &gotPayload, &deletedJSON, &mutationSeq, &scopeEpoch)
	if err == nil {
		if status != "COMMITTED" || gotBinding != binding || gotPayload != payloadDigest {
			return memory.MutationOutcome{}, joinUncertain(memory.ErrMutationUncertain, cause)
		}
		result := memory.MutationOutcome{OperationID: op, BindingDigest: binding, PayloadDigest: payloadDigest,
			Committed: true, MutationSeq: uint64(mutationSeq), ScopeEpoch: scopeEpoch}
		_ = json.Unmarshal([]byte(deletedJSON), &result.DeletedKeys)
		s.counters.recordFactMutationTx()
		return result, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return memory.MutationOutcome{}, joinUncertain(memory.ErrMutationUncertain, cause)
	}
	var pendingCount int
	if err := ro.QueryRowContext(ctx, `SELECT COUNT(*) FROM pending_mutations WHERE scope_key = ? AND operation_id = ?`,
		scope.ScopeKey, op).Scan(&pendingCount); err != nil {
		return memory.MutationOutcome{}, joinUncertain(memory.ErrMutationUncertain, cause)
	}
	if pendingCount == 0 {
		return memory.MutationOutcome{}, joinUncertain(memory.ErrMutationUncertain, cause)
	}
	// Definitely not committed: write the ABORTED receipt via a short new transaction.
	result, abortErr := s.writeAbortOutcome(ctx, scope, op, binding, payloadDigest, cause)
	if abortErr != nil {
		return memory.MutationOutcome{}, joinUncertain(abortErr, cause)
	}
	return result, cause
}

func (s *SQLiteFactStore) ListPendingMutations(ctx context.Context, scope memory.PersistentScope) (out []memory.PendingMutationRecord, err error) {
	state, err := s.readState(ctx, scope)
	if err != nil {
		return nil, err
	}
	for _, pending := range state.PendingMutations {
		out = append(out, pending)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OperationID < out[j].OperationID })
	return out, nil
}

func (s *SQLiteFactStore) InspectOperation(ctx context.Context, scope memory.PersistentScope, id string) (result memory.MutationOutcome, pending *memory.PendingMutationRecord, found bool, err error) {
	state, err := s.readState(ctx, scope)
	if err != nil {
		return memory.MutationOutcome{}, nil, false, err
	}
	if result, found = state.CommittedOps[id]; found {
		return result, nil, true, nil
	}
	if result, found = state.AbortedOps[id]; found {
		return result, nil, true, nil
	}
	if rec, ok := state.PendingMutations[id]; ok {
		pending, found = &rec, true
	}
	return memory.MutationOutcome{}, pending, found, nil
}

func (s *SQLiteFactStore) ResolvePendingMutation(ctx context.Context, scope memory.PersistentScope, req memory.PendingMutationResolution) (result memory.MutationOutcome, err error) {
	if req.VerifiedBy == "" || req.BindingDigest == "" || req.AuditResolveFn == nil {
		return result, memory.ErrMemoryUnauthorized
	}
	err = s.withScopeLock(ctx, scope, func() error {
		conn, err := s.beginImmediate(ctx)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = rollbackConn(conn)
			}
			_ = conn.Close()
		}()
		state, err := loadScopeState(ctx, conn, scope.ScopeKey)
		if err != nil {
			return err
		}
		id := req.OperationID
		committedOutcome, didCommit := state.CommittedOps[id]
		switch req.Kind {
		case memory.ResolutionConfirmCommitted:
			if !didCommit || committedOutcome.BindingDigest != req.BindingDigest {
				return memory.ErrConfirmUnverified
			}
			if err := req.AuditResolveFn(ctx, committedOutcome); err != nil {
				return err
			}
			result = committedOutcome
			return nil
		case memory.ResolutionAbortNotApplied, memory.ResolutionAbortUnregistered:
			pending, exists := state.PendingMutations[id]
			if didCommit || req.VerifyFenceDeadFn == nil {
				return memory.ErrMutationUncertain
			}
			payloadDigest := pending.PayloadDigest
			if req.Kind == memory.ResolutionAbortUnregistered {
				if exists || id == "" || req.PayloadDigest == "" {
					return memory.ErrMutationUncertain
				}
				payloadDigest = req.PayloadDigest
				if aborted, ok := state.AbortedOps[id]; ok {
					if aborted.BindingDigest != req.BindingDigest || aborted.PayloadDigest != payloadDigest {
						return memory.ErrBindingMismatch
					}
					result = aborted
					return nil
				}
			} else if !exists || pending.BindingDigest != req.BindingDigest {
				return memory.ErrMutationUncertain
			}
			if err := req.VerifyFenceDeadFn(ctx); err != nil {
				return err
			}
			aborted := memory.MutationOutcome{OperationID: id, BindingDigest: req.BindingDigest, PayloadDigest: payloadDigest,
				Aborted: true, MutationSeq: state.MutationSeq, ScopeEpoch: state.ScopeEpoch}
			if err := req.AuditResolveFn(ctx, aborted); err != nil {
				return err
			}
			delete(state.PendingMutations, id)
			delete(state.PendingExecTokens, id)
			state.AbortedOps[id] = aborted
			state.StateSeq++
			if err := saveScopeState(ctx, conn, scope.ScopeKey, scope, state); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return err
			}
			committed = true
			s.counters.writeTx.Add(1)
			result = aborted
			return nil
		default:
			return memory.ErrMutationUncertain
		}
	})
	return
}

// SweepExpired removes expired fact data while retaining the version and expiry
// boundary needed to reject writes initiated before it expired.
func (s *SQLiteFactStore) SweepExpired(ctx context.Context, scope memory.PersistentScope, audit func(context.Context, []string) error) (removed int, err error) {
	if audit == nil {
		return 0, memory.ErrMemoryUnauthorized
	}
	err = s.withScopeLock(ctx, scope, func() error {
		conn, err := s.beginImmediate(ctx)
		if err != nil {
			return err
		}
		committed := false
		defer func() {
			if !committed {
				_ = rollbackConn(conn)
			}
			_ = conn.Close()
		}()
		state, err := loadScopeState(ctx, conn, scope.ScopeKey)
		if err != nil {
			return err
		}
		current := s.now()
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
		state.StateSeq++
		for _, key := range keys {
			fact := state.Facts[key]
			state.Tombstones[key] = tombstone{Seq: state.MutationSeq, Version: fact.Version, ExpiresAt: fact.ExpiresAt}
			delete(state.Facts, key)
		}
		if err := saveScopeState(ctx, conn, scope.ScopeKey, scope, state); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			return err
		}
		committed = true
		s.counters.writeTx.Add(1)
		removed = len(keys)
		return nil
	})
	return
}
