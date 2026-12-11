package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CheckpointStore persists integrity-checked checkpoints with monotonic sequences,
// single-commit-point head promotion, mutually exclusive leases, and fencing tokens (G2-Sec F7).
type CheckpointStore interface {
	SaveInitial(ctx context.Context, ckpt Checkpoint, holderID string, leaseTTL time.Duration) (Checkpoint, error)
	ClaimLatest(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error)
	SaveWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error)
	VerifyFence(ctx context.Context, runID string, holderID string, fencingToken int64) error
	ReleaseLease(ctx context.Context, runID string, holderID string, fencingToken int64) error
	LoadLatest(ctx context.Context, runID string) (Checkpoint, bool, error)
	LoadBySeq(ctx context.Context, runID string, seq int64) (Checkpoint, bool, error)
}

// DurableCheckpointStore marks CheckpointStore implementations backed by crash-safe durable storage
// (e.g., fsynced disk snapshots). Non-idempotent external writes require a durable store (G2-Sec F7, N1).
type DurableCheckpointStore interface {
	CheckpointStore
	IsDurable() bool
}

func isDurableCheckpointStore(store CheckpointStore) bool {
	if store == nil {
		return false
	}
	ds, ok := store.(DurableCheckpointStore)
	return ok && ds.IsDurable()
}

// ---------- In-Memory CheckpointStore ----------

type memRunRecord struct {
	head      CheckpointHead
	snapshots map[int64]Checkpoint
}

type parentCancelRecord struct {
	ParentRunID string    `json:"parent_run_id"`
	Reason      string    `json:"reason"`
	CancelledAt time.Time `json:"cancelled_at"`
}

func validateAuditOnlySave(prev Checkpoint, next Checkpoint, parentCancelled bool) error {
	switch next.State {
	case StateCancelled, StateTimedOut:
		// Always allowed for audit-only writes.
	case StateUncertainSideEffect:
		if parentCancelled || prev.ResumeForbidden {
			return fmt.Errorf("%w: parent cancelled or resume_forbidden requires terminal CANCELLED/TIMED_OUT state, got %s", ErrAuditOnlyWriteViolation, next.State)
		}
	default:
		return fmt.Errorf("%w: forbidden executable/non-audit state %s", ErrAuditOnlyWriteViolation, next.State)
	}
	if (parentCancelled || prev.ResumeForbidden) && !next.ResumeForbidden {
		return fmt.Errorf("%w: resume_forbidden must remain true when parent cancelled or previously forbidden", ErrAuditOnlyWriteViolation)
	}
	if prev.PendingIntent == nil && next.PendingIntent != nil {
		return fmt.Errorf("%w: audit-only write cannot add a new PendingIntent", ErrAuditOnlyWriteViolation)
	}
	if prev.PendingIntent != nil && next.PendingIntent != nil && prev.PendingIntent.IntentID != next.PendingIntent.IntentID {
		return fmt.Errorf("%w: audit-only write cannot replace PendingIntent %q with %q", ErrAuditOnlyWriteViolation, prev.PendingIntent.IntentID, next.PendingIntent.IntentID)
	}
	if next.ToolCallsDispatched > prev.ToolCallsDispatched {
		return fmt.Errorf("%w: audit-only write cannot increment ToolCallsDispatched (%d -> %d)", ErrAuditOnlyWriteViolation, prev.ToolCallsDispatched, next.ToolCallsDispatched)
	}
	return nil
}

// MemoryCheckpointStore is a concurrency-safe in-memory implementation of CheckpointStore
// and ParentCancelMarkerStore.
type MemoryCheckpointStore struct {
	mu                        sync.Mutex
	clock                     Clock
	runs                      map[string]*memRunRecord
	parentCancels             map[string]parentCancelRecord
	onAfterSnapshotBeforeHead func(runID string, seq int64) error
}

// NewMemoryCheckpointStore constructs a MemoryCheckpointStore using clock (or RealClock if nil).
func NewMemoryCheckpointStore(clock Clock) *MemoryCheckpointStore {
	return &MemoryCheckpointStore{
		clock:         clockOrDefault(clock),
		runs:          make(map[string]*memRunRecord),
		parentCancels: make(map[string]parentCancelRecord),
	}
}

// MarkParentCancelled atomically records an irreversible parent cancellation marker.
func (s *MemoryCheckpointStore) MarkParentCancelled(ctx context.Context, parentRunID, reason string, cancelledAt time.Time) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if parentRunID == "" {
		return fmt.Errorf("parent_run_id is required")
	}
	if cancelledAt.IsZero() {
		cancelledAt = s.clock.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parentCancels == nil {
		s.parentCancels = make(map[string]parentCancelRecord)
	}
	if _, exists := s.parentCancels[parentRunID]; !exists {
		s.parentCancels[parentRunID] = parentCancelRecord{
			ParentRunID: parentRunID,
			Reason:      reason,
			CancelledAt: cancelledAt.UTC(),
		}
	}
	return nil
}

// IsParentCancelled reports whether parentRunID has an authoritative cancellation marker.
func (s *MemoryCheckpointStore) IsParentCancelled(ctx context.Context, parentRunID string) (bool, string, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, "", ctx.Err()
	}
	if parentRunID == "" {
		return false, "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.parentCancels[parentRunID]
	if !ok {
		return false, "", nil
	}
	return true, rec.Reason, nil
}

// IsDurable returns false because MemoryCheckpointStore does not survive process crashes.
func (*MemoryCheckpointStore) IsDurable() bool { return false }

// SetAfterSnapshotBeforeHeadHook registers a test hook fired after writing a new snapshot
// and before publishing head (to simulate crashes in the orphan-snapshot window).
func (s *MemoryCheckpointStore) SetAfterSnapshotBeforeHeadHook(fn func(runID string, seq int64) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onAfterSnapshotBeforeHead = fn
}

func (s *MemoryCheckpointStore) SaveInitial(ctx context.Context, ckpt Checkpoint, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, ctx.Err()
	}
	if ckpt.RunID == "" || holderID == "" {
		return Checkpoint{}, fmt.Errorf("run_id and holder_id are required")
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.runs[ckpt.RunID]; exists {
		return Checkpoint{}, fmt.Errorf("%w: run %q already initialized", ErrLeaseConflict, ckpt.RunID)
	}
	if ckpt.ParentRunID != "" {
		if cancelRec, cancelled := s.parentCancels[ckpt.ParentRunID]; cancelled {
			return Checkpoint{}, fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, ckpt.ParentRunID, cancelRec.Reason)
		}
	}
	now := s.clock.Now().UTC()
	lease := &RecoveryLease{
		HolderID:     holderID,
		FencingToken: 1,
		AcquiredAt:   now,
		ExpiresAt:    now.Add(leaseTTL),
	}
	ckpt.CheckpointSeq = 1
	ckpt.Lease = lease
	ckpt.CreatedAt = now
	prepared, err := prepareCheckpointForSave(ckpt)
	if err != nil {
		return Checkpoint{}, err
	}
	rec := &memRunRecord{
		head: CheckpointHead{
			RunID:       ckpt.RunID,
			LatestSeq:   1,
			LatestToken: 1,
			ActiveLease: cloneLease(lease),
			UpdatedAt:   now,
		},
		snapshots: map[int64]Checkpoint{1: prepared},
	}
	s.runs[ckpt.RunID] = rec
	return cloneCheckpoint(prepared), nil
}

func (s *MemoryCheckpointStore) ClaimLatest(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	return s.claimLatestInternal(ctx, runID, expectedSeq, holderID, leaseTTL, false)
}

func (s *MemoryCheckpointStore) ClaimLatestForAuditOnly(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	return s.claimLatestInternal(ctx, runID, expectedSeq, holderID, leaseTTL, true)
}

func (s *MemoryCheckpointStore) claimLatestInternal(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration, auditOnly bool) (Checkpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, ctx.Err()
	}
	if runID == "" || holderID == "" {
		return Checkpoint{}, fmt.Errorf("run_id and holder_id are required")
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[runID]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
	}
	if expectedSeq > 0 && expectedSeq != rec.head.LatestSeq {
		return Checkpoint{}, fmt.Errorf("%w: expected seq %d, latest is %d", ErrCheckpointSuperseded, expectedSeq, rec.head.LatestSeq)
	}
	latest, ok := rec.snapshots[rec.head.LatestSeq]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: missing seq %d", ErrCheckpointIntegrity, rec.head.LatestSeq)
	}
	if err := VerifyCheckpointIntegrity(latest); err != nil {
		return Checkpoint{}, err
	}
	if !auditOnly {
		if latest.ResumeForbidden {
			return Checkpoint{}, fmt.Errorf("%w: %s", ErrResumeForbidden, latest.ResumeForbiddenReason)
		}
		if latest.ParentRunID != "" {
			if cancelRec, cancelled := s.parentCancels[latest.ParentRunID]; cancelled {
				return Checkpoint{}, fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, latest.ParentRunID, cancelRec.Reason)
			}
		}
	}

	now := s.clock.Now().UTC()
	if rec.head.ActiveLease != nil && now.Before(rec.head.ActiveLease.ExpiresAt) {
		return Checkpoint{}, fmt.Errorf("%w: held by %s until %s", ErrLeaseConflict, rec.head.ActiveLease.HolderID, rec.head.ActiveLease.ExpiresAt.Format(time.RFC3339Nano))
	}

	newSeq := rec.head.LatestSeq + 1
	newToken := rec.head.LatestToken + 1
	newLease := &RecoveryLease{
		HolderID:     holderID,
		FencingToken: newToken,
		AcquiredAt:   now,
		ExpiresAt:    now.Add(leaseTTL),
	}

	next := cloneCheckpoint(latest)
	next.CheckpointSeq = newSeq
	next.Lease = cloneLease(newLease)
	next.CreatedAt = now
	prepared, err := prepareCheckpointForSave(next)
	if err != nil {
		return Checkpoint{}, err
	}

	// Step 1: Write immutable snapshot first.
	rec.snapshots[newSeq] = prepared
	if s.onAfterSnapshotBeforeHead != nil {
		if err := s.onAfterSnapshotBeforeHead(runID, newSeq); err != nil {
			return Checkpoint{}, err
		}
	}
	// Step 2: Atomically publish new head (old snapshots with seq < LatestSeq immediately become superseded).
	rec.head.LatestSeq = newSeq
	rec.head.LatestToken = newToken
	rec.head.ActiveLease = cloneLease(newLease)
	rec.head.UpdatedAt = now
	return cloneCheckpoint(prepared), nil
}

func (s *MemoryCheckpointStore) SaveWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[ckpt.RunID]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrCheckpointNotFound, ckpt.RunID)
	}
	now := s.clock.Now().UTC()
	if err := checkActiveLease(rec.head.ActiveLease, holderID, fencingToken, now); err != nil {
		return Checkpoint{}, err
	}
	prev, ok := rec.snapshots[rec.head.LatestSeq]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: missing seq %d", ErrCheckpointIntegrity, rec.head.LatestSeq)
	}
	if prev.ResumeForbidden {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrResumeForbidden, prev.ResumeForbiddenReason)
	}
	parentID := prev.ParentRunID
	if parentID == "" {
		parentID = ckpt.ParentRunID
	}
	if parentID != "" {
		if cancelRec, cancelled := s.parentCancels[parentID]; cancelled {
			return Checkpoint{}, fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, parentID, cancelRec.Reason)
		}
	}

	newSeq := rec.head.LatestSeq + 1
	next := cloneCheckpoint(ckpt)
	if prev.ParentRunID != "" {
		next.ParentRunID = prev.ParentRunID
	}
	next.CheckpointSeq = newSeq
	next.Lease = cloneLease(rec.head.ActiveLease)
	next.CreatedAt = now
	prepared, err := prepareCheckpointForSave(next)
	if err != nil {
		return Checkpoint{}, err
	}

	rec.snapshots[newSeq] = prepared
	if s.onAfterSnapshotBeforeHead != nil {
		if err := s.onAfterSnapshotBeforeHead(ckpt.RunID, newSeq); err != nil {
			return Checkpoint{}, err
		}
	}
	rec.head.LatestSeq = newSeq
	rec.head.UpdatedAt = now
	return cloneCheckpoint(prepared), nil
}

func (s *MemoryCheckpointStore) SaveAuditOnlyWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[ckpt.RunID]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrCheckpointNotFound, ckpt.RunID)
	}
	now := s.clock.Now().UTC()
	if err := checkActiveLease(rec.head.ActiveLease, holderID, fencingToken, now); err != nil {
		return Checkpoint{}, err
	}
	prev, ok := rec.snapshots[rec.head.LatestSeq]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: missing seq %d", ErrCheckpointIntegrity, rec.head.LatestSeq)
	}
	parentID := prev.ParentRunID
	if parentID == "" {
		parentID = ckpt.ParentRunID
	}
	_, parentCancelled := s.parentCancels[parentID]
	if err := validateAuditOnlySave(prev, ckpt, parentCancelled); err != nil {
		return Checkpoint{}, err
	}

	newSeq := rec.head.LatestSeq + 1
	next := cloneCheckpoint(ckpt)
	if prev.ParentRunID != "" {
		next.ParentRunID = prev.ParentRunID
	}
	next.CheckpointSeq = newSeq
	next.Lease = cloneLease(rec.head.ActiveLease)
	next.CreatedAt = now
	prepared, err := prepareCheckpointForSave(next)
	if err != nil {
		return Checkpoint{}, err
	}

	rec.snapshots[newSeq] = prepared
	if s.onAfterSnapshotBeforeHead != nil {
		if err := s.onAfterSnapshotBeforeHead(ckpt.RunID, newSeq); err != nil {
			return Checkpoint{}, err
		}
	}
	rec.head.LatestSeq = newSeq
	rec.head.UpdatedAt = now
	return cloneCheckpoint(prepared), nil
}

func (s *MemoryCheckpointStore) VerifyFence(ctx context.Context, runID string, holderID string, fencingToken int64) error {
	return s.WithVerifiedFence(ctx, runID, holderID, fencingToken, func() error { return nil })
}

func (s *MemoryCheckpointStore) WithVerifiedFence(ctx context.Context, runID string, holderID string, fencingToken int64, fn func() error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[runID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
	}
	if err := checkActiveLease(rec.head.ActiveLease, holderID, fencingToken, s.clock.Now().UTC()); err != nil {
		return err
	}
	if prev, ok := rec.snapshots[rec.head.LatestSeq]; ok {
		if prev.ResumeForbidden {
			return fmt.Errorf("%w: %s", ErrResumeForbidden, prev.ResumeForbiddenReason)
		}
		if prev.ParentRunID != "" {
			if cancelRec, cancelled := s.parentCancels[prev.ParentRunID]; cancelled {
				return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, prev.ParentRunID, cancelRec.Reason)
			}
		}
	}
	return fn()
}

func (s *MemoryCheckpointStore) ReleaseLease(ctx context.Context, runID string, holderID string, fencingToken int64) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[runID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
	}
	if rec.head.ActiveLease == nil {
		return nil
	}
	if rec.head.ActiveLease.HolderID != holderID || rec.head.ActiveLease.FencingToken != fencingToken {
		return fmt.Errorf("%w: lease owned by %s token=%d", ErrStaleFenceToken, rec.head.ActiveLease.HolderID, rec.head.ActiveLease.FencingToken)
	}
	rec.head.ActiveLease = nil
	rec.head.UpdatedAt = s.clock.Now().UTC()
	return nil
}

func (s *MemoryCheckpointStore) LoadLatest(ctx context.Context, runID string) (Checkpoint, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, false, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[runID]
	if !ok {
		return Checkpoint{}, false, nil
	}
	latest, ok := rec.snapshots[rec.head.LatestSeq]
	if !ok {
		return Checkpoint{}, false, fmt.Errorf("%w: missing seq %d", ErrCheckpointIntegrity, rec.head.LatestSeq)
	}
	if err := VerifyCheckpointIntegrity(latest); err != nil {
		return Checkpoint{}, true, err
	}
	out := cloneCheckpoint(latest)
	out.Superseded = false
	out.Lease = cloneLease(rec.head.ActiveLease)
	return out, true, nil
}

func (s *MemoryCheckpointStore) LoadBySeq(ctx context.Context, runID string, seq int64) (Checkpoint, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return Checkpoint{}, false, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.runs[runID]
	if !ok {
		return Checkpoint{}, false, nil
	}
	snap, ok := rec.snapshots[seq]
	if !ok {
		return Checkpoint{}, false, nil
	}
	if err := VerifyCheckpointIntegrity(snap); err != nil {
		return Checkpoint{}, true, err
	}
	out := cloneCheckpoint(snap)
	out.Superseded = seq < rec.head.LatestSeq
	return out, true, nil
}

// CorruptSnapshotForTest mutates a stored snapshot in-place without updating its digest (for AC8.2 testing).
func (s *MemoryCheckpointStore) CorruptSnapshotForTest(runID string, seq int64, mutate func(*Checkpoint)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.runs[runID]
	if !ok {
		return ErrCheckpointNotFound
	}
	snap, ok := rec.snapshots[seq]
	if !ok {
		return ErrCheckpointNotFound
	}
	mutate(&snap)
	rec.snapshots[seq] = snap
	return nil
}

// ---------- File-Backed CheckpointStore (Immutable Snapshots + head.json + OS File Lock) ----------

var (
	dirMutexTableMu sync.Mutex
	dirMutexTable   = make(map[string]*sync.Mutex)
)

func acquireDirMutex(key string) func() {
	dirMutexTableMu.Lock()
	m, ok := dirMutexTable[key]
	if !ok {
		m = &sync.Mutex{}
		dirMutexTable[key] = m
	}
	dirMutexTableMu.Unlock()
	m.Lock()
	return m.Unlock
}

// FileCheckpointStore persists immutable snapshots (seq-<N>.json) and a single atomic commit
// pointer (head.json) protected by both an in-process per-directory mutex and an OS kernel file lock.
type FileCheckpointStore struct {
	baseDir                   string
	clock                     Clock
	hookMu                    sync.Mutex
	onAfterSnapshotBeforeHead func(runID string, seq int64) error
}

// NewFileCheckpointStore constructs a FileCheckpointStore rooted at dir.
func NewFileCheckpointStore(dir string, clock Clock) (*FileCheckpointStore, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve checkpoint dir: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create checkpoint dir: %w", err)
	}
	return &FileCheckpointStore{
		baseDir: filepath.Clean(absDir),
		clock:   clockOrDefault(clock),
	}, nil
}

// IsDurable returns true because FileCheckpointStore fsyncs immutable snapshots and atomically replaces head.json.
func (*FileCheckpointStore) IsDurable() bool { return true }

// SetAfterSnapshotBeforeHeadHook registers a test hook fired after seq-<N>.json is synced/renamed
// and before head.json is replaced.
func (s *FileCheckpointStore) SetAfterSnapshotBeforeHeadHook(fn func(runID string, seq int64) error) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	s.onAfterSnapshotBeforeHead = fn
}

func (s *FileCheckpointStore) runAfterSnapshotHook(runID string, seq int64) error {
	s.hookMu.Lock()
	fn := s.onAfterSnapshotBeforeHead
	s.hookMu.Unlock()
	if fn != nil {
		return fn(runID, seq)
	}
	return nil
}

func (s *FileCheckpointStore) runDir(runID string) string {
	return filepath.Join(s.baseDir, runID)
}

func (s *FileCheckpointStore) headPath(runID string) string {
	return filepath.Join(s.runDir(runID), "head.json")
}

func (s *FileCheckpointStore) seqPath(runID string, seq int64) string {
	return filepath.Join(s.runDir(runID), fmt.Sprintf("seq-%d.json", seq))
}

func (s *FileCheckpointStore) lockPath(runID string) string {
	return filepath.Join(s.runDir(runID), ".lock")
}

func (s *FileCheckpointStore) parentCancelPath(parentRunID string) string {
	return filepath.Join(s.baseDir, fmt.Sprintf("parent-cancel-%s.json", parentRunID))
}

func (s *FileCheckpointStore) parentCancelLockPath(parentRunID string) string {
	return filepath.Join(s.baseDir, fmt.Sprintf("parent-cancel-%s.lock", parentRunID))
}

func (s *FileCheckpointStore) withParentCancelLock(ctx context.Context, parentRunID string, fn func() error) error {
	if parentRunID == "" {
		return fmt.Errorf("parent_run_id is required")
	}
	lockKey := filepath.Clean(s.parentCancelLockPath(parentRunID))
	unlockMem := acquireDirMutex(lockKey)
	defer unlockMem()

	unlockOS, err := acquireOSFileLock(ctx, s.parentCancelLockPath(parentRunID))
	if err != nil {
		return err
	}
	defer unlockOS()

	return fn()
}

// MarkParentCancelled atomically publishes parent-cancel-<parentRunID>.json under OS file lock.
func (s *FileCheckpointStore) MarkParentCancelled(ctx context.Context, parentRunID, reason string, cancelledAt time.Time) error {
	if parentRunID == "" {
		return fmt.Errorf("parent_run_id is required")
	}
	if cancelledAt.IsZero() {
		cancelledAt = s.clock.Now().UTC()
	}
	return s.withParentCancelLock(ctx, parentRunID, func() error {
		markerPath := s.parentCancelPath(parentRunID)
		if _, err := os.Stat(markerPath); err == nil {
			// Already cancelled; preserve first authoritative marker.
			return nil
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat parent cancel marker: %w", err)
		}
		b, err := json.Marshal(parentCancelRecord{
			ParentRunID: parentRunID,
			Reason:      reason,
			CancelledAt: cancelledAt.UTC(),
		})
		if err != nil {
			return err
		}
		return writeFileAtomic(markerPath, b)
	})
}

// readParentCancelLocked reads parent-cancel-<parentRunID>.json; caller MUST hold withParentCancelLock(parentRunID).
func (s *FileCheckpointStore) readParentCancelLocked(parentRunID string) (bool, string, error) {
	if parentRunID == "" {
		return false, "", nil
	}
	b, err := os.ReadFile(s.parentCancelPath(parentRunID))
	if err != nil {
		if os.IsNotExist(err) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("read parent cancel marker: %w", err)
	}
	var rec parentCancelRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return false, "", fmt.Errorf("%w: decode parent cancel marker: %v", ErrCheckpointIntegrity, err)
	}
	return true, rec.Reason, nil
}

// publishHeadCheckingParentCancel atomically verifies parentRunID is NOT cancelled and publishes head.json
// within a SINGLE continuous withParentCancelLock critical section (while caller holds withRunLock).
// Lock ordering is strictly runLock(runID) -> parentCancelLock(parentRunID), preventing deadlock while
// strictly linearizing MarkParentCancelled against SaveInitial, ClaimLatest, and SaveWithFence.
func (s *FileCheckpointStore) publishHeadCheckingParentCancel(ctx context.Context, runID, parentRunID string, headBytes []byte) error {
	if parentRunID == "" {
		return writeFileAtomic(s.headPath(runID), headBytes)
	}
	return s.withParentCancelLock(ctx, parentRunID, func() error {
		cancelled, reason, err := s.readParentCancelLocked(parentRunID)
		if err != nil {
			return err
		}
		if cancelled {
			return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, parentRunID, reason)
		}
		return writeFileAtomic(s.headPath(runID), headBytes)
	})
}

// IsParentCancelled checks parent-cancel-<parentRunID>.json under the authoritative parent cancel lock.
// I/O or JSON corruption fails closed with an error.
func (s *FileCheckpointStore) IsParentCancelled(ctx context.Context, parentRunID string) (bool, string, error) {
	if parentRunID == "" {
		return false, "", nil
	}
	var cancelled bool
	var reason string
	err := s.withParentCancelLock(ctx, parentRunID, func() error {
		var rErr error
		cancelled, reason, rErr = s.readParentCancelLocked(parentRunID)
		return rErr
	})
	return cancelled, reason, err
}

func (s *FileCheckpointStore) withRunLock(ctx context.Context, runID string, fn func() error) error {
	if runID == "" {
		return fmt.Errorf("run_id is required")
	}
	lockKey := filepath.Clean(s.runDir(runID))
	unlockMem := acquireDirMutex(lockKey)
	defer unlockMem()

	unlockOS, err := acquireOSFileLock(ctx, s.lockPath(runID))
	if err != nil {
		return err
	}
	defer unlockOS()

	return fn()
}

func (s *FileCheckpointStore) readHead(runID string) (CheckpointHead, bool, error) {
	b, err := os.ReadFile(s.headPath(runID))
	if err != nil {
		if os.IsNotExist(err) {
			return CheckpointHead{}, false, nil
		}
		return CheckpointHead{}, false, fmt.Errorf("read head.json: %w", err)
	}
	var head CheckpointHead
	if err := json.Unmarshal(b, &head); err != nil {
		return CheckpointHead{}, false, fmt.Errorf("%w: decode head.json: %v", ErrCheckpointIntegrity, err)
	}
	return head, true, nil
}

func (s *FileCheckpointStore) readSnapshot(runID string, seq int64) (Checkpoint, bool, error) {
	b, err := os.ReadFile(s.seqPath(runID, seq))
	if err != nil {
		if os.IsNotExist(err) {
			return Checkpoint{}, false, nil
		}
		return Checkpoint{}, false, fmt.Errorf("read seq-%d.json: %w", seq, err)
	}
	var ckpt Checkpoint
	if err := json.Unmarshal(b, &ckpt); err != nil {
		return Checkpoint{}, true, fmt.Errorf("%w: decode seq-%d.json: %v", ErrCheckpointIntegrity, seq, err)
	}
	return ckpt, true, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename %q -> %q: %w", tmpName, path, err)
	}
	return nil
}

func (s *FileCheckpointStore) SaveInitial(ctx context.Context, ckpt Checkpoint, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	if holderID == "" {
		return Checkpoint{}, fmt.Errorf("holder_id is required")
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	var out Checkpoint
	err := s.withRunLock(ctx, ckpt.RunID, func() error {
		if _, exists, err := s.readHead(ckpt.RunID); err != nil {
			return err
		} else if exists {
			return fmt.Errorf("%w: run %q already initialized", ErrLeaseConflict, ckpt.RunID)
		}
		if ckpt.ParentRunID != "" {
			cancelled, reason, err := s.IsParentCancelled(ctx, ckpt.ParentRunID)
			if err != nil {
				return err
			}
			if cancelled {
				return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, ckpt.ParentRunID, reason)
			}
		}
		now := s.clock.Now().UTC()
		lease := &RecoveryLease{
			HolderID:     holderID,
			FencingToken: 1,
			AcquiredAt:   now,
			ExpiresAt:    now.Add(leaseTTL),
		}
		ckpt.CheckpointSeq = 1
		ckpt.Lease = lease
		ckpt.CreatedAt = now
		prepared, err := prepareCheckpointForSave(ckpt)
		if err != nil {
			return err
		}
		snapBytes, err := json.Marshal(prepared)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(s.seqPath(ckpt.RunID, 1), snapBytes); err != nil {
			return err
		}
		if err := s.runAfterSnapshotHook(ckpt.RunID, 1); err != nil {
			return err
		}
		head := CheckpointHead{
			RunID:       ckpt.RunID,
			LatestSeq:   1,
			LatestToken: 1,
			ActiveLease: cloneLease(lease),
			UpdatedAt:   now,
		}
		headBytes, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if err := s.publishHeadCheckingParentCancel(ctx, ckpt.RunID, ckpt.ParentRunID, headBytes); err != nil {
			return err
		}
		out = prepared
		return nil
	})
	return out, err
}

func (s *FileCheckpointStore) ClaimLatest(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	return s.claimLatestInternal(ctx, runID, expectedSeq, holderID, leaseTTL, false)
}

func (s *FileCheckpointStore) ClaimLatestForAuditOnly(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error) {
	return s.claimLatestInternal(ctx, runID, expectedSeq, holderID, leaseTTL, true)
}

func (s *FileCheckpointStore) claimLatestInternal(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration, auditOnly bool) (Checkpoint, error) {
	if holderID == "" {
		return Checkpoint{}, fmt.Errorf("holder_id is required")
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	var out Checkpoint
	err := s.withRunLock(ctx, runID, func() error {
		head, exists, err := s.readHead(runID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
		}
		if expectedSeq > 0 && expectedSeq != head.LatestSeq {
			return fmt.Errorf("%w: expected seq %d, latest is %d", ErrCheckpointSuperseded, expectedSeq, head.LatestSeq)
		}
		latest, ok, err := s.readSnapshot(runID, head.LatestSeq)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: missing seq-%d.json", ErrCheckpointIntegrity, head.LatestSeq)
		}
		if err := VerifyCheckpointIntegrity(latest); err != nil {
			return err
		}
		if !auditOnly {
			if latest.ResumeForbidden {
				return fmt.Errorf("%w: %s", ErrResumeForbidden, latest.ResumeForbiddenReason)
			}
			if latest.ParentRunID != "" {
				cancelled, reason, cErr := s.IsParentCancelled(ctx, latest.ParentRunID)
				if cErr != nil {
					return cErr
				}
				if cancelled {
					return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, latest.ParentRunID, reason)
				}
			}
		}

		now := s.clock.Now().UTC()
		if head.ActiveLease != nil && now.Before(head.ActiveLease.ExpiresAt) {
			return fmt.Errorf("%w: held by %s until %s", ErrLeaseConflict, head.ActiveLease.HolderID, head.ActiveLease.ExpiresAt.Format(time.RFC3339Nano))
		}

		newSeq := head.LatestSeq + 1
		newToken := head.LatestToken + 1
		newLease := &RecoveryLease{
			HolderID:     holderID,
			FencingToken: newToken,
			AcquiredAt:   now,
			ExpiresAt:    now.Add(leaseTTL),
		}

		next := cloneCheckpoint(latest)
		next.CheckpointSeq = newSeq
		next.Lease = cloneLease(newLease)
		next.CreatedAt = now
		prepared, err := prepareCheckpointForSave(next)
		if err != nil {
			return err
		}

		// Step 1: Write immutable snapshot seq-<newSeq>.json first (old snapshots are NEVER mutated in place).
		snapBytes, err := json.Marshal(prepared)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(s.seqPath(runID, newSeq), snapBytes); err != nil {
			return err
		}
		if err := s.runAfterSnapshotHook(runID, newSeq); err != nil {
			return err
		}

		// Step 2: Atomically replace head.json (single commit point).
		newHead := CheckpointHead{
			RunID:       runID,
			LatestSeq:   newSeq,
			LatestToken: newToken,
			ActiveLease: cloneLease(newLease),
			UpdatedAt:   now,
		}
		headBytes, err := json.Marshal(newHead)
		if err != nil {
			return err
		}
		if auditOnly {
			if err := writeFileAtomic(s.headPath(runID), headBytes); err != nil {
				return err
			}
		} else {
			if err := s.publishHeadCheckingParentCancel(ctx, runID, latest.ParentRunID, headBytes); err != nil {
				return err
			}
		}
		out = prepared
		return nil
	})
	return out, err
}

func (s *FileCheckpointStore) SaveWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error) {
	var out Checkpoint
	err := s.withRunLock(ctx, ckpt.RunID, func() error {
		head, exists, err := s.readHead(ckpt.RunID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrCheckpointNotFound, ckpt.RunID)
		}
		now := s.clock.Now().UTC()
		if err := checkActiveLease(head.ActiveLease, holderID, fencingToken, now); err != nil {
			return err
		}
		prev, ok, err := s.readSnapshot(ckpt.RunID, head.LatestSeq)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: missing seq-%d.json", ErrCheckpointIntegrity, head.LatestSeq)
		}
		if prev.ResumeForbidden {
			return fmt.Errorf("%w: %s", ErrResumeForbidden, prev.ResumeForbiddenReason)
		}
		parentID := prev.ParentRunID
		if parentID == "" {
			parentID = ckpt.ParentRunID
		}
		if parentID != "" {
			cancelled, reason, cErr := s.IsParentCancelled(ctx, parentID)
			if cErr != nil {
				return cErr
			}
			if cancelled {
				return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, parentID, reason)
			}
		}

		newSeq := head.LatestSeq + 1
		next := cloneCheckpoint(ckpt)
		if prev.ParentRunID != "" {
			next.ParentRunID = prev.ParentRunID
		}
		next.CheckpointSeq = newSeq
		next.Lease = cloneLease(head.ActiveLease)
		next.CreatedAt = now
		prepared, err := prepareCheckpointForSave(next)
		if err != nil {
			return err
		}

		snapBytes, err := json.Marshal(prepared)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(s.seqPath(ckpt.RunID, newSeq), snapBytes); err != nil {
			return err
		}
		if err := s.runAfterSnapshotHook(ckpt.RunID, newSeq); err != nil {
			return err
		}

		head.LatestSeq = newSeq
		head.UpdatedAt = now
		headBytes, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if err := s.publishHeadCheckingParentCancel(ctx, ckpt.RunID, parentID, headBytes); err != nil {
			return err
		}
		out = prepared
		return nil
	})
	return out, err
}

func (s *FileCheckpointStore) SaveAuditOnlyWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error) {
	var out Checkpoint
	err := s.withRunLock(ctx, ckpt.RunID, func() error {
		head, exists, err := s.readHead(ckpt.RunID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrCheckpointNotFound, ckpt.RunID)
		}
		now := s.clock.Now().UTC()
		if err := checkActiveLease(head.ActiveLease, holderID, fencingToken, now); err != nil {
			return err
		}
		prev, ok, err := s.readSnapshot(ckpt.RunID, head.LatestSeq)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: missing seq-%d.json", ErrCheckpointIntegrity, head.LatestSeq)
		}
		parentID := prev.ParentRunID
		if parentID == "" {
			parentID = ckpt.ParentRunID
		}
		var parentCancelled bool
		if parentID != "" {
			cancelled, _, cErr := s.IsParentCancelled(ctx, parentID)
			if cErr != nil {
				return cErr
			}
			parentCancelled = cancelled
		}
		if err := validateAuditOnlySave(prev, ckpt, parentCancelled); err != nil {
			return err
		}

		newSeq := head.LatestSeq + 1
		next := cloneCheckpoint(ckpt)
		if prev.ParentRunID != "" {
			next.ParentRunID = prev.ParentRunID
		}
		next.CheckpointSeq = newSeq
		next.Lease = cloneLease(head.ActiveLease)
		next.CreatedAt = now
		prepared, err := prepareCheckpointForSave(next)
		if err != nil {
			return err
		}

		snapBytes, err := json.Marshal(prepared)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(s.seqPath(ckpt.RunID, newSeq), snapBytes); err != nil {
			return err
		}
		if err := s.runAfterSnapshotHook(ckpt.RunID, newSeq); err != nil {
			return err
		}

		head.LatestSeq = newSeq
		head.UpdatedAt = now
		headBytes, err := json.Marshal(head)
		if err != nil {
			return err
		}
		if parentID != "" {
			if err := s.withParentCancelLock(ctx, parentID, func() error {
				cancelled, _, cErr := s.readParentCancelLocked(parentID)
				if cErr != nil {
					return cErr
				}
				if err := validateAuditOnlySave(prev, ckpt, cancelled); err != nil {
					return err
				}
				return writeFileAtomic(s.headPath(ckpt.RunID), headBytes)
			}); err != nil {
				return err
			}
		} else {
			if err := writeFileAtomic(s.headPath(ckpt.RunID), headBytes); err != nil {
				return err
			}
		}
		out = prepared
		return nil
	})
	return out, err
}

func (s *FileCheckpointStore) VerifyFence(ctx context.Context, runID string, holderID string, fencingToken int64) error {
	return s.WithVerifiedFence(ctx, runID, holderID, fencingToken, func() error { return nil })
}

func (s *FileCheckpointStore) WithVerifiedFence(ctx context.Context, runID string, holderID string, fencingToken int64, fn func() error) error {
	return s.withRunLock(ctx, runID, func() error {
		head, exists, err := s.readHead(runID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
		}
		if err := checkActiveLease(head.ActiveLease, holderID, fencingToken, s.clock.Now().UTC()); err != nil {
			return err
		}
		prev, ok, err := s.readSnapshot(runID, head.LatestSeq)
		if err != nil {
			return err
		}
		if ok {
			if prev.ResumeForbidden {
				return fmt.Errorf("%w: %s", ErrResumeForbidden, prev.ResumeForbiddenReason)
			}
			if prev.ParentRunID != "" {
				return s.withParentCancelLock(ctx, prev.ParentRunID, func() error {
					cancelled, reason, err := s.readParentCancelLocked(prev.ParentRunID)
					if err != nil {
						return err
					}
					if cancelled {
						return fmt.Errorf("%w: parent %q cancelled (%s)", ErrParentCancelled, prev.ParentRunID, reason)
					}
					if err := checkActiveLease(head.ActiveLease, holderID, fencingToken, s.clock.Now().UTC()); err != nil {
						return err
					}
					return fn()
				})
			}
		}
		return fn()
	})
}

func (s *FileCheckpointStore) ReleaseLease(ctx context.Context, runID string, holderID string, fencingToken int64) error {
	return s.withRunLock(ctx, runID, func() error {
		head, exists, err := s.readHead(runID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrCheckpointNotFound, runID)
		}
		if head.ActiveLease == nil {
			return nil
		}
		if head.ActiveLease.HolderID != holderID || head.ActiveLease.FencingToken != fencingToken {
			return fmt.Errorf("%w: lease owned by %s token=%d", ErrStaleFenceToken, head.ActiveLease.HolderID, head.ActiveLease.FencingToken)
		}
		head.ActiveLease = nil
		head.UpdatedAt = s.clock.Now().UTC()
		headBytes, err := json.Marshal(head)
		if err != nil {
			return err
		}
		return writeFileAtomic(s.headPath(runID), headBytes)
	})
}

func (s *FileCheckpointStore) LoadLatest(ctx context.Context, runID string) (Checkpoint, bool, error) {
	var out Checkpoint
	var found bool
	err := s.withRunLock(ctx, runID, func() error {
		head, exists, err := s.readHead(runID)
		if err != nil || !exists {
			return err
		}
		snap, ok, err := s.readSnapshot(runID, head.LatestSeq)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: missing seq-%d.json", ErrCheckpointIntegrity, head.LatestSeq)
		}
		if err := VerifyCheckpointIntegrity(snap); err != nil {
			return err
		}
		snap.Superseded = false
		snap.Lease = cloneLease(head.ActiveLease)
		out = snap
		found = true
		return nil
	})
	return out, found, err
}

func (s *FileCheckpointStore) LoadBySeq(ctx context.Context, runID string, seq int64) (Checkpoint, bool, error) {
	var out Checkpoint
	var found bool
	err := s.withRunLock(ctx, runID, func() error {
		head, exists, err := s.readHead(runID)
		if err != nil || !exists {
			return err
		}
		snap, ok, err := s.readSnapshot(runID, seq)
		if err != nil || !ok {
			return err
		}
		if err := VerifyCheckpointIntegrity(snap); err != nil {
			return err
		}
		snap.Superseded = seq < head.LatestSeq
		out = snap
		found = true
		return nil
	})
	return out, found, err
}

func checkActiveLease(lease *RecoveryLease, holderID string, fencingToken int64, now time.Time) error {
	if lease == nil {
		return fmt.Errorf("%w: no active lease", ErrStaleFenceToken)
	}
	if lease.HolderID != holderID || lease.FencingToken != fencingToken {
		return fmt.Errorf("%w: active lease is (%s, token=%d), got (%s, token=%d)", ErrStaleFenceToken, lease.HolderID, lease.FencingToken, holderID, fencingToken)
	}
	if !now.Before(lease.ExpiresAt) {
		return fmt.Errorf("%w: lease expired at %s", ErrStaleFenceToken, lease.ExpiresAt.Format(time.RFC3339Nano))
	}
	return nil
}

func cloneLease(l *RecoveryLease) *RecoveryLease {
	if l == nil {
		return nil
	}
	cp := *l
	return &cp
}
