package security

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"
)

// AuditEvent is an immutable, ordered security audit record (G2-Sec F8).
type AuditEvent struct {
	EventID       string         `json:"event_id"`
	Seq           int64          `json:"seq"`
	Timestamp     time.Time      `json:"timestamp"`
	RunID         string         `json:"run_id"`
	Category      string         `json:"category"` // POLICY | TOXIC | PEP | APPROVAL | TAINT | CHECKPOINT | RECOVERY
	Action        string         `json:"action"`
	Decision      string         `json:"decision"` // ALLOW | DENY | PENDING | INFO | ERROR
	Reason        string         `json:"reason"`
	ToolID        string         `json:"tool_id,omitempty"`
	CallID        string         `json:"call_id,omitempty"`
	TicketID      string         `json:"ticket_id,omitempty"`
	PolicyVersion int            `json:"policy_version,omitempty"`
	PolicyDigest  string         `json:"policy_digest,omitempty"`
	FencingToken  int64          `json:"fencing_token,omitempty"`
	CheckpointSeq int64          `json:"checkpoint_seq,omitempty"`
	TaintSources  []TaintRecord  `json:"taint_sources,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
	PrevHash      string         `json:"prev_hash,omitempty"`
	EventHash     string         `json:"event_hash,omitempty"`
}

// AuditSink defines the fail-closed immutable audit persistence contract.
// Callers MUST block the guarded security action whenever Append returns a non-nil error.
type AuditSink interface {
	Append(ctx context.Context, event AuditEvent) error
	Snapshot(runID string) []AuditEvent
}

// DurableAuditSink marks AuditSink implementations backed by crash-safe durable storage
// so PendingIntent.AuditEventID remains queryable across process restarts (G2-Sec AC9).
type DurableAuditSink interface {
	AuditSink
	IsDurable() bool
}

// IsDurableAuditSink reports whether sink provides crash-safe durable audit persistence.
func IsDurableAuditSink(sink AuditSink) bool {
	if sink == nil {
		return false
	}
	ds, ok := sink.(DurableAuditSink)
	return ok && ds.IsDurable()
}

// MemoryAuditSink is a concurrency-safe in-memory AuditSink with hash chaining and fault injection hooks.
type MemoryAuditSink struct {
	mu            sync.Mutex
	seq           int64
	lastHash      string
	events        []AuditEvent
	failNextErr   error
	failPredicate func(AuditEvent) error
}

// NewMemoryAuditSink constructs an empty in-memory audit sink.
func NewMemoryAuditSink() *MemoryAuditSink {
	return &MemoryAuditSink{}
}

// IsDurable returns false because MemoryAuditSink does not survive process crashes.
func (*MemoryAuditSink) IsDurable() bool { return false }

// SetFailNext injects a one-shot failure on the next Append call (for AC10 fault injection).
func (s *MemoryAuditSink) SetFailNext(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNextErr = err
}

// SetFailPredicate injects a conditional failure predicate on Append calls.
func (s *MemoryAuditSink) SetFailPredicate(fn func(AuditEvent) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failPredicate = fn
}

// Append validates fault hooks, assigns monotonic Seq/EventID/EventHash, and appends immutably.
func (s *MemoryAuditSink) Append(ctx context.Context, event AuditEvent) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failNextErr != nil {
		err := s.failNextErr
		s.failNextErr = nil
		return err
	}
	if s.failPredicate != nil {
		if err := s.failPredicate(event); err != nil {
			return err
		}
	}

	s.seq++
	ev := cloneAuditEvent(event)
	ev.Seq = s.seq
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.EventID == "" {
		ev.EventID = fmt.Sprintf("aud-%06d", ev.Seq)
	}
	ev.PrevHash = s.lastHash
	ev.EventHash = computeAuditEventHash(ev)
	s.lastHash = ev.EventHash
	s.events = append(s.events, ev)
	return nil
}

// Snapshot returns a copy of all events (or those matching runID if non-empty).
func (s *MemoryAuditSink) Snapshot(runID string) []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuditEvent, 0, len(s.events))
	for _, ev := range s.events {
		if runID != "" && ev.RunID != runID {
			continue
		}
		out = append(out, cloneAuditEvent(ev))
	}
	return out
}

// FindByEventID looks up a single audit event by EventID.
func (s *MemoryAuditSink) FindByEventID(eventID string) (AuditEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		if ev.EventID == eventID {
			return cloneAuditEvent(ev), true
		}
	}
	return AuditEvent{}, false
}

// VerifyChain checks sequential ordering and hash-chain integrity of all recorded events.
func (s *MemoryAuditSink) VerifyChain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return VerifyAuditChain(s.events)
}

var (
	auditPathLocksMu sync.Mutex
	auditPathLocks   = map[string]*sync.Mutex{}
)

func getAuditPathMutex(path string) *sync.Mutex {
	key := filepath.Clean(path)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	if goruntime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	auditPathLocksMu.Lock()
	defer auditPathLocksMu.Unlock()
	if mu, ok := auditPathLocks[key]; ok {
		return mu
	}
	mu := &sync.Mutex{}
	auditPathLocks[key] = mu
	return mu
}

// FileAuditSink persists append-only hash-chained AuditEvents as JSONL with fsync per write.
// Multiple FileAuditSink instances (within one process or across processes) targeting the same
// file serialize through a per-path mutex + OS-level exclusive file lock and synchronize to the
// authoritative on-disk chain tail before every append or read.
type FileAuditSink struct {
	path       string
	lockPath   string
	pathMu     *sync.Mutex
	seq        int64
	lastHash   string
	readOffset int64
	events     []AuditEvent
}

// NewFileAuditSink opens or creates an append-only JSONL audit sink and reloads existing chain state.
func NewFileAuditSink(path string) (*FileAuditSink, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	sink := &FileAuditSink{
		path:     path,
		lockPath: path + ".lock",
		pathMu:   getAuditPathMutex(path),
	}
	if err := sink.withExclusiveLock(context.Background(), func() error {
		return sink.syncFromDiskLocked()
	}); err != nil {
		return nil, err
	}
	return sink, nil
}

// IsDurable returns true because FileAuditSink appends and fsyncs every event to disk.
func (*FileAuditSink) IsDurable() bool { return true }

func (s *FileAuditSink) withExclusiveLock(ctx context.Context, fn func() error) error {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()

	unlock, err := acquireAuditOSFileLock(ctx, s.lockPath)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// FindByEventID looks up a single persisted audit event by EventID, syncing any newly appended
// events from other instances or processes first.
func (s *FileAuditSink) FindByEventID(eventID string) (AuditEvent, bool) {
	var foundEv AuditEvent
	var found bool
	_ = s.withExclusiveLock(context.Background(), func() error {
		if err := s.syncFromDiskLocked(); err != nil {
			return err
		}
		for _, ev := range s.events {
			if ev.EventID == eventID {
				foundEv = cloneAuditEvent(ev)
				found = true
				return nil
			}
		}
		return nil
	})
	return foundEv, found
}

// syncFromDiskLocked reads and verifies any bytes appended to s.path beyond s.readOffset
// so s.seq, s.lastHash, and s.events always reflect the authoritative on-disk chain tail.
// Caller MUST hold s.pathMu and the OS exclusive file lock.
func (s *FileAuditSink) syncFromDiskLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			if s.readOffset > 0 {
				return fmt.Errorf("audit file %q missing after offset %d", s.path, s.readOffset)
			}
			return nil
		}
		return fmt.Errorf("stat audit file: %w", err)
	}
	if info.Size() < s.readOffset {
		return fmt.Errorf("audit file %q truncated: size %d < known offset %d", s.path, info.Size(), s.readOffset)
	}
	if info.Size() == s.readOffset {
		return nil
	}

	f, err := os.Open(s.path)
	if err != nil {
		return fmt.Errorf("open audit file: %w", err)
	}
	defer f.Close()

	if s.readOffset > 0 {
		if _, err := f.Seek(s.readOffset, io.SeekStart); err != nil {
			return fmt.Errorf("seek audit file: %w", err)
		}
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	curSeq := s.seq
	curHash := s.lastHash
	newOffset := s.readOffset
	var added []AuditEvent
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			if readErr == io.EOF && line[len(line)-1] != '\n' {
				return fmt.Errorf("audit file %q has unterminated trailing record", s.path)
			}
			newOffset += int64(len(line))
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var ev AuditEvent
				if uErr := json.Unmarshal(trimmed, &ev); uErr != nil {
					return fmt.Errorf("decode audit event: %w", uErr)
				}
				expectedSeq := curSeq + 1
				if ev.Seq != expectedSeq {
					return fmt.Errorf("audit seq mismatch at index %d: got %d want %d", curSeq, ev.Seq, expectedSeq)
				}
				if ev.PrevHash != curHash {
					return fmt.Errorf("audit prev_hash mismatch at seq %d", ev.Seq)
				}
				expectedHash := computeAuditEventHash(ev)
				if ev.EventHash != expectedHash {
					return fmt.Errorf("audit event_hash mismatch at seq %d", ev.Seq)
				}
				curSeq = ev.Seq
				curHash = ev.EventHash
				added = append(added, ev)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read audit file: %w", readErr)
		}
	}

	s.events = append(s.events, added...)
	s.seq = curSeq
	s.lastHash = curHash
	s.readOffset = newOffset
	return nil
}

// loadFullFromDiskLocked reads and verifies the entire audit JSONL file from byte 0.
// Caller MUST hold s.pathMu and the OS exclusive file lock.
func (s *FileAuditSink) loadFullFromDiskLocked() ([]AuditEvent, int64, error) {
	if _, err := os.Stat(s.path); err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("stat audit file: %w", err)
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, 0, fmt.Errorf("open audit file: %w", err)
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64*1024)
	var loaded []AuditEvent
	var totalBytes int64
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			if readErr == io.EOF && line[len(line)-1] != '\n' {
				return nil, 0, fmt.Errorf("audit file %q has unterminated trailing record", s.path)
			}
			totalBytes += int64(len(line))
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var ev AuditEvent
				if uErr := json.Unmarshal(trimmed, &ev); uErr != nil {
					return nil, 0, fmt.Errorf("decode audit event: %w", uErr)
				}
				loaded = append(loaded, ev)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, 0, fmt.Errorf("read audit file: %w", readErr)
		}
	}
	if err := VerifyAuditChain(loaded); err != nil {
		return nil, 0, err
	}
	return loaded, totalBytes, nil
}

// Append synchronizes to the authoritative on-disk chain tail under an exclusive lock,
// writes a single hash-chained JSONL event, and syncs to disk.
func (s *FileAuditSink) Append(ctx context.Context, event AuditEvent) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return s.withExclusiveLock(ctx, func() error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.syncFromDiskLocked(); err != nil {
			return err
		}

		ev := cloneAuditEvent(event)
		ev.Seq = s.seq + 1
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		if ev.EventID == "" {
			ev.EventID = fmt.Sprintf("aud-%06d", ev.Seq)
		}
		ev.PrevHash = s.lastHash
		ev.EventHash = computeAuditEventHash(ev)

		b, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal audit event: %w", err)
		}
		b = append(b, '\n')

		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		if _, err := f.Write(b); err != nil {
			_ = f.Close()
			return fmt.Errorf("write audit log: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync audit log: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close audit log: %w", err)
		}

		s.seq = ev.Seq
		s.lastHash = ev.EventHash
		s.readOffset += int64(len(b))
		s.events = append(s.events, ev)
		return nil
	})
}

// Snapshot returns an immutable copy of events (filtered by runID if non-empty),
// synchronizing any events written by other instances or processes first.
func (s *FileAuditSink) Snapshot(runID string) []AuditEvent {
	var out []AuditEvent
	_ = s.withExclusiveLock(context.Background(), func() error {
		if err := s.syncFromDiskLocked(); err != nil {
			return err
		}
		out = make([]AuditEvent, 0, len(s.events))
		for _, ev := range s.events {
			if runID != "" && ev.RunID != runID {
				continue
			}
			out = append(out, cloneAuditEvent(ev))
		}
		return nil
	})
	return out
}

// VerifyChain validates the entire persisted JSONL hash chain on disk from byte 0.
func (s *FileAuditSink) VerifyChain() error {
	return s.withExclusiveLock(context.Background(), func() error {
		loaded, totalBytes, err := s.loadFullFromDiskLocked()
		if err != nil {
			return err
		}
		s.events = loaded
		s.readOffset = totalBytes
		if len(loaded) > 0 {
			last := loaded[len(loaded)-1]
			s.seq = last.Seq
			s.lastHash = last.EventHash
		} else {
			s.seq = 0
			s.lastHash = ""
		}
		return nil
	})
}

// VerifyAuditChain verifies monotonic sequence numbers and SHA-256 hash links.
func VerifyAuditChain(events []AuditEvent) error {
	var prevHash string
	for i, ev := range events {
		expectedSeq := int64(i + 1)
		if ev.Seq != expectedSeq {
			return fmt.Errorf("audit seq mismatch at index %d: got %d want %d", i, ev.Seq, expectedSeq)
		}
		if ev.PrevHash != prevHash {
			return fmt.Errorf("audit prev_hash mismatch at seq %d", ev.Seq)
		}
		expectedHash := computeAuditEventHash(ev)
		if ev.EventHash != expectedHash {
			return fmt.Errorf("audit event_hash mismatch at seq %d", ev.Seq)
		}
		prevHash = ev.EventHash
	}
	return nil
}

func computeAuditEventHash(ev AuditEvent) string {
	copyEv := ev
	copyEv.EventHash = ""
	b, _ := json.Marshal(copyEv)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func cloneAuditEvent(ev AuditEvent) AuditEvent {
	out := ev
	if len(ev.TaintSources) > 0 {
		out.TaintSources = append([]TaintRecord(nil), ev.TaintSources...)
	}
	if len(ev.Details) > 0 {
		out.Details = make(map[string]any, len(ev.Details))
		for k, v := range ev.Details {
			out.Details[k] = v
		}
	}
	return out
}
