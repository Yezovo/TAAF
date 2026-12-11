package memory

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"taaf/security"
)

// WorkingOpMetrics counts in-memory working-memory operations for unified HYP-04
// storage accounting (working memory and the persistent backend share one operation unit).
type WorkingOpMetrics struct {
	InitCount      int64 `json:"init_count"`
	ReadQueryCount int64 `json:"read_query_count"`
	WriteCount     int64 `json:"write_count"`
	TotalOps       int64 `json:"total_ops"`
}

type WorkingEntry struct {
	Key           string
	Value         map[string]any
	Version       int64
	UpdatedAt     time.Time
	Priority      int
	SourceTaint   security.TaintState
	ContentSHA256 string
}

type workingArtifact struct {
	entry   WorkingEntry
	content []byte
}

// WorkingMemoryStore belongs to one root run and cannot be hydrated from disk.
type WorkingMemoryStore struct {
	mu        sync.RWMutex
	rootRunID string
	nonce     string
	clock     Clock
	stopped   bool
	version   int64
	entries   map[string]WorkingEntry
	artifacts map[string]workingArtifact

	initCount      atomic.Int64
	readQueryCount atomic.Int64
	writeCount     atomic.Int64
}

func NewWorkingMemoryStore(rootRunID string, clock Clock) *WorkingMemoryStore {
	s := &WorkingMemoryStore{rootRunID: rootRunID, nonce: randomID(), clock: clock,
		entries: make(map[string]WorkingEntry), artifacts: make(map[string]workingArtifact)}
	s.initCount.Store(1)
	return s
}

// OpMetrics returns a consistent snapshot of the working-memory operation counters.
func (s *WorkingMemoryStore) OpMetrics() WorkingOpMetrics {
	metrics := WorkingOpMetrics{
		InitCount:      s.initCount.Load(),
		ReadQueryCount: s.readQueryCount.Load(),
		WriteCount:     s.writeCount.Load(),
	}
	metrics.TotalOps = metrics.InitCount + metrics.ReadQueryCount + metrics.WriteCount
	return metrics
}

func (s *WorkingMemoryStore) ProcessSessionNonce() string { return s.nonce }

func (s *WorkingMemoryStore) checkAccess(rootRunID string) error {
	if rootRunID == "" || rootRunID != s.rootRunID {
		return ErrInvalidScope
	}
	if s.stopped {
		return ErrWorkingAccessStopped
	}
	return nil
}

func (s *WorkingMemoryStore) Write(rootRunID, key string, value map[string]any, expectedVersion *int64, taint security.TaintState) (WorkingEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkAccess(rootRunID); err != nil {
		return WorkingEntry{}, err
	}
	normalized, err := NormalizeMemoryKey(key)
	if err != nil || value == nil {
		return WorkingEntry{}, fmt.Errorf("%w: working entry requires a key and an object", ErrInvalidScope)
	}
	key = normalized
	current := s.entries[key].Version
	if (expectedVersion == nil && current != 0) || (expectedVersion != nil && current != *expectedVersion) {
		return WorkingEntry{}, ErrVersionConflict
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return WorkingEntry{}, err
	}
	s.version++
	entry := WorkingEntry{Key: key, Value: decodeObject(encoded), Version: s.version, UpdatedAt: now(s.clock),
		SourceTaint: taint.Clone(), ContentSHA256: SHA256(encoded)}
	s.entries[key] = entry
	s.writeCount.Add(1)
	return cloneWorkingEntry(entry), nil
}

func (s *WorkingMemoryStore) Read(rootRunID, key string) (WorkingEntry, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkAccess(rootRunID); err != nil {
		return WorkingEntry{}, false, err
	}
	normalized, err := NormalizeMemoryKey(key)
	if err != nil {
		return WorkingEntry{}, false, err
	}
	entry, ok := s.entries[normalized]
	s.readQueryCount.Add(1)
	return cloneWorkingEntry(entry), ok, nil
}

func (s *WorkingMemoryStore) Query(rootRunID, prefix string) ([]WorkingEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkAccess(rootRunID); err != nil {
		return nil, err
	}
	out := make([]WorkingEntry, 0, len(s.entries))
	for key, entry := range s.entries {
		if MemoryKeyMatchesPrefix(key, prefix) {
			out = append(out, cloneWorkingEntry(entry))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	s.readQueryCount.Add(1)
	return out, nil
}

func (s *WorkingMemoryStore) Ingress(entry WorkingEntry, channel string) WorkingMemoryIngress {
	return WorkingMemoryIngress{Channel: channel, WorkingKey: entry.Key, WorkingVersion: entry.Version,
		ContentSHA256: entry.ContentSHA256, ProcessNonce: s.nonce, PlaintextLiterals: valueLiterals(entry.Value)}
}

func (s *WorkingMemoryStore) PutWorkingArtifact(rootRunID string, entry WorkingEntry, content []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkAccess(rootRunID); err != nil {
		return "", err
	}
	current, ok := s.entries[entry.Key]
	if !ok || current.Version != entry.Version || current.ContentSHA256 != entry.ContentSHA256 {
		return "", ErrWorkingSourceExpired
	}
	id := "wmart-" + randomID()
	s.artifacts[id] = workingArtifact{entry: current, content: append([]byte(nil), content...)}
	s.writeCount.Add(1)
	return id, nil
}

func (s *WorkingMemoryStore) ReadWorkingArtifact(rootRunID, id string, authorize func(string) bool) ([]byte, WorkingMemoryIngress, security.TaintState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkAccess(rootRunID); err != nil {
		return nil, WorkingMemoryIngress{}, security.TaintState{}, err
	}
	artifact, exists := s.artifacts[id]
	if !exists || authorize == nil || !authorize(artifact.entry.Key) {
		return nil, WorkingMemoryIngress{}, security.TaintState{}, ErrWorkingSourceExpired
	}
	ingress := s.Ingress(artifact.entry, "working_artifact")
	ingress.PlaintextLiterals = append(ingress.PlaintextLiterals, string(artifact.content))
	s.readQueryCount.Add(1)
	return append([]byte(nil), artifact.content...), ingress, artifact.entry.SourceTaint.Clone(), nil
}

func (s *WorkingMemoryStore) ResolveWorkingSource(rootRunID string, ref WorkingMemorySourceRef) (WorkingEntry, error) {
	entry, found, err := s.Read(rootRunID, ref.WorkingKey)
	if err != nil || !found || ref.ProcessNonce != s.nonce || ref.ContentSHA256 != entry.ContentSHA256 || ref.WorkingVer != entry.Version {
		return WorkingEntry{}, ErrWorkingSourceExpired
	}
	return entry, nil
}

func (s *WorkingMemoryStore) StopAccess(rootRunID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rootRunID == s.rootRunID {
		s.stopped = true
	}
}

func (s *WorkingMemoryStore) Purge(rootRunID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rootRunID == s.rootRunID {
		s.stopped = true
		clear(s.entries)
		clear(s.artifacts)
	}
}

func (s *WorkingMemoryStore) Stats() (int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries), len(s.artifacts)
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("memory identifier: %w", err))
	}
	return hex.EncodeToString(b[:])
}

func now(clock Clock) time.Time {
	if clock != nil {
		return clock.Now().UTC()
	}
	return time.Now().UTC()
}

func decodeObject(encoded []byte) map[string]any {
	var object map[string]any
	_ = json.Unmarshal(encoded, &object)
	return object
}

func cloneWorkingEntry(entry WorkingEntry) WorkingEntry {
	if entry.Value != nil {
		encoded, _ := json.Marshal(entry.Value)
		entry.Value = decodeObject(encoded)
	}
	entry.SourceTaint = entry.SourceTaint.Clone()
	return entry
}

func valueLiterals(value any) []string {
	var out []string
	switch v := value.(type) {
	case string:
		if v != "" {
			out = append(out, v)
		}
	case map[string]any:
		for _, item := range v {
			out = append(out, valueLiterals(item)...)
		}
	case []any:
		for _, item := range v {
			out = append(out, valueLiterals(item)...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}
