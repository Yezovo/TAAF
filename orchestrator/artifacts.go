package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"taaf/security"
	"time"
)

var (
	// ErrArtifactNotFound indicates the requested artifact reference does not exist.
	ErrArtifactNotFound = errors.New("ORCH_ARTIFACT_NOT_FOUND")
	// ErrArtifactOwnership indicates the artifact does not belong to the claiming logical subtask.
	ErrArtifactOwnership = errors.New("ORCH_ARTIFACT_OWNERSHIP_DENIED")
	// ErrArtifactIntegrity indicates the stored artifact content failed SHA-256 verification.
	ErrArtifactIntegrity = errors.New("ORCH_ARTIFACT_INTEGRITY_FAILED")
)

// ArtifactRecord captures immutable metadata and provenance for a task-scoped artifact.
type ArtifactRecord struct {
	ArtifactID       string              `json:"artifact_id"`
	LogicalSubtaskID string              `json:"logical_subtask_id"`
	RunID            string              `json:"run_id"`
	Name             string              `json:"name"`
	SHA256           string              `json:"sha256"`
	SizeBytes        int                 `json:"size_bytes"`
	SourceTaint      security.TaintState `json:"source_taint"`
	CreatedAt        time.Time           `json:"created_at"`
}

type storedArtifact struct {
	record  ArtifactRecord
	content []byte
}

// ArtifactStore provides task-scoped, integrity-checked artifact storage with ownership and taint provenance.
// Implements runtime.ArtifactVerifier using a pure leaf mutex (Lock Level 5).
type ArtifactStore struct {
	mu    sync.RWMutex
	seq   uint64
	items map[string]*storedArtifact
}

// NewArtifactStore creates an empty task-scoped ArtifactStore.
func NewArtifactStore() *ArtifactStore {
	return &ArtifactStore{
		items: make(map[string]*storedArtifact),
	}
}

// Register stores content with SHA-256 integrity digest, owner logicalSubtaskID, and monotonic sourceTaint.
func (s *ArtifactStore) Register(logicalSubtaskID, runID, name string, content []byte, sourceTaint security.TaintState) (ArtifactRecord, error) {
	if logicalSubtaskID == "" {
		return ArtifactRecord{}, fmt.Errorf("logical_subtask_id is required")
	}
	if name == "" {
		return ArtifactRecord{}, fmt.Errorf("artifact name is required")
	}
	cp := append([]byte(nil), content...)
	sum := sha256.Sum256(cp)
	digest := hex.EncodeToString(sum[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	id := fmt.Sprintf("art-%s-%04d", logicalSubtaskID, s.seq)
	rec := ArtifactRecord{
		ArtifactID:       id,
		LogicalSubtaskID: logicalSubtaskID,
		RunID:            runID,
		Name:             name,
		SHA256:           digest,
		SizeBytes:        len(cp),
		SourceTaint:      sourceTaint.Clone(),
		CreatedAt:        time.Now().UTC(),
	}
	s.items[id] = &storedArtifact{
		record:  rec,
		content: cp,
	}
	return rec, nil
}

// VerifyOwnedArtifact implements runtime.ArtifactVerifier: validates existence, ownership, and SHA-256 integrity.
func (s *ArtifactStore) VerifyOwnedArtifact(logicalSubtaskID, artifactID string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[artifactID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrArtifactNotFound, artifactID)
	}
	if logicalSubtaskID != "" && item.record.LogicalSubtaskID != logicalSubtaskID {
		return fmt.Errorf("%w: artifact %q owned by %q, not %q", ErrArtifactOwnership, artifactID, item.record.LogicalSubtaskID, logicalSubtaskID)
	}
	sum := sha256.Sum256(item.content)
	if hex.EncodeToString(sum[:]) != item.record.SHA256 {
		return fmt.Errorf("%w: %s", ErrArtifactIntegrity, artifactID)
	}
	return nil
}

// ReadArtifact validates integrity and returns a copy of content, record metadata, and propagated SourceTaint.
func (s *ArtifactStore) ReadArtifact(artifactID string) ([]byte, ArtifactRecord, security.TaintState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[artifactID]
	if !ok {
		return nil, ArtifactRecord{}, security.TaintState{}, fmt.Errorf("%w: %s", ErrArtifactNotFound, artifactID)
	}
	sum := sha256.Sum256(item.content)
	if hex.EncodeToString(sum[:]) != item.record.SHA256 {
		return nil, ArtifactRecord{}, security.TaintState{}, fmt.Errorf("%w: %s", ErrArtifactIntegrity, artifactID)
	}
	rec := item.record
	rec.SourceTaint = item.record.SourceTaint.Clone()
	return append([]byte(nil), item.content...), rec, item.record.SourceTaint.Clone(), nil
}

// GetRecord returns metadata for artifactID if present.
func (s *ArtifactStore) GetRecord(artifactID string) (ArtifactRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[artifactID]
	if !ok {
		return ArtifactRecord{}, false
	}
	rec := item.record
	rec.SourceTaint = item.record.SourceTaint.Clone()
	return rec, true
}

// CorruptContentForTest mutates stored artifact bytes without updating its digest (for tamper verification tests).
func (s *ArtifactStore) CorruptContentForTest(artifactID string, mutated []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[artifactID]
	if !ok {
		return ErrArtifactNotFound
	}
	item.content = append([]byte(nil), mutated...)
	return nil
}
