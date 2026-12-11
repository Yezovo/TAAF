package memory

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"taaf/security"
)

var _ MemoryArtifactStore = (*LocalFileFactStore)(nil)

func (s *LocalFileFactStore) PutMemoryArtifact(ctx context.Context, req MemoryArtifactPutRequest) (rec MemoryArtifactRecord, err error) {
	if len(req.Sources) == 0 || (req.AuthorizeKey == nil && req.ReadGuard == nil) {
		return rec, ErrMemoryUnauthorized
	}
	err = s.withState(ctx, req.Scope, func(dir string, state scopeState, head ScopeHeadPointer) error {
		return withinReadAuthority(ctx, req.AuthorizeKey, req.ReadGuard, func(authorize KeyReadAuthorizer) error {
			taint, err := s.verifyArtifactSources(ctx, state, req.Sources, authorize)
			if err != nil {
				return err
			}
			artifactDir := filepath.Join(dir, "blobs")
			if err := os.MkdirAll(artifactDir, 0o700); err != nil {
				return err
			}
			id := "memart-" + randomID()
			record := MemoryArtifactRecord{ArtifactID: id, ScopeKey: req.Scope.ScopeKey, RunID: req.RunID,
				LogicalSubtaskID: req.LogicalSubtaskID, ContentSHA256: SHA256(req.Content), SizeBytes: len(req.Content),
				Sources: append([]MemoryArtifactSource(nil), req.Sources...), SourceTaint: taint, CreatedAt: now(s.clock)}
			path := filepath.Join(artifactDir, id+".blob")
			if err := writeSyncedFile(path, req.Content); err != nil {
				return err
			}
			state.Artifacts[id] = record
			if err := publishScope(dir, state, head); err != nil {
				current, _, loadErr := loadScopeState(dir)
				if _, published := current.Artifacts[id]; loadErr == nil && !published {
					_ = os.Remove(path)
				}
				return err
			}
			rec = record
			return nil
		})
	})
	return
}

func (s *LocalFileFactStore) ReadMemoryArtifact(ctx context.Context, req MemoryArtifactReadRequest) (content []byte, rec MemoryArtifactRecord, err error) {
	if (req.AuthorizeKey == nil && req.ReadGuard == nil) || req.AuditRead == nil {
		return nil, rec, ErrMemoryUnauthorized
	}
	err = s.withState(ctx, req.Scope, func(dir string, state scopeState, _ ScopeHeadPointer) error {
		return withinReadAuthority(ctx, req.AuthorizeKey, req.ReadGuard, func(authorize KeyReadAuthorizer) error {
			record, exists := state.Artifacts[req.ArtifactID]
			if !exists || record.ScopeKey != req.Scope.ScopeKey || record.ArtifactID != req.ArtifactID || filepath.Base(record.ArtifactID) != record.ArtifactID {
				return errors.Join(ErrArtifactStale, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact unavailable"))
			}
			taint, err := s.verifyArtifactSources(ctx, state, record.Sources, authorize)
			if err != nil {
				return errors.Join(err, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact source unavailable"))
			}
			data, err := os.ReadFile(filepath.Join(dir, "blobs", record.ArtifactID+".blob"))
			if err != nil {
				return err
			}
			if len(data) != record.SizeBytes || SHA256(data) != record.ContentSHA256 {
				return errors.Join(ErrArtifactStale, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact integrity check failed"))
			}
			keys := make([]string, 0, len(record.Sources))
			for _, source := range record.Sources {
				keys = append(keys, source.Key)
			}
			if err := req.AuditRead(ctx, keys, taint, true, "artifact read allowed"); err != nil {
				return err
			}
			content, rec = data, record
			return nil
		})
	})
	if err != nil {
		return nil, MemoryArtifactRecord{}, err
	}
	return
}

func (s *LocalFileFactStore) verifyArtifactSources(ctx context.Context, state scopeState, sources []MemoryArtifactSource,
	authorize KeyReadAuthorizer,
) (taint security.TaintState, err error) {
	if len(sources) == 0 {
		return taint, ErrArtifactStale
	}
	for _, source := range sources {
		for _, event := range state.RevocationEvents {
			if event.Seq > source.BoundReadRevocationSeq && (event.Action == security.ActionMemoryPersistentRead || event.Action == "*") &&
				event.CoversKey(source.Key) {
				return taint, ErrArtifactRevoked
			}
		}
		if !security.ScopeAllowsMemoryAction(state.AuthorityState.EffectiveMemory, security.ActionMemoryPersistentRead, source.Key) {
			return taint, ErrMemoryUnauthorized
		}
		if err := authorize(ctx, source.Key, state.AuthorityState); err != nil {
			return taint, err
		}
		fact, exists := state.Facts[source.Key]
		if !exists || expired(now(s.clock), fact.ExpiresAt) || fact.Version != source.Version ||
			fact.ScopeEpoch != source.ScopeEpoch || fact.ContentSHA256 != source.ContentSHA256 {
			return taint, ErrArtifactStale
		}
		mergeTaint(&taint, fact.SourceTaint)
	}
	return taint, nil
}
