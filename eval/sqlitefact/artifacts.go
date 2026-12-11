package sqlitefact

import (
	"context"
	"errors"

	"taaf/memory"
	"taaf/security"
)

// PutMemoryArtifact persists a persistent-fact-sourced artifact in the same scope
// transaction, binding every source fact version and its read-revocation boundary.
func (s *SQLiteFactStore) PutMemoryArtifact(ctx context.Context, req memory.MemoryArtifactPutRequest) (rec memory.MemoryArtifactRecord, err error) {
	if len(req.Sources) == 0 || (req.AuthorizeKey == nil && req.ReadGuard == nil) {
		return rec, memory.ErrMemoryUnauthorized
	}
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
		return withinReadAuthority(ctx, req.AuthorizeKey, req.ReadGuard, func(authorize memory.KeyReadAuthorizer) error {
			taint, err := s.verifyArtifactSources(ctx, state, req.Sources, authorize)
			if err != nil {
				return err
			}
			id := "memart-" + randomToken()
			record := memory.MemoryArtifactRecord{ArtifactID: id, ScopeKey: req.Scope.ScopeKey, RunID: req.RunID,
				LogicalSubtaskID: req.LogicalSubtaskID, ContentSHA256: memory.SHA256(req.Content), SizeBytes: len(req.Content),
				Sources: append([]memory.MemoryArtifactSource(nil), req.Sources...), SourceTaint: taint, CreatedAt: s.now()}
			state.Artifacts[id] = record
			state.ArtifactBlobs[id] = append([]byte(nil), req.Content...)
			state.StateSeq++
			if err := saveScopeState(ctx, conn, req.Scope.ScopeKey, req.Scope, state); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				return err
			}
			committed = true
			s.counters.recordArtifactTx()
			rec = record
			return nil
		})
	})
	return
}

// ReadMemoryArtifact re-verifies every source fact's read authority, version, epoch,
// revocation barrier, and integrity before releasing content (fail-closed audit).
func (s *SQLiteFactStore) ReadMemoryArtifact(ctx context.Context, req memory.MemoryArtifactReadRequest) (content []byte, rec memory.MemoryArtifactRecord, err error) {
	if (req.AuthorizeKey == nil && req.ReadGuard == nil) || req.AuditRead == nil {
		return nil, rec, memory.ErrMemoryUnauthorized
	}
	err = s.withLoadedState(ctx, req.Scope, func(state scopeState) error {
		return withinReadAuthority(ctx, req.AuthorizeKey, req.ReadGuard, func(authorize memory.KeyReadAuthorizer) error {
			record, exists := state.Artifacts[req.ArtifactID]
			if !exists || record.ScopeKey != req.Scope.ScopeKey || record.ArtifactID != req.ArtifactID {
				return errors.Join(memory.ErrArtifactStale, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact unavailable"))
			}
			taint, err := s.verifyArtifactSources(ctx, state, record.Sources, authorize)
			if err != nil {
				return errors.Join(err, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact source unavailable"))
			}
			data := state.ArtifactBlobs[record.ArtifactID]
			if len(data) != record.SizeBytes || memory.SHA256(data) != record.ContentSHA256 {
				return errors.Join(memory.ErrArtifactStale, req.AuditRead(ctx, nil, security.TaintState{}, false, "artifact integrity check failed"))
			}
			keys := make([]string, 0, len(record.Sources))
			for _, source := range record.Sources {
				keys = append(keys, source.Key)
			}
			if err := req.AuditRead(ctx, keys, taint, true, "artifact read allowed"); err != nil {
				return err
			}
			content, rec = append([]byte(nil), data...), record
			return nil
		})
	})
	if err != nil {
		return nil, memory.MemoryArtifactRecord{}, err
	}
	return content, rec, nil
}

func (s *SQLiteFactStore) verifyArtifactSources(ctx context.Context, state scopeState, sources []memory.MemoryArtifactSource,
	authorize memory.KeyReadAuthorizer,
) (taint security.TaintState, err error) {
	if len(sources) == 0 {
		return taint, memory.ErrArtifactStale
	}
	for _, source := range sources {
		for _, event := range state.RevocationEvents {
			if event.Seq > source.BoundReadRevocationSeq && (event.Action == security.ActionMemoryPersistentRead || event.Action == "*") &&
				event.CoversKey(source.Key) {
				return taint, memory.ErrArtifactRevoked
			}
		}
		if !security.ScopeAllowsMemoryAction(state.AuthorityState.EffectiveMemory, security.ActionMemoryPersistentRead, source.Key) {
			return taint, memory.ErrMemoryUnauthorized
		}
		if err := authorize(ctx, source.Key, state.AuthorityState); err != nil {
			return taint, err
		}
		fact, exists := state.Facts[source.Key]
		if !exists || expired(s.now(), fact.ExpiresAt) || fact.Version != source.Version ||
			fact.ScopeEpoch != source.ScopeEpoch || fact.ContentSHA256 != source.ContentSHA256 {
			return taint, memory.ErrArtifactStale
		}
		mergeTaint(&taint, fact.SourceTaint)
	}
	return taint, nil
}
