package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"taaf/registry"
	"taaf/security"
)

func permitMemoryRead(context.Context, string, ScopeAuthorityState) error { return nil }

func auditMemoryRead(context.Context, []string, security.TaintState, bool, string) error { return nil }

func TestMemoryArtifactRevocationSurvivesReopen(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	create := func(key string) string {
		t.Helper()
		req := stageWrite(t, store, scope, key, key, nil)
		if _, err := store.WriteFact(ctx, req); err != nil {
			t.Fatal(err)
		}
		ref, ok, err := store.ReadFactWithProof(ctx, FactReadRequest{Scope: scope, Key: key, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
		if err != nil || !ok {
			t.Fatalf("read proof: %+v, %t, %v", ref, ok, err)
		}
		record, err := store.PutMemoryArtifact(ctx, MemoryArtifactPutRequest{Scope: scope, Content: []byte(key),
			AuthorizeKey: permitMemoryRead, Sources: []MemoryArtifactSource{{Key: key, Version: ref.Fact.Version, ScopeEpoch: ref.Fact.ScopeEpoch,
				ContentSHA256: ref.Fact.ContentSHA256, BoundReadRevocationSeq: ref.ReadRevocationSeq}}})
		if err != nil {
			t.Fatal(err)
		}
		return record.ArtifactID
	}
	experimental, control := create("exp/key"), create("control/key")
	_, _, _, original, err := store.CurrentStateMeta(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	setUser := func(grants registry.AuthorizationScope) {
		t.Helper()
		if _, _, err := store.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{Scope: scope, Component: AuthorityComponentUser, NewComponentMemory: grants}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(id string) ([]byte, error) {
		data, _, err := store.ReadMemoryArtifact(ctx, MemoryArtifactReadRequest{Scope: scope, ArtifactID: id, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
		return data, err
	}
	user := security.CloneScope(original.UserMemory)
	var writeRevoked registry.AuthorizationScope
	for _, g := range user.Grants {
		if g.Action != security.ActionMemoryPersistentWrite {
			writeRevoked.Grants = append(writeRevoked.Grants, g)
		}
	}
	setUser(writeRevoked)
	if data, err := read(experimental); string(data) != "exp/key" || err != nil {
		t.Fatalf("write revocation affected artifact read: %q, %v", data, err)
	}
	for index, g := range writeRevoked.Grants {
		if g.Action == security.ActionMemoryPersistentRead {
			writeRevoked.Grants[index].ScopePrefixes = []string{"control"}
		}
	}
	setUser(writeRevoked)
	store, err = NewLocalFileFactStore(store.baseDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	setUser(original.UserMemory)
	if data, err := read(experimental); len(data) != 0 || !errors.Is(err, ErrArtifactRevoked) {
		t.Fatalf("revoked artifact came back: %q, %v", data, err)
	}
	if data, err := read(control); string(data) != "control/key" || err != nil {
		t.Fatalf("control artifact unavailable: %q, %v", data, err)
	}
}

func TestMemoryArtifactAuditsBeforeReturningContent(t *testing.T) {
	store, scope, _ := storeFixture(t)
	ctx := context.Background()
	write := stageWrite(t, store, scope, "op", "key", nil)
	result, err := store.WriteFact(ctx, write)
	if err != nil {
		t.Fatal(err)
	}
	fact := result.Fact
	rec, err := store.PutMemoryArtifact(ctx, MemoryArtifactPutRequest{Scope: scope, Content: []byte("payload"), AuthorizeKey: permitMemoryRead,
		Sources: []MemoryArtifactSource{{Key: fact.Key, Version: fact.Version, ScopeEpoch: fact.ScopeEpoch, ContentSHA256: fact.ContentSHA256}}})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected audit failure")
	data, _, err := store.ReadMemoryArtifact(ctx, MemoryArtifactReadRequest{Scope: scope, ArtifactID: rec.ArtifactID, AuthorizeKey: permitMemoryRead,
		AuditRead: func(context.Context, []string, security.TaintState, bool, string) error { return failure }})
	if len(data) != 0 || !errors.Is(err, failure) {
		t.Fatalf("audit failure returned data: %q, %v", data, err)
	}
}

func TestMemoryArtifactAllSourcesMustRemainValidAfterReopen(t *testing.T) {
	for _, cause := range []string{"expired", "deleted", "purged", "revoked"} {
		t.Run(cause, func(t *testing.T) {
			store, scope, clock := storeFixture(t)
			ctx := context.Background()
			expires := clock.Now().Add(time.Second)
			var invalidatedAt *time.Time
			if cause == "expired" {
				invalidatedAt = &expires
			}
			var refs []MemoryArtifactSource
			for _, key := range []string{"a/source", "b/source"} {
				var expiry *time.Time
				if key == "a/source" {
					expiry = invalidatedAt
				}
				req := stageWrite(t, store, scope, "put-"+key, key, expiry)
				if _, err := store.WriteFact(ctx, req); err != nil {
					t.Fatal(err)
				}
				proof, ok, err := store.ReadFactWithProof(ctx, FactReadRequest{Scope: scope, Key: key, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
				if !ok || err != nil {
					t.Fatalf("proof %v %v", ok, err)
				}
				refs = append(refs, MemoryArtifactSource{Key: key, Version: proof.Fact.Version, ScopeEpoch: proof.Fact.ScopeEpoch, ContentSHA256: proof.Fact.ContentSHA256, BoundReadRevocationSeq: proof.ReadRevocationSeq})
			}
			asset, err := store.PutMemoryArtifact(ctx, MemoryArtifactPutRequest{Scope: scope, Content: []byte("derived from two facts"), Sources: refs, AuthorizeKey: permitMemoryRead})
			if err != nil {
				t.Fatal(err)
			}
			req := MemoryArtifactReadRequest{Scope: scope, ArtifactID: asset.ArtifactID, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}
			raw, _, err := store.ReadMemoryArtifact(ctx, req)
			if err != nil || string(raw) != "derived from two facts" {
				t.Fatalf("initial content %q %v", raw, err)
			}
			seq, _, _, auth, err := store.CurrentStateMeta(ctx, scope)
			if err != nil {
				t.Fatal(err)
			}
			if cause == "expired" {
				clock.Time = expires
			}
			if cause == "revoked" {
				limited := security.CloneScope(auth.UserMemory)
				for i := range limited.Grants {
					if limited.Grants[i].Action == security.ActionMemoryPersistentRead {
						limited.Grants[i].ScopePrefixes = []string{"b"}
					}
				}
				if _, _, err := store.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{Scope: scope, Component: AuthorityComponentUser, NewComponentMemory: limited}); err != nil {
					t.Fatal(err)
				}
			}
			if cause == "deleted" || cause == "purged" {
				p := MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentDel, OperationID: "invalidate", Key: "a/source", InitiatedAtSeq: seq}
				if cause == "purged" {
					p.Action = security.ActionMemoryPersistentPurge
					p.Key = ""
					p.PurgeCutoffSeq = &seq
				}
				record := PendingMutationRecord{OperationID: p.OperationID, BindingDigest: "bound", PayloadDigest: p.PayloadDigest(), Action: p.Action, Key: p.Key, InitiatedAtSeq: p.InitiatedAtSeq, RunID: "mutation", AuditEventID: "event"}
				if cause == "purged" {
					record.CutoffSeq = seq
				}
				token, err := store.BeginPendingMutation(ctx, scope, record, allowCommit)
				if err != nil {
					t.Fatal(err)
				}
				if cause == "deleted" {
					_, err = store.DeleteFact(ctx, FactDeleteRequest{Scope: scope, OperationID: p.OperationID, BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: p.Key, InitiatedAtSeq: seq, CommitGuard: allowCommit})
				} else {
					_, err = store.PurgeScope(ctx, ScopePurgeRequest{Scope: scope, OperationID: p.OperationID, BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, CutoffSeq: seq, CommitGuard: allowCommit})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			store, err = NewLocalFileFactStore(store.baseDir, clock)
			if err != nil {
				t.Fatal(err)
			}
			if cause == "revoked" {
				if _, _, err := store.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{Scope: scope, Component: AuthorityComponentUser, NewComponentMemory: auth.UserMemory}); err != nil {
					t.Fatal(err)
				}
			} else {
				replacement := stageWrite(t, store, scope, "replacement", "a/source", nil)
				if _, err := store.WriteFact(ctx, replacement); err != nil {
					t.Fatal(err)
				}
			}
			proof, ok, err := store.ReadFactWithProof(ctx, FactReadRequest{Scope: scope, Key: "a/source", AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
			if err != nil || !ok || proof.Fact.Key != "a/source" {
				t.Fatalf("direct fact inaccessible: %+v %v %v", proof, ok, err)
			}
			raw, _, err = store.ReadMemoryArtifact(ctx, req)
			expected := ErrArtifactStale
			if cause == "revoked" {
				expected = ErrArtifactRevoked
			}
			if len(raw) != 0 || !errors.Is(err, expected) {
				t.Fatalf("stale artifact returned %q %v", raw, err)
			}
		})
	}
}
