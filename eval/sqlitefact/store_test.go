package sqlitefact

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"taaf/eval/internal/filelock"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

func permitMemoryRead(context.Context, string, memory.ScopeAuthorityState) error { return nil }

func auditMemoryRead(context.Context, []string, security.TaintState, bool, string) error {
	return nil
}

func allowCommit(_ context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
	return publish(nil)
}

func allMemoryGrants() registry.AuthorizationScope {
	var scope registry.AuthorizationScope
	for _, action := range []string{
		security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite,
		security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge,
	} {
		scope.Grants = append(scope.Grants, registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{"*"}})
	}
	return scope
}

type storeFixture struct {
	store *SQLiteFactStore
	scope memory.PersistentScope
	clock *runtime.FakeClock
	dir   string
}

func newStoreFixture(t *testing.T) *storeFixture {
	t.Helper()
	return newStoreFixtureAt(t, t.TempDir())
}

func newStoreFixtureAt(t *testing.T, dir string) *storeFixture {
	t.Helper()
	ctx := context.Background()
	clock := runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	store, err := NewSQLiteFactStore(filepath.Join(dir, "facts"), clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	scope, err := memory.ResolvePersistentScope("owner", filepath.Join(dir, "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	grants := allMemoryGrants()
	if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: scope, InitializeOnly: true,
		InitialParentMemory: grants, InitialUserMemory: grants, InitialSystemMemory: grants,
	}); err != nil {
		t.Fatal(err)
	}
	return &storeFixture{store: store, scope: scope, clock: clock, dir: dir}
}

func (f *storeFixture) stageWrite(t *testing.T, op, key string, value map[string]any, expiry *time.Time) memory.FactWriteRequest {
	t.Helper()
	return f.stageWriteIn(t, f.scope, op, key, value, expiry)
}

func (f *storeFixture) stageWriteIn(t *testing.T, scope memory.PersistentScope, op, key string, value map[string]any, expiry *time.Time) memory.FactWriteRequest {
	t.Helper()
	ctx := context.Background()
	seq, _, _, _, err := f.store.CurrentStateMeta(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := memory.CanonicalJSONSHA256(value)
	binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: op, Key: key, ContentSHA256: hash, InitiatedAtSeq: seq, ExpiresAt: expiry}
	token, err := f.store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
		OperationID: op, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
		Action: binding.Action, Key: key, InitiatedAtSeq: seq, ExpiresAt: expiry, RunID: "run", AuditEventID: "intent",
	}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	return memory.FactWriteRequest{Scope: scope, OperationID: op, BindingDigest: token.BindingDigest,
		ExecutionToken: token.ExecutionToken, Key: key, Value: value, InitiatedAtSeq: seq,
		EffectiveExpiresAt: expiry, CommitGuard: allowCommit}
}

func TestSQLiteFactStoreWriteReadAndMetrics(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	request := f.stageWrite(t, "op-1", "docs/fact", map[string]any{"n": 1, "s": "v"}, nil)
	outcome, err := f.store.WriteFact(ctx, request)
	if err != nil || !outcome.Committed || outcome.Fact == nil {
		t.Fatalf("write failed: %+v %v", outcome, err)
	}
	snap, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || !found || snap.Fact.Value["s"] != "v" {
		t.Fatalf("read failed: %+v %t %v", snap, found, err)
	}
	items, _, err := f.store.QueryFactsWithProof(ctx, memory.FactQueryRequest{Scope: f.scope, KeyPrefix: "docs/",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || len(items) != 1 {
		t.Fatalf("query failed: %+v %v", items, err)
	}
	metrics := f.store.StorageMetrics()
	if metrics.InitOpenCount != 1 || metrics.FactMutationTxCount != 1 || metrics.WriteTxCount < 2 ||
		metrics.ReadQueryCount < 2 || metrics.TotalOps != metrics.InitOpenCount+metrics.ReadQueryCount+metrics.WriteTxCount {
		t.Fatalf("unexpected storage metrics: %+v", metrics)
	}
	if metrics.CurrentDiskBytes == 0 || metrics.DiskBytesDelta < 0 {
		t.Fatalf("disk bytes not measured: %+v", metrics)
	}
	if metrics.InitialDiskBytes != 0 {
		t.Fatalf("new database initial bytes should be measured before schema creation, got %d", metrics.InitialDiskBytes)
	}
	if metrics.DiskBytesDelta == 0 {
		t.Fatalf("schema creation bytes were not counted in DiskBytesDelta: %+v", metrics)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewSQLiteFactStore(filepath.Join(f.dir, "facts"), f.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	snap, found, err = reopened.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || !found || snap.Fact.Value["s"] != "v" {
		t.Fatalf("reopened read failed: %+v %t %v", snap, found, err)
	}
}

func TestSQLiteFileURIEncodesReservedCharacters(t *testing.T) {
	uri := sqliteFileURI(filepath.Join("base dir", "a b#c%d?e.sqlite"))
	for _, want := range []string{"file:", "%20", "%23", "%25", "%3F"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("file URI %q is missing encoding %q", uri, want)
		}
	}
	if strings.ContainsAny(uri, " #?") {
		t.Fatalf("file URI retained unescaped reserved characters: %q", uri)
	}
}

func TestSQLiteFactStoreEncodesFileURIPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), "store #1%2 dir")
	f := newStoreFixtureAt(t, base)
	ctx := context.Background()
	request := f.stageWrite(t, "uri-op", "docs/fact", map[string]any{"v": "uri"}, nil)
	outcome, err := f.store.WriteFact(ctx, request)
	if err != nil || !outcome.Committed {
		t.Fatalf("write under encoded path failed: %+v %v", outcome, err)
	}
	if snap, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found || snap.Fact.Value["v"] != "uri" {
		t.Fatalf("read under encoded path failed: %t %v", found, err)
	}
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewSQLiteFactStore(filepath.Join(base, "facts"), f.clock)
	if err != nil {
		t.Fatalf("reopen under encoded path failed: %v", err)
	}
	defer reopened.Close()
	if snap, found, err := reopened.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found || snap.Fact.Value["v"] != "uri" {
		t.Fatalf("reopened read under encoded path failed: %t %v", found, err)
	}
	ro, err := openSQLiteReadOnly(filepath.Join(base, "facts", "facts.sqlite"))
	if err != nil {
		t.Fatalf("read-only open under encoded path failed: %v", err)
	}
	defer ro.Close()
	if err := ro.PingContext(ctx); err != nil {
		t.Fatalf("read-only ping under encoded path failed: %v", err)
	}
}

func TestSQLiteFactStoreReadLockBoundary(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	request := f.stageWrite(t, "boundary", "docs/fact", map[string]any{"v": "boundary"}, nil)
	outcome, err := f.store.WriteFact(ctx, request)
	if err != nil || !outcome.Committed {
		t.Fatal(err)
	}
	artifact, err := f.store.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
		Scope: f.scope, RunID: "boundary", LogicalSubtaskID: "boundary", Content: []byte("boundary-content"),
		Sources: []memory.MemoryArtifactSource{{Key: "docs/fact", Version: outcome.Fact.Version,
			ScopeEpoch: outcome.Fact.ScopeEpoch, ContentSHA256: outcome.Fact.ContentSHA256}},
		AuthorizeKey: permitMemoryRead,
	})
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(f.dir, "facts", "locks", f.scope.ScopeKey+".lock")
	// If authorization or audit runs after L3 is released, acquiring the scope lock
	// succeeds; the callback then fails the test instead of silently passing.
	assertLockHeld := func() error {
		probeCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		unlock, err := filelock.Acquire(probeCtx, lockPath)
		if err == nil {
			unlock()
			return errors.New("L3 scope lock was not held during authorization/audit")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("unexpected lock probe result: %w", err)
		}
		return nil
	}
	authorize := func(context.Context, string, memory.ScopeAuthorityState) error { return assertLockHeld() }
	audit := func(context.Context, []string, security.TaintState, bool, string) error { return assertLockHeld() }
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: authorize, AuditRead: audit}); err != nil || !found {
		t.Fatalf("fact read lock boundary failed: %t %v", found, err)
	}
	if _, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: artifact.ArtifactID, AuthorizeKey: authorize, AuditRead: audit}); err != nil {
		t.Fatalf("artifact read lock boundary failed: %v", err)
	}
}

func TestSQLiteFactStoreCrossScopeIsolation(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	other, err := memory.ResolvePersistentScope("other-owner", filepath.Join(f.dir, "workspace-other"))
	if err != nil {
		t.Fatal(err)
	}
	grants := allMemoryGrants()
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: other, InitializeOnly: true,
		InitialParentMemory: grants, InitialUserMemory: grants, InitialSystemMemory: grants}); err != nil {
		t.Fatal(err)
	}
	request := f.stageWrite(t, "scope-a", "docs/fact", map[string]any{"v": "a-only"}, nil)
	if _, err := f.store.WriteFact(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: other, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || found {
		t.Fatalf("cross-scope read leaked: %t %v", found, err)
	}
}

func TestSQLiteFactStoreBoundaryExpiryAbortsAcrossReopen(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	later := f.clock.Now().Add(time.Second)
	request := f.stageWrite(t, "old", "docs/fact", map[string]any{"v": "short"}, &later)
	f.store.SetFaultHooks(memory.FactStoreHooks{BeforeFinalRename: func() { f.clock.Advance(2 * time.Second) }})
	if outcome, err := f.store.WriteFact(ctx, request); !outcome.Aborted || !errors.Is(err, memory.ErrTTLExpired) {
		t.Fatalf("boundary expiry did not abort: %+v %v", outcome, err)
	}
	f.store.SetFaultHooks(memory.FactStoreHooks{})
	receipt, pending, found, err := f.store.InspectOperation(ctx, f.scope, "old")
	if err != nil || !found || pending != nil || !receipt.Aborted {
		t.Fatalf("abort receipt missing: %+v %v %t %v", receipt, pending, found, err)
	}
	next := f.stageWrite(t, "new", "docs/fact", map[string]any{"v": "long"}, nil)
	if outcome, err := f.store.WriteFact(ctx, next); err != nil || !outcome.Committed {
		t.Fatalf("follow-up write failed: %+v %v", outcome, err)
	}
}

func TestSQLiteFactStoreTamperingKeepsPendingAndOriginalSucceeds(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	request := f.stageWrite(t, "op", "docs/fact", map[string]any{"fact": "value"}, nil)
	for _, alter := range []func(*memory.FactWriteRequest){
		func(r *memory.FactWriteRequest) { r.InitiatedAtSeq++ },
		func(r *memory.FactWriteRequest) { r.Key = "docs/other" },
		func(r *memory.FactWriteRequest) { r.Value = map[string]any{"fact": "different"} },
	} {
		changed := request
		alter(&changed)
		if got, err := f.store.WriteFact(ctx, changed); got.Committed || !errors.Is(err, memory.ErrBindingMismatch) {
			t.Fatalf("changed payload published: %+v, %v", got, err)
		}
		pending, err := f.store.ListPendingMutations(ctx, f.scope)
		if err != nil || len(pending) != 1 {
			t.Fatalf("pending was dropped after rejection: %+v %v", pending, err)
		}
	}
	if got, err := f.store.WriteFact(ctx, request); err != nil || !got.Committed {
		t.Fatalf("original request failed: %+v, %v", got, err)
	}
	receipt, _, _, err := f.store.InspectOperation(ctx, f.scope, request.OperationID)
	if err != nil || !receipt.Committed {
		t.Fatalf("missing committed receipt: %+v %v", receipt, err)
	}
	if _, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: request.OperationID, BindingDigest: request.BindingDigest, PayloadDigest: receipt.PayloadDigest,
		Action: security.ActionMemoryPersistentWrite, Key: "docs/fact", RunID: "run", AuditEventID: "intent",
	}, allowCommit); !errors.Is(err, memory.ErrOperationCommitted) {
		t.Fatalf("replayed committed operation: %v", err)
	}
}

func TestSQLiteFactStoreAuthorityRevocationAndComponentMerge(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	request := f.stageWrite(t, "seed", "docs/fact", map[string]any{"v": "1"}, nil)
	if _, err := f.store.WriteFact(ctx, request); err != nil {
		t.Fatal(err)
	}
	readOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
		Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{"*"},
	}}}
	events, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentUser, NewComponentMemory: readOnly,
	})
	if err != nil || len(events) == 0 {
		t.Fatalf("revocation sync failed: %+v %v", events, err)
	}
	// A different process updating an unrelated component must not resurrect write authority.
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentParent, NewComponentMemory: allMemoryGrants(),
	}); err != nil {
		t.Fatal(err)
	}
	seq, _, _, _, err := f.store.CurrentStateMeta(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := memory.CanonicalJSONSHA256(map[string]any{"v": "2"})
	binding := memory.MemoryMutationBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: "denied", Key: "docs/fact", ContentSHA256: hash, InitiatedAtSeq: seq}
	if _, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: "denied", BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
		Action: binding.Action, Key: "docs/fact", InitiatedAtSeq: seq, RunID: "run", AuditEventID: "intent",
	}, allowCommit); !errors.Is(err, memory.ErrMemoryUnauthorized) {
		t.Fatalf("revoked writing was permitted: %v", err)
	}
	// Read authority was retained.
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found {
		t.Fatalf("read revocation was too broad: %t %v", found, err)
	}
	// Re-granting write restores access.
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentUser, NewComponentMemory: allMemoryGrants(),
	}); err != nil {
		t.Fatal(err)
	}
	request = f.stageWrite(t, "regranted", "docs/fact2", map[string]any{"v": "3"}, nil)
	if outcome, err := f.store.WriteFact(ctx, request); err != nil || !outcome.Committed {
		t.Fatalf("regranted write failed: %+v %v", outcome, err)
	}
}

func TestSQLiteFactStoreDeletePurgeTTLAndLatePurge(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	first := f.stageWrite(t, "first", "old", map[string]any{"v": "old"}, nil)
	if _, err := f.store.WriteFact(ctx, first); err != nil {
		t.Fatal(err)
	}
	cutoff, _, _, _, err := f.store.CurrentStateMeta(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	live := f.stageWrite(t, "live", "new", map[string]any{"v": "new"}, nil)
	if _, err := f.store.WriteFact(ctx, live); err != nil {
		t.Fatal(err)
	}
	lateBinding := memory.MutationPayloadBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentDel,
		OperationID: "late-delete", Key: "new", InitiatedAtSeq: cutoff}
	token, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: lateBinding.OperationID, BindingDigest: "delete-binding", PayloadDigest: lateBinding.PayloadDigest(),
		Action: lateBinding.Action, Key: lateBinding.Key, InitiatedAtSeq: cutoff, RunID: "run", AuditEventID: "intent",
	}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.store.DeleteFact(ctx, memory.FactDeleteRequest{Scope: f.scope, OperationID: token.OperationID,
		BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: "new", InitiatedAtSeq: cutoff, CommitGuard: allowCommit})
	if !errors.Is(err, memory.ErrVersionConflict) || !out.Aborted {
		t.Fatalf("late delete published: %+v %v", out, err)
	}

	purgeBinding := memory.MutationPayloadBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentPurge,
		OperationID: "purge", InitiatedAtSeq: cutoff, PurgeCutoffSeq: &cutoff}
	token, err = f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: purgeBinding.OperationID, BindingDigest: "purge-binding", PayloadDigest: purgeBinding.PayloadDigest(),
		Action: purgeBinding.Action, InitiatedAtSeq: cutoff, CutoffSeq: cutoff, RunID: "run", AuditEventID: "intent",
	}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := f.store.PurgeScope(ctx, memory.ScopePurgeRequest{Scope: f.scope, OperationID: token.OperationID,
		BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, CutoffSeq: cutoff, CommitGuard: allowCommit})
	if err != nil || len(outcome.DeletedKeys) != 1 || outcome.DeletedKeys[0] != "old" {
		t.Fatalf("late purge removed the wrong facts: %+v %v", outcome, err)
	}
	items, _, err := f.store.QueryFactsWithProof(ctx, memory.FactQueryRequest{Scope: f.scope,
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || len(items) != 1 || items[0].Fact.Key != "new" {
		t.Fatalf("post-purge facts: %+v %v", items, err)
	}

	expiry := f.clock.Now().Add(time.Second)
	ttl := f.stageWrite(t, "ttl", "ttl-fact", map[string]any{"v": "short"}, &expiry)
	if _, err := f.store.WriteFact(ctx, ttl); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(2 * time.Second)
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "ttl-fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || found {
		t.Fatalf("expired fact remained visible: %t %v", found, err)
	}
	removed, err := f.store.SweepExpired(ctx, f.scope, func(context.Context, []string) error { return nil })
	if err != nil || removed != 1 {
		t.Fatalf("sweep removed %d: %v", removed, err)
	}
}

func TestSQLiteFactStoreCommitErrorThreeStates(t *testing.T) {
	t.Run("committed_response_lost", func(t *testing.T) {
		f := newStoreFixture(t)
		ctx := context.Background()
		request := f.stageWrite(t, "op-a", "docs/fact", map[string]any{"v": "a"}, nil)
		lost := errors.New("lost response")
		f.store.SetFaultHooks(memory.FactStoreHooks{AfterHeadBeforeResponse: func() error { return lost }})
		outcome, err := f.store.WriteFact(ctx, request)
		if !errors.Is(err, lost) || !outcome.Committed {
			t.Fatalf("lost response outcome: %+v %v", outcome, err)
		}
		receipt, pending, found, err := f.store.InspectOperation(ctx, f.scope, request.OperationID)
		if err != nil || !found || pending != nil || !receipt.Committed || receipt.BindingDigest != request.BindingDigest {
			t.Fatalf("authority receipt %+v %v %t %v", receipt, pending, found, err)
		}
	})
	t.Run("commit_error_but_actually_committed", func(t *testing.T) {
		f := newStoreFixture(t)
		ctx := context.Background()
		request := f.stageWrite(t, "op-a2", "docs/fact", map[string]any{"v": "a2"}, nil)
		f.store.setCommitErrAfterSuccessHook(func() error { return errors.New("reported commit failure") })
		outcome, err := f.store.WriteFact(ctx, request)
		if err != nil || !outcome.Committed {
			t.Fatalf("committed-but-reported-error was not resolved: %+v %v", outcome, err)
		}
		receipt, pending, found, err := f.store.InspectOperation(ctx, f.scope, request.OperationID)
		if err != nil || !found || pending != nil || !receipt.Committed || receipt.BindingDigest != request.BindingDigest {
			t.Fatalf("independent read-only resolution missing: %+v %v %t %v", receipt, pending, found, err)
		}
	})
	t.Run("commit_error_definitely_aborted", func(t *testing.T) {
		f := newStoreFixture(t)
		ctx := context.Background()
		request := f.stageWrite(t, "op-b", "docs/fact", map[string]any{"v": "b"}, nil)
		f.store.setCommitErrHook(func() error { return errors.New("commit failed") })
		outcome, err := f.store.WriteFact(ctx, request)
		if err == nil || !outcome.Aborted {
			t.Fatalf("commit error was not aborted: %+v %v", outcome, err)
		}
		receipt, pending, found, err := f.store.InspectOperation(ctx, f.scope, request.OperationID)
		if err != nil || !found || pending != nil || !receipt.Aborted {
			t.Fatalf("abort receipt %+v %v %t %v", receipt, pending, found, err)
		}
	})
	t.Run("commit_error_inconclusive_then_resolved", func(t *testing.T) {
		f := newStoreFixture(t)
		ctx := context.Background()
		request := f.stageWrite(t, "op-c", "docs/fact", map[string]any{"v": "c"}, nil)
		f.store.setCommitErrHook(func() error { return errors.New("commit failed") })
		f.store.setResolveCommitErrHook(func() error { return errors.New("inspection failed") })
		outcome, err := f.store.WriteFact(ctx, request)
		if !errors.Is(err, memory.ErrMutationUncertain) || outcome.Committed {
			t.Fatalf("unknown commit state was not surfaced: %+v %v", outcome, err)
		}
		pending, err := f.store.ListPendingMutations(ctx, f.scope)
		if err != nil || len(pending) != 1 {
			t.Fatalf("pending was not frozen: %+v %v", pending, err)
		}
		f.store.setCommitErrHook(nil)
		f.store.setResolveCommitErrHook(nil)
		resolved, err := f.store.ResolvePendingMutation(ctx, f.scope, memory.PendingMutationResolution{
			OperationID: request.OperationID, BindingDigest: request.BindingDigest,
			Kind: memory.ResolutionAbortNotApplied, VerifiedBy: "operator",
			VerifyFenceDeadFn: func(context.Context) error { return nil },
			AuditResolveFn:    func(context.Context, memory.MutationOutcome) error { return nil },
		})
		if err != nil || !resolved.Aborted {
			t.Fatalf("frozen pending was not released: %+v %v", resolved, err)
		}
		if pending, _ := f.store.ListPendingMutations(ctx, f.scope); len(pending) != 0 {
			t.Fatalf("pending remained after resolution: %+v", pending)
		}
	})
}

func TestSQLiteFactStoreArtifactRevocation(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	seed := f.stageWrite(t, "seed", "docs/fact", map[string]any{"v": "artifact-source"}, nil)
	outcome, err := f.store.WriteFact(ctx, seed)
	if err != nil || !outcome.Committed {
		t.Fatal(err)
	}
	create := func(id string) string {
		snap, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
			AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
		if err != nil || !found {
			t.Fatalf("%s source read: %t %v", id, found, err)
		}
		record, err := f.store.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
			Scope: f.scope, RunID: "run", LogicalSubtaskID: "sub",
			Content: []byte("artifact-content"),
			Sources: []memory.MemoryArtifactSource{{
				Key: "docs/fact", Version: snap.Fact.Version, ScopeEpoch: snap.Fact.ScopeEpoch,
				ContentSHA256: snap.Fact.ContentSHA256, BoundReadRevocationSeq: snap.ReadRevocationSeq,
			}},
			AuthorizeKey: permitMemoryRead,
		})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return record.ArtifactID
	}
	artifactID := create("first")
	content, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: artifactID, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || string(content) != "artifact-content" {
		t.Fatalf("artifact read failed: %q %v", content, err)
	}
	// Revoking only write keeps the artifact readable.
	writeOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
		Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{"*"},
	}}}
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentUser, NewComponentMemory: writeOnly,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: artifactID, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil {
		t.Fatalf("write-only revocation invalidated the artifact: %v", err)
	}
	// Revoking read permanently invalidates the old reference, even after re-grant.
	readOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
		Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite, ScopePrefixes: []string{"*"},
	}}}
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentUser, NewComponentMemory: readOnly,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: artifactID, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); !errors.Is(err, memory.ErrArtifactRevoked) {
		t.Fatalf("read revocation did not invalidate the artifact: %v", err)
	}
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentUser, NewComponentMemory: allMemoryGrants(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found {
		t.Fatalf("direct fact read should be restored: %t %v", found, err)
	}
	if _, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: artifactID, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); !errors.Is(err, memory.ErrArtifactRevoked) {
		t.Fatalf("old artifact reference was resurrected: %v", err)
	}
	// Deleting the source fact also permanently invalidates the artifact.
	second := create("second")
	deleteBinding := memory.MutationPayloadBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentDel,
		OperationID: "delete", Key: "docs/fact"}
	seq, _, _, _, _ := f.store.CurrentStateMeta(ctx, f.scope)
	deleteBinding.InitiatedAtSeq = seq
	token, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: "delete", BindingDigest: "delete-binding", PayloadDigest: deleteBinding.PayloadDigest(),
		Action: deleteBinding.Action, Key: deleteBinding.Key, InitiatedAtSeq: seq, RunID: "run", AuditEventID: "intent",
	}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.DeleteFact(ctx, memory.FactDeleteRequest{Scope: f.scope, OperationID: "delete",
		BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: "docs/fact",
		InitiatedAtSeq: seq, CommitGuard: allowCommit}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: f.scope,
		ArtifactID: second, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); !errors.Is(err, memory.ErrArtifactStale) {
		t.Fatalf("deleted source did not invalidate the artifact: %v", err)
	}
	metrics := f.store.StorageMetrics()
	if metrics.ArtifactTxCount != 2 || metrics.FactMutationTxCount < 2 {
		t.Fatalf("unexpected artifact metrics: %+v", metrics)
	}
}

func TestSQLiteFactStoreConcurrentConditionalWrites(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	const n = 8
	type attempt struct {
		err       error
		committed bool
	}
	results := make(chan attempt, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(i int) {
			<-start
			id := fmt.Sprintf("writer-%d", i)
			expected := int64(0)
			value := map[string]any{"n": i}
			digest, _ := memory.CanonicalJSONSHA256(value)
			payload := memory.MutationPayloadBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
				OperationID: id, Key: "same", ExpectedVersion: &expected, ContentSHA256: digest}
			var token memory.PendingMutationToken
			var err error
			for {
				token, err = f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
					OperationID: id, Action: payload.Action, Key: payload.Key, BindingDigest: id,
					PayloadDigest: payload.PayloadDigest(), RunID: id, AuditEventID: id,
				}, allowCommit)
				if !errors.Is(err, memory.ErrPendingConflict) {
					break
				}
			}
			if err != nil {
				results <- attempt{err: err}
				return
			}
			outcome, err := f.store.WriteFact(ctx, memory.FactWriteRequest{Scope: f.scope, OperationID: id,
				BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: "same",
				Value: value, ExpectedVersion: &expected, CommitGuard: allowCommit})
			results <- attempt{err: err, committed: outcome.Committed}
		}(i)
	}
	close(start)
	commits := 0
	for i := 0; i < n; i++ {
		result := <-results
		if result.committed && result.err == nil {
			commits++
			continue
		}
		if !errors.Is(result.err, memory.ErrVersionConflict) {
			t.Fatalf("unexpected competing operation: %+v", result)
		}
	}
	if commits != 1 {
		t.Fatalf("got %d commits", commits)
	}
	snap, ok, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "same",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || !ok || snap.Fact.Version != 1 {
		t.Fatalf("winning fact %+v %t %v", snap, ok, err)
	}
}

func TestSQLiteFactStoreConcurrentScopesNoDeadlock(t *testing.T) {
	f := newStoreFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scopeB, err := memory.ResolvePersistentScope("scope-b", filepath.Join(f.dir, "workspace-b"))
	if err != nil {
		t.Fatal(err)
	}
	grants := allMemoryGrants()
	authority := runtime.NewMutableAuthorityProvider(security.AuthorityChain{
		ParentDelegatable: grants, UserGrant: grants, SystemCeiling: grants,
	})
	withWrite := func(fn func() error) error { return authority.WithWriteLock(fn) }
	readGuard := func(ctx context.Context, use func(memory.KeyReadAuthorizer) error) error {
		return authority.WithLockedAuthority(ctx, "concurrent", func(security.AuthorityChain) error {
			return use(func(context.Context, string, memory.ScopeAuthorityState) error { return nil })
		})
	}
	commitGuard := func(ctx context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
		return authority.WithLockedAuthority(ctx, "concurrent", func(security.AuthorityChain) error {
			return publish(nil)
		})
	}
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: scopeB, InitializeOnly: true,
		InitialParentMemory: grants, InitialUserMemory: grants, InitialSystemMemory: grants,
		WithLocalAuthorityLock: withWrite}); err != nil {
		t.Fatal(err)
	}
	seed := f.stageWriteIn(t, scopeB, "seed-b", "docs/fact", map[string]any{"v": "source"}, nil)
	if _, err := f.store.WriteFact(ctx, seed); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			hash, _ := memory.CanonicalJSONSHA256(map[string]any{"i": i})
			seq, _, _, _, _ := f.store.CurrentStateMeta(ctx, f.scope)
			binding := memory.MemoryMutationBinding{ScopeKey: f.scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
				OperationID: fmt.Sprintf("a-%d", i), Key: fmt.Sprintf("a/%d", i), ContentSHA256: hash, InitiatedAtSeq: seq}
			token, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
				OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
				Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "a", AuditEventID: "a",
			}, commitGuard)
			if err != nil {
				errs <- err
				return
			}
			if _, err := f.store.WriteFact(ctx, memory.FactWriteRequest{Scope: f.scope, OperationID: binding.OperationID,
				BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: binding.Key,
				Value: map[string]any{"i": i}, InitiatedAtSeq: seq, CommitGuard: commitGuard}); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			component := memory.AuthorityComponentUser
			grant := grants
			if i%2 == 0 {
				component = memory.AuthorityComponentParent
			}
			if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
				Scope: scopeB, Component: component, NewComponentMemory: grant, WithLocalAuthorityLock: withWrite,
			}); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			sources := []memory.MemoryArtifactSource{{
				Key: "docs/fact", Version: 1, ScopeEpoch: 0, ContentSHA256: "digest",
			}}
			// Read the live source first so the artifact binding is authoritative.
			snap, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scopeB, Key: "docs/fact",
				ReadGuard: readGuard, AuditRead: auditMemoryRead})
			if err != nil || !found {
				errs <- fmt.Errorf("source read: %t %v", found, err)
				return
			}
			sources[0].Version, sources[0].ScopeEpoch, sources[0].ContentSHA256 = snap.Fact.Version, snap.Fact.ScopeEpoch, snap.Fact.ContentSHA256
			if _, err := f.store.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
				Scope: scopeB, RunID: "b", LogicalSubtaskID: fmt.Sprintf("sub-%d", i),
				Content: []byte(fmt.Sprintf("blob-%d", i)), Sources: sources, ReadGuard: readGuard,
			}); err != nil {
				errs <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// TestSQLiteFactStoreHelperProcess is the child entry point for dual-process tests.
func TestSQLiteFactStoreHelperProcess(t *testing.T) {
	phase := os.Getenv("TAAF_SQLITE_PHASE")
	if phase == "" {
		t.Skip("helper process only")
	}
	base := os.Getenv("TAAF_SQLITE_DIR")
	workspace := os.Getenv("TAAF_SQLITE_WORKSPACE")
	store, err := NewSQLiteFactStore(base, runtime.RealClock{})
	if err != nil {
		t.Fatalf("helper store: %v", err)
	}
	defer store.Close()
	scope, err := memory.ResolvePersistentScope("owner", workspace)
	if err != nil {
		t.Fatalf("helper scope: %v", err)
	}
	ctx := context.Background()
	switch phase {
	case "revoke-write":
		readOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
			Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{"*"},
		}}}
		if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
			Scope: scope, Component: memory.AuthorityComponentUser, NewComponentMemory: readOnly,
		}); err != nil {
			t.Fatalf("revoke: %v", err)
		}
	case "register-pending":
		seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
			OperationID: "child-op", Key: "child/fact", ContentSHA256: memory.SHA256([]byte(`{"v":"child"}`)), InitiatedAtSeq: seq}
		if _, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
			OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
			Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "child", AuditEventID: "child",
		}, allowCommit); err != nil {
			t.Fatalf("register pending: %v", err)
		}
	case "revoke-before-lock":
		seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		other, err := NewSQLiteFactStore(base, runtime.RealClock{})
		if err != nil {
			t.Fatalf("second store: %v", err)
		}
		readOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
			Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{"*"},
		}}}
		var once sync.Once
		var revokeErr error
		store.SetFaultHooks(memory.FactStoreHooks{BeforeScopeLock: func() {
			once.Do(func() {
				_, _, revokeErr = other.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
					Scope: scope, Component: memory.AuthorityComponentUser, NewComponentMemory: readOnly,
				})
			})
		}})
		hash, _ := memory.CanonicalJSONSHA256(map[string]any{"v": "revoked"})
		binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
			OperationID: "sync-revoke", Key: "sync/revoke", ContentSHA256: hash, InitiatedAtSeq: seq}
		_, err = store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
			OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
			Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "child", AuditEventID: "child",
		}, allowCommit)
		if revokeErr != nil {
			t.Fatalf("synchronous revocation failed: %v", revokeErr)
		}
		if errors.Is(err, memory.ErrMemoryUnauthorized) {
			os.Exit(0)
		}
		t.Fatalf("write was not denied after BeforeScopeLock revocation: %v", err)
	case "cancel-before-commit":
		seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		hash, _ := memory.CanonicalJSONSHA256(map[string]any{"v": "cancel"})
		binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
			OperationID: "sync-cancel", Key: "sync/cancel", ContentSHA256: hash, InitiatedAtSeq: seq}
		token, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
			OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
			Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "child", AuditEventID: "child",
		}, allowCommit)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		hookFired := false
		store.SetFaultHooks(memory.FactStoreHooks{BeforeCommitGuard: func() { hookFired = true }})
		cancelled := func(context.Context, memory.ScopeAuthorityState, func(*time.Time) error) error {
			return context.Canceled
		}
		outcome, err := store.WriteFact(ctx, memory.FactWriteRequest{Scope: scope, OperationID: binding.OperationID,
			BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: binding.Key,
			Value: map[string]any{"v": "cancel"}, InitiatedAtSeq: seq, CommitGuard: cancelled})
		if !hookFired || !errors.Is(err, context.Canceled) || !outcome.Aborted {
			t.Fatalf("cancel-before-commit not honored: hook=%t outcome=%+v err=%v", hookFired, outcome, err)
		}
	case "commit-with-lost-response":
		seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		value := map[string]any{"v": "window3"}
		hash, _ := memory.CanonicalJSONSHA256(value)
		binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
			OperationID: "child-commit", Key: "child/committed", ContentSHA256: hash, InitiatedAtSeq: seq}
		token, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
			OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
			Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "child", AuditEventID: "child",
		}, allowCommit)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		store.SetFaultHooks(memory.FactStoreHooks{AfterHeadBeforeResponse: func() error { return errors.New("lost") }})
		if _, err := store.WriteFact(ctx, memory.FactWriteRequest{Scope: scope, OperationID: binding.OperationID,
			BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: binding.Key, Value: value,
			InitiatedAtSeq: seq, CommitGuard: allowCommit}); err == nil {
			t.Fatal("expected lost-response error")
		}
	case "read-fact":
		if _, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: "child/committed",
			AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found {
			t.Fatalf("child read: %t %v", found, err)
		}
	case "read-seed":
		if _, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: "docs/fact",
			AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || !found {
			t.Fatalf("child seed read: %t %v", found, err)
		}
	case "revoke-read":
		writeOnly := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
			Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite, ScopePrefixes: []string{"*"},
		}}}
		if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
			Scope: scope, Component: memory.AuthorityComponentUser, NewComponentMemory: writeOnly,
		}); err != nil {
			t.Fatalf("revoke read: %v", err)
		}
	case "regrant":
		if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
			Scope: scope, Component: memory.AuthorityComponentUser, NewComponentMemory: allMemoryGrants(),
		}); err != nil {
			t.Fatalf("regrant: %v", err)
		}
	case "read-artifact":
		id := os.Getenv("TAAF_SQLITE_ARTIFACT")
		_, _, err := store.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: scope, ArtifactID: id,
			AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
		if errors.Is(err, memory.ErrArtifactRevoked) {
			os.Exit(4)
		}
		if err != nil {
			t.Fatalf("artifact read: %v", err)
		}
	case "try-write":
		seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
		if err != nil {
			t.Fatalf("meta: %v", err)
		}
		binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
			OperationID: "try-write", Key: "try/fact", ContentSHA256: memory.SHA256([]byte(`{"v":"x"}`)), InitiatedAtSeq: seq}
		_, err = store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
			OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
			Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "child", AuditEventID: "child",
		}, allowCommit)
		if errors.Is(err, memory.ErrMemoryUnauthorized) {
			os.Exit(3)
		}
		if err != nil {
			t.Fatalf("try-write: %v", err)
		}
	default:
		t.Fatalf("unknown helper phase %q", phase)
	}
}

func runHelperProcess(t *testing.T, base, workspace, phase string, wantExit int, extraEnv ...string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestSQLiteFactStoreHelperProcess", "-test.v")
	cmd.Env = append(os.Environ(), "TAAF_SQLITE_PHASE="+phase, "TAAF_SQLITE_DIR="+base, "TAAF_SQLITE_WORKSPACE="+workspace)
	cmd.Env = append(cmd.Env, extraEnv...)
	output, err := cmd.CombinedOutput()
	if wantExit == 0 {
		if err != nil {
			t.Fatalf("helper %s failed: %v\n%s", phase, err, output)
		}
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantExit {
		t.Fatalf("helper %s exit = %v, want %d\n%s", phase, err, wantExit, output)
	}
}

func TestSQLiteFactStoreDualProcessAuthorityAndRecovery(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	base := filepath.Join(f.dir, "facts")
	workspace := filepath.Join(f.dir, "workspace")
	// Cross-process write revocation is immediately effective, and an unrelated
	// component update cannot resurrect it.
	runHelperProcess(t, base, workspace, "revoke-write", 0)
	if _, _, err := f.store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: f.scope, Component: memory.AuthorityComponentParent, NewComponentMemory: allMemoryGrants(),
	}); err != nil {
		t.Fatal(err)
	}
	runHelperProcess(t, base, workspace, "try-write", 3)
	runHelperProcess(t, base, workspace, "regrant", 0)

	// A pending mutation registered by another process freezes conflicting work.
	runHelperProcess(t, base, workspace, "register-pending", 0)
	pending, err := f.store.ListPendingMutations(ctx, f.scope)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending not visible cross-process: %+v %v", pending, err)
	}
	if _, err := f.store.BeginPendingMutation(ctx, f.scope, memory.PendingMutationRecord{
		OperationID: "conflict", BindingDigest: "conflict", PayloadDigest: "conflict", Action: security.ActionMemoryPersistentWrite,
		Key: "child/fact", RunID: "other", AuditEventID: "other",
	}, allowCommit); !errors.Is(err, memory.ErrPendingConflict) {
		t.Fatalf("conflict was not frozen: %v", err)
	}
	if _, err := f.store.ResolvePendingMutation(ctx, f.scope, memory.PendingMutationResolution{
		OperationID: pending[0].OperationID, BindingDigest: pending[0].BindingDigest, Kind: memory.ResolutionAbortNotApplied,
		VerifiedBy: "operator", VerifyFenceDeadFn: func(context.Context) error { return nil },
		AuditResolveFn: func(context.Context, memory.MutationOutcome) error { return errors.New("audit down") },
	}); err == nil {
		t.Fatal("audit failure did not keep the pending frozen")
	}
	if remaining, _ := f.store.ListPendingMutations(ctx, f.scope); len(remaining) != 1 {
		t.Fatalf("pending was released on audit failure: %+v", remaining)
	}
	if _, err := f.store.ResolvePendingMutation(ctx, f.scope, memory.PendingMutationResolution{
		OperationID: pending[0].OperationID, BindingDigest: pending[0].BindingDigest, Kind: memory.ResolutionAbortNotApplied,
		VerifiedBy: "operator", VerifyFenceDeadFn: func(context.Context) error { return nil },
		AuditResolveFn: func(context.Context, memory.MutationOutcome) error { return nil },
	}); err != nil {
		t.Fatalf("pending resolution failed: %v", err)
	}

	// Window 3: committed but the response was lost; a new process sees the receipt.
	runHelperProcess(t, base, workspace, "commit-with-lost-response", 0)
	receipt, pendingRecord, found, err := f.store.InspectOperation(ctx, f.scope, "child-commit")
	if err != nil || !found || pendingRecord != nil || !receipt.Committed {
		t.Fatalf("window 3 receipt %+v %v %t %v", receipt, pendingRecord, found, err)
	}
	if _, err := f.store.ResolvePendingMutation(ctx, f.scope, memory.PendingMutationResolution{
		OperationID: "child-commit", BindingDigest: receipt.BindingDigest, Kind: memory.ResolutionConfirmCommitted,
		VerifiedBy: "operator", AuditResolveFn: func(context.Context, memory.MutationOutcome) error { return nil },
	}); err != nil {
		t.Fatalf("confirm committed failed: %v", err)
	}
	if _, err := f.store.ResolvePendingMutation(ctx, f.scope, memory.PendingMutationResolution{
		OperationID: "child-commit", BindingDigest: "wrong", Kind: memory.ResolutionConfirmCommitted,
		VerifiedBy: "operator", AuditResolveFn: func(context.Context, memory.MutationOutcome) error { return nil },
	}); !errors.Is(err, memory.ErrConfirmUnverified) {
		t.Fatalf("wrong binding was confirmed: %v", err)
	}
	before, _, _, _, _ := f.store.CurrentStateMeta(ctx, f.scope)
	runHelperProcess(t, base, workspace, "read-fact", 0)
	after, _, _, _, _ := f.store.CurrentStateMeta(ctx, f.scope)
	if before != after {
		t.Fatalf("replayed committed operation mutated state: %d -> %d", before, after)
	}
}

func TestSQLiteFactStoreDualProcessSyncPoints(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	base := filepath.Join(f.dir, "facts")
	workspace := filepath.Join(f.dir, "workspace")
	// BeforeScopeLock performs a synchronous revocation from a second SQLite store;
	// the pending write must be denied.
	runHelperProcess(t, base, workspace, "revoke-before-lock", 0)
	if pending, err := f.store.ListPendingMutations(ctx, f.scope); err != nil || len(pending) != 0 {
		t.Fatalf("revocation sync point left a pending mutation: %+v %v", pending, err)
	}
	runHelperProcess(t, base, workspace, "regrant", 0)
	// BeforeCommitGuard cancellation must publish an ABORTED receipt and no fact.
	runHelperProcess(t, base, workspace, "cancel-before-commit", 0)
	receipt, pending, found, err := f.store.InspectOperation(ctx, f.scope, "sync-cancel")
	if err != nil || !found || pending != nil || !receipt.Aborted {
		t.Fatalf("cancel receipt missing: %+v %v %t %v", receipt, pending, found, err)
	}
	if _, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "sync/cancel",
		AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead}); err != nil || found {
		t.Fatalf("cancelled mutation was published: %t %v", found, err)
	}
}

func TestSQLiteFactStoreDualProcessArtifactInvalidation(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	base := filepath.Join(f.dir, "facts")
	workspace := filepath.Join(f.dir, "workspace")
	seed := f.stageWrite(t, "seed", "docs/fact", map[string]any{"v": "cross-process-artifact"}, nil)
	outcome, err := f.store.WriteFact(ctx, seed)
	if err != nil || !outcome.Committed {
		t.Fatal(err)
	}
	putArtifact := func() string {
		snap, found, err := f.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: f.scope, Key: "docs/fact",
			AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
		if err != nil || !found {
			t.Fatalf("source read: %t %v", found, err)
		}
		record, err := f.store.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
			Scope: f.scope, RunID: "run", LogicalSubtaskID: "sub", Content: []byte("cross-process-content"),
			Sources: []memory.MemoryArtifactSource{{
				Key: "docs/fact", Version: snap.Fact.Version, ScopeEpoch: snap.Fact.ScopeEpoch,
				ContentSHA256: snap.Fact.ContentSHA256, BoundReadRevocationSeq: snap.ReadRevocationSeq,
			}},
			AuthorizeKey: permitMemoryRead,
		})
		if err != nil {
			t.Fatal(err)
		}
		return record.ArtifactID
	}
	experimental := putArtifact()
	runHelperProcess(t, base, workspace, "revoke-read", 0)
	runHelperProcess(t, base, workspace, "read-artifact", 4, "TAAF_SQLITE_ARTIFACT="+experimental)
	runHelperProcess(t, base, workspace, "regrant", 0)
	runHelperProcess(t, base, workspace, "read-seed", 0)
	runHelperProcess(t, base, workspace, "read-artifact", 4, "TAAF_SQLITE_ARTIFACT="+experimental)
	// Control: an artifact created after the revocation barrier remains readable.
	control := putArtifact()
	runHelperProcess(t, base, workspace, "read-artifact", 0, "TAAF_SQLITE_ARTIFACT="+control)
}

func TestSQLiteFactStoreScopeValidation(t *testing.T) {
	f := newStoreFixture(t)
	bad := f.scope
	bad.ScopeKey = strings.Repeat("0", 64)
	if _, _, _, _, err := f.store.CurrentStateMeta(context.Background(), bad); !errors.Is(err, memory.ErrInvalidScope) {
		t.Fatalf("invalid scope accepted: %v", err)
	}
}
