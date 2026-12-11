package memory

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"taaf/registry"
	"taaf/security"
)

type testClock struct{ time.Time }

func (c *testClock) Now() time.Time { return c.Time }

func allowCommit(_ context.Context, _ ScopeAuthorityState, publish func(*time.Time) error) error {
	return publish(nil)
}

func storeFixture(t *testing.T) (*LocalFileFactStore, PersistentScope, *testClock) {
	t.Helper()
	clock := &testClock{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	store, err := NewLocalFileFactStore(t.TempDir(), clock)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ResolvePersistentScope("owner", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var grants registry.AuthorizationScope
	for _, action := range []string{security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge} {
		grants.Grants = append(grants.Grants, registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{"*"}})
	}
	_, _, err = store.SyncAuthorityUpdate(context.Background(), AuthoritySyncRequest{Scope: scope, InitializeOnly: true,
		InitialParentMemory: grants, InitialUserMemory: grants, InitialSystemMemory: grants})
	if err != nil {
		t.Fatal(err)
	}
	return store, scope, clock
}

func stageWrite(t *testing.T, store *LocalFileFactStore, scope PersistentScope, op, key string, expiry *time.Time) FactWriteRequest {
	t.Helper()
	ctx := context.Background()
	seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	value := map[string]any{"fact": "value"}
	hash, _ := CanonicalJSONSHA256(value)
	binding := MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: op, Key: key, ContentSHA256: hash, InitiatedAtSeq: seq, ExpiresAt: expiry}
	token, err := store.BeginPendingMutation(ctx, scope, PendingMutationRecord{OperationID: op, BindingDigest: binding.BindingDigest(),
		PayloadDigest: binding.PayloadBinding().PayloadDigest(), Action: binding.Action, Key: key, InitiatedAtSeq: seq,
		ExpiresAt: expiry, RunID: "run", AuditEventID: "intent"}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	return FactWriteRequest{Scope: scope, OperationID: op, BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken,
		Key: key, Value: value, InitiatedAtSeq: seq, EffectiveExpiresAt: expiry, CommitGuard: allowCommit}
}

func TestFactStoreVerifiesActualPayload(t *testing.T) {
	store, scope, _ := storeFixture(t)
	req := stageWrite(t, store, scope, "op", "docs/fact", nil)
	for _, alter := range []func(*FactWriteRequest){
		func(r *FactWriteRequest) { r.InitiatedAtSeq++ },
		func(r *FactWriteRequest) { r.Key = "docs/other" },
		func(r *FactWriteRequest) { r.Value = map[string]any{"fact": "different"} },
	} {
		changed := req
		alter(&changed)
		if got, err := store.WriteFact(context.Background(), changed); got.Committed || !errors.Is(err, ErrBindingMismatch) {
			t.Fatalf("changed payload published: %+v, %v", got, err)
		}
	}
	if got, err := store.WriteFact(context.Background(), req); err != nil || !got.Committed {
		t.Fatalf("original request failed: %+v, %v", got, err)
	}
}

func TestFactStoreBoundaryExpiryAbortsAcrossReopen(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	later := clock.Now().Add(time.Second)
	req := stageWrite(t, store, scope, "old", "docs/fact", &later)
	store.SetFaultHooks(FactStoreHooks{BeforeFinalRename: func() { clock.Time = later }})
	if result, err := store.WriteFact(ctx, req); !result.Aborted || !errors.Is(err, ErrTTLExpired) {
		t.Fatalf("unexpected expiration outcome: %+v, %v", result, err)
	}
	pointers, err := filepath.Glob(filepath.Join(store.baseDir, "scopes", scope.ScopeKey, ".head.tmp-*"))
	if err != nil || len(pointers) != 0 {
		t.Fatalf("staged pointer remains: %v, %v", pointers, err)
	}
	reopened, err := NewLocalFileFactStore(store.baseDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	status, pending, found, err := reopened.InspectOperation(ctx, scope, "old")
	if err != nil || !found || pending != nil || !status.Aborted {
		t.Fatalf("reopened lost abort: %+v %v %v %v", status, pending, found, err)
	}
	next := stageWrite(t, reopened, scope, "new", "docs/fact", nil)
	if result, err := reopened.WriteFact(ctx, next); err != nil || !result.Committed {
		t.Fatalf("next write: %+v, %v", result, err)
	}
}

func TestFactStoreScopeAuthorityAndPendingRecovery(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	req := stageWrite(t, store, scope, "old", "docs/fact", nil)
	second, err := NewLocalFileFactStore(store.baseDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	copy := PendingMutationRecord{OperationID: req.OperationID, BindingDigest: req.BindingDigest,
		PayloadDigest: MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite, OperationID: req.OperationID, Key: req.Key}.PayloadDigest(),
		RunID:         "run", AuditEventID: "intent", Key: req.Key, Action: security.ActionMemoryPersistentWrite}
	_, pending, found, err := second.InspectOperation(ctx, scope, req.OperationID)
	if err != nil || !found || pending == nil {
		t.Fatalf("pending missing: %v, %v", found, err)
	}
	copy.PayloadDigest = pending.PayloadDigest
	if token, err := second.BeginPendingMutation(ctx, scope, copy, allowCommit); token.ExecutionToken != "" || !errors.Is(err, ErrMutationUncertain) {
		t.Fatalf("reissued token: %+v, %v", token, err)
	}
	_, _, _, auth, err := store.CurrentStateMeta(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	user := auth.UserMemory
	for i, grant := range user.Grants {
		if grant.Action == security.ActionMemoryPersistentWrite {
			user.Grants = append(user.Grants[:i], user.Grants[i+1:]...)
			break
		}
	}
	if _, _, err := store.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{Scope: scope, Component: AuthorityComponentUser, NewComponentMemory: user}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := second.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{Scope: scope, Component: AuthorityComponentSystem, NewComponentMemory: auth.SystemMemory}); err != nil {
		t.Fatal(err)
	}
	if result, err := second.WriteFact(ctx, req); result.Committed || !errors.Is(err, ErrMemoryUnauthorized) {
		t.Fatalf("stale provider published: %+v, %v", result, err)
	}
}

func TestFactStoreLateDeleteAndPurgePreserveNewFacts(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	first := stageWrite(t, store, scope, "first", "old", nil)
	if _, err := store.WriteFact(ctx, first); err != nil {
		t.Fatal(err)
	}
	cutoff, _, _, _, err := store.CurrentStateMeta(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	live := stageWrite(t, store, scope, "live", "new", nil)
	if _, err := store.WriteFact(ctx, live); err != nil {
		t.Fatal(err)
	}
	late := MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentDel, OperationID: "late-delete", Key: "new", InitiatedAtSeq: cutoff}
	rec := PendingMutationRecord{Action: late.Action, Key: late.Key, InitiatedAtSeq: cutoff, OperationID: late.OperationID,
		BindingDigest: "delete-binding", PayloadDigest: late.PayloadDigest(), RunID: "run", AuditEventID: "intent"}
	token, err := store.BeginPendingMutation(ctx, scope, rec, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := store.DeleteFact(ctx, FactDeleteRequest{Scope: scope, OperationID: token.OperationID, BindingDigest: token.BindingDigest,
		ExecutionToken: token.ExecutionToken, Key: late.Key, InitiatedAtSeq: cutoff, CommitGuard: allowCommit,
	}); !errors.Is(err, ErrVersionConflict) || !out.Aborted {
		t.Fatalf("late delete: %+v %v", out, err)
	}
	purge := MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentPurge, OperationID: "purge", InitiatedAtSeq: cutoff, PurgeCutoffSeq: &cutoff}
	token, err = store.BeginPendingMutation(ctx, scope, PendingMutationRecord{Action: purge.Action, InitiatedAtSeq: cutoff, CutoffSeq: cutoff, OperationID: purge.OperationID,
		BindingDigest: "purge-binding", PayloadDigest: purge.PayloadDigest(), RunID: "run", AuditEventID: "intent"}, allowCommit)
	if err != nil {
		t.Fatal(err)
	}
	out, err := store.PurgeScope(ctx, ScopePurgeRequest{Scope: scope, OperationID: token.OperationID, BindingDigest: token.BindingDigest,
		ExecutionToken: token.ExecutionToken, CutoffSeq: cutoff, CommitGuard: allowCommit})
	if err != nil || len(out.DeletedKeys) != 1 || out.DeletedKeys[0] != "old" {
		t.Fatalf("late purge: %+v %v", out, err)
	}
	reopened, err := NewLocalFileFactStore(store.baseDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	results, _, err := reopened.QueryFactsWithProof(ctx, FactQueryRequest{Scope: scope, AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || len(results) != 1 || results[0].Fact.Key != "new" {
		t.Fatalf("post-purge facts %+v %v", results, err)
	}
}

func TestFactStorePostPublishLossIsCommittedAcrossReopen(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	request := stageWrite(t, store, scope, "op", "only-once", nil)
	fail := errors.New("lost response")
	store.SetFaultHooks(FactStoreHooks{AfterHeadBeforeResponse: func() error { return fail }})
	result, err := store.WriteFact(ctx, request)
	if !errors.Is(err, fail) || !result.Committed {
		t.Fatalf("lost response outcome: %+v %v", result, err)
	}
	reopened, err := NewLocalFileFactStore(store.baseDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	receipt, pending, found, err := reopened.InspectOperation(ctx, scope, request.OperationID)
	if err != nil || !found || pending != nil || !receipt.Committed || receipt.BindingDigest != request.BindingDigest {
		t.Fatalf("authority receipt %+v %v %t %v", receipt, pending, found, err)
	}
	if _, err := reopened.WriteFact(ctx, request); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("replayed committed execution token: %v", err)
	}
}

func TestFactStoreConcurrentConditionalWritesDoNotOverwrite(t *testing.T) {
	store, scope, _ := storeFixture(t)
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
			digest, _ := CanonicalJSONSHA256(value)
			p := MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite, OperationID: id, Key: "same", ExpectedVersion: &expected, ContentSHA256: digest}
			token, err := store.BeginPendingMutation(ctx, scope, PendingMutationRecord{OperationID: id, Action: p.Action, Key: p.Key, BindingDigest: id, PayloadDigest: p.PayloadDigest(), RunID: id, AuditEventID: id}, allowCommit)
			if errors.Is(err, ErrPendingConflict) {
				// Try again after the current claimant releases the conflict. All attempts keep version 0.
				for err != nil && errors.Is(err, ErrPendingConflict) {
					token, err = store.BeginPendingMutation(ctx, scope, PendingMutationRecord{OperationID: id, Action: p.Action, Key: p.Key, BindingDigest: id, PayloadDigest: p.PayloadDigest(), RunID: id, AuditEventID: id}, allowCommit)
				}
			}
			if err != nil {
				results <- attempt{err: err}
				return
			}
			outcome, err := store.WriteFact(ctx, FactWriteRequest{Scope: scope, OperationID: id, BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: "same", Value: value, ExpectedVersion: &expected, CommitGuard: allowCommit})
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
		if !errors.Is(result.err, ErrVersionConflict) {
			t.Fatalf("unexpected competing operation: %+v", result)
		}
	}
	if commits != 1 {
		t.Fatalf("got %d commits", commits)
	}
	snap, ok, err := store.ReadFactWithProof(ctx, FactReadRequest{Scope: scope, Key: "same", AuthorizeKey: permitMemoryRead, AuditRead: auditMemoryRead})
	if err != nil || !ok || snap.Fact.Version != 1 {
		t.Fatalf("winning fact %+v %t %v", snap, ok, err)
	}
}

func TestFactStoreDependentFactExpiresAtPublication(t *testing.T) {
	store, scope, clock := storeFixture(t)
	ctx := context.Background()
	expiry := clock.Now().Add(time.Second)
	existing := stageWrite(t, store, scope, "seed", "expiring", &expiry)
	if _, err := store.WriteFact(ctx, existing); err != nil {
		t.Fatal(err)
	}
	pending := stageWrite(t, store, scope, "overwrite", "expiring", nil)
	store.SetFaultHooks(FactStoreHooks{BeforeFinalRename: func() { clock.Time = expiry }})
	result, err := store.WriteFact(ctx, pending)
	if !errors.Is(err, ErrFactExpired) || !result.Aborted {
		t.Fatalf("expired dependency updated: %+v %v", result, err)
	}
	store.SetFaultHooks(FactStoreHooks{})
	swept, err := store.SweepExpired(ctx, scope, func(context.Context, []string) error { return nil })
	if err != nil || swept != 1 {
		t.Fatalf("sweep count=%d err=%v", swept, err)
	}
	replacement := stageWrite(t, store, scope, "recreate", "expiring", nil)
	if out, err := store.WriteFact(ctx, replacement); err != nil || out.Fact.Version != 2 {
		t.Fatalf("legal recreation after expiry: %+v %v", out, err)
	}
}

func TestFactStoreInitialUpdateRecordsRevocation(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalFileFactStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ResolvePersistentScope("initial-user", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	grant := registry.PermissionGrant{Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{"*"}}
	original := registry.AuthorizationScope{Grants: []registry.PermissionGrant{grant}}
	grant.ScopePrefixes = []string{"retained"}
	narrowed := registry.AuthorizationScope{Grants: []registry.PermissionGrant{grant}}
	events, state, err := store.SyncAuthorityUpdate(ctx, AuthoritySyncRequest{
		Scope: scope, Component: AuthorityComponentUser, NewComponentMemory: narrowed,
		InitialParentMemory: original, InitialUserMemory: original, InitialSystemMemory: original,
	})
	if err != nil || len(events) != 1 || events[0].Action != security.ActionMemoryPersistentRead || events[0].CoversKey("retained/key") || !events[0].CoversKey("removed/key") {
		t.Fatalf("initial revocation was not recorded correctly: %+v %v", events, err)
	}
	if !security.ScopeAllowsMemoryAction(state.EffectiveMemory, security.ActionMemoryPersistentRead, "retained/key") ||
		security.ScopeAllowsMemoryAction(state.EffectiveMemory, security.ActionMemoryPersistentRead, "removed/key") {
		t.Fatalf("invalid initial effective authority: %+v", state)
	}
	reopened, err := NewLocalFileFactStore(store.baseDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rev, _, err := reopened.CurrentStateMeta(ctx, scope)
	if err != nil || rev != 1 {
		t.Fatalf("revocation not persisted: sequence=%d err=%v", rev, err)
	}
}
