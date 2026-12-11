package runtime

import (
	"context"
	"testing"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

func TestG2MemLocksAuthorityComponents(t *testing.T) {
	ctx := context.Background()
	store, err := memory.NewLocalFileFactStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := memory.ResolvePersistentScope("owner", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
		Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite, ScopePrefixes: []string{"*"},
	}}}
	initial := security.AuthorityChain{ParentDelegatable: write, UserGrant: write, SystemCeiling: write}
	a, b := NewMutableAuthorityProvider(initial), NewMutableAuthorityProvider(initial)
	for _, provider := range []*MutableAuthorityProvider{a, b} {
		if err := provider.RegisterScopeSync(scope, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SetUserGrant(registry.AuthorizationScope{}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetSystemCeiling(write); err != nil {
		t.Fatal(err)
	}
	_, _, _, auth, err := store.CurrentStateMeta(ctx, scope)
	if err != nil || security.ScopeAllowsMemoryAction(auth.EffectiveMemory, security.ActionMemoryPersistentWrite, "key") {
		t.Fatalf("stale provider restored removed grant: %+v, %v", auth, err)
	}
}

func TestG2MemLocksDeadlineUsesEarlierBound(t *testing.T) {
	later := time.Now().Add(time.Hour)
	earlier := later.Add(-time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), earlier)
	defer cancel()
	if got := ResolveAuthoritativeTaskDeadline(ctx, &later); got == nil || !got.Equal(earlier) {
		t.Fatalf("deadline = %v, want %v", got, earlier)
	}
	if got := ResolveAuthoritativeTaskDeadline(context.Background(), &later); got == nil || !got.Equal(later) {
		t.Fatalf("runtime deadline = %v, want %v", got, later)
	}
}

func TestG2MemLocksOpeningScopeDoesNotImportBroaderAuthority(t *testing.T) {
	ctx := context.Background()
	store, err := memory.NewLocalFileFactStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := memory.ResolvePersistentScope("owner", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	grant := func(prefix string) registry.AuthorizationScope {
		return registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainMemory, Action: security.ActionMemoryPersistentRead, ScopePrefixes: []string{prefix}}}}
	}
	unrestricted, local := grant("*"), grant("sub")
	chain := func(scope registry.AuthorizationScope) security.AuthorityChain {
		return security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}
	}
	broad := NewMutableAuthorityProvider(chain(unrestricted))
	if err = broad.RegisterScopeSync(scope, store); err != nil {
		t.Fatal(err)
	}
	narrow := NewMutableAuthorityProvider(chain(local))
	if err = narrow.RegisterScopeSync(scope, store); err != nil {
		t.Fatal(err)
	}
	if err = narrow.SetSystemCeiling(unrestricted); err != nil {
		t.Fatal(err)
	}
	result, err := narrow.CurrentAuthority(ctx, "run")
	if err != nil {
		t.Fatal(err)
	}
	allowed := security.IntersectMemoryScopes(result.ParentDelegatable, result.UserGrant, result.SystemCeiling)
	if !security.ScopeAllowsMemoryAction(allowed, security.ActionMemoryPersistentRead, "sub/key") || security.ScopeAllowsMemoryAction(allowed, security.ActionMemoryPersistentRead, "outside") {
		t.Fatalf("disk authority widened the local ceiling: %+v", result)
	}
}
