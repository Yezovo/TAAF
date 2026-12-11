package runtime

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

// AuthorityProvider supplies the latest three-party authority ceiling on approval commit and checkpoint resume.
type AuthorityProvider interface {
	CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error)
}

type LockedAuthorityExecutor interface {
	WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error
}

// StaticAuthorityProvider always returns a fixed AuthorityChain snapshot.
type StaticAuthorityProvider struct {
	Chain security.AuthorityChain
}

func (p StaticAuthorityProvider) CurrentAuthority(_ context.Context, _ string) (security.AuthorityChain, error) {
	return security.AuthorityChain{
		ParentDelegatable: security.CloneScope(p.Chain.ParentDelegatable),
		UserGrant:         security.CloneScope(p.Chain.UserGrant),
		SystemCeiling:     security.CloneScope(p.Chain.SystemCeiling),
	}, nil
}

func (p StaticAuthorityProvider) WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error {
	chain, err := p.CurrentAuthority(ctx, runID)
	if err != nil {
		return err
	}
	return fn(chain)
}

type memoryScopeRegistration struct {
	scope memory.PersistentScope
	store memory.PersistentFactStore
}

// MutableAuthorityProvider allows tests and callers to revoke or tighten any of the three ceilings dynamically.
type MutableAuthorityProvider struct {
	updates sync.Mutex
	mu      sync.RWMutex
	chain   security.AuthorityChain
	err     error
	scopes  map[string]memoryScopeRegistration
}

// NewMutableAuthorityProvider creates a mutable provider initialized with initial.
func NewMutableAuthorityProvider(initial security.AuthorityChain) *MutableAuthorityProvider {
	return &MutableAuthorityProvider{
		chain: security.AuthorityChain{
			ParentDelegatable: security.CloneScope(initial.ParentDelegatable),
			UserGrant:         security.CloneScope(initial.UserGrant),
			SystemCeiling:     security.CloneScope(initial.SystemCeiling),
		},
	}
}

func (p *MutableAuthorityProvider) CurrentAuthority(_ context.Context, _ string) (security.AuthorityChain, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.err != nil {
		return security.AuthorityChain{}, p.err
	}
	return security.AuthorityChain{
		ParentDelegatable: security.CloneScope(p.chain.ParentDelegatable),
		UserGrant:         security.CloneScope(p.chain.UserGrant),
		SystemCeiling:     security.CloneScope(p.chain.SystemCeiling),
	}, nil
}

func (p *MutableAuthorityProvider) WithLockedAuthority(ctx context.Context, _ string, fn func(security.AuthorityChain) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.err != nil {
		return p.err
	}
	return fn(p.chain)
}

// RegisterScopeSync seeds an uninitialized scope. Opening a scope with a stale
// provider never replaces authority already committed by another process.
func (p *MutableAuthorityProvider) RegisterScopeSync(scope memory.PersistentScope, store memory.PersistentFactStore) error {
	p.updates.Lock()
	defer p.updates.Unlock()
	if store == nil || !store.IsDurable() {
		return fmt.Errorf("memory authority requires a durable fact store")
	}
	initial, err := p.CurrentAuthority(context.Background(), "")
	if err != nil {
		return err
	}
	req := memory.AuthoritySyncRequest{
		Scope: scope, InitializeOnly: true, InitialParentMemory: initial.ParentDelegatable,
		InitialUserMemory: initial.UserGrant, InitialSystemMemory: initial.SystemCeiling,
		WithLocalAuthorityLock: p.withWriteLock,
	}
	if _, _, err := store.SyncAuthorityUpdate(context.Background(), req); err != nil {
		return err
	}
	if p.scopes == nil {
		p.scopes = make(map[string]memoryScopeRegistration)
	}
	p.scopes[scope.ScopeKey] = memoryScopeRegistration{scope: scope, store: store}
	return nil
}

func (p *MutableAuthorityProvider) withWriteLock(fn func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fn()
}

// WithWriteLock executes fn under the provider's exclusive authority lock.
// It is used by cross-layer lock-order tests that need the same L4 write
// boundary as authority component updates.
func (p *MutableAuthorityProvider) WithWriteLock(fn func() error) error {
	return p.withWriteLock(fn)
}

func (p *MutableAuthorityProvider) setComponent(component memory.AuthorityComponent, scope registry.AuthorizationScope) error {
	p.updates.Lock()
	defer p.updates.Unlock()
	pick := func() *registry.AuthorizationScope {
		switch component {
		case memory.AuthorityComponentParent:
			return &p.chain.ParentDelegatable
		case memory.AuthorityComponentSystem:
			return &p.chain.SystemCeiling
		default:
			return &p.chain.UserGrant
		}
	}
	if len(p.scopes) == 0 {
		return p.withWriteLock(func() error {
			*pick() = security.CloneScope(scope)
			return nil
		})
	}
	keys := make([]string, 0, len(p.scopes))
	for key := range p.scopes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		reg := p.scopes[key]
		_, _, err := reg.store.SyncAuthorityUpdate(context.Background(), memory.AuthoritySyncRequest{
			Scope: reg.scope, Component: component, NewComponentMemory: scope,
			WithLocalAuthorityLock: p.withWriteLock,
			ApplyLocalAuthFn: func(memory.ScopeAuthorityState) error {
				// Persisted scope authority remains independent of the process-local ceiling.
				// Importing other components from this scope could widen local grants or a different scope.
				*pick() = security.CloneScope(scope)
				return nil
			},
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// SetUserGrant replaces the user explicit grant ceiling.
func (p *MutableAuthorityProvider) SetUserGrant(scope registry.AuthorizationScope) error {
	return p.setComponent(memory.AuthorityComponentUser, scope)
}

// SetParentDelegatable replaces the parent delegatable authority ceiling.
func (p *MutableAuthorityProvider) SetParentDelegatable(scope registry.AuthorizationScope) error {
	return p.setComponent(memory.AuthorityComponentParent, scope)
}

// SetSystemCeiling replaces the system security ceiling.
func (p *MutableAuthorityProvider) SetSystemCeiling(scope registry.AuthorizationScope) error {
	return p.setComponent(memory.AuthorityComponentSystem, scope)
}

// SetError injects a provider error to test fail-closed behavior.
func (p *MutableAuthorityProvider) SetError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}
