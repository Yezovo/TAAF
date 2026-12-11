package orchestrator

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

type MemoryConfig struct {
	// RequireApprovalFor names persistent mutation actions subject to human approval.
	RequireApprovalFor         []string
	Policy                     memory.ModeSelectionPolicy
	ExplicitMode               memory.MemoryMode
	AllowPersistentMemory      bool
	Requirements               memory.MemoryRequirements
	PrincipalID, PersistentDir string
	PersistentStore            memory.PersistentFactStore
	// PersistentStoreFactory lazily constructs the persistent backend only after
	// mode matching confirms PersistentEnabled. When set, it takes precedence over
	// the local-file fallback so an injected backend (e.g. SQLite) is never replaced.
	PersistentStoreFactory func() (memory.PersistentFactStore, error)
	ContextBudget          int
	OffloadThresholdBytes  int
	Clock                  runtime.Clock
}

type ResolvePendingMemoryMutationRequest struct {
	SessionID                                             string
	OperationID, BindingDigest, VerifiedBy, FenceEvidence string
	Kind                                                  memory.PendingMutationResolutionKind
}

type memorySessionState struct {
	decision                                         memory.MemoryMatchDecision
	root, taskID, trace                              string
	scope                                            memory.PersistentScope
	clock                                            runtime.Clock
	work                                             *memory.WorkingMemoryStore
	guard                                            *runtime.WorkingMemoryCheckpointGuard
	facts                                            memory.PersistentFactStore
	artifacts                                        memory.MemoryArtifactStore
	cfg                                              MemoryConfig
	reads, writes, persistedWrites, disk, injections atomic.Int64
}

func newMemorySessionState(ctx context.Context, cfg MemoryConfig, req OrchestrationRequest, clk runtime.Clock, auth runtime.AuthorityProvider) (*memorySessionState, error) {
	cfg.RequireApprovalFor = append([]string(nil), cfg.RequireApprovalFor...)
	if cfg.OffloadThresholdBytes <= 0 {
		cfg.OffloadThresholdBytes = 32 * 1024
	}
	policy := cfg.Policy
	if policy == "" && cfg.ExplicitMode != "" {
		policy = memory.SelectExplicit
	}
	decision, err := memory.MatchMemoryMode(memory.MemoryMatchRequest{Policy: policy, ExplicitMode: cfg.ExplicitMode, AllowPersistentMemory: cfg.AllowPersistentMemory, Requirements: cfg.Requirements})
	if err != nil {
		return nil, err
	}
	if cfg.Clock != nil {
		clk = cfg.Clock
	}
	s := &memorySessionState{cfg: cfg, decision: decision, clock: clk, root: req.RootRunID, taskID: req.Task.TaskID, trace: req.TraceID}
	if !decision.WorkingEnabled {
		return s, nil
	}
	s.work = memory.NewWorkingMemoryStore(s.root, clk)
	s.guard = runtime.NewWorkingMemoryCheckpointGuard(s.work, s.root)
	if !decision.PersistentEnabled {
		return s, nil
	}
	s.scope, err = memory.ResolvePersistentScope(cfg.PrincipalID, req.Task.WorkspaceDir)
	if err != nil {
		return nil, err
	}
	s.facts = cfg.PersistentStore
	if s.facts == nil && cfg.PersistentStoreFactory != nil {
		s.facts, err = cfg.PersistentStoreFactory()
		if err != nil {
			return nil, err
		}
		if s.facts == nil {
			return nil, fmt.Errorf("MEM_PERSISTENT_STORE_FACTORY_EMPTY")
		}
	}
	if s.facts == nil {
		s.facts, err = memory.NewLocalFileFactStore(cfg.PersistentDir, clk)
		if err != nil {
			return nil, err
		}
	}
	var hasArtifacts bool
	s.artifacts, hasArtifacts = s.facts.(memory.MemoryArtifactStore)
	if !s.facts.IsDurable() || !hasArtifacts || auth == nil {
		return nil, fmt.Errorf("MEM_DURABLE_STORE_OR_AUTHORITY_REQUIRED")
	}
	if mutable, ok := auth.(*runtime.MutableAuthorityProvider); ok {
		err = mutable.RegisterScopeSync(s.scope, s.facts)
	} else {
		var chain security.AuthorityChain
		chain, err = auth.CurrentAuthority(ctx, s.root)
		if err == nil {
			_, _, err = s.facts.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: s.scope, InitializeOnly: true, InitialParentMemory: chain.ParentDelegatable, InitialUserMemory: chain.UserGrant, InitialSystemMemory: chain.SystemCeiling})
		}
	}
	return s, err
}

func (s *memorySessionState) stop() {
	if s != nil && s.work != nil {
		s.work.StopAccess(s.root)
	}
}
func (s *memorySessionState) purge() {
	if s != nil && s.work != nil {
		s.work.Purge(s.root)
		s.guard.Clear()
	}
}

func (s *memorySessionState) metrics() runtime.MemoryMetrics {
	if s == nil {
		return runtime.MemoryMetrics{}
	}
	metrics := runtime.MemoryMetrics{
		Reads: int(s.reads.Load()), Writes: int(s.writes.Load()), PersistentWrites: int(s.persistedWrites.Load()),
		StorageIO: int(s.disk.Load()), Injections: int(s.injections.Load()),
	}
	if s.work != nil {
		metrics.WorkingOps = s.work.OpMetrics()
	}
	return metrics
}

func allowMemory(chain security.AuthorityChain, action, key string) bool {
	return security.ScopeAllowsMemoryAction(security.IntersectMemoryScopes(chain.ParentDelegatable, chain.UserGrant, chain.SystemCeiling), action, key)
}

func withMemoryAuthority(ctx context.Context, auth runtime.AuthorityProvider, runID string, use func(security.AuthorityChain) error) error {
	locked, ok := auth.(runtime.LockedAuthorityExecutor)
	if !ok {
		return fmt.Errorf("MEM_LOCKED_AUTHORITY_UNAVAILABLE")
	}
	return locked.WithLockedAuthority(ctx, runID, use)
}

func buildAtomicCommitGuard(auth runtime.AuthorityProvider, store runtime.CheckpointStore, exec registry.ToolExecutionContext, action, key string, deadline time.Time) memory.AtomicCommitGuard {
	if action == security.ActionMemoryPersistentPurge {
		key = "*"
	}
	return func(ctx context.Context, persisted memory.ScopeAuthorityState, publish func(*time.Time) error) error {
		fence, ok := store.(runtime.FencedCommitExecutor)
		if !ok || exec.FencingToken <= 0 {
			return fmt.Errorf("MEM_AUTHORITY_FENCE_UNAVAILABLE")
		}
		return withMemoryAuthority(ctx, auth, exec.RunID, func(chain security.AuthorityChain) error {
			if !persisted.Initialized || !allowMemory(chain, action, key) || !security.ScopeAllowsMemoryAction(persisted.EffectiveMemory, action, key) {
				return memory.ErrMemoryUnauthorized
			}
			if binding := runtime.BoundMemoryMutationFromContext(ctx); binding != nil {
				for _, source := range binding.WorkingSources {
					if !allowMemory(chain, security.ActionMemoryWorkingRead, source.WorkingKey) {
						return memory.ErrMemoryUnauthorized
					}
				}
			}
			return fence.WithVerifiedFence(ctx, exec.RunID, exec.HolderID, exec.FencingToken, func() error {
				return publish(runtime.ResolveAuthoritativeTaskDeadline(ctx, &deadline))
			})
		})
	}
}

func (s *memorySessionState) readGuard(auth runtime.AuthorityProvider, runID string) memory.ReadAuthorityGuard {
	return func(ctx context.Context, use func(memory.KeyReadAuthorizer) error) error {
		return withMemoryAuthority(ctx, auth, runID, func(chain security.AuthorityChain) error {
			local := security.IntersectMemoryScopes(chain.ParentDelegatable, chain.UserGrant, chain.SystemCeiling)
			return use(func(_ context.Context, key string, persisted memory.ScopeAuthorityState) error {
				if !persisted.Initialized || !security.ScopeAllowsMemoryAction(local, security.ActionMemoryPersistentRead, key) {
					return memory.ErrMemoryUnauthorized
				}
				return nil
			})
		})
	}
}

func (s *memorySessionState) readAudit(audit security.AuditSink, runID string) memory.ReadAuditFunc {
	return func(ctx context.Context, keys []string, taint security.TaintState, allowed bool, reason string) error {
		decision := "DENY"
		if allowed {
			decision = "ALLOW"
		}
		if audit == nil {
			return fmt.Errorf("MEM_AUDIT_UNAVAILABLE")
		}
		return audit.Append(ctx, security.AuditEvent{RunID: runID, Timestamp: s.clock.Now(), Category: "MEMORY", Action: "MEM_READ", Decision: decision, Reason: reason, TaintSources: taint.Records, Details: map[string]any{"trace_id": s.trace, "key_count": len(keys)}})
	}
}

func (s *memorySessionState) resolve(ctx context.Context, store runtime.CheckpointStore, audit security.AuditSink, req ResolvePendingMemoryMutationRequest) (memory.MutationOutcome, error) {
	if s == nil || s.facts == nil || store == nil || !security.IsDurableAuditSink(audit) || req.VerifiedBy == "" {
		return memory.MutationOutcome{}, memory.ErrMemoryUnauthorized
	}
	_, pending, _, err := s.facts.InspectOperation(ctx, s.scope, req.OperationID)
	if err != nil {
		return memory.MutationOutcome{}, err
	}
	return s.facts.ResolvePendingMutation(ctx, s.scope, memory.PendingMutationResolution{
		OperationID: req.OperationID, BindingDigest: req.BindingDigest, Kind: req.Kind, VerifiedBy: req.VerifiedBy, FenceEvidence: req.FenceEvidence,
		VerifyFenceDeadFn: func(ctx context.Context) error {
			if pending == nil || pending.FencingToken <= 0 {
				return memory.ErrConfirmUnverified
			}
			checkpoint, found, e := store.LoadLatest(ctx, pending.RunID)
			if e != nil {
				return e
			}
			if found && (checkpoint.State.IsTerminal() || checkpoint.ResumeForbidden || (checkpoint.Lease != nil && checkpoint.Lease.FencingToken > pending.FencingToken)) {
				return nil
			}
			if found && checkpoint.ParentRunID != "" {
				if markers, ok := store.(runtime.ParentCancelMarkerStore); ok {
					cancelled, _, e := markers.IsParentCancelled(ctx, checkpoint.ParentRunID)
					if e != nil {
						return e
					}
					if cancelled {
						return nil
					}
				}
			}
			return memory.ErrConfirmUnverified
		},
		AuditResolveFn: func(ctx context.Context, result memory.MutationOutcome) error {
			return audit.Append(ctx, security.AuditEvent{RunID: s.root, Timestamp: s.clock.Now(), Category: "MEMORY", Action: "MEM_MUTATION_RESOLVED", Decision: "ALLOW", Details: map[string]any{"trace_id": s.trace, "operation_id": req.OperationID, "resolution": req.Kind, "verified_by": req.VerifiedBy, "committed": result.Committed}})
		},
	})
}
