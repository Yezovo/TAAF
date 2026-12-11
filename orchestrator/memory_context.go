package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"

	"taaf/memory"
	"taaf/runtime"
	"taaf/security"
)

// plan performs the single authorized recall before the final provider is selected.
// It returns the raw memory demand (clamped to the single-call cap) and a closure that
// prunes/offloads exactly once against the provider actually chosen.
func (run memoryRun) plan(ctx context.Context, runID string, singleCallCap int) (runtime.MemoryContextPlan, error) {
	s := run.session
	if s == nil || s.cfg.ContextBudget <= 0 {
		return runtime.MemoryContextPlan{}, nil
	}
	candidates, err := run.recall(ctx, runID)
	if err != nil {
		return runtime.MemoryContextPlan{}, err
	}
	raw := 0
	for _, item := range candidates {
		size := len(item.Key) + 2 + len(item.Text)
		if s.cfg.OffloadThresholdBytes > 0 && len(item.Text) > s.cfg.OffloadThresholdBytes {
			// Oversized items are offloaded later; account only the placeholder here.
			size = len(item.Key) + 2 + len("artifact memart-") + 32
		}
		raw += size
		if singleCallCap > 0 && raw >= singleCallCap {
			raw = singleCallCap
			break
		}
	}
	if singleCallCap > 0 {
		raw = min(raw, singleCallCap)
	}
	plan := runtime.MemoryContextPlan{DesiredAdditionalTokens: raw}
	if len(candidates) > 0 {
		plan.ApplyForProvider = func(ctx context.Context, req runtime.MemoryContextRequest) (memory.Injection, bool, error) {
			return run.injectCandidates(ctx, req, candidates)
		}
	}
	return plan, nil
}

// recall gathers working and persistent memory candidates with one MEM_READ audit and
// one read-count update. All authorization and fail-closed audit ordering is preserved.
func (run memoryRun) recall(ctx context.Context, runID string) ([]memory.MemoryCandidateItem, error) {
	s := run.session
	if s == nil || s.work == nil {
		return nil, nil
	}
	candidates := make([]memory.MemoryCandidateItem, 0)
	var workingKeys []string
	var workingTaint security.TaintState
	err := withMemoryAuthority(ctx, run.auth, runID, func(chain security.AuthorityChain) error {
		if _, ok := security.ScopeHasGrant(security.IntersectMemoryScopes(chain.ParentDelegatable, chain.UserGrant, chain.SystemCeiling), security.DomainMemory, security.ActionMemoryWorkingRead); !ok {
			return nil
		}
		entries, err := s.work.Query(s.root, "")
		if err != nil {
			return err
		}
		for i := range entries {
			entry := &entries[i]
			if !allowMemory(chain, security.ActionMemoryWorkingRead, entry.Key) {
				continue
			}
			content, err := json.Marshal(entry.Value)
			if err != nil {
				return err
			}
			ingress := s.work.Ingress(*entry, "automatic_injection")
			candidates = append(candidates, memory.MemoryCandidateItem{Key: entry.Key, Text: string(content), Origin: memory.ModeWorking, Working: entry, WorkingIngress: &ingress})
			workingKeys = append(workingKeys, entry.Key)
			runtime.MergeMemoryTaint(&workingTaint, entry.SourceTaint)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if s.facts == nil {
		if err := run.auditWorkingRecall(ctx, runID, workingKeys, workingTaint); err != nil {
			return nil, err
		}
		s.reads.Add(int64(len(workingKeys)))
		return candidates, nil
	}
	canRead := false
	if err := withMemoryAuthority(ctx, run.auth, runID, func(chain security.AuthorityChain) error {
		_, canRead = security.ScopeHasGrant(security.IntersectMemoryScopes(chain.ParentDelegatable, chain.UserGrant, chain.SystemCeiling), security.DomainMemory, security.ActionMemoryPersistentRead)
		return nil
	}); err != nil {
		return nil, err
	}
	if !canRead {
		if err := run.auditWorkingRecall(ctx, runID, workingKeys, workingTaint); err != nil {
			return nil, err
		}
		s.reads.Add(int64(len(workingKeys)))
		return candidates, nil
	}

	s.disk.Add(1)
	combinedAudit := func(ctx context.Context, keys []string, taint security.TaintState, allowed bool, reason string) error {
		audit := s.readAudit(run.audit, runID)
		if !allowed {
			return audit(ctx, keys, taint, false, reason)
		}
		allKeys := append(append([]string(nil), workingKeys...), keys...)
		if len(allKeys) == 0 {
			return nil
		}
		merged := workingTaint.Clone()
		runtime.MergeMemoryTaint(&merged, taint)
		return audit(ctx, allKeys, merged, true, reason)
	}
	items, _, err := s.facts.QueryFactsWithProof(ctx, memory.FactQueryRequest{Scope: s.scope, Limit: 64, ReadGuard: s.readGuard(run.auth, runID), AuditRead: combinedAudit})
	if err != nil {
		return nil, err
	}
	for i := range items {
		item := &items[i]
		content, err := json.Marshal(item.Fact.Value)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, memory.MemoryCandidateItem{Key: item.Fact.Key, Text: string(content), Origin: memory.ModePersistent, Snapshot: item})
	}
	s.reads.Add(int64(len(workingKeys) + len(items)))
	return candidates, nil
}

func (run memoryRun) auditWorkingRecall(ctx context.Context, runID string, keys []string, taint security.TaintState) error {
	if len(keys) == 0 {
		return nil
	}
	return run.session.readAudit(run.audit, runID)(ctx, keys, taint, true, "WORKING_RECALL")
}

// inject retains the original injector entry point for callers that do not use the
// planner pipeline; it shares recall and prune semantics with plan.
func (run memoryRun) inject(ctx context.Context, req runtime.MemoryContextRequest) (memory.Injection, bool, error) {
	candidates, err := run.recall(ctx, req.RunID)
	if err != nil {
		return memory.Injection{}, false, err
	}
	return run.injectCandidates(ctx, req, candidates)
}

// injectCandidates prunes and (when needed) offloads candidates against the provider
// actually selected for this call. Offloading happens at most once per Apply pass.
func (run memoryRun) injectCandidates(ctx context.Context, req runtime.MemoryContextRequest, candidates []memory.MemoryCandidateItem) (memory.Injection, bool, error) {
	s := run.session
	if s.cfg.ContextBudget <= 0 || len(candidates) == 0 {
		return memory.Injection{}, true, nil
	}
	bounder, ok := req.Provider.(runtime.ProviderTokenBounder)
	if !ok {
		return memory.Injection{}, false, fmt.Errorf("MEM_CONTEXT_WIRE_BOUND_UNAVAILABLE")
	}
	base, reliable, _ := bounder.EstimateWireInputUpperBound(req.SystemInstruction, req.Messages, req.Tools, req.Params, false)
	if !reliable || base < 0 {
		return memory.Injection{}, false, nil
	}
	caps := req.Provider.Capabilities()
	if caps.MaxContextTokens <= 0 {
		return memory.Injection{}, false, nil
	}
	// Reserve the requested bounded output and any independently capped thinking.
	outputReserve := max(req.Params.MaxOutputTokens, 1)
	thinkingReserve := 0
	if caps.ThinkingBudgetMode == runtime.ThinkingBudgetExplicitCap {
		thinkingReserve = max(0, req.Params.MaxThinkingTokens)
	}
	constraint := memory.MemoryBudgetConstraint{
		ModelMaxContextTokens: caps.MaxContextTokens, SingleCallMemoryTokenCap: max(0, s.cfg.ContextBudget-req.RetainedMemoryTokens),
		RemainingTaskTokens: max(0, req.Budget.MaxTotalTokens-req.Usage.TotalTokens), HasTaskTokenLimit: req.Budget.MaxTotalTokens > 0,
		FixedOverheadTokens: base + outputReserve + thinkingReserve, OffloadThresholdBytes: s.cfg.OffloadThresholdBytes,
	}
	if req.Availability != nil && req.Availability.HasTokenLimit {
		constraint.HasTaskTokenLimit = true
		constraint.RemainingTaskTokens = req.Availability.RemainingTokens
	}

	pruner := memory.MemoryContextPruner{
		Measure: func(text string) (int, bool) {
			messages := append(append([]runtime.Message(nil), req.Messages...), runtime.Message{Role: "user", Text: runtime.MemoryContextText(text), TrustLevel: runtime.TrustUntrustedData})
			tokens, ok, _ := bounder.EstimateWireInputUpperBound(req.SystemInstruction, messages, req.Tools, req.Params, false)
			return tokens - base, ok && tokens >= base
		},
		Offload: func(ctx context.Context, item memory.MemoryCandidateItem) (string, error) {
			if item.Working != nil {
				return s.work.PutWorkingArtifact(s.root, *item.Working, []byte(item.Text))
			}
			if item.Snapshot == nil {
				return "", memory.ErrArtifactStale
			}
			return run.putFactArtifact(ctx, req.RunID, *item.Snapshot, []byte(item.Text))
		},
	}
	return pruner.PrepareInjection(ctx, constraint, candidates)
}
