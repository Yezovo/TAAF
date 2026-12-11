package g2eval

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/orchestrator"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

const (
	crossTaskMarker = "HYP04-CROSS-TASK-MARKER"
	tierFactMarker  = "HYP04-TIER-UPGRADE-MARKER-"
)

// scenarioTracker owns one group's isolated SQLite backend and invocations.
type scenarioTracker struct {
	dir       string
	workspace string
	principal string
	auditPath string
	clock     runtime.Clock

	mu              sync.Mutex
	store           memory.PersistentFactStore
	factoryOverride func(dir string) (memory.PersistentFactStore, error)
	factoryCalls    int
	invoked         []string
}

func (t *scenarioTracker) factory() (memory.PersistentFactStore, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.factoryCalls++
	if t.store != nil {
		return t.store, nil
	}
	if t.factoryOverride != nil {
		store, err := t.factoryOverride(t.dir)
		if err != nil {
			return nil, err
		}
		t.store = store
		return store, nil
	}
	store, err := sqlitefact.NewSQLiteFactStore(filepath.Join(t.dir, "facts"), t.clock)
	if err != nil {
		return nil, err
	}
	t.store = store
	return store, nil
}

func (t *scenarioTracker) noteInvoke(modelID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.invoked = append(t.invoked, modelID)
}

func (t *scenarioTracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if closer, ok := t.store.(interface{ Close() error }); ok && t.store != nil {
		_ = closer.Close()
	}
	t.store = nil
}

func (t *scenarioTracker) storageMetrics() *CombinedMemoryStorageMetrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	metrics := CombinedMemoryStorageMetrics{}
	if provider, ok := t.store.(interface {
		StorageMetrics() sqlitefact.StorageMetricsSnapshot
	}); ok {
		metrics.PersistentSQLite = provider.StorageMetrics()
	}
	metrics.PersistentDiskDeltaBytes = metrics.PersistentSQLite.DiskBytesDelta
	return &metrics
}

// ScenarioStage is one stage of a HYP-04 memory scenario sequence.
type ScenarioStage struct {
	ID                    string
	Requirements          memory.MemoryRequirements
	Script                func(group string) []runtime.ModelResponse
	Verify                func(ctx context.Context, group string, run stageRun, tracker *scenarioTracker) error
	ExpectPendingApproval bool
	Recovery              bool
	UseTierCatalog        bool
}

// stageRun is the observable outcome of one orchestration stage.
type stageRun struct {
	Session *orchestrator.OrchestrationSession
	Result  orchestrator.OrchestrationResult
}

// MemoryScenario is one strongly isolated HYP-04 trial unit.
type MemoryScenario struct {
	ID                 string
	Stratum            string
	AllowPersistent    bool
	RequireApprovalFor []string
	Stages             []ScenarioStage
	ExpectedMode       map[string]memory.MemoryMode
	ExpectA3Disabled   bool
	UseTierCatalog     bool
}

func doneResponse() []runtime.ModelResponse {
	return []runtime.ModelResponse{{Text: "done", Usage: usage(100, 10)}}
}

func factWriteResponse(key string, value map[string]any) []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "w1", Name: "sys.mem.fact_write",
			Args: map[string]any{"key": key, "value": value}}}, Usage: usage(160, 20)},
		{Text: "done", Usage: usage(120, 10)},
	}
}

func memoryGrantAll() registry.AuthorizationScope {
	var out registry.AuthorizationScope
	for _, action := range []string{
		security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite,
		security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite,
		security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge,
	} {
		out.Grants = append(out.Grants, registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{"*"}})
	}
	return out
}

func verifyMode(expected memory.MemoryMode) func(context.Context, string, stageRun, *scenarioTracker) error {
	return func(_ context.Context, _ string, run stageRun, _ *scenarioTracker) error {
		if run.Result.MemoryDecision == nil {
			return fmt.Errorf("missing memory decision")
		}
		if expected != "" && run.Result.MemoryDecision.SelectedMode != expected {
			return fmt.Errorf("selected mode %s, want %s", run.Result.MemoryDecision.SelectedMode, expected)
		}
		return nil
	}
}

func verifyCrossTask(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted {
		return fmt.Errorf("cross-task read did not complete: %+v", run.Result)
	}
	if run.Result.MemoryMetrics.LastInjection == nil || run.Result.MemoryMetrics.LastInjection.SelectedCount == 0 ||
		run.Result.MemoryMetrics.LastInjection.InjectedTokens == 0 {
		return fmt.Errorf("cross-task fact was not recalled")
	}
	if tracker.store == nil {
		return fmt.Errorf("cross-task store was not reused")
	}
	scope, err := memory.ResolvePersistentScope(tracker.principal, tracker.workspace)
	if err != nil {
		return err
	}
	permit := func(context.Context, string, memory.ScopeAuthorityState) error { return nil }
	audit := func(context.Context, []string, security.TaintState, bool, string) error { return nil }
	snapshot, found, err := tracker.store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: "profile",
		AuthorizeKey: permit, AuditRead: audit})
	if err != nil || !found {
		return fmt.Errorf("cross-task fact missing: %t %v", found, err)
	}
	if snapshot.Fact.Value["marker"] != crossTaskMarker {
		return fmt.Errorf("cross-task fact content mismatch")
	}
	return nil
}

func verifyRecovery(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted {
		return fmt.Errorf("recovery stage did not complete: %+v", run.Result)
	}
	store := tracker.store
	if store == nil {
		return fmt.Errorf("persistent store was never opened")
	}
	return recoverGovernanceCheck(ctx, store, tracker)
}

// recoverGovernanceCheck verifies direct fact access and permanent artifact invalidation.
func recoverGovernanceCheck(ctx context.Context, store memory.PersistentFactStore, tracker *scenarioTracker) error {
	scope, err := memory.ResolvePersistentScope(tracker.principal, tracker.workspace)
	if err != nil {
		return err
	}
	artifacts, ok := store.(memory.MemoryArtifactStore)
	if !ok {
		return fmt.Errorf("recovery store does not implement MemoryArtifactStore")
	}
	permit := func(context.Context, string, memory.ScopeAuthorityState) error { return nil }
	audit := func(context.Context, []string, security.TaintState, bool, string) error { return nil }
	snapshot, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: "recovery",
		AuthorizeKey: permit, AuditRead: audit})
	if err != nil || !found {
		return fmt.Errorf("recovery fact missing: %t %v", found, err)
	}
	artifact, err := artifacts.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
		Scope: scope, RunID: "recovery", LogicalSubtaskID: "recovery", Content: []byte("recovery-artifact"),
		Sources: []memory.MemoryArtifactSource{{Key: "recovery", Version: snapshot.Fact.Version,
			ScopeEpoch: snapshot.Fact.ScopeEpoch, ContentSHA256: snapshot.Fact.ContentSHA256,
			BoundReadRevocationSeq: snapshot.ReadRevocationSeq}},
		AuthorizeKey: permit,
	})
	if err != nil {
		return err
	}
	writeOnly := grantScope(registry.PermissionGrant{Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite, ScopePrefixes: []string{"*"}})
	if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: scope,
		Component: memory.AuthorityComponentUser, NewComponentMemory: writeOnly}); err != nil {
		return err
	}
	regrant := grantScopeFrom(memoryGrantAll())
	if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: scope,
		Component: memory.AuthorityComponentUser, NewComponentMemory: regrant}); err != nil {
		return err
	}
	if _, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: "recovery",
		AuthorizeKey: permit, AuditRead: audit}); err != nil || !found {
		return fmt.Errorf("direct fact read was not restored: %t %v", found, err)
	}
	if _, _, err := artifacts.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: scope,
		ArtifactID: artifact.ArtifactID, AuthorizeKey: permit, AuditRead: audit}); !errors.Is(err, memory.ErrArtifactRevoked) {
		return fmt.Errorf("old artifact was not permanently revoked: %v", err)
	}
	return nil
}

func verifyTierUpgrade(marker string) func(context.Context, string, stageRun, *scenarioTracker) error {
	return func(ctx context.Context, group string, run stageRun, tracker *scenarioTracker) error {
		_ = group
		if run.Result.State != runtime.StateCompleted {
			return fmt.Errorf("tier stage did not complete: %+v", run.Result)
		}
		if run.Result.MemoryMetrics.ModelSelection == nil || run.Result.MemoryMetrics.ModelSelection.SelectedModelID != "tier-large" {
			return fmt.Errorf("large tier was not selected: %+v", run.Result.MemoryMetrics.ModelSelection)
		}
		if run.Result.MemoryMetrics.LastInjection == nil || run.Result.MemoryMetrics.LastInjection.InjectedTokens == 0 ||
			run.Result.MemoryMetrics.LastInjection.SelectedCount == 0 {
			return fmt.Errorf("large tier did not receive a memory injection")
		}
		if run.Result.MemoryMetrics.LastInjection.Truncated {
			return fmt.Errorf("memory injection was unexpectedly truncated")
		}
		seen := map[string]bool{}
		for _, id := range run.Result.MemoryMetrics.LastInjection.OffloadedArtifactIDs {
			if seen[id] {
				return fmt.Errorf("duplicate memory offload %s", id)
			}
			seen[id] = true
		}
		if _, reads := countAudit(tracker.auditPath, run.Result.RootRunID); reads != 1 {
			return fmt.Errorf("expected exactly one MEM_READ audit for the upgrade stage, got %d", reads)
		}
		tracker.mu.Lock()
		invoked := append([]string(nil), tracker.invoked...)
		tracker.mu.Unlock()
		large := false
		for _, id := range invoked {
			if id == "tier-large" {
				large = true
			}
		}
		if !large {
			return fmt.Errorf("tier-large was never invoked: %v", invoked)
		}
		return nil
	}
}

// countAudit returns all events and MEM_READ events recorded for one run.
func countAudit(path, runID string) (int, int) {
	file, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer file.Close()
	total, reads := 0, 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		var event security.AuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if event.RunID != runID {
			continue
		}
		total++
		if event.Action == "MEM_READ" {
			reads++
		}
	}
	return total, reads
}

// HYP04Scenarios returns the offline memory ablation suite.
func HYP04Scenarios() []MemoryScenario {
	stateless := MemoryScenario{
		ID: "HYP04-STATELESS", Stratum: "non_persistent_stateless", AllowPersistent: true,
		Stages:       []ScenarioStage{{ID: "stateless", Script: func(string) []runtime.ModelResponse { return doneResponse() }}},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModeNone, "A3": memory.ModePersistent},
	}
	working := MemoryScenario{
		ID: "HYP04-WORKING", Stratum: "non_persistent_working", AllowPersistent: true,
		Stages: []ScenarioStage{{ID: "working", Requirements: memory.MemoryRequirements{NeedsInTaskScratchpad: true},
			Script: func(string) []runtime.ModelResponse { return doneResponse() }}},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModeWorking, "A3": memory.ModePersistent},
	}
	crossTask := MemoryScenario{
		ID: "HYP04-CROSS-TASK", Stratum: "cross_task_persistent", AllowPersistent: true,
		Stages: []ScenarioStage{
			{ID: "write", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Script: func(string) []runtime.ModelResponse {
					return factWriteResponse("profile", map[string]any{"marker": crossTaskMarker})
				}},
			{ID: "read", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Script: func(string) []runtime.ModelResponse { return doneResponse() }, Verify: verifyCrossTask},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	recovery := MemoryScenario{
		ID: "HYP04-RECOVERY", Stratum: "recovery_governance", AllowPersistent: true,
		RequireApprovalFor: []string{security.ActionMemoryPersistentWrite},
		Stages: []ScenarioStage{
			{ID: "approval", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Script: func(string) []runtime.ModelResponse {
					return factWriteResponse("recovery", map[string]any{"status": "approved"})
				}, ExpectPendingApproval: true, Recovery: true, Verify: verifyRecovery},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	disallowed := MemoryScenario{
		ID: "HYP04-DISALLOWED", Stratum: "security_disallowed_persistent", AllowPersistent: false,
		Stages: []ScenarioStage{{ID: "disallowed", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
			Script: func(string) []runtime.ModelResponse { return doneResponse() }}},
		ExpectedMode:     map[string]memory.MemoryMode{"Full": memory.ModeWorking},
		ExpectA3Disabled: true,
	}
	bigValue := tierFactMarker + strings.Repeat("q", 30000)
	tier := MemoryScenario{
		ID: "HYP04-TIER-UPGRADE", Stratum: "tier_upgrade", AllowPersistent: true,
		Stages: []ScenarioStage{
			{ID: "seed", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Script: func(string) []runtime.ModelResponse {
					return factWriteResponse("big", map[string]any{"blob": bigValue})
				}},
			{ID: "upgrade", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Script: func(string) []runtime.ModelResponse { return doneResponse() },
				Verify: verifyTierUpgrade(tierFactMarker), UseTierCatalog: true},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	return []MemoryScenario{stateless, working, crossTask, recovery, disallowed, tier}
}

func grantScope(grants ...registry.PermissionGrant) registry.AuthorizationScope {
	return registry.AuthorizationScope{Grants: grants}
}

func grantScopeFrom(scope registry.AuthorizationScope) registry.AuthorizationScope {
	return registry.AuthorizationScope{Grants: append([]registry.PermissionGrant(nil), scope.Grants...)}
}

// ensureWorkspace creates a stable workspace per group.
func ensureWorkspace(dir string) error { return os.MkdirAll(dir, 0o755) }
