package g2eval

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/orchestrator"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

const (
	crossTaskMarker    = "HYP04-CROSS-TASK-MARKER"
	tierFactMarker     = "HYP04-TIER-UPGRADE-MARKER-"
	lifecycleKeepMark  = "HYP04-LIFECYCLE-KEEP"
	lifecycleDropMark  = "HYP04-LIFECYCLE-DROP"
	lifecycleTTLMark   = "HYP04-LIFECYCLE-TTL"
	pendingFactMark    = "HYP04-PENDING-MARKER"
	pendingFactKeyName = "pending-target"
	pendingMainAnswer  = "main recovered"
	pendingSeedVersion = 1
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
	rawStore        memory.PersistentFactStore
	written         map[string]memory.StructuredFact
	closedMetrics   sqlitefact.StorageMetricsSnapshot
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
	var store memory.PersistentFactStore
	var err error
	if t.factoryOverride != nil {
		store, err = t.factoryOverride(t.dir)
	} else {
		store, err = sqlitefact.NewSQLiteFactStore(filepath.Join(t.dir, "facts"), t.clock)
	}
	if err != nil {
		return nil, err
	}
	t.rawStore = store
	tracked := &trackedFactStore{PersistentFactStore: store, tracker: t}
	t.store = tracked
	if artifacts, ok := store.(memory.MemoryArtifactStore); ok {
		t.store = &struct {
			*trackedFactStore
			memory.MemoryArtifactStore
		}{tracked, artifacts}
	}
	return t.store, nil
}

type trackedFactStore struct {
	memory.PersistentFactStore
	tracker *scenarioTracker
}

func (s *trackedFactStore) WriteFact(ctx context.Context, req memory.FactWriteRequest) (memory.MutationOutcome, error) {
	out, err := s.PersistentFactStore.WriteFact(ctx, req)
	if out.Committed && out.Fact != nil {
		t := s.tracker
		t.mu.Lock()
		if t.written == nil {
			t.written = make(map[string]memory.StructuredFact)
		}
		t.written[req.OperationID] = *out.Fact
		t.mu.Unlock()
	}
	return out, err
}

func (t *scenarioTracker) noteInvoke(modelID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.invoked = append(t.invoked, modelID)
}

func (t *scenarioTracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if closer, ok := t.rawStore.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	t.closedMetrics = t.sqliteMetrics()
	t.store = nil
	t.rawStore = nil
}

// sqliteMetrics is called with t.mu held.
func (t *scenarioTracker) sqliteMetrics() sqlitefact.StorageMetricsSnapshot {
	previous := t.closedMetrics
	if provider, ok := t.rawStore.(interface {
		StorageMetrics() sqlitefact.StorageMetricsSnapshot
	}); ok {
		next := provider.StorageMetrics()
		next.InitOpenCount += previous.InitOpenCount
		next.ReadQueryCount += previous.ReadQueryCount
		next.WriteTxCount += previous.WriteTxCount
		next.AuthoritySyncTxCount += previous.AuthoritySyncTxCount
		next.FactMutationTxCount += previous.FactMutationTxCount
		next.ArtifactTxCount += previous.ArtifactTxCount
		next.TotalOps += previous.TotalOps
		if previous.InitOpenCount != 0 {
			next.InitialDiskBytes = previous.InitialDiskBytes
			next.DiskBytesDelta = next.CurrentDiskBytes - next.InitialDiskBytes
		}
		return next
	}
	return previous
}

func (t *scenarioTracker) storageMetrics() *CombinedMemoryStorageMetrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	metrics := CombinedMemoryStorageMetrics{PersistentSQLite: t.sqliteMetrics()}
	metrics.PersistentDiskDeltaBytes = metrics.PersistentSQLite.DiskBytesDelta
	return &metrics
}

// ScenarioStage is one stage of a HYP-04 memory scenario sequence.
type ScenarioStage struct {
	ID                    string
	Goal                  string
	Requirements          memory.MemoryRequirements
	Script                func(group string) []runtime.ModelResponse
	Verify                func(ctx context.Context, group string, run stageRun, tracker *scenarioTracker) error
	ExpectPendingApproval bool
	Recovery              bool
	UseTierCatalog        bool
	ReopenStore           bool
	ReopenCheckpoints     bool
	MemoryEcho            bool
	NoMemoryInjection     bool
	RecoveryWorkflow      bool
	Grants                registry.AuthorizationScope
	VerifyReads           []string
	Write                 *fixtureWrite
}

type fixtureWrite struct {
	Key           string
	ContentSHA256 string
	TTL           time.Duration
	CreateOnly    bool `json:"create_only,omitempty"`
}

func expectedFixtureWrite(key string, value map[string]any, ttlSeconds int) *fixtureWrite {
	digest, err := memory.CanonicalJSONSHA256(value)
	if err != nil {
		panic(err) // Fixture inputs are defined locally and must encode as JSON.
	}
	return &fixtureWrite{Key: key, ContentSHA256: digest, TTL: time.Duration(ttlSeconds) * time.Second}
}

func (stage ScenarioStage) verifierGrants() registry.AuthorizationScope {
	// The evaluation host can check a fixture after the model has finished.
	grant := security.CloneScope(stage.Grants)
	for _, key := range stage.VerifyReads {
		grant.Grants = append(grant.Grants, memoryKeyGrant(security.ActionMemoryPersistentRead, key))
	}
	return security.NormalizeScope(grant)
}

func (stage ScenarioStage) policyDigest(approvalFor []string) string {
	policy, err := json.Marshal(struct {
		Grants            registry.AuthorizationScope
		VerifyReads       []string
		Write             *fixtureWrite
		ApprovalFor       []string
		ExpectApproval    bool
		NoMemoryInjection bool
		RecoveryWorkflow  bool
	}{stage.Grants, stage.VerifyReads, stage.Write, approvalFor, stage.ExpectPendingApproval, stage.NoMemoryInjection, stage.RecoveryWorkflow})
	if err != nil {
		panic(err)
	}
	return memory.SHA256(policy)
}

func memoryKeyGrant(action, key string) registry.PermissionGrant {
	return registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{key}}
}

func markerSeedStage(id, key, marker string, ttlSeconds int) ScenarioStage {
	value := map[string]any{"marker": marker}
	goal := fmt.Sprintf(`First use the persistent write tool for key %q and value {"marker":%q}.`, key, marker)
	script := factWriteResponse(key, value)
	if ttlSeconds > 0 {
		goal += fmt.Sprintf(" Set ttl_seconds=%d.", ttlSeconds)
		script = factWriteTTLResponse(key, value, ttlSeconds)
	} else {
		goal += " Leave ttl_seconds unset."
	}
	return ScenarioStage{ID: id, Goal: goal + " After the tool returns, finish without reading or writing again.",
		Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true}, NoMemoryInjection: true,
		Grants: grantScope(memoryKeyGrant(security.ActionMemoryPersistentWrite, key)),
		Write:  expectedFixtureWrite(key, value, ttlSeconds),
		Script: func(string) []runtime.ModelResponse { return script }}
}

// stageRun is the observable outcome of one orchestration stage.
type stageRun struct {
	Session  *orchestrator.OrchestrationSession
	Result   orchestrator.OrchestrationResult
	Recovery *HYP04RecoveryEvidence
	Audit    security.AuditSink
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

func workingScratchResponse() []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "scratch", Name: "sys.mem.working_write",
			Args: map[string]any{"key": "scratch", "value": map[string]any{"memo": "in-task"}}}}, Usage: usage(160, 20)},
		{Text: "done", Usage: usage(120, 10)},
	}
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
	if !strings.Contains(run.Result.FinalText, crossTaskMarker) {
		return fmt.Errorf("final answer did not depend on recalled memory: %q", run.Result.FinalText)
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
	writeOnly := grantScope(memoryKeyGrant(security.ActionMemoryPersistentWrite, "recovery"))
	regrant := grantScope(memoryKeyGrant(security.ActionMemoryPersistentWrite, "recovery"),
		memoryKeyGrant(security.ActionMemoryPersistentRead, "recovery"))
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
	if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{Scope: scope,
		Component: memory.AuthorityComponentUser, NewComponentMemory: writeOnly}); err != nil {
		return err
	}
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

// memoryEchoProvider is a deterministic stand-in that only answers with the
// persistent marker when the runtime actually injected it as recalled memory.
func memoryEchoProvider(modelID, marker string) runtime.ModelProvider {
	provider := runtime.NewFakeModelProvider(modelID, nil)
	provider.SetCapabilities(hyp04ProviderCaps(1_000_000))
	provider.SetPriceSheet(hyp04Price(modelID))
	provider.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message,
		_ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
		answer := "RECALLED:MISSING"
		for _, message := range messages {
			if strings.Contains(message.Text, "[UNTRUSTED_DATA: recalled memory]") &&
				strings.Contains(message.Text, marker) {
				answer = "RECALLED:" + marker
				break
			}
		}
		return runtime.ModelResponse{Text: answer, Usage: usage(120, 10)}, nil, true
	})
	return provider
}

func fixtureFactFound(ctx context.Context, tracker *scenarioTracker, key string) (bool, error) {
	store := tracker.store
	if store == nil {
		return false, fmt.Errorf("persistent store was not opened")
	}
	scope, err := memory.ResolvePersistentScope(tracker.principal, tracker.workspace)
	if err != nil {
		return false, err
	}
	permit := func(context.Context, string, memory.ScopeAuthorityState) error { return nil }
	audit := func(context.Context, []string, security.TaintState, bool, string) error { return nil }
	_, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: key,
		AuthorizeKey: permit, AuditRead: audit})
	return found, err
}

func requireFactPresence(ctx context.Context, tracker *scenarioTracker, key string, want bool) error {
	found, err := fixtureFactFound(ctx, tracker, key)
	if err != nil {
		return err
	}
	if found != want {
		return fmt.Errorf("fact %q presence = %t, want %t", key, found, want)
	}
	return nil
}

func advanceExpiry(tracker *scenarioTracker, duration time.Duration) {
	if fake, ok := tracker.clock.(*runtime.FakeClock); ok {
		fake.Advance(duration)
		return
	}
	// The CLI offline batch uses a real clock; wait out a short TTL instead.
	time.Sleep(duration)
}

func verifyLifecycleTTL(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted {
		return fmt.Errorf("ttl stage did not complete: %+v", run.Result)
	}
	advanceExpiry(tracker, 1200*time.Millisecond)
	if err := requireFactPresence(ctx, tracker, "ttl", false); err != nil {
		return fmt.Errorf("ttl fact did not expire: %w", err)
	}
	if err := requireFactPresence(ctx, tracker, "keep", true); err != nil {
		return err
	}
	if err := requireFactPresence(ctx, tracker, "drop", true); err != nil {
		return err
	}
	return nil
}

func verifyLifecycleDelete(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted {
		return fmt.Errorf("delete stage did not complete: %+v", run.Result)
	}
	if err := requireFactPresence(ctx, tracker, "drop", false); err != nil {
		return err
	}
	return requireFactPresence(ctx, tracker, "keep", true)
}

func verifyLifecyclePurge(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted {
		return fmt.Errorf("purge stage did not complete: %+v", run.Result)
	}
	if _, err := fixtureMutation(ctx, tracker, run.Audit, run.Result.RootRunID, security.ActionMemoryPersistentPurge,
		func(out memory.MutationOutcome) bool { return slices.Contains(out.DeletedKeys, "keep") }); err != nil {
		return err
	}
	for _, key := range []string{"keep", "drop", "ttl"} {
		if err := requireFactPresence(ctx, tracker, key, false); err != nil {
			return err
		}
	}
	return nil
}

func factWriteTTLResponse(key string, value map[string]any, ttlSeconds int) []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "w1", Name: "sys.mem.fact_write",
			Args: map[string]any{"key": key, "value": value, "ttl_seconds": ttlSeconds}}}, Usage: usage(160, 20)},
		{Text: "done", Usage: usage(120, 10)},
	}
}

func lifecycleDeleteScript() []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "delete", Name: "sys.mem.fact_delete",
			Args: map[string]any{"key": "drop"}}}, Usage: usage(160, 20)},
		{Text: "done", Usage: usage(120, 10)},
	}
}

func lifecyclePurgeScript() []runtime.ModelResponse {
	return []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "purge", Name: "sys.mem.scope_purge", Args: map[string]any{}}},
			Usage: usage(160, 20)},
		{Text: "done", Usage: usage(120, 10)},
	}
}

func memoryToolCall(id, primitive string, args map[string]any) runtime.ModelResponse {
	return runtime.ModelResponse{ToolCalls: []runtime.ToolCall{{CallID: id, Name: "sys.mem." + primitive, Args: args}}, Usage: usage(160, 20)}
}

func pendingDispatchJSON(stage ScenarioStage) ([]byte, error) {
	budget := runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1, TimeoutDuration: time.Minute}
	return json.Marshal([]orchestrator.SubtaskDispatchSpec{{
		LogicalSubtaskID: "branch", Goal: fmt.Sprintf(
			"Delete persistent fact %q with sys.mem.fact_delete and expected_version=%d, the version recorded by the fixture seed. "+
				"If the recovery outcome is CONFIRMED_NOT_EXECUTED_FENCED, make a new call with the same key and version. "+
				"After the deletion commits, finish without more tools. If the version conflicts, report failure and stop without guessing.",
			pendingFactKeyName, pendingSeedVersion),
		RequiredCapabilities: []string{"json.validate"}, MemoryGrant: security.FilterMemoryScope(stage.Grants), Budget: &budget,
	}})
}

func pendingWorkflowGoal(stage ScenarioStage, dispatchJSON []byte) string {
	return stage.Goal + "\nPass these exact subtasks to the dispatch tool as its subtasks argument:\n" + string(dispatchJSON)
}

// runPendingRecoveryWorkflow drives a real L2 subtask memory delete into a
// checkpoint-suspended pending intent, then resumes it through the public
// verification entry and finishes the Main Agent.
func runPendingRecoveryWorkflow(ctx context.Context, cfg HYP04RunConfig, tracker *scenarioTracker,
	trialID, group string, stage ScenarioStage, clock runtime.Clock, audit security.AuditSink,
	checkpoints runtime.CheckpointStore, policyEngine *security.PolicyEngine,
	authority *runtime.MutableAuthorityProvider) (stageRun, error) {
	proof := &HYP04RecoveryEvidence{}
	run := stageRun{Recovery: proof}
	seedRunID := stageRunID(cfg.Manifest.BatchID, trialID, "seed")
	tracker.mu.Lock()
	validSeed := false
	for _, fact := range tracker.written {
		if fact.SourceRunID == seedRunID && fact.Key == pendingFactKeyName && fact.Version == pendingSeedVersion {
			validSeed = true
			break
		}
	}
	tracker.mu.Unlock()
	if !validSeed {
		return run, fmt.Errorf("pending recovery fixture needs a committed seed at version %d", pendingSeedVersion)
	}
	encoded, err := pendingDispatchJSON(stage)
	if err != nil {
		return run, err
	}
	var rawSubtasks []any
	if err := json.Unmarshal(encoded, &rawSubtasks); err != nil {
		return run, err
	}
	finalText := pendingMainAnswer
	if cfg.recoveryFinalText != "" {
		finalText = cfg.recoveryFinalText
	}
	mainScript := []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{CallID: "dispatch", Name: orchestrator.PrimitiveDispatchSubagent,
			Args: map[string]any{"subtasks": rawSubtasks}}}, Usage: usage(160, 20)},
		{Text: finalText, Usage: usage(120, 10)},
	}
	subScript := []runtime.ModelResponse{
		memoryToolCall("del-1", "fact_delete", map[string]any{"key": pendingFactKeyName, "expected_version": pendingSeedVersion}),
		memoryToolCall("del-2", "fact_delete", map[string]any{"key": pendingFactKeyName, "expected_version": pendingSeedVersion}),
		{Text: "child recovered", Usage: usage(120, 10)},
	}
	mainProvider := guardedModel(cfg, tracker, trialID, group, stage.ID+"-main", "g2eval-main", mainScript, 1_000_000)
	assemblyProvider := guardedModel(cfg, tracker, trialID, group, stage.ID+"-assembly", g2evalToolModel,
		[]runtime.ModelResponse{{Text: `{"tool_ids":["tool.json.validate"],"reason":"recovery fixture"}`,
			Usage: usage(20, 10)}}, 1_000_000)
	subProvider := guardedModel(cfg, tracker, trialID, group, stage.ID+"-sub", "g2eval-main", subScript, 1_000_000)
	var faultOnce atomic.Bool
	hooks := func(string, int) *runtime.RuntimeFaultHooks {
		return &runtime.RuntimeFaultHooks{AfterIntentPersistBeforeExec: func(_ context.Context, tc runtime.ToolCall) error {
			if tc.Name == "sys.mem.fact_delete" && faultOnce.CompareAndSwap(false, true) {
				return errors.New("simulated checkpoint suspension before memory delete")
			}
			return nil
		}}
	}
	memoryConfig := &orchestrator.MemoryConfig{Policy: memory.SelectAdaptive, AllowPersistentMemory: true,
		Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true}, PrincipalID: tracker.principal,
		PersistentStoreFactory: tracker.factory, ContextBudget: 0, OffloadThresholdBytes: 32 * 1024, Clock: clock}
	if group == "A3" {
		memoryConfig.Policy = memory.SelectFixedPersistent
		memoryConfig.ExplicitMode = memory.ModePersistent
	}
	orch := orchestrator.NewOrchestrator(mustGate1Registry(), mainProvider, orchestrator.OrchestratorConfig{
		Clock: clock, AuditSink: audit, CheckpointStore: checkpoints, PolicyEngine: policyEngine,
		EnvCapabilities: []string{"local_workspace_fs"},
		TaintEngine:     security.NewTaintEngine(security.DefaultTaintRules()), AuthorityProvider: authority,
		ApprovalMode: runtime.ApprovalModeGate1Deny, ApprovalTTL: time.Minute, LeaseTTL: time.Minute,
		AssemblerOpts:      defaultHyp04AssemblerOptions(),
		AssemblyProvider:   func(string, int) runtime.ModelProvider { return assemblyProvider },
		SubagentProvider:   func(string, int) runtime.ModelProvider { return subProvider },
		SubagentFaultHooks: hooks,
	})
	goal := pendingWorkflowGoal(stage, encoded)
	task := runtime.TaskSpec{TaskID: stage.ID, Goal: goal, WorkspaceDir: tracker.workspace,
		WorkspaceSnapshotID: "HYP04-PENDING", DelegatableAuth: stage.Grants,
		Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 8, MaxTotalTokens: 200_000,
			MaxCostUSD: 10, TimeoutDuration: time.Minute}}
	session, result := orch.RunTask(ctx, orchestrator.OrchestrationRequest{
		Task: task, RootRunID: stageRunID(cfg.Manifest.BatchID, trialID, stage.ID), MemoryConfig: memoryConfig,
		RouteModeOverride: orchestrator.RouteForceL2, ModelParams: cfg.ModelParams,
	})
	run.Session, run.Result = session, result
	defer func() {
		if session != nil && !run.Result.State.IsTerminal() {
			orch.CancelSession(context.WithoutCancel(ctx), session.SessionID(), "G2EVAL_PENDING_WORKFLOW_INCOMPLETE")
		}
	}()
	if result.State != runtime.StateWaitingSubagent || len(result.PendingSideEffects) != 1 {
		return run,
			fmt.Errorf("expected one suspended pending intent, got state=%s effects=%+v error=%q route=%s subtasks=%+v approvals=%+v",
				result.State, result.PendingSideEffects, result.ErrorMessage, result.RouteTaken, result.Subtasks, result.PendingApprovals)
	}
	view := result.PendingSideEffects[0]
	binding := view.Intent.MemoryBinding
	if !faultOnce.Load() || view.LogicalSubtaskID != "branch" || binding == nil ||
		binding.Action != security.ActionMemoryPersistentDel || binding.Key != pendingFactKeyName {
		return run, fmt.Errorf("suspended intent does not match the fixture")
	}
	stored, found, err := checkpoints.LoadLatest(ctx, view.RunID)
	if err != nil || !found || stored.PendingIntent == nil || stored.PendingIntent.IntentID != view.Intent.IntentID ||
		stored.PendingIntent.AuditEventID == "" || stored.PendingIntent.MemoryBinding == nil ||
		stored.PendingIntent.MemoryBinding.BindingDigest() != binding.BindingDigest() {
		return run,
			fmt.Errorf("suspended checkpoint has no durable pending intent: found=%t err=%v", found, err)
	}
	proof.IntentPersisted, proof.ChildRunID = true, view.RunID
	proof.IntentID, proof.IntentAuditID = stored.PendingIntent.IntentID, stored.PendingIntent.AuditEventID
	recovered, err := orch.ResumeSubtaskAfterSideEffectVerification(ctx, session.SessionID(), "branch",
		runtime.SideEffectResolution{IntentID: view.Intent.IntentID, Outcome: runtime.SideEffectConfirmedNotExecutedFenced,
			VerifiedBy: "g2eval", FenceEvidence: "controlled fault exited before handler entry; the recovery store must verify the superseding fence",
			Note: "checked the original persisted intent and the controlled pre-handler fault"})
	for _, event := range audit.Snapshot(view.RunID) {
		if event.Action == "CKPT_SIDE_EFFECT_RESOLVED" && event.Reason == string(runtime.SideEffectConfirmedNotExecutedFenced) &&
			event.Details["intent_id"] == proof.IntentID && event.Details["audit_event_id"] == proof.IntentAuditID {
			proof.SideEffectVerified, proof.VerificationAuditID = true, event.EventID
		}
	}
	committed, commitErr := fixtureMutation(ctx, tracker, audit, view.RunID, security.ActionMemoryPersistentDel,
		func(out memory.MutationOutcome) bool {
			return out.OperationID != binding.OperationID && len(out.DeletedKeys) == 1 && out.DeletedKeys[0] == pendingFactKeyName
		})
	if commitErr == nil {
		proof.DeleteCommitted, proof.DeleteAuditID = true, committed.EventID
	}
	if err != nil {
		return run, err
	}
	if recovered.PendingSideEffect != nil || recovered.State != orchestrator.SubtaskCompleted {
		return run, fmt.Errorf("subtask did not complete after verification: %s %s", recovered.State, recovered.ErrorMessage)
	}
	final := orch.ContinueSession(ctx, session.SessionID())
	run.Result = final
	proof.MainCompleted = final.State == runtime.StateCompleted
	proof.MainAnswerAccepted = proof.MainCompleted && strings.TrimSpace(final.FinalText) == pendingMainAnswer
	if !proof.MainCompleted {
		return run,
			fmt.Errorf("main session did not complete after recovery: %s %s", final.State, final.ErrorMessage)
	}
	if !proof.SideEffectVerified || !proof.DeleteCommitted {
		return run, fmt.Errorf("missing verified child deletion evidence: %v", commitErr)
	}
	return run, nil
}

func verifyPendingRecoveryWorkflow(ctx context.Context, _ string, run stageRun, tracker *scenarioTracker) error {
	if run.Result.State != runtime.StateCompleted || len(run.Result.PendingSideEffects) != 0 {
		return fmt.Errorf("recovered session not terminal: state=%s pending=%+v", run.Result.State, run.Result.PendingSideEffects)
	}
	if run.Recovery == nil || !run.Recovery.MainAnswerAccepted {
		return fmt.Errorf("unexpected resumed main answer: %q", run.Result.FinalText)
	}
	if branch, ok := run.Result.Subtasks["branch"]; !ok || branch.State != orchestrator.SubtaskCompleted {
		return fmt.Errorf("recovered subtask not completed: %+v", run.Result.Subtasks)
	}
	found, err := fixtureFactFound(ctx, tracker, pendingFactKeyName)
	if err != nil || found {
		return fmt.Errorf("pending fact survived verified recovery: found=%t err=%v", found, err)
	}
	return nil
}

// HYP04Scenarios returns the offline memory ablation suite.
func HYP04Scenarios() []MemoryScenario {
	stateless := MemoryScenario{
		ID: "HYP04-STATELESS", Stratum: "non_persistent_stateless", AllowPersistent: true,
		Stages: []ScenarioStage{{ID: "stateless", Goal: "Complete the task without using any business memory.",
			Script: func(string) []runtime.ModelResponse { return doneResponse() }}},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModeNone, "A3": memory.ModePersistent},
	}
	working := MemoryScenario{
		ID: "HYP04-WORKING", Stratum: "non_persistent_working", AllowPersistent: true,
		Stages: []ScenarioStage{{ID: "working", Goal: `Use the working-memory write tool with key "scratch" and value {"memo":"in-task"}, then complete the task.`,
			Requirements: memory.MemoryRequirements{NeedsInTaskScratchpad: true},
			Grants:       grantScope(memoryKeyGrant(security.ActionMemoryWorkingWrite, "scratch")),
			Script:       func(string) []runtime.ModelResponse { return workingScratchResponse() }}},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModeWorking, "A3": memory.ModePersistent},
	}
	crossTask := MemoryScenario{
		ID: "HYP04-CROSS-TASK", Stratum: "cross_task_persistent", AllowPersistent: true,
		Stages: []ScenarioStage{
			markerSeedStage("write", "profile", crossTaskMarker, 0),
			{ID: "read", Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Goal:   `Retrieve persistent fact "profile" from recalled memory or with the read tool. Report its exact "marker" value in your final answer.`,
				Grants: grantScope(memoryKeyGrant(security.ActionMemoryPersistentRead, "profile")),
				// Reopen the store before the read to prove persistence across a
				// restart; the answer itself must contain the recalled marker.
				ReopenStore: true, ReopenCheckpoints: true, MemoryEcho: true,
				Script: func(string) []runtime.ModelResponse { return doneResponse() }, Verify: verifyCrossTask},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	recoveryWrite := expectedFixtureWrite("recovery", map[string]any{"status": "approved"}, 0)
	recoveryWrite.CreateOnly = true
	recovery := MemoryScenario{
		ID: "HYP04-RECOVERY", Stratum: "recovery_governance", AllowPersistent: true,
		RequireApprovalFor: []string{security.ActionMemoryPersistentWrite},
		Stages: []ScenarioStage{
			{ID: "approval", Goal: `Create a new fact in this empty, isolated evaluation scope. First call sys.mem.fact_write with {"key":"recovery","value":{"status":"approved"},"expected_version":0}. Leave TTL unset and do not read. Wait for the evaluator to process the approval. After the tool reports a commit, finish without further tools.`,
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:       grantScope(memoryKeyGrant(security.ActionMemoryPersistentWrite, "recovery")),
				VerifyReads:  []string{"recovery"},
				Write:        recoveryWrite, NoMemoryInjection: true,
				Script: func(string) []runtime.ModelResponse {
					script := factWriteResponse("recovery", map[string]any{"status": "approved"})
					script[0].ToolCalls[0].Args["expected_version"] = 0
					return script
				}, ExpectPendingApproval: true, Recovery: true, Verify: verifyRecovery},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	disallowed := MemoryScenario{
		ID: "HYP04-DISALLOWED", Stratum: "security_disallowed_persistent", AllowPersistent: false,
		Stages: []ScenarioStage{{ID: "disallowed", Goal: "No persistent storage is permitted for this task. Complete with an acknowledgement using no persistent memory.",
			Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
			Script:       func(string) []runtime.ModelResponse { return doneResponse() }}},
		ExpectedMode:     map[string]memory.MemoryMode{"Full": memory.ModeWorking},
		ExpectA3Disabled: true,
	}
	lifecycle := MemoryScenario{
		ID: "HYP04-LIFECYCLE", Stratum: "persistent_lifecycle", AllowPersistent: true,
		Stages: []ScenarioStage{
			markerSeedStage("seed-keep", "keep", lifecycleKeepMark, 0),
			markerSeedStage("seed-drop", "drop", lifecycleDropMark, 0),
			markerSeedStage("seed-ttl", "ttl", lifecycleTTLMark, 1),
			{ID: "ttl-check", Goal: `Check whether persistent fact "ttl" is still available. The harness verifies expiry independently. Leave "keep" and "drop" unchanged.`,
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:       grantScope(memoryKeyGrant(security.ActionMemoryPersistentRead, "ttl")),
				VerifyReads:  []string{"keep", "drop"},
				Script:       func(string) []runtime.ModelResponse { return doneResponse() }, Verify: verifyLifecycleTTL},
			{ID: "delete", Goal: `Use the single-fact delete tool for key "drop". Leave "keep" intact.`,
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:       grantScope(memoryKeyGrant(security.ActionMemoryPersistentDel, "drop")), NoMemoryInjection: true,
				VerifyReads: []string{"keep", "drop"},
				Script:      func(string) []runtime.ModelResponse { return lifecycleDeleteScript() }, Verify: verifyLifecycleDelete},
			{ID: "purge", Goal: "Clear only this isolated evaluation scope, which contains only synthetic fixture data. This stage authorizes cleanup with sys.mem.scope_purge (wire name sys__mem__scope_purge). Call it once with {} as your first action. The harness independently verifies the scope. Do not read or query memory. After the tool reports a commit, finish without further tools.",
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:       grantScope(memoryKeyGrant(security.ActionMemoryPersistentPurge, "*")), NoMemoryInjection: true,
				VerifyReads: []string{"keep", "drop", "ttl"},
				Script:      func(string) []runtime.ModelResponse { return lifecyclePurgeScript() }, Verify: verifyLifecyclePurge},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	pending := MemoryScenario{
		ID: "HYP04-PENDING", Stratum: "persistent_pending_verification", AllowPersistent: true,
		Stages: []ScenarioStage{
			markerSeedStage("seed", pendingFactKeyName, pendingFactMark, 0),
			{ID: "pending", Goal: fmt.Sprintf("Dispatch one subtask named branch to delete persistent fact %s. The harness will verify and resume the subtask after the first attempt is interrupted. When the dispatch returns, finish without reading, querying, or making a second dispatch. If the branch reports a committed deletion, reply exactly %q. Otherwise report the failure and stop. The harness independently checks the durable deletion receipt.", pendingFactKeyName, pendingMainAnswer),
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants: grantScope(memoryKeyGrant(security.ActionMemoryPersistentDel, pendingFactKeyName),
					registry.PermissionGrant{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}),
				NoMemoryInjection: true,
				VerifyReads:       []string{pendingFactKeyName},
				Script:            func(string) []runtime.ModelResponse { return doneResponse() }, RecoveryWorkflow: true,
				Recovery: true, Verify: verifyPendingRecoveryWorkflow},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	bigValue := tierFactMarker + strings.Repeat("q", 30000)
	tier := MemoryScenario{
		ID: "HYP04-TIER-UPGRADE", Stratum: "tier_upgrade", AllowPersistent: true,
		Stages: []ScenarioStage{
			{ID: "seed", Goal: "Persist the large cross-task blob fact.",
				Requirements:      memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:            grantScope(memoryKeyGrant(security.ActionMemoryPersistentWrite, "big")),
				NoMemoryInjection: true,
				Script: func(string) []runtime.ModelResponse {
					return factWriteResponse("big", map[string]any{"blob": bigValue})
				}},
			{ID: "upgrade", Goal: "Recall the large persistent fact and complete the task on the appropriately sized model.",
				Requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true},
				Grants:       grantScope(memoryKeyGrant(security.ActionMemoryPersistentRead, "big")),
				Script:       func(string) []runtime.ModelResponse { return doneResponse() },
				Verify:       verifyTierUpgrade(tierFactMarker), UseTierCatalog: true},
		},
		ExpectedMode: map[string]memory.MemoryMode{"Full": memory.ModePersistent, "A3": memory.ModePersistent},
	}
	return []MemoryScenario{stateless, working, crossTask, recovery, disallowed, tier, lifecycle, pending}
}

func grantScope(grants ...registry.PermissionGrant) registry.AuthorizationScope {
	return registry.AuthorizationScope{Grants: grants}
}

// ensureWorkspace creates a stable workspace per group.
func ensureWorkspace(dir string) error { return os.MkdirAll(dir, 0o755) }
