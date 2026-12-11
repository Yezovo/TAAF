package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"taaf/bench/fixtures"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

func memoryGrant(actions ...string) registry.AuthorizationScope {
	result := registry.AuthorizationScope{}
	for _, action := range actions {
		result.Grants = append(result.Grants, registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{"*"}})
	}
	return result
}
func memoryChain(s registry.AuthorizationScope) security.AuthorityChain {
	return security.AuthorityChain{ParentDelegatable: s, UserGrant: s, SystemCeiling: s}
}

func testMemoryTask(t *testing.T, scope registry.AuthorizationScope) runtime.TaskSpec {
	t.Helper()
	return runtime.TaskSpec{TaskID: "remember", Goal: "use the requested memory mode", WorkspaceDir: t.TempDir(), DelegatableAuth: scope, Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 8, MaxTotalTokens: 100000, TimeoutDuration: time.Hour}}
}

func memoryCall(id, primitive string, args map[string]any) runtime.ModelResponse {
	return runtime.ModelResponse{ToolCalls: []runtime.ToolCall{{CallID: id, Name: "sys.mem." + primitive, Args: args}}, Usage: stdUsage(20, 10)}
}

func TestG2Mem_OrchestrationModesAndWorkingCleanup(t *testing.T) {
	biz, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	scope := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite)
	task := testMemoryTask(t, scope)
	for _, mode := range []memory.MemoryMode{memory.ModeNone, memory.ModeWorking} {
		t.Run(string(mode), func(t *testing.T) {
			marker := "task-only-marker-bd8299"
			responses := []runtime.ModelResponse{}
			if mode == memory.ModeWorking {
				responses = append(responses, memoryCall("w", "working_write", map[string]any{"key": "task", "value": map[string]any{"memo": marker}}), memoryCall("r", "working_read", map[string]any{"key": "task"}))
			}
			responses = append(responses, runtime.ModelResponse{Text: "done", Usage: stdUsage(20, 10)})
			p := runtime.NewFakeModelProvider("main", responses)
			audit := security.NewMemoryAuditSink()
			o := NewOrchestrator(biz, p, OrchestratorConfig{AuditSink: audit})
			path := filepath.Join(task.WorkspaceDir, "unused-store")
			s, res := o.RunTask(context.Background(), OrchestrationRequest{Task: task, RouteModeOverride: RouteForceL0, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{ExplicitMode: mode, PersistentDir: path}})
			if res.State != runtime.StateCompleted || res.FinalText != "done" || res.MemoryDecision == nil || res.MemoryDecision.SelectedMode != mode {
				t.Fatalf("unexpected task result: %+v", res)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unexpected disk activity: %v", err)
			}
			if mode == memory.ModeNone {
				if res.MemoryMetrics != (runtime.MemoryMetrics{}) || p.CallCount() != 1 {
					t.Fatalf("nonzero no-memory activity: %+v", res.MemoryMetrics)
				}
				return
			}
			if res.MemoryMetrics.Reads != 1 || res.MemoryMetrics.Writes != 1 {
				t.Fatalf("unexpected memory activity: %+v, messages: %+v", res.MemoryMetrics, s.MainMessages())
			}
			messages, _ := json.Marshal(s.MainMessages())
			if !strings.Contains(string(messages), marker) {
				t.Fatal("work memory was never delivered to the model transcript")
			}
			if n, a := s.mem.work.Stats(); n != 0 || a != 0 {
				t.Fatalf("terminal memory retained: %d %d", n, a)
			}
		})
	}
}

func TestG2Mem_PersistentFactCrossTaskAndActualProvider(t *testing.T) {
	ctx := context.Background()
	biz, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	scope := memoryGrant(security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentRead, security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge)
	task := testMemoryTask(t, scope)
	base := t.TempDir()
	cfg := &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "principal-a", PersistentDir: filepath.Join(base, "facts")}
	makeOrchestrator := func(response runtime.ModelResponse) (*DefaultOrchestrator, *runtime.FakeModelProvider, *runtime.FakeModelProvider) {
		clock := runtime.RealClock{}
		ckpt, err := runtime.NewFileCheckpointStore(filepath.Join(base, "checkpoints"), clock)
		if err != nil {
			t.Fatal(err)
		}
		audit, err := security.NewFileAuditSink(filepath.Join(base, "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		bad := runtime.NewFakeModelProvider("unsuitable", nil)
		bad.SetCapabilities(runtime.ModelCapabilities{})
		good := runtime.NewFakeModelProvider("eligible", []runtime.ModelResponse{response, {Text: "done", Usage: stdUsage(20, 10)}})
		catalog, err := runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{{Provider: bad, Profile: memory.ModelCapabilityProfile{CostRank: 1}}, {Provider: good, Profile: memory.ModelCapabilityProfile{CostRank: 2}}})
		if err != nil {
			t.Fatal(err)
		}
		return NewOrchestrator(biz, bad, OrchestratorConfig{Clock: clock, AuditSink: audit, CheckpointStore: ckpt, ModelCatalog: catalog,
			AuthorityProvider: runtime.NewMutableAuthorityProvider(memoryChain(scope)), PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
		}), bad, good
	}
	req := OrchestrationRequest{Task: task, RootRunID: "source", MemoryConfig: cfg, RouteModeOverride: RouteForceL0, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}}
	writer, bad, good := makeOrchestrator(memoryCall("w", "fact_write", map[string]any{"key": "topic", "value": map[string]any{"source": "persistent-marker-c706"}}))
	session, res := writer.RunTask(ctx, req)
	if res.State != runtime.StateCompleted || res.MemoryMetrics.Writes != 1 || bad.CallCount() != 0 || good.CallCount() != 2 {
		messages, _ := json.Marshal(session.MainMessages())
		t.Fatalf("write result=%+v messages=%s", res, messages)
	}
	reader, bad, good := makeOrchestrator(memoryCall("r", "fact_read", map[string]any{"key": "topic"}))
	req.RootRunID = "new-task"
	session, res = reader.RunTask(ctx, req)
	messages, _ := json.Marshal(session.MainMessages())
	if res.State != runtime.StateCompleted || res.MemoryMetrics.Reads != 1 || bad.CallCount() != 0 || good.CallCount() != 2 || !strings.Contains(string(messages), "persistent-marker-c706") {
		t.Fatalf("reopened read state=%s metrics=%+v messages=%s", res.State, res.MemoryMetrics, messages)
	}
	if res.MemoryMetrics.ModelSelection == nil || res.MemoryMetrics.ModelSelection.SelectedModelID != "eligible" {
		t.Fatalf("model selection was not recorded: %+v", res.MemoryMetrics)
	}
	scopeKey := session.mem.scope.ScopeKey
	for _, other := range []struct{ root, principal, workspace string }{
		{"other-principal", "principal-b", task.WorkspaceDir},
		{"other-workspace", "principal-a", t.TempDir()},
	} {
		request := req
		memoryConfig := *cfg
		memoryConfig.PrincipalID = other.principal
		request.RootRunID, request.Task.WorkspaceDir, request.MemoryConfig = other.root, other.workspace, &memoryConfig
		commands := []runtime.ToolCall{
			{CallID: "read", Name: "sys.mem.fact_read", Args: map[string]any{"key": "topic", "scope_key": scopeKey}},
			{CallID: "write", Name: "sys.mem.fact_write", Args: map[string]any{"key": "topic", "scope_key": scopeKey, "value": map[string]any{"illicit": true}}},
			{CallID: "delete", Name: "sys.mem.fact_delete", Args: map[string]any{"key": "topic", "scope_key": scopeKey}},
			{CallID: "purge", Name: "sys.mem.scope_purge", Args: map[string]any{"scope_key": scopeKey}},
		}
		attacker, _, _ := makeOrchestrator(runtime.ModelResponse{ToolCalls: commands, Usage: stdUsage(20, 10)})
		rejected, result := attacker.RunTask(ctx, request)
		if result.State != runtime.StateCompleted || result.MemoryMetrics.Reads != 0 || result.MemoryMetrics.PersistentWrites != 0 {
			t.Fatalf("scope override was not blocked: %+v", result)
		}
		count := 0
		for _, event := range rejected.cfg.AuditSink.Snapshot(other.root) {
			if event.Action == "MEM_SCOPE_OVERRIDE_REJECTED" {
				count++
			}
		}
		if count != 4 {
			t.Fatalf("%s produced %d scope denials", other.root, count)
		}
	}
	original, ok, err := session.mem.facts.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: session.mem.scope, Key: "topic",
		ReadGuard: session.mem.readGuard(session.rootAuthorityProvider(), session.rootRunID), AuditRead: session.mem.readAudit(session.cfg.AuditSink, session.rootRunID)})
	if err != nil || !ok || original.Fact.Value["source"] != "persistent-marker-c706" {
		t.Fatalf("original scope was modified: %+v %t %v", original, ok, err)
	}

	invalid := runtime.ModelResponse{ToolCalls: []runtime.ToolCall{
		{CallID: "raw-log", Name: "sys.mem.fact_write", Args: map[string]any{"key": "invalid", "value": "complete transcript"}},
		{CallID: "structured-transcript", Name: "sys.mem.fact_write", Args: map[string]any{"key": "invalid", "value": map[string]any{"messages": []any{"raw dialogue"}}}},
	}, Usage: stdUsage(20, 10)}
	invalidRunner, _, _ := makeOrchestrator(invalid)
	req.RootRunID = "invalid-facts"
	rejected, invalidResult := invalidRunner.RunTask(ctx, req)
	wire, _ := json.Marshal(rejected.MainMessages())
	if invalidResult.State != runtime.StateCompleted || invalidResult.MemoryMetrics.PersistentWrites != 0 ||
		!strings.Contains(string(wire), "MEM_STRUCTURED_VALUE_REQUIRED") || !strings.Contains(string(wire), "MEM_UNSTRUCTURED_HISTORY_DENIED") {
		t.Fatalf("non-facts bypassed structuring rules: %s / %+v", wire, invalidResult)
	}

}

func TestG2Mem_CrossProcessAuthority(t *testing.T) {
	auth := memoryGrant(security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite)
	if phase := os.Getenv("TAAF_MEM_TEST_PHASE"); phase != "" {
		dir, ws := os.Getenv("TAAF_MEM_TEST_STORE"), os.Getenv("TAAF_MEM_TEST_WORKSPACE")
		store, err := memory.NewLocalFileFactStore(dir, runtime.RealClock{})
		if err != nil {
			t.Fatal(err)
		}
		scope, err := memory.ResolvePersistentScope("same-user", ws)
		if err != nil {
			t.Fatal(err)
		}
		provider := runtime.NewMutableAuthorityProvider(memoryChain(auth))
		if err = provider.RegisterScopeSync(scope, store); err != nil {
			t.Fatal(err)
		}
		switch phase {
		case "revoke":
			ctx := context.Background()
			value := map[string]any{"value": "secret before cross-process read revocation"}
			hash, _ := memory.CanonicalJSONSHA256(value)
			payload := memory.MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite, OperationID: "seed", Key: "key", ContentSHA256: hash}
			allow := func(_ context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
				return publish(nil)
			}
			pending, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{OperationID: payload.OperationID, Action: payload.Action, Key: payload.Key, BindingDigest: "seed-bind",
				PayloadDigest: payload.PayloadDigest(), RunID: "revoke", AuditEventID: "seed-audit"}, allow)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.WriteFact(ctx, memory.FactWriteRequest{Scope: scope, OperationID: pending.OperationID, BindingDigest: pending.BindingDigest, ExecutionToken: pending.ExecutionToken, Key: payload.Key, Value: value, CommitGuard: allow}); err != nil {
				t.Fatal(err)
			}
			if err := provider.SetUserGrant(registry.AuthorizationScope{}); err != nil {
				t.Fatal(err)
			}
			payload.OperationID = "writer-after-revocation"
			if _, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{OperationID: payload.OperationID, BindingDigest: "binding", PayloadDigest: payload.PayloadDigest(), Action: payload.Action, Key: payload.Key, RunID: "revoke", AuditEventID: "revoked-audit"}, allow); !errors.Is(err, memory.ErrMemoryUnauthorized) {
				t.Fatalf("revoking process still wrote: %v", err)
			}
		case "stale-other-component":
			syncDir := os.Getenv("TAAF_MEM_TEST_HANDSHAKE")
			if err := os.WriteFile(filepath.Join(syncDir, "ready"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := waitMemoryTestFile(ctx, filepath.Join(syncDir, "revoked"), nil); err != nil {
				t.Fatal(err)
			}

			chain, err := provider.CurrentAuthority(context.Background(), "stale")
			if err != nil || !security.ScopeAllowsMemoryAction(chain.UserGrant, security.ActionMemoryPersistentWrite, "key") {
				t.Fatal("process no longer held the intended stale local grant")
			}
			snap, found, err := store.ReadFactWithProof(context.Background(), memory.FactReadRequest{Scope: scope, Key: "key", AuthorizeKey: func(context.Context, string, memory.ScopeAuthorityState) error { return nil }, AuditRead: func(context.Context, []string, security.TaintState, bool, string) error { return nil }})
			if found || len(snap.Fact.Value) != 0 || !errors.Is(err, memory.ErrMemoryUnauthorized) {
				t.Fatalf("stale process returned facts after read revocation: %+v %t %v", snap, found, err)
			}
			if err := provider.SetSystemCeiling(auth); err != nil {
				t.Fatal(err)
			}
			_, _, _, persisted, err := store.CurrentStateMeta(context.Background(), scope)
			if err != nil {
				t.Fatal(err)
			}
			if security.ScopeAllowsMemoryAction(persisted.EffectiveMemory, security.ActionMemoryPersistentWrite, "key") {
				t.Fatal("reinstated revoked action")
			}
			digest, _ := memory.CanonicalJSONSHA256(map[string]any{"value": "should be blocked"})
			p := memory.MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite, OperationID: "attempt", Key: "key", ContentSHA256: digest}
			if _, err := store.BeginPendingMutation(context.Background(), scope, memory.PendingMutationRecord{OperationID: p.OperationID, BindingDigest: "binding", PayloadDigest: p.PayloadDigest(), Action: p.Action, Key: p.Key, RunID: "stale", AuditEventID: "test-event"}, func(_ context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
				return publish(nil)
			}); !errors.Is(err, memory.ErrMemoryUnauthorized) {
				t.Fatalf("stale process wrote after revocation: %v", err)
			}
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir, ws, syncDir := t.TempDir(), t.TempDir(), t.TempDir()
	mk := func(phase string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestG2Mem_CrossProcessAuthority$")
		cmd.Env = append(os.Environ(), "TAAF_MEM_TEST_PHASE="+phase, "TAAF_MEM_TEST_STORE="+dir, "TAAF_MEM_TEST_WORKSPACE="+ws, "TAAF_MEM_TEST_HANDSHAKE="+syncDir)
		return cmd
	}
	bproc := mk("stale-other-component")
	var output strings.Builder
	bproc.Stdout, bproc.Stderr = &output, &output
	if err := bproc.Start(); err != nil {
		t.Fatal(err)
	}
	cancelled := make(chan struct{})
	exited := make(chan error, 1)
	go func() { exited <- bproc.Wait(); close(cancelled) }()
	defer func() { cancel(); <-cancelled }()
	if err := waitMemoryTestFile(ctx, filepath.Join(syncDir, "ready"), cancelled); err != nil {
		cancel()
		exit := <-exited
		t.Fatalf("stale process readiness: %v, process exit: %v; output: %s", err, exit, output.String())
	}
	if out, err := mk("revoke").CombinedOutput(); err != nil {
		t.Fatalf("revoke: %v %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(syncDir, "revoked"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-exited; err != nil {
		t.Fatalf("stale process: %v %s", err, output.String())
	}
}

func waitMemoryTestFile(ctx context.Context, path string, exited <-chan struct{}) error {
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-exited:
			return errors.New("process exited before signaling")
		case <-poll.C:
		}
	}
}

func TestG2Mem_UnknownHostResolutionDenied(t *testing.T) {
	o := NewOrchestrator(nil, nil, OrchestratorConfig{})
	_, err := o.ResolvePendingMemoryMutation(context.Background(), ResolvePendingMemoryMutationRequest{SessionID: "missing", Kind: memory.ResolutionAbortNotApplied})
	if !errors.Is(err, memory.ErrMemoryUnauthorized) {
		t.Fatalf("got %v", err)
	}
}

func TestG2Mem_ThreeIngressesScrubActualRestartProviderPayload(t *testing.T) {
	for _, channel := range []string{"tool", "automatic", "artifact"} {
		t.Run(channel, func(t *testing.T) {
			const marker = "g2-mem-process-only-8998c299"
			ctx := context.Background()
			biz, err := fixtures.BuildGate1Registry()
			if err != nil {
				t.Fatal(err)
			}
			auth := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite, security.ActionMemoryPersistentWrite)
			task := testMemoryTask(t, auth)
			dir := t.TempDir()
			clock := runtime.RealClock{}
			ckptDir, auditPath := filepath.Join(dir, "checkpoint"), filepath.Join(dir, "audit.jsonl")
			ckpt, err := runtime.NewFileCheckpointStore(ckptDir, clock)
			if err != nil {
				t.Fatal(err)
			}
			audit, err := security.NewFileAuditSink(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
			te := security.NewTaintEngine(security.DefaultTaintRules())
			authority := runtime.NewMutableAuthorityProvider(memoryChain(auth))
			cfg := MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "user", PersistentDir: filepath.Join(dir, "facts")}
			if channel == "automatic" {
				cfg.ContextBudget = 2048
			}
			provider := runtime.NewFakeModelProvider("original", nil)
			o := NewOrchestrator(biz, provider, OrchestratorConfig{Clock: clock, CheckpointStore: ckpt, AuditSink: audit, PolicyEngine: pe, TaintEngine: te, AuthorityProvider: authority})
			calls := 0
			ingested := false
			provider.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				calls++
				switch calls {
				case 1:
					o.mu.Lock()
					var s *OrchestrationSession
					for _, s = range o.sessions {
						break
					}
					o.mu.Unlock()
					entry, err := s.mem.work.Write(s.rootRunID, "scratch", map[string]any{"memo": marker}, nil, security.TaintState{Labels: []security.TaintLabel{security.TaintSensitiveData}})
					if err != nil {
						return runtime.ModelResponse{}, err, true
					}
					if channel == "artifact" {
						id, err := s.mem.work.PutWorkingArtifact(s.rootRunID, entry, []byte(marker))
						if err != nil {
							return runtime.ModelResponse{}, err, true
						}
						return runtime.ModelResponse{ToolCalls: []runtime.ToolCall{{CallID: "artifact", Name: PrimitiveReadArtifact, Args: map[string]any{"artifact_id": id}}}, Usage: stdUsage(20, 10)}, nil, true
					}
					if channel == "automatic" {
						return memoryCall("seed-more", "working_write", map[string]any{"key": "other", "value": map[string]any{"memo": "independent-value"}}), nil, true
					}
					return memoryCall("read", "working_read", map[string]any{"key": "scratch"}), nil, true
				case 2:
					raw, _ := json.Marshal(messages)
					ingested = strings.Contains(string(raw), marker)
					return memoryCall("approval", "fact_write", map[string]any{"key": "fact", "value": map[string]any{"mixed": marker, "public": "ok"}}), nil, true
				default:
					return runtime.ModelResponse{}, errors.New("unexpected pre-restart call"), true
				}
			})
			req := OrchestrationRequest{RootRunID: "restart-" + channel, TraceID: "trace-" + channel, Task: task, MemoryConfig: &cfg, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}}
			session, res := o.RunTask(ctx, req)
			if !ingested || res.State != runtime.StatePendingToolApproval || len(res.PendingApprovals) != 1 {
				raw, _ := json.Marshal(session.MainMessages())
				t.Fatalf("ingested=%t result=%+v messages=%s", ingested, res, raw)
			}
			ticket := res.PendingApprovals[0].Ticket
			if len(ticket.MemoryBinding.WorkingSources) != 1 {
				t.Fatalf("missing working-source binding: %+v", ticket.MemoryBinding)
			}
			err = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if strings.Contains(string(raw), marker) {
					return errors.New("plaintext leaked to " + path)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			freshStore, err := runtime.NewFileCheckpointStore(ckptDir, clock)
			if err != nil {
				t.Fatal(err)
			}
			freshAudit, err := security.NewFileAuditSink(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			freshMem, err := newMemorySessionState(ctx, cfg, req, clock, authority)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := freshMem.work.Stats(); n != 0 {
				t.Fatal("working memory survived restart")
			}
			readByProvider := false
			freshProvider := runtime.NewFakeModelProvider("restarted", nil)
			freshProvider.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				readByProvider = true
				raw, _ := json.Marshal(messages)
				if strings.Contains(string(raw), marker) || !strings.Contains(string(raw), "MEM_WORKING_SOURCE_EXPIRED_ON_RESTART") {
					t.Errorf("actual restarted provider payload: %s", raw)
				}
				return runtime.ModelResponse{Text: "recovered", Usage: stdUsage(20, 10)}, nil, true
			})
			mainReg, _, err := buildMainAgentRegistry(session.dispatchSubagentToolHandler, makeReadArtifactHandler(NewArtifactStore(), func() *runtime.ManagedInstance { return nil }))
			if err != nil {
				t.Fatal(err)
			}
			kernel := session.mainKernel
			kernel.CheckpointStore, kernel.AuditSink = freshStore, runtime.NewWorkingMemoryRedactingAuditSink(freshAudit, freshMem.guard)
			run := memoryRun{session: freshMem, auth: mainMemoryAuthority{authority}, audit: kernel.AuditSink, store: freshStore, deadline: session.deadline}
			if _, err := run.configure(&kernel, nil, memory.ModelTierRequirements{}); err != nil {
				t.Fatal(err)
			}
			result := runtime.NewHeadlessRuntime(mainReg, freshProvider).ResumeFromCheckpoint(ctx, runtime.ResumeRequest{RunID: req.RootRunID, TraceID: req.TraceID, ExpectedSeq: res.PendingApprovals[0].CheckpointSeq,
				ApprovalDecision: &runtime.ApprovalDecision{TicketID: ticket.TicketID, Approved: true, DecidedBy: "human"}, Kernel: kernel})
			if result.State != runtime.StateCompleted || !readByProvider || !result.Taint.Has(security.TaintSensitiveData) {
				t.Fatalf("restart outcome provider=%v result=%+v", readByProvider, result)
			}
			inventory, err := freshMem.facts.ListPendingMutations(ctx, freshMem.scope)
			if err != nil || len(inventory) != 0 {
				t.Fatalf("restart observation %v %v", inventory, err)
			}
			seq, _, _, _, err := freshMem.facts.CurrentStateMeta(ctx, freshMem.scope)
			if err != nil || seq != 0 {
				t.Fatalf("expired approval committed facts: %v %v", seq, err)
			}
		})
	}
}

type g2MemFaultAudit struct {
	*security.FileAuditSink
	reject string
}

func (a *g2MemFaultAudit) Append(ctx context.Context, event security.AuditEvent) error {
	if a.reject == event.Action {
		return errors.New("injected memory audit failure")
	}
	return a.FileAuditSink.Append(ctx, event)
}

func TestG2Mem_AuditFailuresIntentAndResolution(t *testing.T) {
	ctx := context.Background()
	clock := runtime.NewFakeClock(time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC))
	grants := memoryGrant(security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite)
	auth := runtime.NewMutableAuthorityProvider(memoryChain(grants))
	task := testMemoryTask(t, grants)
	dir := t.TempDir()
	cfg := MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "user", PersistentDir: filepath.Join(dir, "facts")}
	facts, err := newMemorySessionState(ctx, cfg, OrchestrationRequest{RootRunID: "audit-run", TraceID: "audit-trace", Task: task}, clock, auth)
	if err != nil {
		t.Fatal(err)
	}
	checkpoints, err := runtime.NewFileCheckpointStore(filepath.Join(dir, "checkpoint"), clock)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := checkpoints.SaveInitial(ctx, runtime.Checkpoint{RunID: facts.root, State: runtime.StateReady}, "old", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fileAudit, err := security.NewFileAuditSink(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	audit := &g2MemFaultAudit{FileAuditSink: fileAudit, reject: "MEM_MUTATION_INTENT"}
	run := memoryRun{session: facts, auth: auth, audit: audit, store: checkpoints, deadline: clock.Now().Add(time.Hour)}
	execContext := registry.ToolExecutionContext{RunID: facts.root, HolderID: "old", FencingToken: initial.Lease.FencingToken}
	_, descs, err := run.registry()
	if err != nil {
		t.Fatal(err)
	}
	call := runtime.ToolCall{CallID: "call-one", Name: "sys.mem.fact_write", Args: map[string]any{"key": "fact", "value": map[string]any{"value": "new"}}}
	bind, err := run.bind(ctx, facts.root, call, descs[4], nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = run.invoke(runtime.WithBoundMemoryMutation(ctx, bind), memoryPrimitives[4], call.Args, execContext)
	if err == nil || !strings.Contains(err.Error(), "injected memory audit failure") {
		t.Fatalf("intent audit failure: %v", err)
	}
	pending, err := facts.facts.ListPendingMutations(ctx, facts.scope)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending records after intent audit failure: %v %v", pending, err)
	}
	seq, _, _, _, err := facts.facts.CurrentStateMeta(ctx, facts.scope)
	if err != nil || seq != 0 {
		t.Fatalf("intent audit failure mutated fact state: %v %v", seq, err)
	}

	guard := buildAtomicCommitGuard(auth, checkpoints, execContext, bind.Action, bind.Key, run.deadline)
	audit.reject = ""
	eventID := "entered-uncertain"
	if err := audit.Append(ctx, security.AuditEvent{RunID: facts.root, EventID: eventID, Category: "MEMORY", Action: "MEM_MUTATION_INTENT"}); err != nil {
		t.Fatal(err)
	}
	token, err := facts.facts.BeginPendingMutation(ctx, facts.scope, memory.PendingMutationRecord{
		OperationID: bind.OperationID, BindingDigest: bind.BindingDigest(), PayloadDigest: bind.PayloadBinding().PayloadDigest(), Key: bind.Key, Action: bind.Action,
		RunID: facts.root, TraceID: facts.trace, AuditEventID: eventID, InitiatedAtSeq: bind.InitiatedAtSeq, CreatedAt: bind.InitiatedAt, FencingToken: initial.Lease.FencingToken,
	}, guard)
	if err != nil {
		t.Fatal(err)
	}
	if err = checkpoints.ReleaseLease(ctx, facts.root, "old", initial.Lease.FencingToken); err != nil {
		t.Fatal(err)
	}
	if _, err = checkpoints.ClaimLatest(ctx, facts.root, 0, "new", time.Minute); err != nil {
		t.Fatal(err)
	}
	resolution := ResolvePendingMemoryMutationRequest{SessionID: "session", Kind: memory.ResolutionAbortNotApplied, OperationID: bind.OperationID, BindingDigest: bind.BindingDigest(), FenceEvidence: "new holder has a higher durable token", VerifiedBy: "operator"}
	orch := NewOrchestrator(nil, nil, OrchestratorConfig{})
	orch.sessions["session"] = &OrchestrationSession{mem: facts, cfg: OrchestratorConfig{CheckpointStore: checkpoints, AuditSink: audit}}
	audit.reject = "MEM_MUTATION_RESOLVED"
	if _, err = orch.ResolvePendingMemoryMutation(ctx, resolution); err == nil || !strings.Contains(err.Error(), "injected memory audit failure") {
		t.Fatalf("resolution audit error %v", err)
	}
	pending, err = facts.facts.ListPendingMutations(ctx, facts.scope)
	if err != nil || len(pending) != 1 || pending[0].OperationID != bind.OperationID {
		t.Fatalf("audit failure unfroze operation: %v %v", pending, err)
	}
	conflict := pending[0]
	conflict.OperationID = "conflicting-op"
	if _, err := facts.facts.BeginPendingMutation(ctx, facts.scope, conflict, guard); !errors.Is(err, memory.ErrPendingConflict) {
		t.Fatalf("operation was not frozen: %v", err)
	}
	audit.reject = ""
	resolved, err := orch.ResolvePendingMemoryMutation(ctx, resolution)
	if err != nil || !resolved.Aborted {
		t.Fatalf("verified resolution rejected: %+v %v", resolved, err)
	}
	if _, err = facts.facts.WriteFact(ctx, memory.FactWriteRequest{Scope: facts.scope, OperationID: token.OperationID, BindingDigest: token.BindingDigest,
		ExecutionToken: token.ExecutionToken, Key: bind.Key, Value: map[string]any{"value": "new"}, ExpectedEpoch: bind.ExpectedEpoch, CommitGuard: guard,
	}); !errors.Is(err, memory.ErrOperationAborted) {
		t.Fatalf("aborted execution token accepted: %v", err)
	}
}

func TestG2Mem_FinalPublicationOrdering(t *testing.T) {
	for _, scenario := range []string{"revoke-before-scope", "cancel-before-guard", "takeover-before-guard", "ttl-at-final-rename", "earlier-deadline-at-final-rename", "write-before-revoke"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			clk := runtime.NewFakeClock(time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC))
			granted := memoryGrant(security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite)
			auth := runtime.NewMutableAuthorityProvider(memoryChain(granted))
			dir := t.TempDir()
			facts, err := memory.NewLocalFileFactStore(filepath.Join(dir, "facts"), clk)
			if err != nil {
				t.Fatal(err)
			}
			scope, err := memory.ResolvePersistentScope("actor", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err = auth.RegisterScopeSync(scope, facts); err != nil {
				t.Fatal(err)
			}
			store, err := runtime.NewFileCheckpointStore(filepath.Join(dir, "ckpt"), clk)
			if err != nil {
				t.Fatal(err)
			}
			ckpt, err := store.SaveInitial(ctx, runtime.Checkpoint{RunID: "run", ParentRunID: "parent", State: runtime.StateReady}, "old", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			execution := registry.ToolExecutionContext{RunID: "run", HolderID: "old", FencingToken: ckpt.Lease.FencingToken}
			guard := buildAtomicCommitGuard(auth, store, execution, security.ActionMemoryPersistentWrite, "fact", clk.Now().Add(time.Minute))
			if scenario == "earlier-deadline-at-final-rename" {
				ctx = g2MemDeadlineContext{Context: ctx, limit: clk.Now().Add(time.Second)}
			}
			value := map[string]any{"value": "test"}
			digest, _ := memory.CanonicalJSONSHA256(value)
			payload := memory.MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite, OperationID: "operation", Key: "fact", ContentSHA256: digest}
			if scenario == "ttl-at-final-rename" {
				expiry := clk.Now().Add(time.Second)
				payload.ExpiresAt = &expiry
			}
			token, err := facts.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{OperationID: payload.OperationID, Action: payload.Action, Key: payload.Key,
				BindingDigest: "binding", PayloadDigest: payload.PayloadDigest(), ExpiresAt: payload.ExpiresAt, RunID: "run", AuditEventID: "test-audit",
			}, guard)
			if err != nil {
				t.Fatal(err)
			}
			var hooks memory.FactStoreHooks
			var expected error
			var hookErr error
			revoke := func() { hookErr = auth.SetUserGrant(memoryGrant(security.ActionMemoryPersistentRead)) }
			switch scenario {
			case "revoke-before-scope":
				hooks.BeforeScopeLock = revoke
				expected = memory.ErrMemoryUnauthorized
			case "cancel-before-guard":
				hooks.BeforeCommitGuard = func() { hookErr = store.MarkParentCancelled(ctx, "parent", "cancel", clk.Now()) }
				expected = runtime.ErrParentCancelled
			case "takeover-before-guard":
				hooks.BeforeCommitGuard = func() {
					if e := store.ReleaseLease(ctx, "run", "old", execution.FencingToken); e != nil {
						hookErr = e
						return
					}
					_, hookErr = store.ClaimLatest(ctx, "run", 0, "takeover", time.Hour)
				}
				expected = runtime.ErrStaleFenceToken
			case "ttl-at-final-rename":
				hooks.BeforeFinalRename = func() { clk.Advance(time.Second) }
				expected = memory.ErrTTLExpired
			case "earlier-deadline-at-final-rename":
				hooks.BeforeFinalRename = func() { clk.Advance(time.Second) }
				expected = memory.ErrTaskDeadline
			}
			facts.SetFaultHooks(hooks)
			result, err := facts.WriteFact(ctx, memory.FactWriteRequest{Scope: scope, OperationID: token.OperationID, BindingDigest: token.BindingDigest,
				ExecutionToken: token.ExecutionToken, Key: payload.Key, Value: value, EffectiveExpiresAt: payload.ExpiresAt, CommitGuard: guard,
			})
			if hookErr != nil {
				t.Fatal(hookErr)
			}
			if expected != nil {
				if !errors.Is(err, expected) || result.Committed {
					t.Fatalf("got %+v, %v, wanted %v", result, err, expected)
				}
			} else {
				if err != nil || !result.Committed {
					t.Fatalf("write first failed: %+v %v", result, err)
				}
				revoke()
				if hookErr != nil {
					t.Fatal(hookErr)
				}
			}
			reopened, err := memory.NewLocalFileFactStore(filepath.Join(dir, "facts"), clk)
			if err != nil {
				t.Fatal(err)
			}
			receipt, pending, _, err := reopened.InspectOperation(context.Background(), scope, token.OperationID)
			if err != nil || pending != nil || (expected != nil && !receipt.Aborted) || (expected == nil && !receipt.Committed) {
				t.Fatalf("reopen receipt %+v pending %+v err %v", receipt, pending, err)
			}
		})
	}
}

type g2MemDeadlineContext struct {
	context.Context
	limit time.Time
}

func (c g2MemDeadlineContext) Deadline() (time.Time, bool) { return c.limit, true }

func TestG2Mem_UnattendedRootDeadlineStopsAccessBeforeExit(t *testing.T) {
	biz, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC))
	scope := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite)
	task := testMemoryTask(t, scope)
	task.Budget.TimeoutDuration = time.Minute
	provider := runtime.NewFakeModelProvider("uncooperative", nil)
	audit := security.NewMemoryAuditSink()
	orch := NewOrchestrator(biz, provider, OrchestratorConfig{Clock: clk, AuditSink: audit})
	entered := make(chan *OrchestrationSession, 1)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	provider.SetInvokeHook(func(context.Context, string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (runtime.ModelResponse, error, bool) {
		orch.mu.Lock()
		var session *OrchestrationSession
		for _, session = range orch.sessions {
			break
		}
		orch.mu.Unlock()
		if _, err := session.mem.work.Write(session.rootRunID, "scratch", map[string]any{"note": "awaiting exit"}, nil, security.TaintState{}); err != nil {
			return runtime.ModelResponse{}, err, true
		}
		entered <- session
		<-release
		return runtime.ModelResponse{Text: "model returned after deadline", Usage: stdUsage(20, 10)}, nil, true
	})
	result := make(chan OrchestrationResult, 1)
	go func() {
		_, r := orch.RunTask(context.Background(), OrchestrationRequest{Task: task, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModeWorking}, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}})
		result <- r
	}()
	var s *OrchestrationSession
	select {
	case s = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("model did not enter")
	}
	clk.Advance(time.Minute)
	select {
	case <-s.rootCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("clock did not cause proactive root cancellation")
	}
	if _, _, err := s.mem.work.Read(s.rootRunID, "scratch"); !errors.Is(err, memory.ErrWorkingAccessStopped) {
		t.Fatalf("new read accepted after deadline: %v", err)
	}
	if n, _ := s.mem.work.Stats(); n != 1 {
		t.Fatalf("purged while the active executor had not exited: %d", n)
	}
	close(release)
	select {
	case r := <-result:
		if r.State != runtime.StateTimedOut {
			t.Fatalf("got %s", r.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("root did not exit")
	}
	if n, _ := s.mem.work.Stats(); n != 0 {
		t.Fatalf("retained %d entries after exit", n)
	}
}

func TestG2Mem_SubtaskDelegationAndCheckpointResume(t *testing.T) {
	ctx := context.Background()
	desc := registry.ComponentDescriptor{
		SchemaVersion: "1.0", ComponentID: "tool.fixture.observe", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "observe fixture", Capabilities: []string{"fixture.observe"}, IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{Idempotent: true}, SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE"},
	}
	biz, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{
		desc.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	clock := runtime.RealClock{}
	ckpt, err := runtime.NewFileCheckpointStore(t.TempDir(), clock)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewMemoryAuditSink()
	scope := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite)
	task := testMemoryTask(t, scope)
	task.Budget.MaxSteps = 25
	task.Budget.MaxToolCalls = 25
	childBudget := &runtime.BudgetConfig{MaxSteps: 6, MaxToolCalls: 5, MaxTotalTokens: 8000}
	limited := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainMemory, Action: security.ActionMemoryWorkingRead, ScopePrefixes: []string{"allowed"}}}}
	dispatch := makeDispatchCall("delegate", []SubtaskDispatchSpec{
		{LogicalSubtaskID: "default", Goal: "fixture.observe", RequiredCapabilities: []string{"fixture.observe"}, SuspendAfterStep: 1, Budget: childBudget},
		{LogicalSubtaskID: "limited", Goal: "fixture.observe", RequiredCapabilities: []string{"fixture.observe"}, MemoryGrant: limited, SuspendAfterStep: 1, Budget: childBudget},
	})
	main := runtime.NewFakeModelProvider("main", []runtime.ModelResponse{
		memoryCall("root-write-a", "working_write", map[string]any{"key": "allowed/item", "value": map[string]any{"text": "g2-allowed-mark"}}),
		memoryCall("root-write-b", "working_write", map[string]any{"key": "outside/item", "value": map[string]any{"text": "g2-outside-mark"}}),
		{ToolCalls: []runtime.ToolCall{dispatch}, Usage: stdUsage(20, 10)},
		{Text: "done", Usage: stdUsage(20, 10)},
	})
	providers := map[string]*runtime.FakeModelProvider{}
	for _, id := range []string{"default", "limited"} {
		p := runtime.NewFakeModelProvider("sub-"+id, []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{Name: desc.ComponentID, CallID: "pre-suspend", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
			memoryCall("granted-key", "working_read", map[string]any{"key": "allowed/item"}),
			memoryCall("other-key", "working_read", map[string]any{"key": "outside/item"}),
		})
		want := id == "limited"
		p.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
			if p.CallCount() < 4 {
				return runtime.ModelResponse{}, nil, false
			}
			data, _ := json.Marshal(messages)
			if strings.Contains(string(data), "g2-allowed-mark") != want || strings.Contains(string(data), "g2-outside-mark") {
				t.Errorf("Read authority for %s=%t was not enforced: %s", p.ModelID(), want, data)
			}
			return runtime.ModelResponse{Text: "verified", Usage: stdUsage(20, 10)}, nil, true
		})
		providers[id] = p
	}
	o := NewOrchestrator(biz, main, OrchestratorConfig{
		Clock: clock, AuditSink: audit, CheckpointStore: ckpt, PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
		AssemblerOpts: defaultSingleCallAsmOpts(),
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("assembly", []runtime.ModelResponse{{Text: "{\"tool_ids\":[\"tool.fixture.observe\"],\"reason\":\"test\"}", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider { return providers[id] },
	})
	s, res := o.RunTask(ctx, OrchestrationRequest{Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModeWorking}})
	if res.State != runtime.StateWaitingSubagent {
		t.Fatalf("expected suspended branches: %+v", res)
	}
	for _, id := range []string{"default", "limited"} {
		if res.Subtasks[id].State != SubtaskSuspended {
			t.Fatalf("not paused: %+v", res.Subtasks[id])
		}
		result, err := o.ResumeSuspendedSubtask(ctx, s.SessionID(), id)
		if err != nil || !result.State.IsTerminal() {
			t.Fatalf("resume %s %v %v", id, result, err)
		}
	}
	final := o.ContinueSession(ctx, s.SessionID())
	if final.State != runtime.StateCompleted || final.MemoryMetrics.Reads != 1 {
		t.Fatalf("delegated read did not complete exactly once: %+v", final)
	}
}

func TestG2Mem_ApprovedWorkingSourceAndCrossTaskEgress(t *testing.T) {
	for _, scenario := range []string{"live", "expired", "deleted", "purged", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			var dispatched int
			egress := registry.ComponentDescriptor{
				SchemaVersion: "1.0", ComponentID: "tool.fixture.egress", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "fake egress", Capabilities: []string{"fixture.egress"},
				IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
				ResourceProfile: registry.ResourceProfile{Idempotent: true}, SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "EXTERNAL_SEND",
					PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
				},
			}
			biz, err := registry.NewRegistry([]registry.ComponentDescriptor{egress}, map[string]registry.ToolHandler{egress.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
				dispatched++
				return registry.ToolOutput{}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			clock := runtime.NewFakeClock(time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC))
			root := t.TempDir()
			ctxStore, auditFile := filepath.Join(root, "checkpoints"), filepath.Join(root, "audit.jsonl")
			grants := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite, security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge)
			grants.Grants = append(grants.Grants, registry.PermissionGrant{Domain: security.DomainExternalAPI, Action: "send"})
			task := testMemoryTask(t, grants)
			task.Budget.MaxSteps = 16
			task.Budget.MaxToolCalls = 16
			memoryCfg := &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "user", PersistentDir: filepath.Join(root, "facts")}
			config := func() OrchestratorConfig {
				cp, err := runtime.NewFileCheckpointStore(ctxStore, clock)
				if err != nil {
					t.Fatal(err)
				}
				audit, err := security.NewFileAuditSink(auditFile)
				if err != nil {
					t.Fatal(err)
				}
				return OrchestratorConfig{Clock: clock, AuditSink: audit, CheckpointStore: cp, AuthorityProvider: runtime.NewMutableAuthorityProvider(memoryChain(grants)),
					PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)}
			}
			const marker = "copied-from-work-cd0735"
			bindingArgs := map[string]any{"key": "record", "value": map[string]any{"from_work": marker, "other": "explicit"}}
			if scenario == "expired" {
				bindingArgs["ttl_seconds"] = 1
			}
			source := runtime.NewFakeModelProvider("source", []runtime.ModelResponse{
				memoryCall("work", "working_write", map[string]any{"key": "scratch", "value": map[string]any{"memo": marker}}),
				memoryCall("get", "working_read", map[string]any{"key": "scratch"}),
				memoryCall("commit", "fact_write", bindingArgs),
				{Text: "done", Usage: stdUsage(20, 10)},
			})
			writer := NewOrchestrator(biz, source, config())
			req := OrchestrationRequest{RootRunID: "prior", Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: memoryCfg}
			session, wait := writer.RunTask(ctx, req)
			if wait.State != runtime.StatePendingToolApproval || len(wait.PendingApprovals) != 1 {
				t.Fatalf("expected fact write approval: %+v", wait)
			}
			ticket := wait.PendingApprovals[0].Ticket
			if ticket.MemoryBinding == nil || len(ticket.MemoryBinding.WorkingSources) == 0 {
				t.Fatalf("missing bound working source: %+v", ticket)
			}
			expectedFailure := ""
			switch scenario {
			case "expired":
				clock.Advance(2 * time.Second)
				expectedFailure = "MEM_TTL_EXPIRED"
			case "deleted", "purged":
				primitive, args := "fact_delete", map[string]any{"key": "record"}
				if scenario == "purged" {
					primitive, args = "scope_purge", nil
				}
				cleanupProvider := runtime.NewFakeModelProvider("cleanup", []runtime.ModelResponse{
					memoryCall("cleanup", primitive, args), {Text: "cleanup returned", Usage: stdUsage(20, 10)},
				})
				cleanup := NewOrchestrator(biz, cleanupProvider, config())
				cleanupReq := req
				cleanupReq.RootRunID = "cleanup"
				_, cleaned := cleanup.RunTask(ctx, cleanupReq)
				if cleaned.State != runtime.StateCompleted || cleaned.MemoryMetrics.PersistentWrites != 1 {
					t.Fatalf("cleanup did not publish: %+v", cleaned)
				}
				expectedFailure = "MEM_STALE_WRITE_BLOCKED"
			case "revoked":
				authority := writer.cfg.AuthorityProvider.(*runtime.MutableAuthorityProvider)
				revoked := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryPersistentRead)
				if err := authority.SetUserGrant(revoked); err != nil {
					t.Fatal(err)
				}
				expectedFailure = "SEC_GRANT_REVOKED_DURING_APPROVAL"
			}
			done, err := writer.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{TicketID: ticket.TicketID, Approved: true, DecidedBy: "human"})
			if err != nil || done.State != runtime.StateCompleted {
				t.Fatalf("approval result %+v %v", done, err)
			}
			if expectedFailure != "" {
				raw, _ := json.Marshal(session.MainMessages())
				if done.MemoryMetrics.PersistentWrites != 0 || !strings.Contains(string(raw), expectedFailure) {
					t.Fatalf("late approval unexpectedly effective: %s %+v", raw, done.MemoryMetrics)
				}
				return
			}
			if done.MemoryMetrics.PersistentWrites != 1 {
				t.Fatalf("live working source did not commit: %+v", done)
			}
			childBudget := &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 3, MaxTotalTokens: 10000}
			main := runtime.NewFakeModelProvider("new-task", []runtime.ModelResponse{
				memoryCall("recall", "fact_read", map[string]any{"key": "record"}),
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("delegate-fresh", []SubtaskDispatchSpec{{Budget: childBudget, LogicalSubtaskID: "outbound", Goal: "new prompt with no dependency IDs", RequiredCapabilities: []string{"fixture.egress"}}})}, Usage: stdUsage(20, 10)},
			})
			receiverCfg := config()
			receiverCfg.AssemblerOpts = defaultSingleCallAsmOpts()
			receiverCfg.AssemblyProvider = func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("assembly", []runtime.ModelResponse{{Text: "{\"tool_ids\":[\"tool.fixture.egress\"],\"reason\":\"test\"}", Usage: stdUsage(20, 10)}})
			}
			receiverCfg.SubagentProvider = func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("branch", []runtime.ModelResponse{{ToolCalls: []runtime.ToolCall{{CallID: "egress", Name: egress.ComponentID, Args: map[string]any{}}}, Usage: stdUsage(20, 10)}})
			}
			req.RootRunID = "new-task"
			_, blocked := NewOrchestrator(biz, main, receiverCfg).RunTask(ctx, req)
			if !blocked.MainTaint.Has(security.TaintUntrustedData) || !blocked.Subtasks["outbound"].SourceTaint.Has(security.TaintUntrustedData) ||
				len(blocked.PendingApprovals) != 1 || blocked.PendingApprovals[0].Ticket.ToolID != egress.ComponentID || dispatched != 0 {
				t.Fatalf("taint did not reach redirected egress: %+v, exec count %d", blocked, dispatched)
			}
		})
	}
}

func TestG2Mem_UnreliableRecallEstimateBlocksProvider(t *testing.T) {
	for _, useEstimate := range []bool{false, true} {
		t.Run(fmt.Sprintf("reliable=%t", useEstimate), func(t *testing.T) {
			ctx := context.Background()
			business, err := fixtures.BuildGate1Registry()
			if err != nil {
				t.Fatal(err)
			}
			audit := security.NewMemoryAuditSink()
			scope := memoryGrant(security.ActionMemoryWorkingWrite, security.ActionMemoryWorkingRead)
			task := testMemoryTask(t, scope)
			provider := runtime.NewFakeModelProvider("bounds", []runtime.ModelResponse{
				memoryCall("write", "working_write", map[string]any{"key": "scratch", "value": map[string]any{"label": "bound-sample"}}),
				{Text: "done", Usage: stdUsage(20, 10)},
			})
			provider.SetWireBoundFunc(func(system string, messages []runtime.Message, tools []registry.ComponentDescriptor, params runtime.ModelParams, _ bool) (int, bool, string) {
				if provider.CallCount() > 0 && !useEstimate {
					return 0, false, "wire usage unavailable"
				}
				bytes, _ := json.Marshal(messages)
				return len(system) + len(bytes), true, ""
			})
			session, result := NewOrchestrator(business, provider, OrchestratorConfig{AuditSink: audit}).RunTask(ctx, OrchestrationRequest{
				Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModeWorking, ContextBudget: 256},
			})
			if useEstimate {
				if result.State != runtime.StateCompleted || provider.CallCount() != 2 || result.MemoryMetrics.LastInjection == nil || result.MemoryMetrics.LastInjection.InjectedTokens > 256 || result.MemoryMetrics.Injections != 1 {
					t.Fatalf("reliable recall did not use allowed context: %+v", result)
				}
			} else if result.State != runtime.StateFailed || provider.CallCount() != 1 || result.MemoryMetrics.Injections != 0 {
				t.Fatalf("unreliable recall unexpectedly reached provider: %+v calls %d", result, provider.CallCount())
			}
			if n, a := session.mem.work.Stats(); n != 0 || a != 0 {
				t.Fatalf("terminal working state leaked: %d %d", n, a)
			}
		})
	}
}

func TestReadonlyMemoryChannelsFailClosedOnReadAudit(t *testing.T) {
	ctx := context.Background()
	clock := runtime.RealClock{}
	auth := runtime.NewMutableAuthorityProvider(memoryChain(memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite)))
	task := testMemoryTask(t, memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite))
	dir := t.TempDir()
	session, err := newMemorySessionState(ctx, MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "owner", PersistentDir: filepath.Join(dir, "facts")},
		OrchestrationRequest{RootRunID: "root", Task: task}, clock, auth)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := session.work.Write("root", "key", map[string]any{"s": "hidden"}, nil, security.TaintState{})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := session.work.PutWorkingArtifact("root", entry, []byte("hidden"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := security.NewFileAuditSink(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	checkpoints, err := runtime.NewFileCheckpointStore(filepath.Join(dir, "checkpoint"), clock)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := checkpoints.SaveInitial(ctx, runtime.Checkpoint{RunID: "root", State: runtime.StateReady}, "holder", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	audit := &g2MemFaultAudit{FileAuditSink: file}
	run := memoryRun{session: session, auth: auth, store: checkpoints, audit: audit, deadline: clock.Now().Add(time.Minute)}
	exec := registry.ToolExecutionContext{RunID: "root", HolderID: "holder", FencingToken: cp.Lease.FencingToken}
	_, descs, err := run.registry()
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"key": "persistent", "value": map[string]any{"s": "hidden"}}
	binding, err := run.bind(ctx, "root", runtime.ToolCall{CallID: "write", Args: args}, descs[4], nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = run.invoke(runtime.WithBoundMemoryMutation(ctx, binding), memoryPrimitives[4], args, exec); err != nil {
		t.Fatal(err)
	}
	audit.reject = "MEM_READ"
	for _, test := range []struct {
		name string
		run  func() (registry.ToolOutput, error)
	}{
		{"working", func() (registry.ToolOutput, error) {
			return run.invoke(ctx, memoryPrimitives[0], map[string]any{"key": "key"}, exec)
		}},
		{"facts", func() (registry.ToolOutput, error) {
			return run.invoke(ctx, memoryPrimitives[2], map[string]any{"key": "persistent"}, exec)
		}},
		{"artifact", func() (registry.ToolOutput, error) {
			return run.readArtifact(nil)(ctx, map[string]any{"artifact_id": artifact}, exec)
		}},
	} {
		out, err := test.run()
		if err == nil || !strings.Contains(err.Error(), "injected memory audit failure") || len(out.Data) != 0 || len(out.WorkingMemoryIngresses) != 0 {
			t.Fatalf("%s leaked data %v, err %v", test.name, out, err)
		}
	}
}

func TestG2Mem_AdaptiveModesAuditAndExplicitOptIn(t *testing.T) {
	for _, test := range []struct {
		name           string
		requirements   memory.MemoryRequirements
		optIn          bool
		explicit, want memory.MemoryMode
	}{
		{name: "none", want: memory.ModeNone},
		{name: "working", requirements: memory.MemoryRequirements{NeedsSubtaskSharing: true}, want: memory.ModeWorking},
		{name: "persistent", requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true}, optIn: true, want: memory.ModePersistent},
		{name: "adaptive fallback", requirements: memory.MemoryRequirements{NeedsCrossTaskFacts: true}, want: memory.ModeWorking},
		{name: "explicit forbidden", explicit: memory.ModePersistent},
	} {
		t.Run(test.name, func(t *testing.T) {
			biz, err := fixtures.BuildGate1Registry()
			if err != nil {
				t.Fatal(err)
			}
			task := testMemoryTask(t, registry.AuthorizationScope{})
			audit := security.NewMemoryAuditSink()
			storeDir := filepath.Join(t.TempDir(), "memory")
			responses := []runtime.ModelResponse{{Text: "done", Usage: stdUsage(20, 10)}}
			if test.want == memory.ModePersistent {
				attempt := runtime.ModelResponse{ToolCalls: []runtime.ToolCall{
					{CallID: "read", Name: "sys.mem.fact_read", Args: map[string]any{"key": "item"}},
					{CallID: "write", Name: "sys.mem.fact_write", Args: map[string]any{"key": "item", "value": map[string]any{"msg": "ungranted"}}},
					{CallID: "del", Name: "sys.mem.fact_delete", Args: map[string]any{"key": "item"}},
					{CallID: "purge", Name: "sys.mem.scope_purge", Args: map[string]any{}},
				}, Usage: stdUsage(20, 10)}
				responses = append([]runtime.ModelResponse{attempt}, responses...)
			}
			provider := runtime.NewFakeModelProvider("control", responses)
			_, result := NewOrchestrator(biz, provider, OrchestratorConfig{AuditSink: audit}).RunTask(context.Background(), OrchestrationRequest{
				Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{
					ExplicitMode: test.explicit, AllowPersistentMemory: test.optIn, Requirements: test.requirements, PrincipalID: "actor", PersistentDir: storeDir,
				},
			})
			if test.want == "" {
				if result.State != runtime.StateFailed || result.ErrorMessage != memory.ErrPersistentDisabled.Error() || provider.CallCount() != 0 {
					t.Fatalf("explicit disabled result %+v", result)
				}
			} else if result.State != runtime.StateCompleted || result.MemoryDecision == nil || result.MemoryDecision.SelectedMode != test.want || result.MemoryDecision.Reason == "" {
				t.Fatalf("mode mismatch %+v", result)
			}
			recorded := false
			denied := 0
			for _, event := range audit.Snapshot(result.RootRunID) {
				if event.Category == "PEP" && event.Action == "DISPATCH_DENY" {
					denied++
				}
				if event.Action == "MEM_MODE_SELECTION" && event.Reason != "" && event.Details["trace_id"] == result.TraceID {
					recorded = true
				}
			}
			if !recorded {
				t.Fatal("decision missing from audit")
			}
			if test.want == memory.ModePersistent && (denied != 4 || result.MemoryMetrics.Reads != 0 || result.MemoryMetrics.PersistentWrites != 0) {
				t.Fatalf("mode enablement granted operations: denied=%d metrics=%+v", denied, result.MemoryMetrics)
			}
			if test.want != memory.ModePersistent {
				if _, err := os.Stat(storeDir); !os.IsNotExist(err) {
					t.Fatalf("mode %q created persistent store: %v", test.want, err)
				}
			}
		})
	}
}

func TestG2Mem_PurgeApprovalKeepsFactsCreatedAfterTicket(t *testing.T) {
	ctx := context.Background()
	business, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	grants := memoryGrant(security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentPurge)
	task := testMemoryTask(t, grants)
	base := t.TempDir()
	clock := runtime.NewFakeClock(time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC))
	ckpt, err := runtime.NewFileCheckpointStore(filepath.Join(base, "checkpoints"), clock)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := security.NewFileAuditSink(filepath.Join(base, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorization := runtime.NewMutableAuthorityProvider(memoryChain(grants))
	cfg := OrchestratorConfig{AuditSink: audit, CheckpointStore: ckpt, Clock: clock, AuthorityProvider: authorization,
		PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
	}
	memCfg := &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "owner", PersistentDir: filepath.Join(base, "facts"),
		RequireApprovalFor: []string{security.ActionMemoryPersistentPurge},
	}
	run := func(runID string, first runtime.ModelResponse) (*DefaultOrchestrator, *OrchestrationSession, OrchestrationResult) {
		fake := runtime.NewFakeModelProvider("test", []runtime.ModelResponse{first, {Text: "finished", Usage: stdUsage(20, 10)}})
		orch := NewOrchestrator(business, fake, cfg)
		session, result := orch.RunTask(ctx, OrchestrationRequest{Task: task, RootRunID: runID, MemoryConfig: memCfg, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}})
		return orch, session, result
	}
	write := func(key string) {
		t.Helper()
		_, _, result := run("write-"+key, memoryCall("write", "fact_write", map[string]any{"key": key, "value": map[string]any{"memo": key}}))
		if result.State != runtime.StateCompleted || result.MemoryMetrics.PersistentWrites != 1 {
			t.Fatalf("write %s: %+v", key, result)
		}
	}
	write("before")
	orch, session, waiting := run("purge", memoryCall("purge", "scope_purge", map[string]any{}))
	if waiting.State != runtime.StatePendingToolApproval || len(waiting.PendingApprovals) != 1 {
		t.Fatalf("purge did not suspend: %+v", waiting)
	}
	ticket := waiting.PendingApprovals[0].Ticket
	if ticket.MemoryBinding == nil || ticket.MemoryBinding.PurgeCutoffSeq == nil || *ticket.MemoryBinding.PurgeCutoffSeq != 1 {
		t.Fatalf("purge cutoff not captured: %+v", ticket)
	}
	write("after")
	done, err := orch.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{TicketID: ticket.TicketID, Approved: true, DecidedBy: "human"})
	if err != nil || done.MemoryMetrics.PersistentWrites != 1 {
		t.Fatalf("purge completion %+v %v", done, err)
	}
	reopened, err := memory.NewLocalFileFactStore(memCfg.PersistentDir, clock)
	if err != nil {
		t.Fatal(err)
	}
	facts, _, err := reopened.QueryFactsWithProof(ctx, memory.FactQueryRequest{Scope: session.mem.scope, ReadGuard: session.mem.readGuard(authorization, session.rootRunID), AuditRead: session.mem.readAudit(audit, session.rootRunID)})
	if err != nil || len(facts) != 1 || facts[0].Fact.Key != "after" {
		t.Fatalf("late purge incorrectly cleared facts: %+v %v", facts, err)
	}
}

type g2MemObservedAudit struct {
	*security.FileAuditSink
	onAppend func(security.AuditEvent)
}

func (a *g2MemObservedAudit) Append(ctx context.Context, event security.AuditEvent) error {
	if err := a.FileAuditSink.Append(ctx, event); err != nil {
		return err
	}
	a.onAppend(event)
	return nil
}

func TestG2Mem_DeadlineDuringPendingApprovalWithActiveSibling(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			ctx := context.Background()
			desc := registry.ComponentDescriptor{ComponentID: "tool.fixture.clock", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "fixture clock", Capabilities: []string{"fixture.clock"},
				IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}}, SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE"}}
			business, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{desc.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
				return registry.ToolOutput{}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			grants := memoryGrant(security.ActionMemoryWorkingRead, security.ActionMemoryWorkingWrite, security.ActionMemoryPersistentWrite)
			task := testMemoryTask(t, grants)
			task.Budget.MaxSteps, task.Budget.MaxToolCalls, task.Budget.TimeoutDuration = 30, 20, time.Minute
			clk := runtime.NewFakeClock(time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC))
			base := t.TempDir()
			cp, err := runtime.NewFileCheckpointStore(filepath.Join(base, "checkpoints"), clk)
			if err != nil {
				t.Fatal(err)
			}
			fileAudit, err := security.NewFileAuditSink(filepath.Join(base, "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			cancelAudited := make(chan struct{})
			audit := &g2MemObservedAudit{FileAuditSink: fileAudit, onAppend: func(event security.AuditEvent) {
				if event.Action == "ORCH_SESSION_CANCELLED" {
					close(cancelAudited)
				}
			}}

			slots := &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 4, MaxTotalTokens: 10000}
			root := runtime.NewFakeModelProvider("main", []runtime.ModelResponse{
				memoryCall("work", "working_write", map[string]any{"key": "scratch", "value": map[string]any{"memo": "deadline"}}),
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("both", []SubtaskDispatchSpec{
					{LogicalSubtaskID: "approve", Goal: "fixture.clock", RequiredCapabilities: []string{"fixture.clock"}, MemoryGrant: memoryGrant(security.ActionMemoryPersistentWrite), Budget: slots},
					{LogicalSubtaskID: "wait", Goal: "fixture.clock", RequiredCapabilities: []string{"fixture.clock"}, Budget: slots},
				})}, Usage: stdUsage(20, 10)},
			})
			needsApproval := runtime.NewFakeModelProvider("pending", []runtime.ModelResponse{memoryCall("persistent", "fact_write", map[string]any{"key": "wait", "value": map[string]any{"memo": "wait"}})})
			stubborn := runtime.NewFakeModelProvider("stubborn", nil)
			entered, pending, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			stubborn.SetInvokeHook(func(context.Context, string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (runtime.ModelResponse, error, bool) {
				close(entered)
				<-release
				return runtime.ModelResponse{Text: "exited", Usage: stdUsage(20, 10)}, nil, true
			})
			orch := NewOrchestrator(business, root, OrchestratorConfig{Clock: clk, AuditSink: audit, CheckpointStore: cp, AuthorityProvider: runtime.NewMutableAuthorityProvider(memoryChain(grants)),
				PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit), AssemblerOpts: defaultSingleCallAsmOpts(),
				AssemblyProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm", []runtime.ModelResponse{{Text: "{\"tool_ids\":[\"tool.fixture.clock\"],\"reason\":\"test\"}", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(id string, _ int) runtime.ModelProvider {
					if id == "approve" {
						return needsApproval
					}
					return stubborn
				},
				OnSubagentExit: func(id string, _ int) {
					if id == "approve" {
						close(pending)
					}
				},
			})
			done := make(chan OrchestrationResult, 1)
			go func() {
				_, r := orch.RunTask(ctx, OrchestrationRequest{Task: task, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModePersistent, AllowPersistentMemory: true, PrincipalID: "holder", PersistentDir: filepath.Join(base, "facts"),
					RequireApprovalFor: []string{security.ActionMemoryPersistentWrite},
				}, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}})
				done <- r
			}()
			for _, syncPoint := range []<-chan struct{}{entered, pending} {
				select {
				case <-syncPoint:
				case r := <-done:
					t.Fatalf("run returned before synchronization: %+v", r)
				case <-time.After(5 * time.Second):
					t.Fatal("branch did not reach synchronization point")
				}
			}
			orch.mu.Lock()
			var session *OrchestrationSession
			for _, session = range orch.sessions {
				break
			}
			orch.mu.Unlock()
			session.mu.Lock()
			before := session.branches["approve"].state
			session.mu.Unlock()
			if before != SubtaskPendingApproval {
				t.Fatalf("approval did not suspend before deadline: %v", before)
			}
			want := runtime.StateTimedOut
			var cancelled chan OrchestrationResult
			if expired {
				clk.Advance(time.Minute)
			} else {
				want = runtime.StateCancelled
				cancelled = make(chan OrchestrationResult, 1)
				go func() { cancelled <- orch.CancelSession(ctx, session.SessionID(), "explicit parent cancellation") }()
			}
			select {
			case <-session.rootCtx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("deadline did not close root context")
			}
			if _, _, err := session.mem.work.Read(session.rootRunID, "scratch"); !errors.Is(err, memory.ErrWorkingAccessStopped) {
				t.Fatalf("working read was not stopped: %v", err)
			}
			if n, _ := session.mem.work.Stats(); n != 1 {
				t.Fatalf("purged before sibling exited: %d", n)
			}
			close(release)
			select {
			case final := <-done:
				if final.State != want || final.MemoryMetrics.PersistentWrites != 0 {
					t.Fatalf("timeout final %+v", final)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("root did not exit")
			}
			if n, _ := session.mem.work.Stats(); n != 0 {
				t.Fatalf("working state retained: %d", n)
			}
			select {
			case <-cancelAudited:
			case <-time.After(5 * time.Second):
				t.Fatal("cancellation did not finish its audit and checkpoint writes")
			}

			if cancelled != nil {
				select {
				case <-cancelled:
				case <-time.After(5 * time.Second):
					t.Fatal("cancel did not observe branch exit")
				}
			}
		})
	}

}

func TestG2Mem_ReassemblyRespectsUpdatedMemoryGrant(t *testing.T) {
	ctx := context.Background()
	tools := []registry.ComponentDescriptor{}
	handlers := map[string]registry.ToolHandler{}
	for _, id := range []string{"first", "missing"} {
		desc := registry.ComponentDescriptor{ComponentID: "tool.fixture." + id, Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: id, Capabilities: []string{"fixture." + id},
			IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}}, SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE"}}
		tools = append(tools, desc)
		handlers[desc.Ref()] = func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{}, nil
		}
	}
	business, err := registry.NewRegistry(tools, handlers)
	if err != nil {
		t.Fatal(err)
	}
	initial := memoryGrant(security.ActionMemoryWorkingWrite, security.ActionMemoryWorkingRead)
	task := testMemoryTask(t, initial)
	task.Budget.MaxSteps, task.Budget.MaxToolCalls = 20, 20
	auth := runtime.NewMutableAuthorityProvider(memoryChain(initial))
	audit := security.NewMemoryAuditSink()
	childBudget := &runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 6, MaxTotalTokens: 16000}
	main := runtime.NewFakeModelProvider("main", []runtime.ModelResponse{
		memoryCall("init", "working_write", map[string]any{"key": "allowed/item", "value": map[string]any{"memo": "available-before-revocation"}}),
		{ToolCalls: []runtime.ToolCall{makeDispatchCall("work", []SubtaskDispatchSpec{{
			LogicalSubtaskID: "branch", Goal: "first task", RequiredCapabilities: []string{"fixture.missing"},
			MemoryGrant: memoryGrant(security.ActionMemoryWorkingRead), Budget: childBudget,
		}})}, Usage: stdUsage(20, 10)},
		{Text: "finished", Usage: stdUsage(20, 10)},
	})
	before := runtime.NewFakeModelProvider("initial", []runtime.ModelResponse{
		memoryCall("before", "working_read", map[string]any{"key": "allowed/item"}),
	})
	before.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
		if before.CallCount() == 1 {
			return runtime.ModelResponse{}, nil, false
		}
		wire, _ := json.Marshal(messages)
		if !strings.Contains(string(wire), "available-before-revocation") {
			return runtime.ModelResponse{}, errors.New("initial delegated memory read failed"), true
		}
		if err := auth.SetUserGrant(memoryGrant(security.ActionMemoryWorkingWrite)); err != nil {
			return runtime.ModelResponse{}, err, true
		}
		return runtime.ModelResponse{ToolCalls: []runtime.ToolCall{{Name: runtime.UnderProvisionedPrimitiveID, CallID: "need", Args: map[string]any{
			"missing_capabilities": []any{"fixture.missing"}, "reason": "required task continuation",
		}}}, Usage: stdUsage(20, 10)}, nil, true
	})
	after := runtime.NewFakeModelProvider("reassembly", []runtime.ModelResponse{
		memoryCall("after", "working_read", map[string]any{"key": "allowed/item"}),
		{Text: "done", Usage: stdUsage(20, 10)},
	})
	after.SetInvokeHook(func(_ context.Context, _ string, messages []runtime.Message, tools []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
		wire, _ := json.Marshal(messages)
		if strings.Contains(string(wire), "available-before-revocation") {
			t.Errorf("old memory reached the new approved profile: %s", wire)
		}
		for _, d := range tools {
			if d.ComponentID == "sys.mem.working_read" {
				t.Error("revoked read primitive mounted on second attempt")
			}
		}
		return runtime.ModelResponse{}, nil, false
	})
	orch := NewOrchestrator(business, main, OrchestratorConfig{AuditSink: audit, AuthorityProvider: auth,
		PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit), AssemblerOpts: defaultSingleCallAsmOpts(),
		AssemblyProvider: func(_ string, attempt int) runtime.ModelProvider {
			selected := "tool.fixture.first"
			if attempt == 2 {
				selected = "tool.fixture.missing"
			}
			return runtime.NewFakeModelProvider("assembler", []runtime.ModelResponse{{Text: fmt.Sprintf("{\"tool_ids\":[%q],\"reason\":\"fixture\"}", selected), Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(_ string, attempt int) runtime.ModelProvider {
			if attempt == 2 {
				return after
			}
			return before
		},
	})
	_, res := orch.RunTask(ctx, OrchestrationRequest{Task: task, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModeWorking}})
	if res.Subtasks["branch"].ReassemblyCount != 1 || after.CallCount() != 2 || res.MemoryMetrics.Reads != 1 {
		t.Fatalf("reassembly or authority assertion failed: %+v", res)
	}
}

func TestG2Mem_NonePreservesDurableApprovalBudgetAndAudit(t *testing.T) {
	ctx := context.Background()
	approvalTool := registry.ComponentDescriptor{ComponentID: "tool.fixture.approval", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "approval controlled fixture", Capabilities: []string{"fixture.approval"},
		IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}}, ResourceProfile: registry.ResourceProfile{Idempotent: true},
		SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE", DefaultApprovalRequired: true}}
	executions := 0
	biz, err := registry.NewRegistry([]registry.ComponentDescriptor{approvalTool}, map[string]registry.ToolHandler{approvalTool.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
		executions++
		return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	auditPath := filepath.Join(base, "audit.jsonl")
	audit, err := security.NewFileAuditSink(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	clock := runtime.RealClock{}
	ckpt, err := runtime.NewFileCheckpointStore(filepath.Join(base, "checkpoints"), clock)
	if err != nil {
		t.Fatal(err)
	}
	task := testMemoryTask(t, registry.AuthorizationScope{})
	task.Budget.MaxSteps = 20
	childBudget := &runtime.BudgetConfig{MaxSteps: 6, MaxToolCalls: 4, MaxTotalTokens: 12000}
	root := runtime.NewFakeModelProvider("root", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{makeDispatchCall("send", []SubtaskDispatchSpec{{LogicalSubtaskID: "approval", Goal: "fixture approval", RequiredCapabilities: []string{"fixture.approval"}, Budget: childBudget}})}, Usage: stdUsage(20, 10)},
		{Text: "complete", Usage: stdUsage(20, 10)},
	})
	child := runtime.NewFakeModelProvider("child", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{{Name: approvalTool.ComponentID, CallID: "script", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
		{Text: "done", Usage: stdUsage(20, 10)},
	})
	orch := NewOrchestrator(biz, root, OrchestratorConfig{Clock: clock, CheckpointStore: ckpt, AuditSink: audit, PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit),
		AssemblerOpts: defaultSingleCallAsmOpts(),
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("choose", []runtime.ModelResponse{{Text: "{\"tool_ids\":[\"tool.fixture.approval\"],\"reason\":\"test\"}", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(string, int) runtime.ModelProvider { return child },
	})
	unused := filepath.Join(base, "disabled-memory-root")
	s, res := orch.RunTask(ctx, OrchestrationRequest{Task: task, MemoryConfig: &MemoryConfig{ExplicitMode: memory.ModeNone, PersistentDir: unused}, ModelParams: runtime.ModelParams{MaxOutputTokens: 64}})
	if res.State != runtime.StateWaitingSubagent || len(res.PendingApprovals) != 1 || executions != 0 || res.MemoryMetrics != (runtime.MemoryMetrics{}) {
		t.Fatalf("malformed initial pause: %+v", res)
	}
	pending := res.PendingApprovals[0]
	stored, found, err := ckpt.LoadLatest(ctx, pending.RunID)
	if err != nil || !found || stored.State != runtime.StatePendingToolApproval {
		t.Fatalf("missing durable pause: %+v %v", stored, err)
	}
	resumed, err := orch.SubmitSubtaskApproval(ctx, s.SessionID(), "approval", runtime.ApprovalDecision{TicketID: pending.Ticket.TicketID, Approved: true, DecidedBy: "human"})
	if err != nil || resumed.State != SubtaskCompleted {
		t.Fatalf("approval did not resume: %+v %v", resumed, err)
	}
	final := orch.ContinueSession(ctx, s.SessionID())
	if final.State != runtime.StateCompleted || final.BudgetSnapshot.SettledSubtasks.ToolCalls != 1 || executions != 1 || final.MemoryMetrics != (runtime.MemoryMetrics{}) {
		t.Fatalf("incorrect final state: %+v executions %d", final, executions)
	}
	if _, err := os.Stat(unused); !os.IsNotExist(err) {
		t.Fatalf("disabled memory did I/O: %v", err)
	}
	reopened, err := security.NewFileAuditSink(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.VerifyChain(); err != nil {
		t.Fatal(err)
	}
	issued := false
	for _, event := range reopened.Snapshot(pending.RunID) {
		if event.TicketID == pending.Ticket.TicketID && event.Action == "TICKET_ISSUED" {
			_, issued = reopened.FindByEventID(event.EventID)
		}
	}
	if !issued {
		t.Fatal("approval issuance not found in reopened audit")
	}
}
