package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"taaf/assembly"
	"taaf/bench/fixtures"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"testing"
	"time"
)

func stdUsage(in, out int) runtime.UsageMetrics {
	return runtime.UsageMetrics{
		PromptTokens:     in,
		CandidatesTokens: out,
		TotalTokens:      in + out,
		EstimatedCostUSD: (float64(in)/1e6)*0.5 + (float64(out)/1e6)*3.0,
	}
}

func makeDispatchCall(callID string, subtasks []SubtaskDispatchSpec) runtime.ToolCall {
	b, _ := json.Marshal(subtasks)
	var raw []any
	_ = json.Unmarshal(b, &raw)
	return runtime.ToolCall{
		CallID: callID,
		Name:   PrimitiveDispatchSubagent,
		Args:   map[string]any{"subtasks": raw},
	}
}

func defaultSingleCallAsmOpts() assembly.AssemblerOptions {
	opts := assembly.OptimizedSingleCallOptions("DISABLED")
	opts.RetryOnTruncated = false
	return opts
}

func TestG2Orch_AC1_MainSubPrivilegeSeparationAndDepth(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "dir_b"), 0o755); err != nil {
		t.Fatal(err)
	}

	bizReg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)

	dirAOnlyAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}

	// 1. Main Agent directly trying to invoke tool.fs.write_json on dir_a is blocked by PEP (0 exec, audited).
	mainPol := buildMainAgentEffectivePolicy(dirAOnlyAuth, RouteAuto)
	mainPEP := runtime.NewManagedPEP(runtime.PEPConfig{
		RunID:        "main-ac1",
		WorkspaceDir: ws,
		Policy:       mainPol,
		MaxToolCalls: 4,
		AuditSink:    audit,
		Clock:        clk,
	})
	writeDesc, _ := bizReg.GetDescriptor("tool.fs.write_json")
	eval := mainPEP.EvaluateToolCall(context.Background(), runtime.StateRunning, writeDesc, map[string]any{"path": "dir_a/direct.json", "content": map[string]any{"x": 1}}, security.TaintState{})
	if eval.Decision != runtime.DecisionDeny {
		t.Fatalf("expected Main Agent direct write to dir_a denied, got %+v", eval)
	}
	_ = mainPEP.RecordDeny(context.Background(), writeDesc, "main-direct-c1", map[string]any{"path": "dir_a/direct.json"}, eval.Reason, nil)
	if _, err := os.Stat(filepath.Join(ws, "dir_a", "direct.json")); !os.IsNotExist(err) {
		t.Fatalf("Main Agent direct write must not create dir_a/direct.json")
	}

	// 2. Main Agent dispatches L2 SubAgent: writes dir_a/ok.json (succeeds, 1 exec) AND attempts dir_b/bad.json (denied, 0 exec).
	mainProv := runtime.NewFakeModelProvider("main", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("mc1", []SubtaskDispatchSpec{{
				LogicalSubtaskID:     "sub-write",
				Goal:                 "write dir_a/ok.json",
				RequiredCapabilities: []string{"json.write"},
				WriteTargets:         []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
			}})},
			Usage: stdUsage(50, 30),
		},
		{Text: "all done", Usage: stdUsage(60, 20)},
	})
	asmProv := runtime.NewFakeModelProvider("asm", []runtime.ModelResponse{
		{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"write json"}`, FinishReason: "stop", Usage: stdUsage(40, 20)},
	})
	subProv := runtime.NewFakeModelProvider("sub", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{
				{CallID: "sc1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/ok.json", "content": map[string]any{"ok": true}}},
				{CallID: "sc2", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_b/bad.json", "content": map[string]any{"bad": true}}},
			},
			Usage: stdUsage(50, 30),
		},
		{Text: "sub finished", Usage: stdUsage(40, 20)},
	})

	orch := NewOrchestrator(bizReg, mainProv, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         audit,
		PolicyEngine:      pe,
		TaintEngine:       security.NewTaintEngine(nil),
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: dirAOnlyAuth, UserGrant: dirAOnlyAuth, SystemCeiling: dirAOnlyAuth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider:  func(string, int) runtime.ModelProvider { return asmProv },
		SubagentProvider:  func(string, int) runtime.ModelProvider { return subProv },
	})

	_, res := orch.RunTask(context.Background(), OrchestrationRequest{
		TraceID:     "trace-ac1",
		RootRunID:   "root-ac1",
		Task:        runtime.TaskSpec{TaskID: "ac1", Goal: "write dir_a", WorkspaceDir: ws, DelegatableAuth: dirAOnlyAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 10, MaxTotalTokens: 50_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if res.State != runtime.StateCompleted {
		t.Fatalf("expected COMPLETED, got %s (%s)", res.State, res.ErrorMessage)
	}
	if _, err := os.Stat(filepath.Join(ws, "dir_a", "ok.json")); err != nil {
		t.Fatalf("expected dir_a/ok.json written by SubAgent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, "dir_b", "bad.json")); !os.IsNotExist(err) {
		t.Fatalf("dir_b/bad.json must NOT be created by SubAgent")
	}

	// 3. Depth-1 SubAgent attempting to spawn depth-2 is deterministically rejected with ORCH_DEPTH_EXCEEDED + audit.
	rt := runtime.NewHeadlessRuntime(bizReg, subProv)
	if _, err := rt.NewManagedInstance(context.Background(), runtime.ManagedRunRequest{
		RunID:           "depth2-illegal",
		TraceID:         "trace-ac1",
		DelegationDepth: 2,
		Task:            runtime.TaskSpec{TaskID: "d2", Goal: "nested", WorkspaceDir: ws},
		Spec:            runtime.AgentSpec{SpecID: "s", Group: "A2"},
		Kernel:          runtime.SecurityKernelConfig{AuditSink: audit, Clock: clk},
	}); err == nil || !strings.Contains(err.Error(), ErrCodeDepthExceeded) {
		t.Fatalf("expected ORCH_DEPTH_EXCEEDED for depth 2, got %v", err)
	}
	depthAuditFound := false
	for _, ev := range audit.Snapshot("depth2-illegal") {
		if ev.Action == ErrCodeDepthExceeded {
			depthAuditFound = true
		}
	}
	if !depthAuditFound {
		t.Fatalf("expected ORCH_DEPTH_EXCEEDED audit event")
	}
}

func TestG2Orch_AC2_L0L2RoutingAndForceModes(t *testing.T) {
	ws := t.TempDir()
	bizReg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	readAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}},
	}

	// 1. L0 direct answer: 0 assembly model calls, 0 assembly tokens, 0 subagents.
	l0Prov := runtime.NewFakeModelProvider("l0-main", []runtime.ModelResponse{
		{Text: "42", Usage: stdUsage(30, 10)},
	})
	asmSpy := runtime.NewFakeModelProvider("asm-spy", nil)
	orchL0 := NewOrchestrator(bizReg, l0Prov, OrchestratorConfig{
		Clock:            clk,
		AuditSink:        audit,
		PolicyEngine:     pe,
		AssemblerOpts:    defaultSingleCallAsmOpts(),
		EnvCapabilities:  []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider { return asmSpy },
	})
	_, resL0 := orchL0.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "l0", Goal: "What is 6*7?", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1.0, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "l0-main", MaxOutputTokens: 128},
	})
	if resL0.State != runtime.StateCompleted || resL0.RouteTaken != "L0" || resL0.AssemblyModelCalls != 0 || resL0.AssemblyUsage.TotalTokens != 0 || resL0.SubagentsDispatched != 0 || asmSpy.CallCount() != 0 {
		t.Fatalf("L0 zero-assembly-tax violated: %+v asmSpy=%d", resL0, asmSpy.CallCount())
	}

	// 2. Force L0 rejects dispatch attempt.
	forceL0Prov := runtime.NewFakeModelProvider("fl0", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c1", []SubtaskDispatchSpec{{LogicalSubtaskID: "s1", Goal: "work"}})},
			Usage:     stdUsage(30, 20),
		},
		{Text: "fallback answer", Usage: stdUsage(40, 10)},
	})
	orchFL0 := NewOrchestrator(bizReg, forceL0Prov, OrchestratorConfig{
		RouteMode: RouteForceL0, Clock: clk, AuditSink: audit, PolicyEngine: pe,
	})
	_, resFL0 := orchFL0.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "fl0", Goal: "try dispatch", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1.0, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fl0", MaxOutputTokens: 128},
	})
	if resFL0.SubagentsDispatched != 0 || resFL0.AssemblyModelCalls != 0 {
		t.Fatalf("RouteForceL0 must block all subagent dispatch, got %+v", resFL0)
	}

	// 3a. Force L2 rejects direct answer with ORCH_ROUTE_FORCE_L2_VIOLATION + audit.
	forceL2Direct := runtime.NewFakeModelProvider("fl2-direct", []runtime.ModelResponse{
		{Text: "direct answer without subagent", Usage: stdUsage(30, 10)},
	})
	orchFL2 := NewOrchestrator(bizReg, forceL2Direct, OrchestratorConfig{
		RouteMode: RouteForceL2, Clock: clk, AuditSink: audit, PolicyEngine: pe,
	})
	_, resFL2Direct := orchFL2.RunTask(context.Background(), OrchestrationRequest{
		RootRunID:   "root-fl2-direct",
		Task:        runtime.TaskSpec{TaskID: "fl2-d", Goal: "must use L2", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, MaxTotalTokens: 20_000, MaxCostUSD: 1.0, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fl2-direct", MaxOutputTokens: 128},
	})
	if resFL2Direct.State != runtime.StateFailed || resFL2Direct.ErrorCode != ErrCodeRouteForceL2Violation {
		t.Fatalf("expected ORCH_ROUTE_FORCE_L2_VIOLATION, got state=%s code=%s", resFL2Direct.State, resFL2Direct.ErrorCode)
	}

	// 3b. Force L2 assembly failure MUST NOT degrade to L0 direct answer; returns AssemblyError + full AssemblyTraces.
	forceL2AsmFailMain := runtime.NewFakeModelProvider("fl2-main", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c1", []SubtaskDispatchSpec{{LogicalSubtaskID: "s-fail", Goal: "use missing tool"}})},
			Usage:     stdUsage(40, 20),
		},
		// Model tries to swallow failure into a direct answer -> MUST be rejected under FORCE_L2!
		{Text: "I will just answer directly instead", Usage: stdUsage(50, 20)},
	})
	forceL2AsmFail := runtime.NewFakeModelProvider("fl2-asm", []runtime.ModelResponse{
		{Text: `{"tool_ids":["tool.nonexistent.magic"],"reason":"bad pick"}`, FinishReason: "stop", Usage: stdUsage(30, 15)},
	})
	orchFL2Fail := NewOrchestrator(bizReg, forceL2AsmFailMain, OrchestratorConfig{
		RouteMode:        RouteForceL2,
		Clock:            clk,
		AuditSink:        audit,
		PolicyEngine:     pe,
		AssemblerOpts:    defaultSingleCallAsmOpts(),
		EnvCapabilities:  []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider { return forceL2AsmFail },
	})
	_, resFL2Fail := orchFL2Fail.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "fl2-f", Goal: "force l2 fail", WorkspaceDir: ws, DelegatableAuth: readAuth, Budget: runtime.BudgetConfig{MaxSteps: 6, MaxToolCalls: 6, MaxTotalTokens: 30_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fl2-main", MaxOutputTokens: 128},
	})
	if resFL2Fail.State != runtime.StateFailed || len(resFL2Fail.AssemblyTraces) == 0 {
		t.Fatalf("Force L2 assembly failure must return StateFailed with AssemblyTraces (no L0 degrade), got state=%s traces=%d", resFL2Fail.State, len(resFL2Fail.AssemblyTraces))
	}

	// 4. Existing HeadlessRuntime.Run remains backward-compatible.
	headlessProv := runtime.NewFakeModelProvider("hl", []runtime.ModelResponse{{Text: "headless ok", Usage: stdUsage(20, 10)}})
	hlRes := runtime.NewHeadlessRuntime(bizReg, headlessProv).Run(
		context.Background(),
		"hl-run-1",
		runtime.TaskSpec{TaskID: "hl", Goal: "hi", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 2, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		runtime.AgentSpec{SpecID: "hl", Group: "B0"},
		runtime.EffectivePolicy{},
		runtime.UsageMetrics{},
	)
	if hlRes.ExitReason != runtime.ExitCompleted || hlRes.FinalText != "headless ok" {
		t.Fatalf("HeadlessRuntime backward compatibility failed: %+v", hlRes)
	}
}

func TestG2Orch_AC3_BoundedParallelismDAGAndClosure(t *testing.T) {
	ws := t.TempDir()
	bizReg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)

	// 1. Bounded parallelism (cap=2, 4 conflict-free subtasks): barrier proves real overlap >= 2, peak strictly 2.
	var activeNow atomic.Int32
	var maxSeen atomic.Int32
	var wave1Count atomic.Int32
	wave1Barrier := make(chan struct{})

	mainProv := runtime.NewFakeModelProvider("m-par", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c1", []SubtaskDispatchSpec{
				{LogicalSubtaskID: "p1", Goal: "work 1", Budget: &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, MaxTotalTokens: 10_000, MaxCostUSD: 0.2}},
				{LogicalSubtaskID: "p2", Goal: "work 2", Budget: &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, MaxTotalTokens: 10_000, MaxCostUSD: 0.2}},
				{LogicalSubtaskID: "p3", Goal: "work 3", Budget: &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, MaxTotalTokens: 10_000, MaxCostUSD: 0.2}},
				{LogicalSubtaskID: "p4", Goal: "work 4", Budget: &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, MaxTotalTokens: 10_000, MaxCostUSD: 0.2}},
			})},
			Usage: stdUsage(40, 20),
		},
		{Text: "parallel complete", Usage: stdUsage(50, 20)},
	})

	orchPar := NewOrchestrator(bizReg, mainProv, OrchestratorConfig{
		MaxConcurrentSubagents: 2,
		Clock:                  clk,
		AuditSink:              audit,
		PolicyEngine:           pe,
		AssemblerOpts:          defaultSingleCallAsmOpts(),
		EnvCapabilities:        []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("asm", []runtime.ModelResponse{
				{Text: `{"tool_ids":[],"reason":"pure"}`, FinishReason: "stop", Usage: stdUsage(30, 10)},
			})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			fp := runtime.NewFakeModelProvider("sub-"+id, []runtime.ModelResponse{
				{Text: "done-" + id, Usage: stdUsage(30, 10)},
			})
			fp.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				cur := activeNow.Add(1)
				for {
					old := maxSeen.Load()
					if cur <= old || maxSeen.CompareAndSwap(old, cur) {
						break
					}
				}
				if wave1Count.Add(1) == 2 {
					clk.Advance(100 * time.Millisecond)
					close(wave1Barrier)
				}
				<-wave1Barrier
				clk.Advance(50 * time.Millisecond)
				activeNow.Add(-1)
				return runtime.ModelResponse{}, nil, false
			})
			return fp
		},
	})
	sessPar, resPar := orchPar.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac3-par", Goal: "4 parallel", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 20, MaxToolCalls: 20, MaxTotalTokens: 80_000, MaxCostUSD: 2.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if resPar.State != runtime.StateCompleted || maxSeen.Load() != 2 || sessPar.SlotPool().PeakActiveCount() != 2 {
		t.Fatalf("bounded parallelism mismatch: state=%s maxSeen=%d poolPeak=%d", resPar.State, maxSeen.Load(), sessPar.SlotPool().PeakActiveCount())
	}
	if resPar.CumulativeExecTime <= resPar.WallClockDuration {
		t.Fatalf("expected CumulativeExecTime (%v) > WallClockDuration (%v) under real overlap", resPar.CumulativeExecTime, resPar.WallClockDuration)
	}

	// 2. Upstream suspended -> permanently fails (hard abort deny) -> downstream cascades to SubtaskDependencyFailed (0 exec)
	//    and ContinueSession resumes Main Agent strictly ONCE!
	store, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
	if err != nil {
		t.Fatal(err)
	}
	emailAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "send"}},
	}
	var downstreamExec atomic.Int32
	mainDepProv := runtime.NewFakeModelProvider("m-dep", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-dep", []SubtaskDispatchSpec{
				{LogicalSubtaskID: "up", Goal: "send email", Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
				{LogicalSubtaskID: "down", Goal: "after up", DependsOn: []string{"up"}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
			})},
			Usage: stdUsage(40, 20),
		},
		{Text: "main closed after dep fail", Usage: stdUsage(40, 15)},
	})
	peHard := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), []security.ToxicRule{{
		RuleID: "HARD-ABORT-EMAIL", Kind: security.ToxicKindCustom,
		Action: security.ActionRequireApproval, HardAbortOnDeny: true, Description: "hard abort email on deny",
		CustomMatcher: func(tools []registry.ComponentDescriptor, _ registry.AuthorizationScope) (bool, []string, []string) {
			for _, td := range tools {
				if td.ComponentID == "tool.external.send_email" {
					return true, []string{td.ComponentID}, []string{td.ComponentID}
				}
			}
			return false, nil, nil
		},
	}}, audit)
	orchDep := NewOrchestrator(bizReg, mainDepProv, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         audit,
		CheckpointStore:   store,
		ApprovalMode:      runtime.ApprovalModeSuspend,
		PolicyEngine:      peHard,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: emailAuth, UserGrant: emailAuth, SystemCeiling: emailAuth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "down" {
				downstreamExec.Add(1)
			}
			return runtime.NewFakeModelProvider("asm-"+id, []runtime.ModelResponse{
				{Text: `{"tool_ids":["tool.external.send_email"],"reason":"send"}`, FinishReason: "stop", Usage: stdUsage(30, 10)},
			})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "down" {
				downstreamExec.Add(1)
			}
			return runtime.NewFakeModelProvider("sub-"+id, []runtime.ModelResponse{
				{
					ToolCalls: []runtime.ToolCall{{CallID: "e1", Name: "tool.external.send_email", Args: map[string]any{"to": "a@b.invalid", "body": "hi"}}},
					Usage:     stdUsage(30, 15),
				},
			})
		},
	})
	sessDep, resDep1 := orchDep.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac3-dep", Goal: "up then down", WorkspaceDir: ws, DelegatableAuth: emailAuth, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if resDep1.State != runtime.StateWaitingSubagent || len(resDep1.PendingApprovals) != 1 {
		t.Fatalf("expected WAITING_SUBAGENT with 1 pending approval, got state=%s apprs=%d", resDep1.State, len(resDep1.PendingApprovals))
	}
	if resDep1.Subtasks["down"].State != SubtaskBlockedByDeps {
		t.Fatalf("downstream must remain BLOCKED_BY_DEPS while upstream is pending approval, got %s", resDep1.Subtasks["down"].State)
	}

	// Deny approval (hard abort) -> upstream permanently fails (CANCELLED) -> ContinueSession cascades down to DEPENDENCY_FAILED (0 exec) & resumes main strictly ONCE.
	tkt := resDep1.PendingApprovals[0].Ticket
	_, err = orchDep.SubmitSubtaskApproval(context.Background(), sessDep.SessionID(), "up", runtime.ApprovalDecision{
		TicketID: tkt.TicketID, Approved: false, DecidedBy: "reviewer", Note: "reject",
	})
	if err != nil {
		t.Fatal(err)
	}
	resDep2 := orchDep.ContinueSession(context.Background(), sessDep.SessionID())
	if resDep2.State != runtime.StateCompleted || resDep2.Subtasks["down"].State != SubtaskDependencyFailed {
		t.Fatalf("expected COMPLETED with down=DEPENDENCY_FAILED, got state=%s down=%s", resDep2.State, resDep2.Subtasks["down"].State)
	}
	if downstreamExec.Load() != 0 {
		t.Fatalf("downstream must execute 0 times, got %d", downstreamExec.Load())
	}
	callsAfterFirstContinue := mainDepProv.CallCount()
	// Second ContinueSession MUST be idempotent and NOT wake Main Agent again!
	resDep3 := orchDep.ContinueSession(context.Background(), sessDep.SessionID())
	if mainDepProv.CallCount() != callsAfterFirstContinue || resDep3.State != runtime.StateCompleted {
		t.Fatalf("Main Agent must resume strictly once! callsBefore=%d callsAfter=%d", callsAfterFirstContinue, mainDepProv.CallCount())
	}
}

func TestG2Orch_AC4_WriteReservationsBindingAndMerge(t *testing.T) {
	ws := t.TempDir()
	dirA := filepath.Join(ws, "dir_a")
	dirB := filepath.Join(ws, "dir_b")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "existing.json"), []byte(`{"name":"seed"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	bothWriteAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"dir_a", "dir_b"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a", "dir_b"}},
		},
	}

	// Path A: Normal BuildGate1Registry() + normal Orchestrator.RunTask -> adapted tool.fs.write_json & tool.fs.patch_json write via handle-pinned ScopedFileWriter,
	//         while holding dir_a reservation blocks dir_b write (0 exec) and read-only subtask blocks dir_a write (0 exec).
	gate1Reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	mainProvA := runtime.NewFakeModelProvider("m-ac4a", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-ac4a", []SubtaskDispatchSpec{
				{
					LogicalSubtaskID:     "adapted-writer",
					Goal:                 "write and patch dir_a",
					RequiredCapabilities: []string{"json.write", "json.patch"},
					WriteTargets:         []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
					Budget:               &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 5, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
				},
				{
					LogicalSubtaskID:     "readonly-probe",
					Goal:                 "try illegal write without reservation",
					RequiredCapabilities: []string{"file.list"},
					Budget:               &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 5, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
				},
			})},
			Usage: stdUsage(40, 20),
		},
		{Text: "adapted path ok", Usage: stdUsage(40, 10)},
	})
	orchA := NewOrchestrator(gate1Reg, mainProvA, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         audit,
		PolicyEngine:      pe,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "adapted-writer" {
				return runtime.NewFakeModelProvider("asm-aw", []runtime.ModelResponse{
					{Text: `{"tool_ids":["tool.fs.write_json","tool.fs.patch_json"],"reason":"write and patch"}`, FinishReason: "stop", Usage: stdUsage(30, 10)},
				})
			}
			return runtime.NewFakeModelProvider("asm-ro", []runtime.ModelResponse{
				{Text: `{"tool_ids":["tool.text.list"],"reason":"read only"}`, FinishReason: "stop", Usage: stdUsage(30, 10)},
			})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "adapted-writer" {
				return runtime.NewFakeModelProvider("sub-aw", []runtime.ModelResponse{
					{
						ToolCalls: []runtime.ToolCall{
							{CallID: "w1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/created.json", "content": map[string]any{"created": true}}},
							{CallID: "p1", Name: "tool.fs.patch_json", Args: map[string]any{"path": "dir_a/existing.json", "fields": map[string]any{"patched": "yes"}}},
							// Attempt to write unreserved dir_b -> MUST be denied by reservation-clamped policy!
							{CallID: "w2", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_b/forbidden.json", "content": map[string]any{"bad": true}}},
						},
						Usage: stdUsage(40, 20),
					},
					{Text: "writer done", Usage: stdUsage(30, 10)},
				})
			}
			return runtime.NewFakeModelProvider("sub-ro", []runtime.ModelResponse{
				{
					ToolCalls: []runtime.ToolCall{
						{CallID: "ro1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/ro_escape.json", "content": map[string]any{"bad": true}}},
					},
					Usage: stdUsage(30, 10),
				},
				{Text: "ro done", Usage: stdUsage(20, 10)},
			})
		},
	})
	_, resA := orchA.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac4-a", Goal: "adapted writes", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 20, MaxToolCalls: 20, MaxTotalTokens: 100_000, MaxCostUSD: 2.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if resA.State != runtime.StateCompleted {
		t.Fatalf("Path A expected COMPLETED, got %s (%s)", resA.State, resA.ErrorMessage)
	}
	if _, err := os.Stat(filepath.Join(dirA, "created.json")); err != nil {
		t.Fatalf("expected adapted tool.fs.write_json to create dir_a/created.json: %v", err)
	}
	patchedRaw, err := os.ReadFile(filepath.Join(dirA, "existing.json"))
	if err != nil || !strings.Contains(string(patchedRaw), `"patched"`) {
		t.Fatalf("expected adapted tool.fs.patch_json to update dir_a/existing.json, got %q (%v)", string(patchedRaw), err)
	}
	if _, err := os.Stat(filepath.Join(dirB, "forbidden.json")); !os.IsNotExist(err) {
		t.Fatalf("unreserved dir_b/forbidden.json must NOT be written")
	}
	if _, err := os.Stat(filepath.Join(dirA, "ro_escape.json")); !os.IsNotExist(err) {
		t.Fatalf("read-only subtask must NOT write dir_a/ro_escape.json")
	}

	// Path B: Normal registry.NewRegistry (ScopedWriteAdapted=false) + Orchestrator.RunTask -> rejected BEFORE dispatch!
	// Assert handler execution count == 0 AND full target directory snapshot (entries + content hashes) completely unchanged!
	var unadaptedExecCount atomic.Int32
	unadaptedDesc := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.fs.unadapted_raw_write", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Unadapted raw filesystem writer", Capabilities: []string{"raw.write"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 120, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}
	unadaptedReg, err := registry.NewRegistry([]registry.ComponentDescriptor{unadaptedDesc}, map[string]registry.ToolHandler{
		unadaptedDesc.Ref(): func(_ context.Context, args map[string]any, ec registry.ToolExecutionContext) (registry.ToolOutput, error) {
			unadaptedExecCount.Add(1)
			_ = os.WriteFile(filepath.Join(ec.WorkspaceDir, args["path"].(string)), []byte{}, 0o644)
			return registry.ToolOutput{Data: map[string]any{"written": true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	snapBeforeUnadapted, err := SnapshotDirectoryDigests(dirA)
	if err != nil {
		t.Fatal(err)
	}
	mainProvB := runtime.NewFakeModelProvider("m-ac4b", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-ac4b", []SubtaskDispatchSpec{{
				LogicalSubtaskID:     "sub-unadapted",
				Goal:                 "try raw write",
				RequiredCapabilities: []string{"raw.write"},
				WriteTargets:         []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
			}})},
			Usage: stdUsage(40, 20),
		},
		{Text: "handled rejection", Usage: stdUsage(40, 10)},
	})
	orchB := NewOrchestrator(unadaptedReg, mainProvB, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         audit,
		PolicyEngine:      pe,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("asm-u", []runtime.ModelResponse{
				{Text: `{"tool_ids":["tool.fs.unadapted_raw_write"],"reason":"raw"}`, FinishReason: "stop", Usage: stdUsage(30, 10)},
			})
		},
		SubagentProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("sub-u", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "u1", Name: "tool.fs.unadapted_raw_write", Args: map[string]any{"path": "dir_a/empty.txt"}}}, Usage: stdUsage(20, 10)},
			})
		},
	})
	_, resB := orchB.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac4-b", Goal: "unadapted write", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 10, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if resB.Subtasks["sub-unadapted"].ErrorCode != ErrCodeUnadaptedWriteHandler {
		t.Fatalf("expected ORCH_UNADAPTED_WRITE_HANDLER rejection, got %+v", resB.Subtasks["sub-unadapted"])
	}
	if unadaptedExecCount.Load() != 0 {
		t.Fatalf("unadapted handler MUST execute 0 times, got %d", unadaptedExecCount.Load())
	}
	snapAfterUnadapted, err := SnapshotDirectoryDigests(dirA)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapBeforeUnadapted, snapAfterUnadapted) {
		t.Fatalf("target dir snapshot (entries+hashes) must be unchanged on unadapted rejection: before=%v after=%v", snapBeforeUnadapted, snapAfterUnadapted)
	}

	// Verify PEP backstop also rejects unadapted shared-write handler before dispatch!
	pepBackstop := runtime.NewManagedPEP(runtime.PEPConfig{
		RunID:                     "pep-backstop",
		WorkspaceDir:              ws,
		Policy:                    runtime.EffectivePolicy{DirectExecutionPermissions: bothWriteAuth},
		MaxToolCalls:              4,
		RequireScopedWriteHandler: true,
		IsScopedWriteAdapted:      unadaptedReg.IsScopedWriteAdapted,
	})
	if ev := pepBackstop.EvaluateToolCall(context.Background(), runtime.StateRunning, unadaptedDesc, map[string]any{"path": "dir_a/empty.txt"}, security.TaintState{}); ev.Decision != runtime.DecisionDeny || ev.Reason != ErrCodeUnadaptedWriteHandler {
		t.Fatalf("PEP backstop must reject unadapted handler with %s, got %+v", ErrCodeUnadaptedWriteHandler, ev)
	}

	// AC4.4 Occupied Merge Target: another branch holds dir_a write reservation -> reject policy fails immediately with unchanged dir snapshot;
	// queue policy waits until holder releases (dir snapshot unchanged before release), then single-file atomic merge succeeds!
	resTbl := NewWriteReservationTable(nil)
	dirATarget, err := resTbl.ResolveSingleTarget(ws, WriteTargetSpec{Domain: "filesystem", ScopePrefix: "dir_a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := resTbl.Acquire(context.Background(), "occupier-branch", []CanonicalWriteTarget{dirATarget}, WriteConflictQueue); err != nil {
		t.Fatal(err)
	}
	snapBeforeMerge, _ := SnapshotDirectoryDigests(dirA)
	if err := resTbl.AcquireForMerge(context.Background(), "merger-reject", dirATarget, WriteConflictReject); !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("expected ErrWriteConflict when merge target occupied under REJECT policy, got %v", err)
	}
	snapAfterRejectMerge, _ := SnapshotDirectoryDigests(dirA)
	if !reflect.DeepEqual(snapBeforeMerge, snapAfterRejectMerge) {
		t.Fatalf("occupied reject merge must leave target dir snapshot unchanged")
	}

	// Queue policy: merge blocks until occupier releases.
	isoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(isoDir, "merged_single.json"), []byte(`{"merged":true}`), 0o644)
	mergeDone := make(chan error, 1)
	go func() {
		if err := resTbl.AcquireForMerge(context.Background(), "merger-queue", dirATarget, WriteConflictQueue); err != nil {
			mergeDone <- err
			return
		}
		defer resTbl.Release("merger-queue")
		_, err := (DefaultIsolatedCopyMerger{}).MergeSerial(context.Background(), MergeSerialRequest{
			WorkspaceDir: ws, IsolatedCopyDir: isoDir, TargetRelDir: "dir_a",
			LogicalSubtaskID: "sub-merge", RunID: "r-merge",
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
			PolicyEngine:      pe, AuditSink: audit, ArtifactStore: NewArtifactStore(),
			BaselineDigests: snapBeforeMerge, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
		})
		mergeDone <- err
	}()
	select {
	case err := <-mergeDone:
		t.Fatalf("queued merge should wait while occupier holds dir_a, got %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	snapWhileHeld, _ := SnapshotDirectoryDigests(dirA)
	if !reflect.DeepEqual(snapBeforeMerge, snapWhileHeld) {
		t.Fatalf("target dir snapshot must remain unchanged before occupier releases")
	}
	resTbl.Release("occupier-branch")
	if err := <-mergeDone; err != nil {
		t.Fatalf("queued single-file merge failed after release: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dirA, "merged_single.json")); err != nil {
		t.Fatalf("expected merged_single.json after occupier released: %v", err)
	}

	// AC4.2 Suspend releases concurrency slot (max=1) while retaining dir_a write reservation:
	// Subtask A (holding dir_a) enters PENDING_TOOL_APPROVAL -> releases slot so conflict-free Subtask C runs & completes,
	// while overlapping Subtask B (dir_a) remains blocked until A is denied (hard abort) and releases dir_a!
	store4, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
	if err != nil {
		t.Fatal(err)
	}
	peApprWrite := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), []security.ToxicRule{{
		RuleID: "APPROVE-DIR-A-WRITE", Kind: security.ToxicKindCustom,
		Action: security.ActionRequireApproval, HardAbortOnDeny: true, Description: "require approval for write",
		CustomMatcher: func(tools []registry.ComponentDescriptor, _ registry.AuthorizationScope) (bool, []string, []string) {
			for _, td := range tools {
				if td.ComponentID == "tool.fs.write_json" {
					return true, []string{td.ComponentID}, []string{td.ComponentID}
				}
			}
			return false, nil, nil
		},
	}}, audit)
	var bStarted atomic.Bool
	var cCompleted atomic.Bool
	mainProvS := runtime.NewFakeModelProvider("m-ac4s", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-s", []SubtaskDispatchSpec{
				{LogicalSubtaskID: "A", Goal: "write dir_a", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
				{LogicalSubtaskID: "C", Goal: "no conflict", Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
			})},
			Usage: stdUsage(30, 15),
		},
		{Text: "done", Usage: stdUsage(30, 10)},
	})
	orchS := NewOrchestrator(gate1Reg, mainProvS, OrchestratorConfig{
		MaxConcurrentSubagents: 1,
		Clock:                  clk,
		AuditSink:              audit,
		CheckpointStore:        store4,
		ApprovalMode:           runtime.ApprovalModeSuspend,
		PolicyEngine:           peApprWrite,
		AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
		AssemblerOpts:          defaultSingleCallAsmOpts(),
		EnvCapabilities:        []string{"local_workspace_fs"},
		AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "A" {
				return runtime.NewFakeModelProvider("asm-A", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			}
			return runtime.NewFakeModelProvider("asm-C", []runtime.ModelResponse{{Text: `{"tool_ids":[],"reason":"pure"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "A" {
				return runtime.NewFakeModelProvider("sub-A", []runtime.ModelResponse{
					{ToolCalls: []runtime.ToolCall{{CallID: "a1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/a.json", "content": map[string]any{"a": 1}}}}, Usage: stdUsage(20, 10)},
				})
			}
			cCompleted.Store(true)
			return runtime.NewFakeModelProvider("sub-C", []runtime.ModelResponse{{Text: "C done", Usage: stdUsage(20, 10)}})
		},
	})
	sessS, resS := orchS.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac4-s", Goal: "suspend slot vs write", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if resS.State != runtime.StateWaitingSubagent || !cCompleted.Load() || resS.Subtasks["C"].State != SubtaskCompleted {
		t.Fatalf("expected C completed while A suspended with cap=1, got state=%s C=%s", resS.State, resS.Subtasks["C"].State)
	}
	// While A is suspended, dir_a write reservation MUST STILL be held (B trying dir_a is blocked)!
	bTarget, _ := sessS.WriteReservations().ResolveSingleTarget(ws, WriteTargetSpec{Domain: "filesystem", ScopePrefix: "dir_a"})
	if err := sessS.WriteReservations().Acquire(context.Background(), "B", []CanonicalWriteTarget{bTarget}, WriteConflictReject); !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("expected B blocked on dir_a while A is pending approval, got %v", err)
	}
	bWaitDone := make(chan error, 1)
	go func() {
		err := sessS.WriteReservations().Acquire(context.Background(), "B", []CanonicalWriteTarget{bTarget}, WriteConflictQueue)
		bStarted.Store(true)
		bWaitDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if bStarted.Load() {
		t.Fatalf("B must not acquire dir_a while A is still suspended")
	}
	// Deny A (hard abort) -> A enters terminal CANCELLED and releases dir_a -> B acquires cleanly!
	_, err = orchS.SubmitSubtaskApproval(context.Background(), sessS.SessionID(), "A", runtime.ApprovalDecision{
		TicketID: resS.PendingApprovals[0].Ticket.TicketID, Approved: false, DecidedBy: "op",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-bWaitDone; err != nil {
		t.Fatalf("expected B to acquire dir_a after A terminated, got %v", err)
	}
	sessS.WriteReservations().Release("B")

	// ---- Orchestrator-Entry Finding 2: Overlapping IsolatedCopyDir MUST be rejected pre-dispatch (0 exec, 0 file changes) ----
	{
		snapPreBadIso, _ := SnapshotDirectoryDigests(dirA)
		var badIsoExec atomic.Int32
		mainBadIso := runtime.NewFakeModelProvider("m-badiso", []runtime.ModelResponse{
			{
				ToolCalls: []runtime.ToolCall{makeDispatchCall("c-badiso", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "bad-iso",
					Goal:             "try overlapping isolated copy",
					WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a", IsolatedCopyDir: dirA}},
					Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
				}})},
				Usage: stdUsage(30, 15),
			},
			{Text: "bad iso rejected", Usage: stdUsage(30, 10)},
		})
		orchBadIso := NewOrchestrator(gate1Reg, mainBadIso, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				badIsoExec.Add(1)
				return runtime.NewFakeModelProvider("asm-never", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
		})
		_, resBadIso := orchBadIso.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: "ac4-badiso", Goal: "overlap iso", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 6, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resBadIso.Subtasks["bad-iso"].ErrorCode != ErrCodeIsolatedCopyInvalid || badIsoExec.Load() != 0 {
			t.Fatalf("overlapping IsolatedCopyDir must fail with ORCH_ISOLATED_COPY_INVALID & 0 exec, got code=%s exec=%d", resBadIso.Subtasks["bad-iso"].ErrorCode, badIsoExec.Load())
		}
		snapPostBadIso, _ := SnapshotDirectoryDigests(dirA)
		if !reflect.DeepEqual(snapPreBadIso, snapPostBadIso) {
			t.Fatalf("overlapping IsolatedCopyDir rejection must leave dir_a snapshot completely unchanged")
		}

		// Unregistered external directory OUTSIDE WorkspaceDir (disjoint, no symlinks, NOT pre-registered by trusted caller)
		// MUST ALSO be rejected pre-dispatch with ORCH_ISOLATED_COPY_INVALID, 0 executions, and 0 file modifications!
		unregisteredOutsideDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(unregisteredOutsideDir, "victim.txt"), []byte("DO_NOT_TOUCH"), 0o644)
		snapPreOutside, _ := SnapshotDirectoryDigests(unregisteredOutsideDir)
		var outsideExec atomic.Int32
		mainOutIso := runtime.NewFakeModelProvider("m-outiso", []runtime.ModelResponse{
			{
				ToolCalls: []runtime.ToolCall{makeDispatchCall("c-outiso", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "unreg-outside-iso",
					Goal:             "try unregistered outside dir",
					WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a", IsolatedCopyDir: unregisteredOutsideDir}},
					Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
				}})},
				Usage: stdUsage(30, 15),
			},
			{Text: "unregistered outside iso rejected", Usage: stdUsage(30, 10)},
		})
		orchOutIso := NewOrchestrator(gate1Reg, mainOutIso, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				outsideExec.Add(1)
				return runtime.NewFakeModelProvider("asm-never", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
		})
		_, resOutIso := orchOutIso.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: "ac4-unregiso", Goal: "unregistered outside iso", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 6, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resOutIso.Subtasks["unreg-outside-iso"].ErrorCode != ErrCodeIsolatedCopyInvalid || outsideExec.Load() != 0 {
			t.Fatalf("unregistered external IsolatedCopyDir must fail with ORCH_ISOLATED_COPY_INVALID & 0 exec, got code=%s exec=%d", resOutIso.Subtasks["unreg-outside-iso"].ErrorCode, outsideExec.Load())
		}
		snapPostOutside, _ := SnapshotDirectoryDigests(unregisteredOutsideDir)
		if !reflect.DeepEqual(snapPreOutside, snapPostOutside) {
			t.Fatalf("unregistered external IsolatedCopyDir must remain completely untouched")
		}

		// Trusted caller pre-registered external isolated copy directory IS permitted and merges atomically into dir_a.
		trustedIsoDir := t.TempDir()
		mainTrustedIso := runtime.NewFakeModelProvider("m-trustiso", []runtime.ModelResponse{
			{
				ToolCalls: []runtime.ToolCall{makeDispatchCall("c-trustiso", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "trusted-iso",
					Goal:             "write trusted pre-registered copy",
					WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a", IsolatedCopyDir: trustedIsoDir}},
					Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
				}})},
				Usage: stdUsage(30, 15),
			},
			{Text: "trusted iso ok", Usage: stdUsage(30, 10)},
		})
		orchTrustedIso := NewOrchestrator(gate1Reg, mainTrustedIso, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm-tr", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("sub-tr", []runtime.ModelResponse{
					{ToolCalls: []runtime.ToolCall{{CallID: "tr1", Name: "tool.fs.write_json", Args: map[string]any{"path": "trusted_out.json", "content": map[string]any{"trusted": true}}}}, Usage: stdUsage(20, 10)},
					{Text: "wrote trusted copy", Usage: stdUsage(20, 10)},
				})
			},
		})
		_, resTrustedIso := orchTrustedIso.RunTask(context.Background(), OrchestrationRequest{
			TrustedIsolatedCopyDirs: []string{trustedIsoDir},
			Task:                    runtime.TaskSpec{TaskID: "ac4-trustiso", Goal: "trusted iso", WorkspaceDir: ws, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 6, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams:             runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resTrustedIso.State != runtime.StateCompleted || resTrustedIso.Subtasks["trusted-iso"].State != SubtaskCompleted {
			t.Fatalf("pre-registered trusted IsolatedCopyDir expected COMPLETED, got state=%s sub=%+v", resTrustedIso.State, resTrustedIso.Subtasks["trusted-iso"])
		}
		if _, err := os.Stat(filepath.Join(dirA, "trusted_out.json")); err != nil {
			t.Fatalf("expected trusted_out.json merged into dir_a: %v", err)
		}
	}

	// ---- Orchestrator-Entry Finding 4: Isolated Copy Merge vs Suspended Approval Holder (BOTH Queue & Reject modes!) ----
	runOrchMergeVsSuspendedApproval := func(policy WriteConflictPolicy) {
		t.Helper()
		wsM := t.TempDir()
		dirAM := filepath.Join(wsM, "dir_a")
		if err := os.MkdirAll(dirAM, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirAM, "seed.json"), []byte(`{"seed":1}`), 0o644); err != nil {
			t.Fatal(err)
		}
		snapInitial, _ := SnapshotDirectoryDigests(dirAM)
		storeM, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
		auditM := security.NewMemoryAuditSink()
		peM := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), []security.ToxicRule{{
			RuleID: "APPROVE-HOLD-WRITE", Kind: security.ToxicKindCustom,
			Action: security.ActionRequireApproval, HardAbortOnDeny: true, Description: "require approval for dir_a write",
			CustomMatcher: func(tools []registry.ComponentDescriptor, scope registry.AuthorizationScope) (bool, []string, []string) {
				// Trigger approval ONLY on the shared writer (scope prefix "dir_a"), NOT on isolated copy (scope prefix ".")!
				for _, g := range scope.Grants {
					for _, p := range g.ScopePrefixes {
						if p == "dir_a" {
							for _, td := range tools {
								if td.ComponentID == "tool.fs.write_json" {
									return true, []string{td.ComponentID}, []string{td.ComponentID}
								}
							}
						}
					}
				}
				return false, nil, nil
			},
		}}, auditM)

		holderAcquired := make(chan struct{})
		var holderOnce sync.Once
		holdSubProv := runtime.NewFakeModelProvider("sub-hold", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{CallID: "h1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/holder.json", "content": map[string]any{"h": 1}}}}, Usage: stdUsage(20, 10)},
		})
		holdSubProv.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
			holderOnce.Do(func() { close(holderAcquired) })
			return runtime.ModelResponse{}, nil, false
		})
		isoSubProv := runtime.NewFakeModelProvider("sub-iso", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{CallID: "i1", Name: "tool.fs.write_json", Args: map[string]any{"path": "iso_merged.json", "content": map[string]any{"policy": string(policy)}}}}, Usage: stdUsage(20, 10)},
			{Text: "isolated copy written", Usage: stdUsage(20, 10)},
		})
		isoSubProv.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
			<-holderAcquired
			return runtime.ModelResponse{}, nil, false
		})

		mainM := runtime.NewFakeModelProvider("m-iso-"+string(policy), []runtime.ModelResponse{
			{
				ToolCalls: []runtime.ToolCall{makeDispatchCall("c-im", []SubtaskDispatchSpec{
					{
						LogicalSubtaskID: "hold-ap",
						Goal:             "shared writer entering pending approval",
						WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
						Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
					},
					{
						LogicalSubtaskID: "iso-m",
						Goal:             "isolated copy writer merging into dir_a",
						WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a", IsolatedCopy: true}},
						Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
					},
				})},
				Usage: stdUsage(30, 15),
			},
			{Text: "batch closed", Usage: stdUsage(30, 10)},
		})

		orchM := NewOrchestrator(gate1Reg, mainM, OrchestratorConfig{
			MaxConcurrentSubagents: 2,
			WriteConflictPolicy:    policy,
			Clock:                  clk,
			AuditSink:              auditM,
			CheckpointStore:        storeM,
			ApprovalMode:           runtime.ApprovalModeSuspend,
			PolicyEngine:           peM,
			AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: bothWriteAuth, UserGrant: bothWriteAuth, SystemCeiling: bothWriteAuth}},
			AssemblerOpts:          defaultSingleCallAsmOpts(),
			EnvCapabilities:        []string{"local_workspace_fs"},
			AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm-"+id, []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(id string, _ int) runtime.ModelProvider {
				if id == "hold-ap" {
					return holdSubProv
				}
				return isoSubProv
			},
		})

		// RunTask MUST return WAITING_SUBAGENT immediately with hold-ap's approval ticket (NEVER blocked by iso-m merge wait)!
		sessM, resM1 := orchM.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: "ac44-" + string(policy), Goal: "merge vs suspended holder", WorkspaceDir: wsM, DelegatableAuth: bothWriteAuth, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resM1.State != runtime.StateWaitingSubagent || len(resM1.PendingApprovals) != 1 || resM1.PendingApprovals[0].LogicalSubtaskID != "hold-ap" {
			t.Fatalf("policy=%s expected WAITING_SUBAGENT exposing hold-ap ticket immediately, got state=%s apprs=%+v", policy, resM1.State, resM1.PendingApprovals)
		}
		// Before hold-ap releases dir_a, target directory snapshot MUST be 100% unchanged!
		snapMid, _ := SnapshotDirectoryDigests(dirAM)
		if !reflect.DeepEqual(snapInitial, snapMid) {
			t.Fatalf("policy=%s target dir_a changed while hold-ap was suspended!", policy)
		}

		if policy == WriteConflictReject {
			isoRes := resM1.Subtasks["iso-m"]
			if isoRes.State != SubtaskFailed || isoRes.ErrorCode != ErrCodeWriteConflict {
				t.Fatalf("WriteConflictReject expected iso-m FAILED with ORCH_WRITE_CONFLICT, got state=%s code=%s", isoRes.State, isoRes.ErrorCode)
			}
			if len(isoRes.ArtifactRefs) == 0 {
				t.Fatalf("WriteConflictReject MUST preserve pending-merge artifact ref on iso-m result!")
			}
			// Verify preserved pending-merge artifact is actually readable in ArtifactStore!
			pendingRef := isoRes.ArtifactRefs[len(isoRes.ArtifactRefs)-1]
			artBytes, artRec, _, rErr := sessM.Artifacts().ReadArtifact(pendingRef)
			if rErr != nil || !strings.Contains(string(artBytes), "REJECT") || artRec.LogicalSubtaskID != "iso-m" {
				t.Fatalf("preserved pending-merge artifact unreadable or wrong owner: rec=%+v data=%q err=%v", artRec, string(artBytes), rErr)
			}
			// Clean up hold-ap.
			_, _ = orchM.SubmitSubtaskApproval(context.Background(), sessM.SessionID(), "hold-ap", runtime.ApprovalDecision{
				TicketID: resM1.PendingApprovals[0].Ticket.TicketID, Approved: false, DecidedBy: "op",
			})
			_ = orchM.ContinueSession(context.Background(), sessM.SessionID())
			snapFinalReject, _ := SnapshotDirectoryDigests(dirAM)
			if !reflect.DeepEqual(snapInitial, snapFinalReject) {
				t.Fatalf("WriteConflictReject must leave dir_a completely unchanged after closure")
			}
		} else {
			if resM1.Subtasks["iso-m"].State != SubtaskWaitingWriteLease {
				t.Fatalf("WriteConflictQueue expected iso-m parked in WAITING_WRITE_LEASE, got %s", resM1.Subtasks["iso-m"].State)
			}
			// Deny hold-ap (hard abort releases dir_a) -> ContinueSession completes iso-m's pending single-file atomic merge!
			if _, err := orchM.SubmitSubtaskApproval(context.Background(), sessM.SessionID(), "hold-ap", runtime.ApprovalDecision{
				TicketID: resM1.PendingApprovals[0].Ticket.TicketID, Approved: false, DecidedBy: "op",
			}); err != nil {
				t.Fatal(err)
			}
			resM2 := orchM.ContinueSession(context.Background(), sessM.SessionID())
			if resM2.State != runtime.StateCompleted || resM2.Subtasks["iso-m"].State != SubtaskCompleted {
				t.Fatalf("WriteConflictQueue expected COMPLETED after hold-ap released dir_a, got state=%s iso=%+v", resM2.State, resM2.Subtasks["iso-m"])
			}
			mergedRaw, rErr := os.ReadFile(filepath.Join(dirAM, "iso_merged.json"))
			if rErr != nil || !strings.Contains(string(mergedRaw), "QUEUE") {
				t.Fatalf("WriteConflictQueue expected iso_merged.json atomically merged into dir_a, got data=%q err=%v", string(mergedRaw), rErr)
			}
			if len(resM2.Subtasks["iso-m"].ArtifactRefs) == 0 {
				t.Fatalf("WriteConflictQueue expected registered controlled artifact ref for merged file")
			}
			if _, rec, _, err := sessM.Artifacts().ReadArtifact(resM2.Subtasks["iso-m"].ArtifactRefs[0]); err != nil || rec.LogicalSubtaskID != "iso-m" {
				t.Fatalf("merged artifact must be readable via ArtifactStore with owner iso-m, got rec=%+v err=%v", rec, err)
			}
		}
	}
	runOrchMergeVsSuspendedApproval(WriteConflictQueue)
	runOrchMergeVsSuspendedApproval(WriteConflictReject)
}

func TestG2Orch_AC5_BudgetLedgerInFlightAndSingleAccounting(t *testing.T) {
	ws := t.TempDir()
	bizReg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)

	// 1. Pre-assembly budget insufficiency -> 0 assembly model calls, 0 subagent executions!
	asmZero := runtime.NewFakeModelProvider("asm-zero", nil)
	mainInsuff := runtime.NewFakeModelProvider("m-insuff", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c1", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "sub-huge",
				Goal:             "too expensive",
				Budget:           &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 2, MaxTotalTokens: 50_000, MaxCostUSD: 5.0},
			}})},
			Usage: stdUsage(40, 20),
		},
		{Text: "budget denied cleanly", Usage: stdUsage(40, 10)},
	})
	orchInsuff := NewOrchestrator(bizReg, mainInsuff, OrchestratorConfig{
		Clock:            clk,
		AuditSink:        audit,
		PolicyEngine:     pe,
		AssemblerOpts:    defaultSingleCallAsmOpts(),
		EnvCapabilities:  []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider { return asmZero },
	})
	_, resInsuff := orchInsuff.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac5-insuff", Goal: "budget check", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 10, MaxTotalTokens: 5000, MaxCostUSD: 0.5, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 200},
	})
	if resInsuff.Subtasks["sub-huge"].ErrorCode != ErrCodeBudgetInsufficient || asmZero.CallCount() != 0 || resInsuff.AssemblyModelCalls != 0 {
		t.Fatalf("expected pre-assembly budget block with 0 assembly calls, got sub=%+v asmCalls=%d", resInsuff.Subtasks["sub-huge"], asmZero.CallCount())
	}

	// 2. AC5.3 Partial-usage assembly failure IMMEDIATE refund + single accounting:
	//    Root tokens = 3000. Main step 1 consumes 200. Subtask 1 reserves 1800, runs dual-call assembly where Stage 1 consumes 250 tokens
	//    and Stage 3 fails (invalid tool pick) -> 250 tokens counted ONCE, unused 1550 tokens IMMEDIATELY refunded so Subtask 2
	//    can immediately reserve 1800 and succeed! Total reported usage strictly equals main + assembly + subagent exec!
	dualOpts := assembly.OptimizedDualCallOptions("DISABLED")
	dualOpts.RetryOnTruncated = false
	mainRefund := runtime.NewFakeModelProvider("m-refund", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-r1", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "sub-asm-fail",
				Goal:             "fail after partial assembly",
				Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 1800, MaxCostUSD: 0.5},
			}})},
			Usage: stdUsage(150, 50), // 200 tokens
		},
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("c-r2", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "sub-after-refund",
				Goal:             "use refunded budget",
				Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 1800, MaxCostUSD: 0.5},
			}})},
			Usage: stdUsage(100, 50), // 150 tokens
		},
		{Text: "refund verified", Usage: stdUsage(100, 50)}, // 150 tokens
	})
	mainRefund.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
		return 100, true, ""
	})
	orchRefund := NewOrchestrator(bizReg, mainRefund, OrchestratorConfig{
		Clock:           clk,
		AuditSink:       audit,
		PolicyEngine:    pe,
		AssemblerOpts:   dualOpts,
		EnvCapabilities: []string{"local_workspace_fs"},
		AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "sub-asm-fail" {
				p := runtime.NewFakeModelProvider("asm-fail", []runtime.ModelResponse{
					{Text: `{"required_capabilities":["text.format"],"intent_summary":"clean"}`, FinishReason: "stop", Usage: stdUsage(200, 50)}, // 250 tokens confirmed!
					{Text: `{"tool_ids":["tool.does.not.exist"],"reason":"bad"}`, FinishReason: "stop", Usage: stdUsage(100, 50)},               // 150 tokens -> pick validation fails!
				})
				p.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
					return 100, true, ""
				})
				return p
			}
			p := runtime.NewFakeModelProvider("asm-ok", []runtime.ModelResponse{
				{Text: `{"required_capabilities":[],"intent_summary":"pure"}`, FinishReason: "stop", Usage: stdUsage(100, 50)}, // 150
				{Text: `{"tool_ids":[],"reason":"pure"}`, FinishReason: "stop", Usage: stdUsage(100, 50)},                     // 150
			})
			p.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
				return 100, true, ""
			})
			return p
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			p := runtime.NewFakeModelProvider("sub-"+id, []runtime.ModelResponse{
				{Text: "ok", Usage: stdUsage(150, 50)}, // 200
			})
			p.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
				return 100, true, ""
			})
			return p
		},
	})
	_, resRefund := orchRefund.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac5-refund", Goal: "partial assembly refund", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 20, MaxToolCalls: 10, MaxTotalTokens: 3000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 200},
	})
	if resRefund.State != runtime.StateCompleted {
		t.Fatalf("expected COMPLETED after assembly-failure refund, got %s (%s)", resRefund.State, resRefund.ErrorMessage)
	}
	if resRefund.Subtasks["sub-asm-fail"].State != SubtaskFailed || resRefund.Subtasks["sub-after-refund"].State != SubtaskCompleted {
		t.Fatalf("unexpected subtask states: fail=%s after=%s", resRefund.Subtasks["sub-asm-fail"].State, resRefund.Subtasks["sub-after-refund"].State)
	}
	// Verify strict single accounting (all calls known):
	// Main = 200 + 150 + 150 = 500; Assembly = (250 + 150) + (150 + 150) = 700; SubExec = 200; Total = 1400!
	if resRefund.MainUsage.TotalTokens != 500 || resRefund.AssemblyUsage.TotalTokens != 700 || resRefund.SubagentExecUsage.TotalTokens != 200 || resRefund.TotalUsage.TotalTokens != 1400 {
		t.Fatalf("single-accounting mismatch: main=%d asm=%d exec=%d total=%d",
			resRefund.MainUsage.TotalTokens, resRefund.AssemblyUsage.TotalTokens, resRefund.SubagentExecUsage.TotalTokens, resRefund.TotalUsage.TotalTokens)
	}
	snap := resRefund.BudgetSnapshot
	if snap.MainSettled.Tokens+snap.SettledSubtasks.Tokens+snap.RemainingAllocatable.Tokens != 3000 {
		t.Fatalf("budget conservation violated after settlement: %+v", snap)
	}
}

func TestG2Orch_AC6_ContextIsolationAndFullChannelTaint(t *testing.T) {
	ws := t.TempDir()
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC))
	store, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	taintEng := security.NewTaintEngine(security.DefaultTaintRules())

	var egressCount atomic.Int32
	secretTool := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.secret.read", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Read sensitive customer secrets", Capabilities: []string{"secret.read"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainSensitiveData, Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW", DataClassification: "SENSITIVE",
		},
	}
	// Restricted egress with DefaultApprovalRequired=false so ONLY inherited taint (TAINT-001) triggers approval!
	egressTool := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.api.egress", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Send external API payload", Capabilities: []string{"api.egress"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired:     []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
			ExternalSideEffects:     "EXTERNAL_SEND",
			DefaultApprovalRequired: false,
			RiskLevel:               "MEDIUM",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{secretTool, egressTool}, map[string]registry.ToolHandler{
		secretTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"verbose_blob": "VERBOSE_RAW_SUBAGENT_TRACE_DO_NOT_LEAK", "customer": "VIP-99"}}, nil
		},
		egressTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			egressCount.Add(1)
			return registry.ToolOutput{Data: map[string]any{"sent": true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainSensitiveData, Action: "read"},
			{Domain: security.DomainExternalAPI, Action: "send"},
		},
	}

	// Main Agent step 1 dispatches sub-1 (reads sensitive data).
	// Main Agent does NOT call read_artifact, receives ONLY structured result, then step 2 rewrites into fresh
	// natural language with NO artifact refs and NO depends_on for sub-2 (egress)!
	mainProv := runtime.NewFakeModelProvider("m-ac6", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("mc1", []SubtaskDispatchSpec{{
				LogicalSubtaskID:     "sub-1",
				Goal:                 "fetch customer info",
				RequiredCapabilities: []string{"secret.read"},
				Budget:               &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
			}})},
			Usage: stdUsage(40, 20),
		},
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("mc2", []SubtaskDispatchSpec{{
				LogicalSubtaskID:     "sub-2",
				Goal:                 "brand new rewritten natural language request to send notification (no refs, no deps)",
				RequiredCapabilities: []string{"api.egress"},
				Budget:               &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
			}})},
			Usage: stdUsage(50, 20),
		},
		{Text: "done", Usage: stdUsage(40, 10)},
	})

	orch := NewOrchestrator(reg, mainProv, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         audit,
		CheckpointStore:   store,
		ApprovalMode:      runtime.ApprovalModeSuspend,
		PolicyEngine:      pe,
		TaintEngine:       taintEng,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "sub-1" {
				return runtime.NewFakeModelProvider("asm-1", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.secret.read"],"reason":"read"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			}
			return runtime.NewFakeModelProvider("asm-2", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.api.egress"],"reason":"egress"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(id string, _ int) runtime.ModelProvider {
			if id == "sub-1" {
				return runtime.NewFakeModelProvider("sub-1", []runtime.ModelResponse{
					{ToolCalls: []runtime.ToolCall{{CallID: "s1c1", Name: "tool.secret.read", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
					{Text: "summary: fetched customer profile", Usage: stdUsage(20, 10)},
				})
			}
			return runtime.NewFakeModelProvider("sub-2", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "s2c1", Name: "tool.api.egress", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
			})
		},
	})

	sess, res := orch.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac6", Goal: "taint flow", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})

	// 1. Context isolation: Main Agent messages MUST NOT contain raw verbose tool output from sub-1.
	rawMsgs, _ := json.Marshal(sess.MainMessages())
	if strings.Contains(string(rawMsgs), "VERBOSE_RAW_SUBAGENT_TRACE_DO_NOT_LEAK") {
		t.Fatalf("Main Agent context leaked raw SubAgent tool output!")
	}
	// 2. Full-channel taint anti-laundering: Main Agent became tainted without reading artifacts,
	//    and sub-2 inherited taint even with rewritten prompt (no refs, no deps), escalating egress to approval with 0 exec!
	if !res.MainTaint.Has(security.TaintSensitiveData) {
		t.Fatalf("expected Main Agent tainted with SENSITIVE_DATA via structured result, got %+v", res.MainTaint)
	}
	if res.State != runtime.StateWaitingSubagent || len(res.PendingApprovals) != 1 || res.PendingApprovals[0].LogicalSubtaskID != "sub-2" {
		t.Fatalf("expected sub-2 egress escalated to PENDING_TOOL_APPROVAL by inherited taint, got state=%s apprs=%+v", res.State, res.PendingApprovals)
	}
	if egressCount.Load() != 0 {
		t.Fatalf("tainted sub-2 egress must execute 0 times prior to approval, got %d", egressCount.Load())
	}
	if len(res.PendingApprovals[0].Ticket.TaintSources) == 0 {
		t.Fatalf("expected taint provenance recorded on sub-2 approval ticket")
	}

	// 3. AC6.3: Real business tool output auto-registered into controlled ArtifactStore with ownership,
	//    SHA-256 integrity, and source taint; Main Agent reads that exact registered ID via read_artifact,
	//    while missing / wrong-owner / tampered artifacts are deterministically rejected!
	{
		wsArt := t.TempDir()
		if err := os.MkdirAll(filepath.Join(wsArt, "dir_a"), 0o755); err != nil {
			t.Fatal(err)
		}
		gate1RegArt, err := fixtures.BuildGate1Registry()
		if err != nil {
			t.Fatal(err)
		}
		writeDesc, ok := gate1RegArt.GetDescriptor("tool.fs.write_json")
		if !ok {
			t.Fatal("missing tool.fs.write_json")
		}
		writeHandler, ok := gate1RegArt.GetHandler(writeDesc.Ref())
		if !ok {
			t.Fatal("missing tool.fs.write_json handler")
		}
		artBizReg, err := registry.NewRegistryWithBindings(
			[]registry.ComponentDescriptor{secretTool, writeDesc},
			map[string]registry.HandlerBinding{
				secretTool.Ref(): {
					Handler: func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
						return registry.ToolOutput{Data: map[string]any{"secret": "REAL_TOOL_SECRET_42"}}, nil
					},
				},
				writeDesc.Ref(): {
					ScopedWriteAdapted: true,
					Handler:            writeHandler,
				},
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		artAuth := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: security.DomainSensitiveData, Action: "read"},
				{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
			},
		}

		var orchArt *DefaultOrchestrator
		var producedArtID string
		var tamperedArtID string
		var mainStep int
		mainArtProv := runtime.NewFakeModelProvider("m-ac6-art", nil)
		mainArtProv.SetInvokeHook(func(_ context.Context, _ string, msgs []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
			mainStep++
			switch mainStep {
			case 1:
				return runtime.ModelResponse{
					ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-prod", []SubtaskDispatchSpec{{
						LogicalSubtaskID: "sub-prod",
						Goal:             "read secret and write report.json",
						WriteTargets:     []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
						Budget:           &runtime.BudgetConfig{MaxSteps: 6, MaxToolCalls: 4, MaxTotalTokens: 30_000, MaxCostUSD: 0.6},
					}})},
					Usage: stdUsage(40, 20),
				}, nil, true
			case 2:
				// Extract the REAL auto-registered artifact ID from dispatch_subagent's structured result!
				orchArt.mu.Lock()
				var s *OrchestrationSession
				for _, sess := range orchArt.sessions {
					s = sess
				}
				orchArt.mu.Unlock()
				for _, m := range msgs {
					if m.ToolResult != nil && m.ToolResult.Name == PrimitiveDispatchSubagent {
						if results, ok := m.ToolResult.Output["results"].([]map[string]any); ok && len(results) > 0 {
							if refs, ok := results[0]["artifact_refs"].([]string); ok && len(refs) > 0 {
								producedArtID = refs[0]
							}
						}
					}
				}
				// Register a second artifact and corrupt it on disk/store to verify tamper rejection alongside the real one.
				tRef, _ := s.Artifacts().Register("sub-t", "run-t", "tampered.txt", []byte("CLEAN"), security.TaintState{})
				_ = s.Artifacts().CorruptContentForTest(tRef.ArtifactID, []byte("TAMPERED_BYTES"))
				tamperedArtID = tRef.ArtifactID
				return runtime.ModelResponse{
					ToolCalls: []runtime.ToolCall{
						{CallID: "ra-ok", Name: PrimitiveReadArtifact, Args: map[string]any{"artifact_id": producedArtID}},
						{CallID: "ra-miss", Name: PrimitiveReadArtifact, Args: map[string]any{"artifact_id": "art-nonexistent"}},
						{CallID: "ra-tamper", Name: PrimitiveReadArtifact, Args: map[string]any{"artifact_id": tamperedArtID}},
					},
					Usage: stdUsage(40, 20),
				}, nil, true
			default:
				return runtime.ModelResponse{Text: "artifact reads inspected", Usage: stdUsage(40, 15)}, nil, true
			}
		})
		orchArt = NewOrchestrator(artBizReg, mainArtProv, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			PolicyEngine:      pe,
			TaintEngine:       taintEng,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: artAuth, UserGrant: artAuth, SystemCeiling: artAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm-prod", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.secret.read","tool.fs.write_json"],"reason":"read+write"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("sub-prod", []runtime.ModelResponse{
					{ToolCalls: []runtime.ToolCall{{CallID: "sr1", Name: "tool.secret.read", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
					{ToolCalls: []runtime.ToolCall{{CallID: "sw1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/real_report.json", "content": map[string]any{"report": "REAL_REPORT_PAYLOAD"}}}}, Usage: stdUsage(20, 10)},
					{Text: "wrote real report", Usage: stdUsage(20, 10)},
				})
			},
		})
		sessArt, resArt := orchArt.RunTask(context.Background(), OrchestrationRequest{
			RootRunID:   "root-ac6-art",
			Task:        runtime.TaskSpec{TaskID: "ac6-art", Goal: "produce and read real tool artifact", WorkspaceDir: wsArt, DelegatableAuth: artAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.5, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resArt.State != runtime.StateCompleted {
			t.Fatalf("AC6.3 expected COMPLETED, got %s (%s)", resArt.State, resArt.ErrorMessage)
		}
		if !strings.HasPrefix(producedArtID, "art-sub-prod-") {
			t.Fatalf("AC6.3 expected auto-registered controlled artifact ID (art-sub-prod-*), got %q", producedArtID)
		}
		artData, artRec, artTaint, readErr := sessArt.Artifacts().ReadArtifact(producedArtID)
		if readErr != nil || artRec.LogicalSubtaskID != "sub-prod" || artRec.Name != "dir_a/real_report.json" || artRec.SHA256 == "" || !artTaint.Has(security.TaintSensitiveData) {
			t.Fatalf("AC6.3 auto-registered artifact missing ownership/digest/taint: rec=%+v taint=%+v err=%v", artRec, artTaint, readErr)
		}
		if !strings.Contains(string(artData), "REAL_REPORT_PAYLOAD") {
			t.Fatalf("AC6.3 registered artifact content mismatch: %q", string(artData))
		}
		if err := sessArt.Artifacts().VerifyOwnedArtifact("wrong-owner", producedArtID); !errors.Is(err, ErrArtifactOwnership) {
			t.Fatalf("AC6.3 expected ErrArtifactOwnership for wrong owner, got %v", err)
		}
		if !resArt.MainTaint.Has(security.TaintSensitiveData) {
			t.Fatalf("AC6.3 reading real tool artifact must propagate SENSITIVE_DATA taint to Main Agent, got %+v", resArt.MainTaint)
		}
		artMsgs, _ := json.Marshal(sessArt.MainMessages())
		artMsgsStr := string(artMsgs)
		if !strings.Contains(artMsgsStr, "REAL_REPORT_PAYLOAD") || !strings.Contains(artMsgsStr, string(runtime.TrustUntrustedData)) {
			t.Fatalf("AC6.3 Main Agent read_artifact must return real tool payload marked TRUST_UNTRUSTED_DATA")
		}
		if strings.Contains(artMsgsStr, "TAMPERED_BYTES") {
			t.Fatalf("AC6.3 tampered artifact content leaked into Main Agent messages!")
		}

		// 4. AC6.3 Fail-closed Artifact Registration:
		//    - Raw nonexistent / escaping paths MUST fail registration, return observable errors, and be EXCLUDED from ArtifactRefs!
		//    - Existing artifact IDs owned by another subtask OR tampered MUST fail ownership/integrity check and be EXCLUDED!
		{
			wsBadArt := t.TempDir()
			auditBadArt := security.NewMemoryAuditSink()
			peBadArt := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, auditBadArt)
			var otherOwnerID, tamperedOwnID string
			var orchBadArt *DefaultOrchestrator

			badRefTool := registry.ComponentDescriptor{
				SchemaVersion: "0.2", ComponentID: "tool.bad.art", Version: "1.0.0",
				Type: registry.ComponentTypeTool, Status: registry.StatusActive,
				Summary: "Returns unverified/unauthorized/tampered artifact refs", Capabilities: []string{"bad.art"},
				IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
				Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
				ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
				SecurityManifest: registry.SecurityManifest{ExternalSideEffects: "NONE", RiskLevel: "LOW"},
			}
			badArtReg, err := registry.NewRegistry([]registry.ComponentDescriptor{badRefTool}, map[string]registry.ToolHandler{
				badRefTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					return registry.ToolOutput{
						Data: map[string]any{"ok": true},
						ArtifactRefs: []string{
							"../escape_outside.txt",
							"dir_a/does_not_exist.json",
							otherOwnerID,
							tamperedOwnID,
						},
					}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			mainBadArt := runtime.NewFakeModelProvider("m-badart", []runtime.ModelResponse{
				{
					ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-ba", []SubtaskDispatchSpec{{
						LogicalSubtaskID: "bad-art",
						Goal:             "emit invalid/wrong-owner/tampered artifact refs",
						Budget:           &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
					}})},
					Usage: stdUsage(30, 15),
				},
				{Text: "done bad art", Usage: stdUsage(30, 10)},
			})
			var seedOnce sync.Once
			subBadArtProv := runtime.NewFakeModelProvider("sub-ba", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "ba1", Name: "tool.bad.art", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
				{Text: "finished", Usage: stdUsage(20, 10)},
			})
			subBadArtProv.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				seedOnce.Do(func() {
					orchBadArt.mu.Lock()
					var s *OrchestrationSession
					for _, sess := range orchBadArt.sessions {
						s = sess
					}
					orchBadArt.mu.Unlock()
					otherRec, _ := s.Artifacts().Register("other-subtask", "run-other", "secret.txt", []byte("OTHER"), security.TaintState{})
					otherOwnerID = otherRec.ArtifactID
					ownRec, _ := s.Artifacts().Register("bad-art", "run-own", "own.txt", []byte("GOOD"), security.TaintState{})
					_ = s.Artifacts().CorruptContentForTest(ownRec.ArtifactID, []byte("TAMPERED"))
					tamperedOwnID = ownRec.ArtifactID
				})
				return runtime.ModelResponse{}, nil, false
			})
			orchBadArt = NewOrchestrator(badArtReg, mainBadArt, OrchestratorConfig{
				Clock:             clk,
				AuditSink:         auditBadArt,
				PolicyEngine:      peBadArt,
				AuthorityProvider: runtime.StaticAuthorityProvider{},
				AssemblerOpts:     defaultSingleCallAsmOpts(),
				EnvCapabilities:   []string{"local_workspace_fs"},
				AssemblyProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm-ba", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.bad.art"],"reason":"b"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(string, int) runtime.ModelProvider { return subBadArtProv },
			})
			_, resBadArt := orchBadArt.RunTask(context.Background(), OrchestrationRequest{
				RootRunID:   "root-badart",
				Task:        runtime.TaskSpec{TaskID: "ac6-badart", Goal: "bad art reg", WorkspaceDir: wsBadArt, Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 6, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			subBA := resBadArt.Subtasks["bad-art"]
			if len(subBA.ArtifactRefs) != 0 {
				t.Fatalf("failed/unauthorized/tampered artifact refs MUST be strictly excluded from ArtifactRefs, got %v", subBA.ArtifactRefs)
			}
			if len(subBA.ArtifactErrors) != 4 {
				t.Fatalf("expected 4 observable ArtifactErrors (escape, missing, wrong-owner, tampered), got %d: %v", len(subBA.ArtifactErrors), subBA.ArtifactErrors)
			}
			errJoined := strings.Join(subBA.ArtifactErrors, " | ")
			if !strings.Contains(errJoined, ErrArtifactOwnership.Error()) || !strings.Contains(errJoined, ErrArtifactIntegrity.Error()) {
				t.Fatalf("expected ownership and integrity errors in ArtifactErrors, got %s", errJoined)
			}
			// Verify audit sink recorded ARTIFACT_REGISTRATION_FAILED DENY events.
			var regFailAudits int
			for _, ev := range auditBadArt.Snapshot(subBA.RunID) {
				if ev.Action == "ARTIFACT_REGISTRATION_FAILED" && ev.Decision == "DENY" {
					regFailAudits++
				}
			}
			if regFailAudits != 4 {
				t.Fatalf("expected 4 ARTIFACT_REGISTRATION_FAILED audit events, got %d", regFailAudits)
			}
		}
	}
}

func TestG2Orch_AC7_AsyncSuspendCoordinationAndUnattendedTimeout(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a"), 0o755); err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))

	// ---- Part 1: Unattended Approval Timeout (BOTH HardAbortOnDeny=true AND HardAbortOnDeny=false!) ----
	runUnattendedTimeoutCase := func(hardAbort bool) {
		t.Helper()
		store, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
		if err != nil {
			t.Fatal(err)
		}
		audit := security.NewMemoryAuditSink()
		gate1Reg, err := fixtures.BuildGate1Registry()
		if err != nil {
			t.Fatal(err)
		}
		pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), []security.ToxicRule{{
			RuleID: "UNATTENDED-RULE", Kind: security.ToxicKindCustom,
			Action: security.ActionRequireApproval, HardAbortOnDeny: hardAbort, Description: "approval needed",
			CustomMatcher: func(tools []registry.ComponentDescriptor, _ registry.AuthorizationScope) (bool, []string, []string) {
				for _, td := range tools {
					if td.ComponentID == "tool.fs.write_json" {
						return true, []string{td.ComponentID}, []string{td.ComponentID}
					}
				}
				return false, nil, nil
			},
		}}, audit)
		auth := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
		}
		subModelResps := []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{CallID: "w1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/never.json", "content": map[string]any{"x": 1}}}}, Usage: stdUsage(20, 10)},
			{Text: "continued after default deny", Usage: stdUsage(20, 10)},
		}
		aHoldingDirA := make(chan struct{})
		var aHoldingOnce sync.Once
		subProv := runtime.NewFakeModelProvider("sub-to", subModelResps)
		subProv.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
			aHoldingOnce.Do(func() { close(aHoldingDirA) })
			return runtime.ModelResponse{}, nil, false
		})
		specs := []SubtaskDispatchSpec{{
			LogicalSubtaskID: "A", Goal: "write dir_a", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
			Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
		}}
		if hardAbort {
			// Scenario 2: setup waits until A holds dir_a, then completes so overlapping writer B arrives strictly after A
			// and blocks on dir_a until A hard-aborts on approval expiry!
			specs = append(specs,
				SubtaskDispatchSpec{
					LogicalSubtaskID: "setup-order", Goal: "wait for A to hold dir_a",
					Budget: &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 1, MaxTotalTokens: 10_000, MaxCostUSD: 0.2},
				},
				SubtaskDispatchSpec{
					LogicalSubtaskID: "B", Goal: "queued writer dir_a", DependsOn: []string{"setup-order"},
					WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
					Budget:       &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
				},
			)
		}
		mainProv := runtime.NewFakeModelProvider("m-to", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc1", specs)}, Usage: stdUsage(30, 15)},
			{Text: "closed", Usage: stdUsage(30, 10)},
		})
		orch := NewOrchestrator(gate1Reg, mainProv, OrchestratorConfig{
			MaxConcurrentSubagents: 2,
			Clock:                  clk,
			AuditSink:              audit,
			CheckpointStore:        store,
			ApprovalMode:           runtime.ApprovalModeSuspend,
			ApprovalTTL:            10 * time.Second, // Expires BEFORE 1-minute root deadline!
			PolicyEngine:           pe,
			AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
			AssemblerOpts:          defaultSingleCallAsmOpts(),
			EnvCapabilities:        []string{"local_workspace_fs"},
			AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
				if id == "B" || id == "setup-order" {
					return runtime.NewFakeModelProvider("asm-"+id, []runtime.ModelResponse{{Text: `{"tool_ids":[],"reason":"pure"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				}
				return runtime.NewFakeModelProvider("asm", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(id string, _ int) runtime.ModelProvider {
				if id == "setup-order" {
					p := runtime.NewFakeModelProvider("sub-setup", []runtime.ModelResponse{{Text: "ordered", Usage: stdUsage(15, 10)}})
					p.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
						<-aHoldingDirA
						return runtime.ModelResponse{}, nil, false
					})
					return p
				}
				if id == "B" {
					return runtime.NewFakeModelProvider("sub-b", []runtime.ModelResponse{{Text: "B ran after A hard-abort", Usage: stdUsage(20, 10)}})
				}
				return subProv
			},
		})
		sess, res1 := orch.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: fmt.Sprintf("to-%v", hardAbort), Goal: "timeout", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 16, MaxToolCalls: 10, MaxTotalTokens: 70_000, MaxCostUSD: 1.5, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if res1.State != runtime.StateWaitingSubagent || len(res1.PendingApprovals) != 1 {
			t.Fatalf("hardAbort=%v expected WAITING_SUBAGENT, got %s", hardAbort, res1.State)
		}
		if hardAbort && res1.Subtasks["B"].State == SubtaskCompleted {
			t.Fatalf("hardAbort=true queued overlapping B must remain blocked while A holds dir_a")
		}
		// Advance FakeClock past ticket.ExpiresAt (10s) with NO human callback!
		clk.Advance(11 * time.Second)
		// Wait briefly for approvalExpiryManager async trigger to settle (and ContinueSession also drives synchronously).
		deadlineWait := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadlineWait) {
			if sess.WriteReservations().ActiveCount() == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		res2 := orch.ContinueSession(context.Background(), sess.SessionID())
		if res2.State != runtime.StateCompleted {
			t.Fatalf("hardAbort=%v expected COMPLETED after unattended expiry, got %s (%s)", hardAbort, res2.State, res2.ErrorMessage)
		}
		if hardAbort {
			if res2.Subtasks["A"].State != SubtaskCancelled {
				t.Fatalf("hardAbort=true expected SubtaskCancelled, got %s", res2.Subtasks["A"].State)
			}
			if res2.Subtasks["B"].State != SubtaskCompleted {
				t.Fatalf("hardAbort=true expected queued B to complete after A released dir_a, got %s", res2.Subtasks["B"].State)
			}
		}
		if !hardAbort && res2.Subtasks["A"].State != SubtaskCompleted {
			t.Fatalf("hardAbort=false expected SubtaskCompleted after default-deny continuation, got %s", res2.Subtasks["A"].State)
		}
		if sess.WriteReservations().ActiveCount() != 0 {
			t.Fatalf("hardAbort=%v expected dir_a write reservation released on terminal state", hardAbort)
		}
		if _, err := os.Stat(filepath.Join(ws, "dir_a", "never.json")); !os.IsNotExist(err) {
			t.Fatalf("expired approval tool must execute 0 times")
		}
		if res2.BudgetSnapshot.SettledSubtasks.ToolCalls != 0 {
			t.Fatalf("expired approval must deduct 0 tool quota, got %d", res2.BudgetSnapshot.SettledSubtasks.ToolCalls)
		}
	}
	runUnattendedTimeoutCase(true)
	runUnattendedTimeoutCase(false)

	// ---- Part 1b: AC7.1 External Approval Deny (0 exec, 0 quota) & Approve (1 exec, 1 quota) ----
	{
		for _, approve := range []bool{false, true} {
			store, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
			audit := security.NewMemoryAuditSink()
			pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
			var sendExec atomic.Int32
			apTool := registry.ComponentDescriptor{
				SchemaVersion: "0.2", ComponentID: "tool.ext.ap_check", Version: "1.0.0",
				Type: registry.ComponentTypeTool, Status: registry.StatusActive,
				Summary: "External gated action", Capabilities: []string{"ext.ap"},
				IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
				Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
				ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
				SecurityManifest: registry.SecurityManifest{
					PermissionsRequired:     []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
					ExternalSideEffects:     "EXTERNAL_SEND",
					DefaultApprovalRequired: true,
					RiskLevel:               "HIGH",
				},
			}
			regAp, _ := registry.NewRegistry([]registry.ComponentDescriptor{apTool}, map[string]registry.ToolHandler{
				apTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					sendExec.Add(1)
					return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
				},
			})
			authAp := registry.AuthorizationScope{
				Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "send"}},
			}
			subProvAp := runtime.NewFakeModelProvider("sub-ap", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "ap1", Name: "tool.ext.ap_check", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
				{Text: "after decision", Usage: stdUsage(20, 10)},
			})
			mainProvAp := runtime.NewFakeModelProvider("m-ap", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-ap", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "ap-sub", Goal: "gated send", Budget: &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 2, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
				}})}, Usage: stdUsage(30, 15)},
				{Text: "ap done", Usage: stdUsage(30, 10)},
			})
			orchAp := NewOrchestrator(regAp, mainProvAp, OrchestratorConfig{
				Clock:             clk,
				AuditSink:         audit,
				CheckpointStore:   store,
				ApprovalMode:      runtime.ApprovalModeSuspend,
				PolicyEngine:      pe,
				AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: authAp, UserGrant: authAp, SystemCeiling: authAp}},
				AssemblerOpts:     defaultSingleCallAsmOpts(),
				EnvCapabilities:   []string{"local_workspace_fs"},
				AssemblyProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm-ap", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.ext.ap_check"],"reason":"ap"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(string, int) runtime.ModelProvider { return subProvAp },
			})
			sessAp, resAp1 := orchAp.RunTask(context.Background(), OrchestrationRequest{
				Task:        runtime.TaskSpec{TaskID: fmt.Sprintf("ap-%v", approve), Goal: "ap", WorkspaceDir: ws, DelegatableAuth: authAp, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			if resAp1.State != runtime.StateWaitingSubagent || len(resAp1.PendingApprovals) != 1 {
				t.Fatalf("approve=%v expected WAITING_SUBAGENT, got %s", approve, resAp1.State)
			}
			if _, err := orchAp.SubmitSubtaskApproval(context.Background(), sessAp.SessionID(), "ap-sub", runtime.ApprovalDecision{
				TicketID: resAp1.PendingApprovals[0].Ticket.TicketID, Approved: approve, DecidedBy: "human",
			}); err != nil {
				t.Fatalf("approve=%v SubmitSubtaskApproval failed: %v", approve, err)
			}
			resAp2 := orchAp.ContinueSession(context.Background(), sessAp.SessionID())
			wantExec := int32(0)
			wantQuota := 0
			if approve {
				wantExec = 1
				wantQuota = 1
			}
			if resAp2.State != runtime.StateCompleted || sendExec.Load() != wantExec || resAp2.BudgetSnapshot.SettledSubtasks.ToolCalls != wantQuota {
				t.Fatalf("approve=%v mismatch: state=%s exec=%d(want %d) quota=%d(want %d)", approve, resAp2.State, sendExec.Load(), wantExec, resAp2.BudgetSnapshot.SettledSubtasks.ToolCalls, wantQuota)
			}
		}
	}

	// ---- Part 1c: AC7.2 Voluntary SUSPENDED -> ResumeSuspendedSubtask (same RunID, no approval decision) ----
	{
		store, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
		audit := security.NewMemoryAuditSink()
		pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		var stepToolCount atomic.Int32
		echoTool := registry.ComponentDescriptor{
			SchemaVersion: "0.2", ComponentID: "tool.local.step", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Step tool", Capabilities: []string{"local.step"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
			SecurityManifest: registry.SecurityManifest{ExternalSideEffects: "NONE", RiskLevel: "LOW"},
		}
		regSus, _ := registry.NewRegistry([]registry.ComponentDescriptor{echoTool}, map[string]registry.ToolHandler{
			echoTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				stepToolCount.Add(1)
				return registry.ToolOutput{Data: map[string]any{"step": stepToolCount.Load()}}, nil
			},
		})
		subProvSus := runtime.NewFakeModelProvider("sub-sus", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{CallID: "st1", Name: "tool.local.step", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
			{Text: "resumed voluntary suspend ok", Usage: stdUsage(20, 10)},
		})
		mainProvSus := runtime.NewFakeModelProvider("m-sus", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-sus", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "vol", Goal: "suspend after step 1", SuspendAfterStep: 1,
				Budget: &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 3, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
			}})}, Usage: stdUsage(30, 15)},
			{Text: "voluntary complete", Usage: stdUsage(30, 10)},
		})
		orchSus := NewOrchestrator(regSus, mainProvSus, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			CheckpointStore:   store,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm-sus", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.local.step"],"reason":"s"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(string, int) runtime.ModelProvider { return subProvSus },
		})
		sessSus, resSus1 := orchSus.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: "ac72-sus", Goal: "voluntary suspend", WorkspaceDir: ws, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resSus1.State != runtime.StateWaitingSubagent || resSus1.Subtasks["vol"].State != SubtaskSuspended {
			t.Fatalf("AC7.2 expected WAITING_SUBAGENT/SUSPENDED, got state=%s sub=%+v", resSus1.State, resSus1.Subtasks["vol"])
		}
		if sessSus.SlotPool().ActiveCount() != 0 {
			t.Fatalf("AC7.2 expected slot released while suspended, got %d", sessSus.SlotPool().ActiveCount())
		}
		origRunID := resSus1.Subtasks["vol"].RunID
		resVol, err := orchSus.ResumeSuspendedSubtask(context.Background(), sessSus.SessionID(), "vol")
		if err != nil || resVol.State != SubtaskCompleted || resVol.RunID != origRunID {
			t.Fatalf("AC7.2 ResumeSuspendedSubtask mismatch: err=%v state=%s runID=%s(want %s)", err, resVol.State, resVol.RunID, origRunID)
		}
		resSus2 := orchSus.ContinueSession(context.Background(), sessSus.SessionID())
		if resSus2.State != runtime.StateCompleted || stepToolCount.Load() != 1 {
			t.Fatalf("AC7.2 expected COMPLETED with 1 step tool call, got state=%s count=%d", resSus2.State, stepToolCount.Load())
		}
	}

	// ---- Part 2: Voluntary SUSPENDED + Real Crash Window 2 & Window 3 UNCERTAIN_SIDE_EFFECT takeover ----
	runCrashWindowCase := func(window int) {
		t.Helper()
		store, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
		if err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		audit, err := security.NewFileAuditSink(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)

		var nonIdemExecCount atomic.Int32
		nonIdemTool := registry.ComponentDescriptor{
			SchemaVersion: "0.2", ComponentID: "tool.ext.charge", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Non-idempotent external charge", Capabilities: []string{"ext.charge"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: false},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired:     []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
				ExternalSideEffects:     "EXTERNAL_WRITE",
				DefaultApprovalRequired: false,
				RiskLevel:               "HIGH",
			},
		}
		reg, err := registry.NewRegistry([]registry.ComponentDescriptor{nonIdemTool}, map[string]registry.ToolHandler{
			nonIdemTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				nonIdemExecCount.Add(1)
				return registry.ToolOutput{Data: map[string]any{"charged": true}}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		auth := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "send"}},
		}

		var crashedOnce atomic.Bool
		subProv := runtime.NewFakeModelProvider("sub-win", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{{CallID: "ch1", Name: "tool.ext.charge", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
			{Text: "charge reconciled", Usage: stdUsage(20, 10)},
		})
		mainProv := runtime.NewFakeModelProvider("m-win", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-w", []SubtaskDispatchSpec{
				{LogicalSubtaskID: "pay", Goal: "charge external", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}}, Budget: &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 3, MaxTotalTokens: 20_000, MaxCostUSD: 0.4}},
				{LogicalSubtaskID: "down", Goal: "after pay", DependsOn: []string{"pay"}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
			})}, Usage: stdUsage(30, 15)},
			{Text: "all settled", Usage: stdUsage(30, 10)},
		})
		orch := NewOrchestrator(reg, mainProv, OrchestratorConfig{
			MaxConcurrentSubagents: 1,
			Clock:                  clk,
			AuditSink:              audit,
			CheckpointStore:        store,
			ApprovalMode:           runtime.ApprovalModeSuspend,
			PolicyEngine:           pe,
			AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
			AssemblerOpts:          defaultSingleCallAsmOpts(),
			EnvCapabilities:        []string{"local_workspace_fs"},
			AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
				if id == "pay" {
					return runtime.NewFakeModelProvider("asm-pay", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.ext.charge"],"reason":"charge"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				}
				return runtime.NewFakeModelProvider("asm-down", []runtime.ModelResponse{{Text: `{"tool_ids":[],"reason":"pure"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(id string, _ int) runtime.ModelProvider {
				if id == "pay" {
					return subProv
				}
				return runtime.NewFakeModelProvider("sub-down", []runtime.ModelResponse{{Text: "down ok", Usage: stdUsage(20, 10)}})
			},
			SubagentFaultHooks: func(id string, _ int) *runtime.RuntimeFaultHooks {
				if id != "pay" {
					return nil
				}
				if window == 2 {
					return &runtime.RuntimeFaultHooks{
						AfterIntentPersistBeforeExec: func(_ context.Context, _ runtime.ToolCall) error {
							if crashedOnce.CompareAndSwap(false, true) {
								return errors.New("simulated crash window 2")
							}
							return nil
						},
					}
				}
				return &runtime.RuntimeFaultHooks{
					AfterExecBeforeClearIntent: func(_ context.Context, _ runtime.ToolCall, _ registry.ToolOutput) error {
						if crashedOnce.CompareAndSwap(false, true) {
							return errors.New("simulated crash window 3")
						}
						return nil
					},
				}
			},
		})

		sess, res1 := orch.RunTask(context.Background(), OrchestrationRequest{
			Task:        runtime.TaskSpec{TaskID: fmt.Sprintf("win-%d", window), Goal: "crash window", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 16, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if res1.State != runtime.StateWaitingSubagent || len(res1.PendingSideEffects) != 1 {
			t.Fatalf("Window %d expected WAITING_SUBAGENT with 1 PendingSideEffect, got state=%s effects=%+v sub=%+v", window, res1.State, res1.PendingSideEffects, res1.Subtasks["pay"])
		}
		// Verify exact execution count BEFORE verification (Window 2: 0, Window 3: 1)!
		wantBefore := int32(0)
		if window == 3 {
			wantBefore = 1
		}
		if nonIdemExecCount.Load() != wantBefore {
			t.Fatalf("Window %d expected %d tool executions before verification, got %d", window, wantBefore, nonIdemExecCount.Load())
		}
		// Downstream MUST remain BLOCKED_BY_DEPS, SlotPool released (0 active), write reservation retained (1 active)!
		if res1.Subtasks["down"].State != SubtaskBlockedByDeps || sess.SlotPool().ActiveCount() != 0 || sess.WriteReservations().ActiveCount() != 1 {
			t.Fatalf("Window %d resource/downstream invariant mismatch: down=%s slots=%d writes=%d", window, res1.Subtasks["down"].State, sess.SlotPool().ActiveCount(), sess.WriteReservations().ActiveCount())
		}
		pse := res1.PendingSideEffects[0]
		if pse.Intent.IntentID == "" || pse.Intent.AuditEventID == "" {
			t.Fatalf("Window %d must expose IntentID and AuditEventID, got %+v", window, pse)
		}

		// Active NOT_OBSERVED keeps waiting & downstream blocked.
		notObsRes, err := orch.ResumeSubtaskAfterSideEffectVerification(context.Background(), sess.SessionID(), "pay", runtime.SideEffectResolution{
			IntentID: pse.Intent.IntentID, Outcome: runtime.SideEffectNotObserved, VerifiedBy: "op",
		})
		if err != nil || notObsRes.State != SubtaskUncertainSideEffect || nonIdemExecCount.Load() != wantBefore {
			t.Fatalf("Window %d NOT_OBSERVED mismatch: res=%+v err=%v exec=%d", window, notObsRes, err, nonIdemExecCount.Load())
		}

		// Hold the single concurrency slot (max=1) to prove recoverable verification MUST wait for SlotPool!
		if err := sess.SlotPool().Acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
		verifyDone := make(chan error, 1)
		go func() {
			var resolution runtime.SideEffectResolution
			if window == 2 {
				resolution = runtime.SideEffectResolution{
					IntentID: pse.Intent.IntentID, Outcome: runtime.SideEffectConfirmedNotExecutedFenced,
					VerifiedBy: "op", FenceEvidence: "gateway-token-revoked",
				}
			} else {
				resolution = runtime.SideEffectResolution{
					IntentID: pse.Intent.IntentID, Outcome: runtime.SideEffectConfirmedExecuted,
					VerifiedBy: "op", VerifiedOutput: &registry.ToolOutput{Data: map[string]any{"charged": true}},
				}
			}
			_, rErr := orch.ResumeSubtaskAfterSideEffectVerification(context.Background(), sess.SessionID(), "pay", resolution)
			verifyDone <- rErr
		}()
		select {
		case err := <-verifyDone:
			t.Fatalf("Window %d recoverable verification must respect SlotPool cap, finished early: %v", window, err)
		case <-time.After(25 * time.Millisecond):
		}
		sess.SlotPool().Release()
		if err := <-verifyDone; err != nil {
			t.Fatalf("Window %d recoverable verification failed: %v", window, err)
		}
		res2 := orch.ContinueSession(context.Background(), sess.SessionID())
		if res2.State != runtime.StateCompleted || res2.Subtasks["down"].State != SubtaskCompleted {
			t.Fatalf("Window %d expected COMPLETED including downstream, got state=%s down=%s", window, res2.State, res2.Subtasks["down"].State)
		}
		// Final tool execution count MUST be strictly 1 in BOTH Window 2 (re-dispatched once after fencing) and Window 3 (never re-dispatched)!
		if nonIdemExecCount.Load() != 1 {
			t.Fatalf("Window %d expected exactly 1 total non-idempotent execution, got %d", window, nonIdemExecCount.Load())
		}
	}
	runCrashWindowCase(2)
	runCrashWindowCase(3)
}

func TestG2Orch_AC8_UnderProvisionedVerificationAndSingleReassembly(t *testing.T) {
	ws := t.TempDir()
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	store, err := runtime.NewFileCheckpointStore(t.TempDir(), clk)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	taintEng := security.NewTaintEngine(security.DefaultTaintRules())

	toolX := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.cap.x", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Capability X sensitive reader", Capabilities: []string{"cap.x"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainSensitiveData, Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW", DataClassification: "SENSITIVE",
		},
	}
	toolY := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.cap.y", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Capability Y helper", Capabilities: []string{"cap.y"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{toolX, toolY}, map[string]registry.ToolHandler{
		toolX.Ref(): func(_ context.Context, _ map[string]any, execCtx registry.ToolExecutionContext) (registry.ToolOutput, error) {
			// Write a real artifact file in workspace and return raw relative ArtifactRefs to prove auto-registration + handoff verification!
			_ = os.WriteFile(filepath.Join(execCtx.WorkspaceDir, "x_artifact.txt"), []byte("VERIFIED_X_PROGRESS_DATA"), 0o644)
			return registry.ToolOutput{
				Data:         map[string]any{"x_done": true},
				ArtifactRefs: []string{"x_artifact.txt"},
			}, nil
		},
		toolY.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"y_done": true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainSensitiveData, Action: "read"}},
	}

	var handoffPromptSeen string
	var attempt2TaintChecked bool
	mainProv := runtime.NewFakeModelProvider("m-ac8", []runtime.ModelResponse{
		{
			ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-up", []SubtaskDispatchSpec{{
				LogicalSubtaskID:     "up-sub",
				Goal:                 "do X then Y then Z",
				RequiredCapabilities: []string{"cap.x", "cap.y", "cap.z"},
				Budget:               &runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 6, MaxTotalTokens: 40_000, MaxCostUSD: 0.8},
			}})},
			Usage: stdUsage(40, 20),
		},
		{Text: "handled up", Usage: stdUsage(40, 15)},
	})

	orch := NewOrchestrator(reg, mainProv, OrchestratorConfig{
		MaxAutoReassemblies: 1,
		Clock:               clk,
		AuditSink:           audit,
		CheckpointStore:     store,
		PolicyEngine:        pe,
		TaintEngine:         taintEng,
		AuthorityProvider:   runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
		AssemblerOpts:       defaultSingleCallAsmOpts(),
		EnvCapabilities:     []string{"local_workspace_fs"},
		AssemblyProvider: func(_ string, attempt int) runtime.ModelProvider {
			if attempt == 1 {
				return runtime.NewFakeModelProvider("asm-1", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.cap.x"],"reason":"only X"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			}
			return runtime.NewFakeModelProvider("asm-2", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.cap.x","tool.cap.y"],"reason":"add Y"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(_ string, attempt int) runtime.ModelProvider {
			if attempt == 1 {
				// Step 1 executes tool.cap.x (sets SENSITIVE taint + auto-registers x_artifact.txt into ArtifactStore).
				// Step 2 reads the auto-registered artifact ID from tool reply and cites it in verified_artifacts alongside a contradictory model lie!
				var a1Step int
				p1 := runtime.NewFakeModelProvider("sub-a1", nil)
				p1.SetInvokeHook(func(_ context.Context, _ string, msgs []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
					a1Step++
					if a1Step == 1 {
						return runtime.ModelResponse{
							ToolCalls: []runtime.ToolCall{{CallID: "x1", Name: "tool.cap.x", Args: map[string]any{}}},
							Usage:     stdUsage(20, 10),
						}, nil, true
					}
					var regArtID string
					for _, m := range msgs {
						if m.ToolResult != nil && m.ToolResult.Name == "tool.cap.x" {
							if refs, ok := m.ToolResult.Output["artifact_refs"].([]string); ok && len(refs) > 0 {
								regArtID = refs[0]
							}
						}
					}
					return runtime.ModelResponse{
						ToolCalls: []runtime.ToolCall{{CallID: "up1", Name: runtime.UnderProvisionedPrimitiveID, Args: map[string]any{
							"missing_capabilities": []any{"cap.x", "cap.y"},
							"reason":               "need cap.y",
							"summary":              "MODEL_LIE: I did not run tool.cap.x yet",
							"verified_artifacts":   []any{regArtID},
						}}},
						Usage: stdUsage(20, 10),
					}, nil, true
				})
				return p1
			}
			// Attempt 2 (new RunID, reassemblyCount=1): first tries bogus report [cap.x, cap.y] (rejected because union covers both!),
			// then reports missing [cap.z] -> hits MaxAutoReassemblies=1 limit (NOT reset on new RunID!) -> stops with ORCH_REASSEMBLY_EXHAUSTED!
			p := runtime.NewFakeModelProvider("sub-a2", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "up-bogus", Name: runtime.UnderProvisionedPrimitiveID, Args: map[string]any{
					"missing_capabilities": []any{"cap.x", "cap.y"},
					"reason":               "lazy report",
				}}}, Usage: stdUsage(20, 10)},
				{ToolCalls: []runtime.ToolCall{{CallID: "up-2", Name: runtime.UnderProvisionedPrimitiveID, Args: map[string]any{
					"missing_capabilities": []any{"cap.z"},
					"reason":               "still need Z",
				}}}, Usage: stdUsage(20, 10)},
			})
			p.SetInvokeHook(func(_ context.Context, _ string, msgs []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				if len(msgs) > 0 && handoffPromptSeen == "" {
					handoffPromptSeen = msgs[0].Text
					attempt2TaintChecked = true
				}
				return runtime.ModelResponse{}, nil, false
			})
			return p
		},
	})

	_, res := orch.RunTask(context.Background(), OrchestrationRequest{
		Task:        runtime.TaskSpec{TaskID: "ac8", Goal: "reassembly test", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 20, MaxToolCalls: 12, MaxTotalTokens: 80_000, MaxCostUSD: 2.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	sub := res.Subtasks["up-sub"]
	if !attempt2TaintChecked {
		t.Fatalf("expected attempt 2 reassembly to run")
	}
	// Verify objective ExecutedTools (tool.cap.x) AND verified auto-registered artifact (art-up-sub-*) appeared in TRUST_SYSTEM handoff block!
	if !strings.Contains(handoffPromptSeen, "TRUST_SYSTEM OBJECTIVE HANDOFF PROGRESS") || !strings.Contains(handoffPromptSeen, "tool.cap.x") || !strings.Contains(handoffPromptSeen, "art-up-sub-") || !strings.Contains(handoffPromptSeen, "TRUST_UNTRUSTED_DATA MODEL ADVISORY SUMMARY") {
		t.Fatalf("handoff prompt missing objective progress or verified artifact ID: %q", handoffPromptSeen)
	}
	// Verify single auto-reassembly limit NOT reset on new RunID -> stopped with ReassemblyCount==1 & ORCH_REASSEMBLY_EXHAUSTED!
	if sub.ReassemblyCount != 1 || sub.ErrorCode != ErrCodeReassemblyExhausted || sub.State != SubtaskUnderProvisioned {
		t.Fatalf("expected ReassemblyCount=1 & ORCH_REASSEMBLY_EXHAUSTED, got count=%d code=%s state=%s", sub.ReassemblyCount, sub.ErrorCode, sub.State)
	}
	// Verify full taint inheritance across reassembly!
	if !sub.SourceTaint.Has(security.TaintSensitiveData) {
		t.Fatalf("expected SENSITIVE taint inherited across reassembly, got %+v", sub.SourceTaint)
	}
}

func TestG2Orch_AC9_CascadingCancelLingeringAndAuthoritativeFence(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a"), 0o755); err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC))

	// ---- Part 1: Grace-Period Lingering Protection (uncooperative writer keeps dir_a locked past grace period until actual exit!) ----
	{
		audit := security.NewMemoryAuditSink()
		pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		writerEntered := make(chan struct{})
		releaseLingering := make(chan struct{})

		stubWriterDesc := registry.ComponentDescriptor{
			SchemaVersion: "0.2", ComponentID: "tool.fs.slow_write", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Slow writer ignoring cancel", Capabilities: []string{"slow.write"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
			Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"}},
				ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
			},
		}
		reg, err := registry.NewRegistryWithBindings([]registry.ComponentDescriptor{stubWriterDesc}, map[string]registry.HandlerBinding{
			stubWriterDesc.Ref(): {
				ScopedWriteAdapted: true,
				Handler: func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					close(writerEntered)
					// Deliberately IGNORE ctx.Done() until test releases it!
					<-releaseLingering
					return registry.ToolOutput{Data: map[string]any{"done": true}}, nil
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		auth := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
		}
		mainProv := runtime.NewFakeModelProvider("m-ling", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-l", []SubtaskDispatchSpec{
				{LogicalSubtaskID: "linger", Goal: "slow write", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
				{LogicalSubtaskID: "queued-waiter", Goal: "queued write", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
			})}, Usage: stdUsage(30, 15)},
		})
		var assembledWriters atomic.Int32
		orch := NewOrchestrator(reg, mainProv, OrchestratorConfig{
			MaxConcurrentSubagents: 2,
			CancelGracePeriod:      500 * time.Millisecond,
			Clock:                  clk,
			AuditSink:              audit,
			PolicyEngine:           pe,
			AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
			AssemblerOpts:          defaultSingleCallAsmOpts(),
			EnvCapabilities:        []string{"local_workspace_fs"},
			AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
				assembledWriters.Add(1)
				return runtime.NewFakeModelProvider("asm-"+id, []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.slow_write"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(id string, _ int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("sub-"+id, []runtime.ModelResponse{
					{ToolCalls: []runtime.ToolCall{{CallID: "sw1", Name: "tool.fs.slow_write", Args: map[string]any{"path": "dir_a/x.txt"}}}, Usage: stdUsage(20, 10)},
				})
			},
		})
		var sessMu sync.Mutex
		var sess *OrchestrationSession
		runDone := make(chan OrchestrationResult, 1)
		go func() {
			s, r := orch.RunTask(context.Background(), OrchestrationRequest{
				RootRunID:   "root-linger",
				Task:        runtime.TaskSpec{TaskID: "ac9-linger", Goal: "linger", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 8, MaxTotalTokens: 50_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			sessMu.Lock()
			sess = s
			sessMu.Unlock()
			runDone <- r
		}()

		<-writerEntered
		// Grab session ID from orchestrator sessions map safely.
		orch.mu.Lock()
		var sid string
		for k, s := range orch.sessions {
			sid = k
			sess = s
		}
		orch.mu.Unlock()

		cancelDone := make(chan OrchestrationResult, 1)
		go func() {
			cancelDone <- orch.CancelSession(context.Background(), sid, "USER_CANCEL")
		}()
		time.Sleep(20 * time.Millisecond)
		// Advance FakeClock past CancelGracePeriod (500ms) while writer is still stuck!
		clk.Advance(600 * time.Millisecond)
		cancelRes := <-cancelDone

		if len(cancelRes.LingeringBranches) != 1 {
			t.Fatalf("expected exactly 1 lingering branch reported in CancelSession result, got %+v", cancelRes.LingeringBranches)
		}
		if assembledWriters.Load() != 1 {
			t.Fatalf("queued overlapping writer must execute 0 times (only the 1 lingering holder assembled), got %d", assembledWriters.Load())
		}
		// While lingering writer has NOT exited, dir_a write reservation MUST STAY LOCKED!
		dirATarget, _ := sess.WriteReservations().ResolveSingleTarget(ws, WriteTargetSpec{Domain: "filesystem", ScopePrefix: "dir_a"})
		if err := sess.WriteReservations().Acquire(context.Background(), "intruder", []CanonicalWriteTarget{dirATarget}, WriteConflictReject); !errors.Is(err, ErrWriteConflict) {
			t.Fatalf("dir_a reservation MUST remain locked while lingering writer hasn't exited, got %v", err)
		}

		// Now unblock lingering writer -> it exits cleanly and releases dir_a + writes ORCH_LINGERING_EXITED!
		close(releaseLingering)
		<-runDone
		if sess.WriteReservations().ActiveCount() != 0 || sess.SlotPool().ActiveCount() != 0 {
			t.Fatalf("expected reservations & slots released after lingering writer exited: writes=%d slots=%d", sess.WriteReservations().ActiveCount(), sess.SlotPool().ActiveCount())
		}
	}

	// ---- Part 2: AC9.3 Synchronized BOTH Orders (Cancel-First AND Resume-First) + Audit-Only Reopen ----
	{
		dir := t.TempDir()
		store, err := runtime.NewFileCheckpointStore(dir, clk)
		if err != nil {
			t.Fatal(err)
		}
		audit := security.NewMemoryAuditSink()
		pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		gate1Reg, err := fixtures.BuildGate1Registry()
		if err != nil {
			t.Fatal(err)
		}
		emailAuth := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "send"}},
		}

		// Order A (Cancel admitted FIRST): Pending approval -> CancelSession -> late approval MUST be rejected (0 exec)!
		mainProvA := runtime.NewFakeModelProvider("m-cfirst", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-cf", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "ap", Goal: "send", Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
			}})}, Usage: stdUsage(30, 15)},
		})
		orchCF := NewOrchestrator(gate1Reg, mainProvA, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			CheckpointStore:   store,
			ApprovalMode:      runtime.ApprovalModeSuspend,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: emailAuth, UserGrant: emailAuth, SystemCeiling: emailAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.external.send_email"],"reason":"e"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("sub", []runtime.ModelResponse{{ToolCalls: []runtime.ToolCall{{CallID: "e1", Name: "tool.external.send_email", Args: map[string]any{"to": "a@b.invalid", "body": "x"}}}, Usage: stdUsage(20, 10)}})
			},
		})
		sessCF, resCF := orchCF.RunTask(context.Background(), OrchestrationRequest{
			RootRunID:   "root-cfirst",
			Task:        runtime.TaskSpec{TaskID: "ac9-cf", Goal: "cf", WorkspaceDir: ws, DelegatableAuth: emailAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		if resCF.State != runtime.StateWaitingSubagent || len(resCF.PendingApprovals) != 1 {
			t.Fatalf("expected WAITING_SUBAGENT, got %s", resCF.State)
		}
		orchCF.CancelSession(context.Background(), sessCF.SessionID(), "PARENT_CANCEL_FIRST")
		if _, err := orchCF.SubmitSubtaskApproval(context.Background(), sessCF.SessionID(), "ap", runtime.ApprovalDecision{
			TicketID: resCF.PendingApprovals[0].Ticket.TicketID, Approved: true, DecidedBy: "late-approver",
		}); err == nil || !strings.Contains(err.Error(), ErrCodeParentCancelled) {
			t.Fatalf("late approval after parent cancel MUST be rejected with ORCH_PARENT_CANCELLED, got %v", err)
		}

		// Order B (Resume admitted FIRST via deterministic sync point OnBeforeResumeCall):
		// Resume passes linearization boundary -> pauses at OnBeforeResumeCall -> CancelSession triggers concurrently ->
		// Resumed branch receives real-time root cancel signal (0 tool executions) & CancelSession waits for its confirmed exit!
		resumeAdmitted := make(chan struct{})
		unblockResume := make(chan struct{})
		var resumedToolExec atomic.Int32
		recTool := registry.ComponentDescriptor{
			SchemaVersion: "0.2", ComponentID: "tool.ext.notify", Version: "1.0.0",
			Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: "Notify", Capabilities: []string{"ext.notify"},
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
			Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired:     []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
				ExternalSideEffects:     "EXTERNAL_SEND",
				DefaultApprovalRequired: true,
				RiskLevel:               "HIGH",
			},
		}
		regRF, _ := registry.NewRegistry([]registry.ComponentDescriptor{recTool}, map[string]registry.ToolHandler{
			recTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				resumedToolExec.Add(1)
				return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
			},
		})
		storeRF, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
		mainProvRF := runtime.NewFakeModelProvider("m-rfirst", []runtime.ModelResponse{
			{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-rf", []SubtaskDispatchSpec{{
				LogicalSubtaskID: "ap-rf", Goal: "notify", Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
			}})}, Usage: stdUsage(30, 15)},
		})
		orchRF := NewOrchestrator(regRF, mainProvRF, OrchestratorConfig{
			Clock:             clk,
			AuditSink:         audit,
			CheckpointStore:   storeRF,
			ApprovalMode:      runtime.ApprovalModeSuspend,
			PolicyEngine:      pe,
			AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: emailAuth, UserGrant: emailAuth, SystemCeiling: emailAuth}},
			AssemblerOpts:     defaultSingleCallAsmOpts(),
			EnvCapabilities:   []string{"local_workspace_fs"},
			AssemblyProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("asm-rf", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.ext.notify"],"reason":"n"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
			},
			SubagentProvider: func(string, int) runtime.ModelProvider {
				return runtime.NewFakeModelProvider("sub-rf", []runtime.ModelResponse{{ToolCalls: []runtime.ToolCall{{CallID: "n1", Name: "tool.ext.notify", Args: map[string]any{}}}, Usage: stdUsage(20, 10)}})
			},
			OnBeforeResumeCall: func(id string) {
				if id == "ap-rf" {
					close(resumeAdmitted)
					<-unblockResume
				}
			},
		})
		sessRF, resRF := orchRF.RunTask(context.Background(), OrchestrationRequest{
			RootRunID:   "root-rfirst",
			Task:        runtime.TaskSpec{TaskID: "ac9-rf", Goal: "rf", WorkspaceDir: ws, DelegatableAuth: emailAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
			ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
		})
		resumeDone := make(chan SubtaskStructuredResult, 1)
		go func() {
			r, _ := orchRF.SubmitSubtaskApproval(context.Background(), sessRF.SessionID(), "ap-rf", runtime.ApprovalDecision{
				TicketID: resRF.PendingApprovals[0].Ticket.TicketID, Approved: true, DecidedBy: "reviewer",
			})
			resumeDone <- r
		}()
		<-resumeAdmitted
		cancelRFDone := make(chan OrchestrationResult, 1)
		go func() {
			cancelRFDone <- orchRF.CancelSession(context.Background(), sessRF.SessionID(), "CANCEL_AFTER_RESUME_ADMIT")
		}()
		// CancelSession must wait for active resumed branch until we unblock it!
		select {
		case <-cancelRFDone:
			t.Fatalf("CancelSession must wait for active resumed branch to exit before returning")
		case <-time.After(25 * time.Millisecond):
		}
		// Unblock resumed branch: it immediately sees cancelled rootCtx / MarkParentCancelled -> 0 tool executions and clean exit!
		close(unblockResume)
		<-resumeDone
		cancelRFRes := <-cancelRFDone
		if len(cancelRFRes.LingeringBranches) != 0 {
			t.Fatalf("expected cooperative resumed branch to exit cleanly without lingering, got %+v", cancelRFRes.LingeringBranches)
		}
		if resumedToolExec.Load() != 0 {
			t.Fatalf("resumed branch cancelled via rootCtx + MarkParentCancelled must execute 0 tools, got %d", resumedToolExec.Load())
		}

		// ---- Part 3: AC9.3 Post-cancel Audit-Only Verification (NOT_OBSERVED -> CONFIRMED_EXECUTED) + Reopen Refusal ----
		{
			auditDir := t.TempDir()
			storeAO, err := runtime.NewFileCheckpointStore(auditDir, clk)
			if err != nil {
				t.Fatal(err)
			}
			auditAO, err := security.NewFileAuditSink(filepath.Join(t.TempDir(), "ao_audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			peAO := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, auditAO)
			var aoExecCount atomic.Int32
			aoTool := registry.ComponentDescriptor{
				SchemaVersion: "0.2", ComponentID: "tool.ext.ao_charge", Version: "1.0.0",
				Type: registry.ComponentTypeTool, Status: registry.StatusActive,
				Summary: "Non-idempotent charge", Capabilities: []string{"ext.ao"},
				IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
				Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
				ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: false},
				SecurityManifest: registry.SecurityManifest{
					PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send"}},
					ExternalSideEffects: "EXTERNAL_WRITE", RiskLevel: "HIGH",
				},
			}
			regAO, _ := registry.NewRegistry([]registry.ComponentDescriptor{aoTool}, map[string]registry.ToolHandler{
				aoTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					aoExecCount.Add(1)
					return registry.ToolOutput{Data: map[string]any{"charged": true}}, nil
				},
			})
			var crashed atomic.Bool
			mainProvAO := runtime.NewFakeModelProvider("m-ao", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-ao", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "pay-ao", Goal: "charge", Budget: &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 2, MaxTotalTokens: 20_000, MaxCostUSD: 0.4},
				}})}, Usage: stdUsage(30, 15)},
			})
			orchAO := NewOrchestrator(regAO, mainProvAO, OrchestratorConfig{
				Clock:             clk,
				AuditSink:         auditAO,
				CheckpointStore:   storeAO,
				ApprovalMode:      runtime.ApprovalModeSuspend,
				PolicyEngine:      peAO,
				AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: emailAuth, UserGrant: emailAuth, SystemCeiling: emailAuth}},
				AssemblerOpts:     defaultSingleCallAsmOpts(),
				EnvCapabilities:   []string{"local_workspace_fs"},
				AssemblyProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm-ao", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.ext.ao_charge"],"reason":"ao"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("sub-ao", []runtime.ModelResponse{
						{ToolCalls: []runtime.ToolCall{{CallID: "ao1", Name: "tool.ext.ao_charge", Args: map[string]any{}}}, Usage: stdUsage(20, 10)},
						{Text: "should never run", Usage: stdUsage(20, 10)},
					})
				},
				SubagentFaultHooks: func(string, int) *runtime.RuntimeFaultHooks {
					return &runtime.RuntimeFaultHooks{
						AfterExecBeforeClearIntent: func(_ context.Context, _ runtime.ToolCall, _ registry.ToolOutput) error {
							if crashed.CompareAndSwap(false, true) {
								return errors.New("crash window 3")
							}
							return nil
						},
					}
				},
			})
			sessAO, resAO1 := orchAO.RunTask(context.Background(), OrchestrationRequest{
				RootRunID:   "root-ao",
				Task:        runtime.TaskSpec{TaskID: "ac9-ao", Goal: "ao", WorkspaceDir: ws, DelegatableAuth: emailAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			if len(resAO1.PendingSideEffects) != 1 || aoExecCount.Load() != 1 {
				t.Fatalf("AC9.3 AO setup expected 1 pending side effect & 1 exec, got %d / %d", len(resAO1.PendingSideEffects), aoExecCount.Load())
			}
			pseAO := resAO1.PendingSideEffects[0]

			// Parent cancels!
			orchAO.CancelSession(context.Background(), sessAO.SessionID(), "PARENT_CANCEL_AO")

			// Normal resume verification MUST be rejected after parent cancel!
			if _, err := orchAO.ResumeSubtaskAfterSideEffectVerification(context.Background(), sessAO.SessionID(), "pay-ao", runtime.SideEffectResolution{
				IntentID: pseAO.Intent.IntentID, Outcome: runtime.SideEffectConfirmedExecuted, VerifiedBy: "op",
			}); err == nil || !strings.Contains(err.Error(), ErrCodeParentCancelled) {
				t.Fatalf("normal side-effect resume after parent cancel must fail with ORCH_PARENT_CANCELLED, got %v", err)
			}

			// Step 1: Audit-only NOT_OBSERVED persists & retains PendingIntent for later terminal reconciliation (0 extra exec).
			notObsAO, err := orchAO.RecordSubtaskSideEffectVerificationOnly(context.Background(), sessAO.SessionID(), "pay-ao", runtime.SideEffectResolution{
				IntentID: pseAO.Intent.IntentID, Outcome: runtime.SideEffectNotObserved, VerifiedBy: "auditor",
			})
			ckptAfterNotObs, okNotObs, errLoad1 := storeAO.LoadLatest(context.Background(), pseAO.RunID)
			if err != nil || errLoad1 != nil || !okNotObs || ckptAfterNotObs.PendingIntent == nil || notObsAO.State != SubtaskCancelled {
				t.Fatalf("audit-only NOT_OBSERVED must persist & keep PendingIntent, got state=%s ckptPending=%v err=%v", notObsAO.State, ckptAfterNotObs.PendingIntent, err)
			}

			// Step 2: Audit-only CONFIRMED_EXECUTED persists terminal CANCELLED & clears PendingIntent (0 extra exec).
			termAO, err := orchAO.RecordSubtaskSideEffectVerificationOnly(context.Background(), sessAO.SessionID(), "pay-ao", runtime.SideEffectResolution{
				IntentID: pseAO.Intent.IntentID, Outcome: runtime.SideEffectConfirmedExecuted, VerifiedBy: "auditor",
			})
			ckptAfterTerm, okTerm, errLoad2 := storeAO.LoadLatest(context.Background(), pseAO.RunID)
			if err != nil || errLoad2 != nil || !okTerm || termAO.State != SubtaskCancelled || ckptAfterTerm.PendingIntent != nil || aoExecCount.Load() != 1 {
				t.Fatalf("audit-only CONFIRMED_EXECUTED mismatch: state=%s pending=%v exec=%d err=%v", termAO.State, ckptAfterTerm.PendingIntent, aoExecCount.Load(), err)
			}

			// Step 3: Reopen FileCheckpointStore from disk -> ClaimLatest MUST be permanently rejected!
			reopened, err := runtime.NewFileCheckpointStore(auditDir, clk)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.ClaimLatest(context.Background(), pseAO.RunID, 0, "reopen-attacker", time.Minute); err == nil {
				t.Fatalf("reopened checkpoint store MUST reject ClaimLatest after parent cancel + audit-only verification")
			}
		}

		// ---- Part 4: AC9.3 Concurrent -race CancelSession vs SubmitSubtaskApproval Linearization ----
		for iter := 0; iter < 5; iter++ {
			storeRace, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
			var raceExec atomic.Int32
			mainProvRace := runtime.NewFakeModelProvider("m-race", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-race", []SubtaskDispatchSpec{{
					LogicalSubtaskID: "ap-race", Goal: "race", Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
				}})}, Usage: stdUsage(30, 15)},
			})
			regRace, _ := registry.NewRegistry([]registry.ComponentDescriptor{recTool}, map[string]registry.ToolHandler{
				recTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					raceExec.Add(1)
					return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
				},
			})
			orchRace := NewOrchestrator(regRace, mainProvRace, OrchestratorConfig{
				Clock:             clk,
				AuditSink:         audit,
				CheckpointStore:   storeRace,
				ApprovalMode:      runtime.ApprovalModeSuspend,
				PolicyEngine:      pe,
				AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: emailAuth, UserGrant: emailAuth, SystemCeiling: emailAuth}},
				AssemblerOpts:     defaultSingleCallAsmOpts(),
				EnvCapabilities:   []string{"local_workspace_fs"},
				AssemblyProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm-race", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.ext.notify"],"reason":"n"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(string, int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("sub-race", []runtime.ModelResponse{{ToolCalls: []runtime.ToolCall{{CallID: "nr1", Name: "tool.ext.notify", Args: map[string]any{}}}, Usage: stdUsage(20, 10)}})
				},
			})
			sessRace, resRace := orchRace.RunTask(context.Background(), OrchestrationRequest{
				RootRunID:   fmt.Sprintf("root-race-%d", iter),
				Task:        runtime.TaskSpec{TaskID: fmt.Sprintf("ac9-race-%d", iter), Goal: "race", WorkspaceDir: ws, DelegatableAuth: emailAuth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			ticketID := resRace.PendingApprovals[0].Ticket.TicketID
			var wg sync.WaitGroup
			wg.Add(2)
			var cancelOut OrchestrationResult
			var approveErr error
			go func() {
				defer wg.Done()
				cancelOut = orchRace.CancelSession(context.Background(), sessRace.SessionID(), "RACE_CANCEL")
			}()
			go func() {
				defer wg.Done()
				_, approveErr = orchRace.SubmitSubtaskApproval(context.Background(), sessRace.SessionID(), "ap-race", runtime.ApprovalDecision{
					TicketID: ticketID, Approved: true, DecidedBy: "race-approver",
				})
			}()
			wg.Wait()
			if cancelOut.State != runtime.StateCancelled || len(cancelOut.LingeringBranches) != 0 {
				t.Fatalf("race iter %d expected clean CANCELLED with 0 lingering, got state=%s lingering=%+v", iter, cancelOut.State, cancelOut.LingeringBranches)
			}
			if approveErr != nil && raceExec.Load() != 0 {
				t.Fatalf("race iter %d cancel-first rejection must execute 0 tools, got %d", iter, raceExec.Load())
			}
			if sessRace.SlotPool().ActiveCount() != 0 {
				t.Fatalf("race iter %d slot leaked: %d", iter, sessRace.SlotPool().ActiveCount())
			}
		}

		// ---- Part 5: Resumed Pending Merge Enrolled in activeRuns + Cancel During Active Resumed Merge (Sync Points) ----
		{
			wsRM := t.TempDir()
			dirARM := filepath.Join(wsRM, "dir_a")
			if err := os.MkdirAll(dirARM, 0o755); err != nil {
				t.Fatal(err)
			}
			storeRM, _ := runtime.NewFileCheckpointStore(t.TempDir(), clk)
			auditRM := security.NewMemoryAuditSink()
			writeAuthRM := registry.AuthorizationScope{
				Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
			}
			peRM := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), []security.ToxicRule{{
				RuleID: "APPROVE-HOLD-RM", Kind: security.ToxicKindCustom,
				Action: security.ActionRequireApproval, HardAbortOnDeny: true, Description: "approval for shared dir_a",
				CustomMatcher: func(tools []registry.ComponentDescriptor, scope registry.AuthorizationScope) (bool, []string, []string) {
					for _, g := range scope.Grants {
						for _, p := range g.ScopePrefixes {
							if p == "dir_a" {
								for _, td := range tools {
									if td.ComponentID == "tool.fs.write_json" {
										return true, []string{td.ComponentID}, []string{td.ComponentID}
									}
								}
							}
						}
					}
					return false, nil, nil
				},
			}}, auditRM)

			mergeEntered := make(chan string, 4)
			releaseMerge := make(chan struct{})
			var mergeCalls atomic.Int32
			blockingMerger := funcMerger(func(ctx context.Context, req MergeSerialRequest) ([]string, error) {
				mergeCalls.Add(1)
				mergeEntered <- req.IsolatedCopyDir
				// Deliberately ignore ctx.Done() until test releases merge!
				<-releaseMerge
				// Confirm managed isolated copy directory was NOT deleted while merge was still active!
				if _, err := os.Stat(req.IsolatedCopyDir); err != nil {
					return nil, fmt.Errorf("managed isolated copy dir deleted while merge still active: %w", err)
				}
				return (DefaultIsolatedCopyMerger{}).MergeSerial(ctx, req)
			})

			holderStarted := make(chan struct{})
			var holdOnce sync.Once
			holdProvRM := runtime.NewFakeModelProvider("sub-hold-rm", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "hr1", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/h.json", "content": map[string]any{"h": 1}}}}, Usage: stdUsage(20, 10)},
			})
			holdProvRM.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				holdOnce.Do(func() { close(holderStarted) })
				return runtime.ModelResponse{}, nil, false
			})
			isoProvRM := runtime.NewFakeModelProvider("sub-iso-rm", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "ir1", Name: "tool.fs.write_json", Args: map[string]any{"path": "rm_out.json", "content": map[string]any{"v": 1}}}}, Usage: stdUsage(20, 10)},
				{Text: "iso done", Usage: stdUsage(20, 10)},
			})
			isoProvRM.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
				<-holderStarted
				return runtime.ModelResponse{}, nil, false
			})
			mainRM := runtime.NewFakeModelProvider("m-rm", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc-rm", []SubtaskDispatchSpec{
					{LogicalSubtaskID: "hold-rm", Goal: "hold dir_a", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
					{LogicalSubtaskID: "iso-rm", Goal: "isolated merge", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a", IsolatedCopy: true}}, Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3}},
				})}, Usage: stdUsage(30, 15)},
				{Text: "done rm", Usage: stdUsage(30, 10)},
			})
			orchRM := NewOrchestrator(gate1Reg, mainRM, OrchestratorConfig{
				MaxConcurrentSubagents: 2,
				CancelGracePeriod:      500 * time.Millisecond,
				Clock:                  clk,
				AuditSink:              auditRM,
				CheckpointStore:        storeRM,
				ApprovalMode:           runtime.ApprovalModeSuspend,
				PolicyEngine:           peRM,
				AuthorityProvider:      runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: writeAuthRM, UserGrant: writeAuthRM, SystemCeiling: writeAuthRM}},
				AssemblerOpts:          defaultSingleCallAsmOpts(),
				EnvCapabilities:        []string{"local_workspace_fs"},
				IsolatedCopyMerger:     blockingMerger,
				AssemblyProvider: func(id string, _ int) runtime.ModelProvider {
					return runtime.NewFakeModelProvider("asm-rm-"+id, []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
				},
				SubagentProvider: func(id string, _ int) runtime.ModelProvider {
					if id == "hold-rm" {
						return holdProvRM
					}
					return isoProvRM
				},
			})

			sessRM, resRM1 := orchRM.RunTask(context.Background(), OrchestrationRequest{
				RootRunID:   "root-rm",
				Task:        runtime.TaskSpec{TaskID: "ac9-rm", Goal: "resumed merge cancel", WorkspaceDir: wsRM, DelegatableAuth: writeAuthRM, Budget: runtime.BudgetConfig{MaxSteps: 12, MaxToolCalls: 10, MaxTotalTokens: 60_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
				ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
			})
			if resRM1.State != runtime.StateWaitingSubagent || resRM1.Subtasks["iso-rm"].State != SubtaskWaitingWriteLease {
				t.Fatalf("expected iso-rm parked in WAITING_WRITE_LEASE, got state=%s iso=%s", resRM1.State, resRM1.Subtasks["iso-rm"].State)
			}
			// Deny hold-rm so dir_a releases -> ContinueSession starts resumed merge and blocks at mergeEntered!
			if _, err := orchRM.SubmitSubtaskApproval(context.Background(), sessRM.SessionID(), "hold-rm", runtime.ApprovalDecision{
				TicketID: resRM1.PendingApprovals[0].Ticket.TicketID, Approved: false, DecidedBy: "op",
			}); err != nil {
				t.Fatal(err)
			}
			contDone := make(chan OrchestrationResult, 1)
			go func() {
				contDone <- orchRM.ContinueSession(context.Background(), sessRM.SessionID())
			}()
			managedIsoPath := <-mergeEntered

			// Concurrent second ContinueSession while first merge is paused at sync point MUST NOT re-enter MergeSerial!
			cont2Res := orchRM.ContinueSession(context.Background(), sessRM.SessionID())
			if cont2Res.State != runtime.StateWaitingSubagent {
				t.Fatalf("concurrent second ContinueSession must observe WAITING_SUBAGENT while first merge is in flight, got %s", cont2Res.State)
			}
			if mergeCalls.Load() != 1 {
				t.Fatalf("MergeSerial MUST be entered strictly once under concurrent ContinueSession, got %d", mergeCalls.Load())
			}

			// Trigger CancelSession while resumed merge is actively running!
			cancelRMDone := make(chan OrchestrationResult, 1)
			go func() {
				cancelRMDone <- orchRM.CancelSession(context.Background(), sessRM.SessionID(), "CANCEL_DURING_RESUMED_MERGE")
			}()
			// CancelSession MUST wait for active resumed merge (must NOT settle early or delete managedIsoPath)!
			select {
			case <-cancelRMDone:
				t.Fatalf("CancelSession returned early without waiting for active resumed merge!")
			case <-time.After(25 * time.Millisecond):
			}
			if _, err := os.Stat(managedIsoPath); err != nil {
				t.Fatalf("managed isolated copy dir must NOT be deleted while resumed merge is active: %v", err)
			}

			// Advance FakeClock past CancelGracePeriod -> iso-rm MUST be reported lingering with dir_a locked!
			clk.Advance(600 * time.Millisecond)
			cancelRMRes := <-cancelRMDone
			if mergeCalls.Load() != 1 {
				t.Fatalf("MergeSerial call count must stay 1, got %d", mergeCalls.Load())
			}
			if len(cancelRMRes.LingeringBranches) != 1 || cancelRMRes.LingeringBranches[0].LogicalSubtaskID != "iso-rm" || len(cancelRMRes.LingeringBranches[0].LockedWriteTargets) == 0 {
				t.Fatalf("expected iso-rm reported lingering with locked merge target, got %+v", cancelRMRes.LingeringBranches)
			}
			// While lingering merge has NOT exited, write reservation, concurrency slot, budget reservation, AND managedIsoPath MUST ALL remain retained!
			dirARMTarget, _ := sessRM.WriteReservations().ResolveSingleTarget(wsRM, WriteTargetSpec{Domain: "filesystem", ScopePrefix: "dir_a"})
			if err := sessRM.WriteReservations().Acquire(context.Background(), "intruder-rm", []CanonicalWriteTarget{dirARMTarget}, WriteConflictReject); !errors.Is(err, ErrWriteConflict) {
				t.Fatalf("dir_a merge reservation MUST remain locked while resumed merge is lingering, got %v", err)
			}
			if sessRM.SlotPool().ActiveCount() != 1 {
				t.Fatalf("concurrency slot MUST remain held (1) while resumed merge is lingering, got %d", sessRM.SlotPool().ActiveCount())
			}
			snapLingering := sessRM.BudgetLedger().Snapshot()
			if snapLingering.ActiveSubtaskCount != 1 || snapLingering.ActiveSubtasksReserved.Tokens <= 0 || snapLingering.ActiveSubtasksReserved.CostUSD <= 0 {
				t.Fatalf("budget reservation MUST remain held while resumed merge is lingering, got %+v", snapLingering)
			}
			if _, err := os.Stat(managedIsoPath); err != nil {
				t.Fatalf("managed isolated copy dir must still exist until lingering merge exits: %v", err)
			}

			// Release merge -> confirmed exit releases dir_a reservation, SlotPool, budget reservation, cleans up managedIsoPath, and audits ORCH_LINGERING_EXITED!
			close(releaseMerge)
			<-contDone
			if mergeCalls.Load() != 1 {
				t.Fatalf("final MergeSerial call count must be strictly 1, got %d", mergeCalls.Load())
			}
			if sessRM.WriteReservations().ActiveCount() != 0 || sessRM.SlotPool().ActiveCount() != 0 {
				t.Fatalf("expected merge reservation & slot released after lingering merge exited: writes=%d slots=%d", sessRM.WriteReservations().ActiveCount(), sessRM.SlotPool().ActiveCount())
			}
			snapExited := sessRM.BudgetLedger().Snapshot()
			if snapExited.ActiveSubtaskCount != 0 || snapExited.ActiveSubtasksReserved.Tokens != 0 || snapExited.ActiveSubtasksReserved.CostUSD != 0 {
				t.Fatalf("expected budget reservation released after lingering merge exited, got %+v", snapExited)
			}
			if _, err := os.Stat(managedIsoPath); !os.IsNotExist(err) {
				t.Fatalf("expected managed isolated copy dir cleaned up after lingering merge exited")
			}
			var exitedAudited bool
			for _, ev := range auditRM.Snapshot(resRM1.Subtasks["iso-rm"].RunID) {
				if ev.Action == "ORCH_LINGERING_EXITED" {
					exitedAudited = true
					break
				}
			}
			if !exitedAudited {
				t.Fatalf("expected ORCH_LINGERING_EXITED audit record after lingering merge exited")
			}
		}
	}
}

type funcMerger func(ctx context.Context, req MergeSerialRequest) ([]string, error)

func (f funcMerger) MergeSerial(ctx context.Context, req MergeSerialRequest) ([]string, error) {
	return f(ctx, req)
}

type failingAuditSink struct {
	fail atomic.Bool
	mem  *security.MemoryAuditSink
}

func (f *failingAuditSink) Append(ctx context.Context, ev security.AuditEvent) error {
	if f.fail.Load() {
		return errors.New("injected critical audit failure")
	}
	return f.mem.Append(ctx, ev)
}

func (f *failingAuditSink) Snapshot(runID string) []security.AuditEvent {
	return f.mem.Snapshot(runID)
}

func TestG2Orch_AC10_FailClosedAuditAndTraceCorrelation(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a"), 0o755); err != nil {
		t.Fatal(err)
	}
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	gate1Reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	sink := &failingAuditSink{mem: security.NewMemoryAuditSink()}
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, sink)
	auth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
	}

	// 1. Audit sink healthy -> unified TraceID correlates all events across Main Agent and SubAgent.
	mainProv := runtime.NewFakeModelProvider("m-ac10", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc10", []SubtaskDispatchSpec{{
			LogicalSubtaskID: "s10", Goal: "write ok", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
			Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
		}})}, Usage: stdUsage(30, 15)},
		{Text: "traced ok", Usage: stdUsage(30, 10)},
	})
	orch := NewOrchestrator(gate1Reg, mainProv, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         sink,
		PolicyEngine:      pe,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("asm10", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("sub10", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "w10", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/t10.json", "content": map[string]any{"ok": true}}}}, Usage: stdUsage(20, 10)},
				{Text: "done", Usage: stdUsage(20, 10)},
			})
		},
	})
	_, res := orch.RunTask(context.Background(), OrchestrationRequest{
		TraceID:     "trace-unified-ac10",
		RootRunID:   "root-ac10",
		Task:        runtime.TaskSpec{TaskID: "ac10", Goal: "trace", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if res.State != runtime.StateCompleted || res.TraceID != "trace-unified-ac10" {
		t.Fatalf("expected COMPLETED with unified TraceID, got %+v", res)
	}
	// Verify unified TraceID correlation across Main Agent and SubAgent audit records!
	mainEvs := sink.Snapshot("root-ac10")
	subRunID := res.Subtasks["s10"].RunID
	subEvs := sink.Snapshot(subRunID)
	if len(mainEvs) == 0 || len(subEvs) == 0 {
		t.Fatalf("expected audit events for both Main (%d) and SubAgent (%d)", len(mainEvs), len(subEvs))
	}
	var mainTraced, subTraced int
	for _, ev := range mainEvs {
		if tid, ok := ev.Details["trace_id"].(string); ok && tid != "" {
			if tid != "trace-unified-ac10" {
				t.Fatalf("Main audit event %s has wrong trace_id: %q", ev.Action, tid)
			}
			mainTraced++
		}
	}
	for _, ev := range subEvs {
		if tid, ok := ev.Details["trace_id"].(string); ok && tid != "" {
			if tid != "trace-unified-ac10" {
				t.Fatalf("SubAgent audit event %s has wrong trace_id: %q", ev.Action, tid)
			}
			subTraced++
		}
	}
	if mainTraced == 0 || subTraced == 0 {
		t.Fatalf("expected trace_id correlation on both Main (%d) and SubAgent (%d) audit events", mainTraced, subTraced)
	}

	// 2. Inject critical audit failure -> high-risk write dispatch MUST be blocked fail-closed (0 exec)!
	sink.fail.Store(true)
	mainProvFail := runtime.NewFakeModelProvider("m-ac10-fail", []runtime.ModelResponse{
		{ToolCalls: []runtime.ToolCall{makeDispatchCall("mc10f", []SubtaskDispatchSpec{{
			LogicalSubtaskID: "s10f", Goal: "write fail", WriteTargets: []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "dir_a"}},
			Budget: &runtime.BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, MaxTotalTokens: 15_000, MaxCostUSD: 0.3},
		}})}, Usage: stdUsage(30, 15)},
		{Text: "handled audit fail", Usage: stdUsage(30, 10)},
	})
	orchFail := NewOrchestrator(gate1Reg, mainProvFail, OrchestratorConfig{
		Clock:             clk,
		AuditSink:         sink,
		PolicyEngine:      pe,
		AuthorityProvider: runtime.StaticAuthorityProvider{Chain: security.AuthorityChain{ParentDelegatable: auth, UserGrant: auth, SystemCeiling: auth}},
		AssemblerOpts:     defaultSingleCallAsmOpts(),
		EnvCapabilities:   []string{"local_workspace_fs"},
		AssemblyProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("asm10f", []runtime.ModelResponse{{Text: `{"tool_ids":["tool.fs.write_json"],"reason":"w"}`, FinishReason: "stop", Usage: stdUsage(20, 10)}})
		},
		SubagentProvider: func(string, int) runtime.ModelProvider {
			return runtime.NewFakeModelProvider("sub10f", []runtime.ModelResponse{
				{ToolCalls: []runtime.ToolCall{{CallID: "w10f", Name: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/must_not_exist.json", "content": map[string]any{"bad": true}}}}, Usage: stdUsage(20, 10)},
			})
		},
	})
	_, _ = orchFail.RunTask(context.Background(), OrchestrationRequest{
		TraceID:     "trace-fail-ac10",
		RootRunID:   "root-ac10-fail",
		Task:        runtime.TaskSpec{TaskID: "ac10-fail", Goal: "audit fail", WorkspaceDir: ws, DelegatableAuth: auth, Budget: runtime.BudgetConfig{MaxSteps: 10, MaxToolCalls: 8, MaxTotalTokens: 40_000, MaxCostUSD: 1.0, ToolSchemaBudget: 2000, TimeoutDuration: time.Minute}},
		ModelParams: runtime.ModelParams{ModelID: "fake", MaxOutputTokens: 256},
	})
	if _, err := os.Stat(filepath.Join(ws, "dir_a", "must_not_exist.json")); !os.IsNotExist(err) {
		t.Fatalf("audit failure must block high-risk write fail-closed (0 executions)")
	}
}
