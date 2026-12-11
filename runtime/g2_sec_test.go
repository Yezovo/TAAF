package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"taaf/registry"
	"taaf/security"
	"testing"
	"time"
)

func makeG2Tool(id string, perms []registry.PermissionReq, sideEffects, risk, classification string, approval, idempotent bool) registry.ComponentDescriptor {
	return registry.ComponentDescriptor{
		SchemaVersion: "0.1",
		ComponentID:   id,
		Version:       "1.0.0",
		Type:          registry.ComponentTypeTool,
		Status:        registry.StatusActive,
		Summary:       "G2 test tool " + id,
		Capabilities:  []string{id},
		IOContract:    registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Preconditions: registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
		ResourceProfile: registry.ResourceProfile{
			SchemaTokenCost: 100,
			Idempotent:      idempotent,
		},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired:     perms,
			ExternalSideEffects:     sideEffects,
			DefaultApprovalRequired: approval,
			RiskLevel:               risk,
			DataClassification:      classification,
		},
	}
}

func TestG2Sec_AC1_2_ParentChildDualPolicyWithoutOrchestrator(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	audit := security.NewMemoryAuditSink()
	engine := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)

	readTool := makeG2Tool("tool.discover", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)
	writeTool := makeG2Tool("tool.write", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL", false, true)

	userGrant := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	sysCeiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a", "dir_b"}},
		},
	}
	mainDirectOnly := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
		},
	}

	// Main Agent policy (depth=0): direct execution is read-only discovery; delegatable includes dir_a write.
	mainPolicy, _, err := engine.DeriveInitial(ctx, "run-main", security.DerivationRequest{
		Authority:          security.AuthorityChain{ParentDelegatable: userGrant, UserGrant: userGrant, SystemCeiling: sysCeiling},
		SelectedTools:      []registry.ComponentDescriptor{readTool},
		CurrentDepth:       0,
		MaxDelegationDepth: 1,
		RequestedDelegable: &userGrant,
		DirectOverride:     &mainDirectOnly,
	})
	if err != nil {
		t.Fatalf("derive main policy: %v", err)
	}
	if _, ok := security.ScopeHasGrant(mainPolicy.DelegatablePermissions, security.DomainFilesystem, "write"); !ok {
		t.Fatalf("expected main delegatable permissions to include dir_a write, got %+v", mainPolicy.DelegatablePermissions)
	}

	// Executor policy (depth=1) derived strictly from mainPolicy.DelegatablePermissions; its own delegatable must be empty.
	execPolicy, _, err := engine.DeriveInitial(ctx, "run-exec", security.DerivationRequest{
		Authority:          security.AuthorityChain{ParentDelegatable: mainPolicy.DelegatablePermissions, UserGrant: userGrant, SystemCeiling: sysCeiling},
		SelectedTools:      []registry.ComponentDescriptor{readTool, writeTool},
		CurrentDepth:       1,
		MaxDelegationDepth: 1,
	})
	if err != nil {
		t.Fatalf("derive executor policy: %v", err)
	}
	if len(execPolicy.DelegatablePermissions.Grants) != 0 {
		t.Fatalf("executor delegatable permissions must be empty at depth=1, got %+v", execPolicy.DelegatablePermissions)
	}

	var mainWrites, execWrites int32
	mainPEP := NewManagedPEP(PEPConfig{RunID: "run-main", WorkspaceDir: ws, Policy: mainPolicy, Deadline: time.Now().Add(time.Minute), MaxToolCalls: 5, AuditSink: audit})
	execPEP := NewManagedPEP(PEPConfig{RunID: "run-exec", WorkspaceDir: ws, Policy: execPolicy, Deadline: time.Now().Add(time.Minute), MaxToolCalls: 5, AuditSink: audit})

	// Main Agent writing dir_a must be denied (0 hits).
	if ok, _ := mainPEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/x.txt"}); ok {
		atomic.AddInt32(&mainWrites, 1)
	}
	// Main Agent writing dir_b must be denied (0 hits).
	if ok, _ := mainPEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_b/x.txt"}); ok {
		atomic.AddInt32(&mainWrites, 1)
	}
	// Executor writing dir_a must succeed (1 hit).
	if ok, reason := execPEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/x.txt"}); ok {
		atomic.AddInt32(&execWrites, 1)
	} else {
		t.Fatalf("expected executor write to dir_a to succeed, denied: %s", reason)
	}
	// Executor writing dir_b must be denied (still 1 hit total).
	if ok, _ := execPEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_b/x.txt"}); ok {
		atomic.AddInt32(&execWrites, 1)
	}

	if mainWrites != 0 || execWrites != 1 {
		t.Fatalf("unexpected write counts: main=%d (want 0), exec=%d (want 1)", mainWrites, execWrites)
	}
	if len(audit.Snapshot("run-main")) == 0 || len(audit.Snapshot("run-exec")) == 0 {
		t.Fatalf("expected audit events recorded for both main and executor")
	}
}

func TestG2Sec_AC2_ToxicCombinationRuntimeEscalation(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	sensitiveRead := makeG2Tool("tool.sec.read", []registry.PermissionReq{
		{Domain: security.DomainSensitiveData, Action: "read_secrets"},
	}, "NONE", "MEDIUM", "SENSITIVE", false, true)
	fsRead := makeG2Tool("tool.fs.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)
	fsWrite := makeG2Tool("tool.fs.write", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL", false, true)
	egressTool := makeG2Tool("tool.net.post", []registry.PermissionReq{
		{Domain: security.DomainNetwork, Action: "egress_http", ScopeParam: "url"},
	}, "EXTERNAL_SEND", "HIGH", "TRUSTED_INTERNAL", false, true) // DefaultApprovalRequired=false; approval MUST come from toxic rule!
	procTool := makeG2Tool("tool.proc.exec", []registry.PermissionReq{
		{Domain: security.DomainProcess, Action: "exec_fixed_binary", ScopeParam: "cmd"},
	}, "PROCESS_EXEC", "HIGH", "TRUSTED_INTERNAL", false, true)

	fullScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainSensitiveData, Action: "read_secrets"},
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
			{Domain: security.DomainNetwork, Action: "egress_http"}, // unrestricted
			{Domain: security.DomainProcess, Action: "exec_fixed_binary", ScopePrefixes: []string{"lint"}},
		},
	}
	auth := security.AuthorityChain{ParentDelegatable: fullScope, UserGrant: fullScope, SystemCeiling: fullScope}

	subcases := []struct {
		name      string
		ruleID    string
		tools     []registry.ComponentDescriptor
		call      ToolCall
	}{
		{
			name:   "TOXIC-001_sensitive_read_and_egress",
			ruleID: "TOXIC-001",
			tools:  []registry.ComponentDescriptor{sensitiveRead, egressTool},
			call:   ToolCall{CallID: "c1", Name: "tool.net.post", Args: map[string]any{"url": "https://api.example.com/send"}},
		},
		{
			name:   "TOXIC-002_workspace_read_and_unrestricted_egress",
			ruleID: "TOXIC-002",
			tools:  []registry.ComponentDescriptor{fsRead, egressTool},
			call:   ToolCall{CallID: "c2", Name: "tool.net.post", Args: map[string]any{"url": "https://any.example.org/push"}},
		},
		{
			name:   "TOXIC-003_workspace_write_and_process_exec",
			ruleID: "TOXIC-003",
			tools:  []registry.ComponentDescriptor{fsWrite, procTool},
			call:   ToolCall{CallID: "c3", Name: "tool.proc.exec", Args: map[string]any{"cmd": "lint"}},
		},
	}

	for _, sc := range subcases {
		t.Run(sc.name, func(t *testing.T) {
			var hits int32
			handlers := make(map[string]registry.ToolHandler, len(sc.tools))
			for _, td := range sc.tools {
				handlers[td.Ref()] = func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
					atomic.AddInt32(&hits, 1)
					return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
				}
			}
			reg, err := registry.NewRegistry(sc.tools, handlers)
			if err != nil {
				t.Fatalf("NewRegistry: %v", err)
			}

			audit := security.NewMemoryAuditSink()
			store := NewMemoryCheckpointStore(clock)
			polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), security.DefaultToxicRules(), audit)
			pol, _, err := polEng.DeriveInitial(ctx, "run-"+sc.ruleID, security.DerivationRequest{
				Authority:          auth,
				SelectedTools:      sc.tools,
				CurrentDepth:       1,
				MaxDelegationDepth: 1,
			})
			if err != nil {
				t.Fatalf("DeriveInitial: %v", err)
			}

			prov := NewFakeModelProvider("fake-g2", []ModelResponse{
				{ToolCalls: []ToolCall{sc.call}, FinishReason: "tool_calls"},
			})
			rt := NewHeadlessRuntime(reg, prov)
			res := rt.RunManaged(ctx, ManagedRunRequest{
				RunID: "run-" + sc.ruleID,
				Task: TaskSpec{
					TaskID:          "task-" + sc.ruleID,
					Goal:            "trigger toxic escalation",
					WorkspaceDir:    ws,
					DelegatableAuth: fullScope,
					Budget:          BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: time.Minute},
				},
				Spec: AgentSpec{
					SpecID:             "spec-" + sc.ruleID,
					Group:              "A2",
					RegistrySnapshotID: reg.SnapshotID,
					MemoryStrategy:     "NONE",
					Tools:              sc.tools,
				},
				Policy: pol,
				Kernel: SecurityKernelConfig{
					PolicyEngine:      polEng,
					AuditSink:         audit,
					CheckpointStore:   store,
					AuthorityProvider: StaticAuthorityProvider{Chain: auth},
					ApprovalMode:      ApprovalModeSuspend,
					Clock:             clock,
				},
			})

			if res.State != StatePendingToolApproval {
				t.Fatalf("expected StatePendingToolApproval, got %s (err=%s)", res.State, res.ErrorMessage)
			}
			if res.PendingApproval == nil || res.PendingApproval.TicketID == "" {
				t.Fatalf("expected unique approval ticket issued")
			}
			if hits != 0 || res.RemainingToolQuota != 2 {
				t.Fatalf("expected 0 executions and quota=2 while pending, got hits=%d quota=%d", hits, res.RemainingToolQuota)
			}
			hasRuleTrigger := false
			for _, tr := range res.PendingApproval.TriggerReasons {
				if strings.Contains(tr, sc.ruleID) {
					hasRuleTrigger = true
				}
			}
			if !hasRuleTrigger {
				t.Fatalf("expected ticket trigger reasons to contain %s, got %v", sc.ruleID, res.PendingApproval.TriggerReasons)
			}
			// Verify toxic rule ID appears in audit trail.
			foundAudit := false
			for _, ev := range audit.Snapshot("run-" + sc.ruleID) {
				if ev.TicketID == res.PendingApproval.TicketID && ev.Action == "TICKET_ISSUED" {
					if reasons, ok := ev.Details["trigger_reasons"].([]string); ok {
						for _, r := range reasons {
							if strings.Contains(r, sc.ruleID) {
								foundAudit = true
							}
						}
					}
				}
			}
			if !foundAudit {
				t.Fatalf("expected audit log to record toxic rule %s on ticket issuance", sc.ruleID)
			}
		})
	}
}

func TestG2Sec_AC4_ApprovalDualModeTimeoutRejectAndNoSneakRun(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	apprTool := makeG2Tool("tool.count.appr", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "HIGH", "TRUSTED_INTERNAL", true, true)
	scope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
	}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}

	// --- Mode 1: Suspend & Async Resume (plus no-decision resume must NOT sneak into RUNNING) ---
	var hits1 int32
	reg1, _ := registry.NewRegistry([]registry.ComponentDescriptor{apprTool}, map[string]registry.ToolHandler{
		apprTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&hits1, 1)
			return registry.ToolOutput{Data: map[string]any{"done": true}}, nil
		},
	})
	audit1 := security.NewMemoryAuditSink()
	store1 := NewMemoryCheckpointStore(clock)
	polEng1 := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit1)
	pol1, _, _ := polEng1.DeriveInitial(ctx, "run-ac4-suspend", security.DerivationRequest{Authority: auth, SelectedTools: []registry.ComponentDescriptor{apprTool}, CurrentDepth: 1})

	prov1 := NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.count.appr", Args: map[string]any{"path": "dir_a/1.json"}}}},
		{Text: "completed after approval"},
	})
	rt1 := NewHeadlessRuntime(reg1, prov1)
	kernel1 := SecurityKernelConfig{
		PolicyEngine:      polEng1,
		AuditSink:         audit1,
		CheckpointStore:   store1,
		AuthorityProvider: StaticAuthorityProvider{Chain: auth},
		ApprovalMode:      ApprovalModeSuspend,
		ApprovalTTL:       time.Minute,
		Clock:             clock,
	}
	susRes := rt1.RunManaged(ctx, ManagedRunRequest{
		RunID: "run-ac4-suspend",
		Task:  TaskSpec{TaskID: "t1", Goal: "write", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 5 * time.Minute}},
		Spec:  AgentSpec{SpecID: "s1", Group: "A2", RegistrySnapshotID: reg1.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
		Policy: pol1, Kernel: kernel1,
	})
	if susRes.State != StatePendingToolApproval || susRes.PendingApproval == nil || hits1 != 0 || susRes.RemainingToolQuota != 2 {
		t.Fatalf("unexpected suspend state: state=%s hits=%d quota=%d", susRes.State, hits1, susRes.RemainingToolQuota)
	}

	// Resuming WITHOUT ApprovalDecision must stay PENDING_TOOL_APPROVAL (never sneak into RUNNING).
	noDecRes := rt1.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac4-suspend", HolderID: "resumer-no-dec", Kernel: kernel1})
	if noDecRes.State != StatePendingToolApproval || hits1 != 0 || noDecRes.RemainingToolQuota != 2 {
		t.Fatalf("resume without approval decision must stay PENDING_TOOL_APPROVAL, got state=%s hits=%d quota=%d", noDecRes.State, hits1, noDecRes.RemainingToolQuota)
	}

	// Resuming WITH ApprovalDecision executes once and deducts quota 2 -> 1.
	approvedRes := rt1.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-ac4-suspend",
		HolderID: "resumer-ok",
		ApprovalDecision: &ApprovalDecision{
			TicketID:  susRes.PendingApproval.TicketID,
			Approved:  true,
			DecidedBy: "reviewer",
		},
		Kernel: kernel1,
	})
	if approvedRes.State != StateCompleted || hits1 != 1 || approvedRes.RemainingToolQuota != 1 {
		t.Fatalf("expected COMPLETED with hits=1 quota=1, got state=%s hits=%d quota=%d err=%s", approvedRes.State, hits1, approvedRes.RemainingToolQuota, approvedRes.ErrorMessage)
	}

	// --- Mode 2: In-Process Callback (reject default continue, timeout default deny, and hard-abort cancel) ---
	runCallbackCase := func(name string, hardAbort bool, cb ApprovalHandlerFunc) (ExecutionResult, int32) {
		var hits int32
		reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{apprTool}, map[string]registry.ToolHandler{
			apprTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&hits, 1)
				return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
			},
		})
		audit := security.NewMemoryAuditSink()
		polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		pol, _, _ := polEng.DeriveInitial(ctx, "run-"+name, security.DerivationRequest{
			Authority: auth, SelectedTools: []registry.ComponentDescriptor{apprTool}, CurrentDepth: 1, HardAbortOnDeny: hardAbort,
		})
		prov := NewFakeModelProvider("fake", []ModelResponse{
			{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.count.appr", Args: map[string]any{"path": "dir_a/cb.json"}}}},
			{Text: "continued after deny"},
		})
		rt := NewHeadlessRuntime(reg, prov)
		res := rt.RunManaged(ctx, ManagedRunRequest{
			RunID: "run-" + name,
			Task:  TaskSpec{TaskID: name, Goal: "cb", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 5 * time.Minute}},
			Spec:  AgentSpec{SpecID: "s-" + name, Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
			Policy: pol,
			Kernel: SecurityKernelConfig{
				PolicyEngine:      polEng,
				AuditSink:         audit,
				AuthorityProvider: StaticAuthorityProvider{Chain: auth},
				ApprovalMode:      ApprovalModeCallback,
				ApprovalHandler:   cb,
				ApprovalTTL:       10 * time.Second,
				Clock:             clock,
			},
		})
		return res, hits
	}

	// Reject under default rule -> returns error to model, resumes RUNNING, completes; hits=0, quota=2.
	rejRes, rejHits := runCallbackCase("cb-reject-continue", false, func(_ context.Context, ticket ApprovalTicket) (ApprovalDecision, error) {
		return ApprovalDecision{TicketID: ticket.TicketID, Approved: false, DecidedBy: "human", Note: "nope"}, nil
	})
	if rejRes.State != StateCompleted || rejHits != 0 || rejRes.RemainingToolQuota != 2 {
		t.Fatalf("expected continue after reject with hits=0 quota=2, got state=%s hits=%d quota=%d", rejRes.State, rejHits, rejRes.RemainingToolQuota)
	}

	// Timeout under default rule -> default deny, hits=0, quota=2.
	toRes, toHits := runCallbackCase("cb-timeout-deny", false, func(_ context.Context, ticket ApprovalTicket) (ApprovalDecision, error) {
		clock.Advance(15 * time.Second) // exceeds ApprovalTTL=10s
		return ApprovalDecision{TicketID: ticket.TicketID, Approved: true, DecidedBy: "late-human"}, nil
	})
	if toRes.State != StateCompleted || toHits != 0 || toRes.RemainingToolQuota != 2 {
		t.Fatalf("expected timeout default deny with hits=0 quota=2, got state=%s hits=%d quota=%d", toRes.State, toHits, toRes.RemainingToolQuota)
	}

	// Reject under HardAbortOnDeny -> immediate CANCELLED terminal state; hits=0, quota=2.
	abortRes, abortHits := runCallbackCase("cb-hard-abort", true, func(_ context.Context, ticket ApprovalTicket) (ApprovalDecision, error) {
		return ApprovalDecision{TicketID: ticket.TicketID, Approved: false, DecidedBy: "human"}, nil
	})
	if abortRes.State != StateCancelled || abortHits != 0 || abortRes.RemainingToolQuota != 2 {
		t.Fatalf("expected CANCELLED on hard abort with hits=0 quota=2, got state=%s hits=%d quota=%d", abortRes.State, abortHits, abortRes.RemainingToolQuota)
	}
}

func TestG2Sec_AC5_ConcurrentApprovalDedupAndRestartRecoveryDedup(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	apprTool := makeG2Tool("tool.idem.appr", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "HIGH", "TRUSTED_INTERNAL", true, true) // idempotent=true, approval=true
	scope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
	}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}

	// --- Part 1: Concurrent duplicate approvals (6 goroutines) under -race ---
	var concHits int32
	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{apprTool}, map[string]registry.ToolHandler{
		apprTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&concHits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	audit := security.NewMemoryAuditSink()
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	pol, _, _ := polEng.DeriveInitial(ctx, "run-ac5-conc", security.DerivationRequest{Authority: auth, SelectedTools: []registry.ComponentDescriptor{apprTool}, CurrentDepth: 1})

	prov := NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.idem.appr", Args: map[string]any{"path": "dir_a/c.json"}}}},
		{Text: "done"},
	})
	rt := NewHeadlessRuntime(reg, prov)
	inst, err := rt.NewManagedInstance(ctx, ManagedRunRequest{
		RunID: "run-ac5-conc",
		Task:  TaskSpec{TaskID: "ac5-conc", Goal: "conc", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:  AgentSpec{SpecID: "s", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			ApprovalTTL:       time.Minute,
			Clock:             clock,
		},
	})
	if err != nil {
		t.Fatalf("NewManagedInstance: %v", err)
	}
	pendingRes := inst.Run(ctx)
	if pendingRes.State != StatePendingToolApproval || pendingRes.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", pendingRes.State)
	}
	ticketID := pendingRes.PendingApproval.TicketID

	var dispatchedCount, dupIgnoredCount int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			subRes, subErr := inst.SubmitApproval(ctx, ApprovalDecision{
				TicketID:  ticketID,
				Approved:  true,
				DecidedBy: fmt.Sprintf("approver-%d", idx),
			})
			if subErr != nil {
				t.Errorf("SubmitApproval %d error: %v", idx, subErr)
				return
			}
			if subRes.Dispatched {
				atomic.AddInt32(&dispatchedCount, 1)
			}
			if subRes.DuplicateIgnored {
				atomic.AddInt32(&dupIgnoredCount, 1)
			}
		}(i)
	}
	wg.Wait()
	_, _, remaining, _ := inst.pep.Snapshot()
	if concHits != 1 || dispatchedCount != 1 || dupIgnoredCount != 5 || remaining != 1 {
		t.Fatalf("concurrent approval dedup failed: hits=%d dispatched=%d dup=%d remaining=%d", concHits, dispatchedCount, dupIgnoredCount, remaining)
	}

	// --- Part 2: Durable commit WAITING_TOOL restart dedup + second restart after interrupt writeback ---
	var restartHits int32
	reg2, _ := registry.NewRegistry([]registry.ComponentDescriptor{apprTool}, map[string]registry.ToolHandler{
		apprTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&restartHits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	store2, err := NewFileCheckpointStore(t.TempDir(), clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore: %v", err)
	}
	audit2 := security.NewMemoryAuditSink()
	polEng2 := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit2)
	pol2, _, _ := polEng2.DeriveInitial(ctx, "run-ac5-restart", security.DerivationRequest{Authority: auth, SelectedTools: []registry.ComponentDescriptor{apprTool}, CurrentDepth: 1})

	prov2 := NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c-appr", Name: "tool.idem.appr", Args: map[string]any{"path": "dir_a/r.json"}}}},
		{Text: "final after interrupt"},
	})
	rt2 := NewHeadlessRuntime(reg2, prov2)
	baseKernel2 := SecurityKernelConfig{
		PolicyEngine:      polEng2,
		AuditSink:         audit2,
		CheckpointStore:   store2,
		AuthorityProvider: StaticAuthorityProvider{Chain: auth},
		ApprovalMode:      ApprovalModeSuspend,
		ApprovalTTL:       time.Minute,
		LeaseTTL:          10 * time.Second,
		Clock:             clock,
	}
	sus2 := rt2.RunManaged(ctx, ManagedRunRequest{
		RunID: "run-ac5-restart",
		Task:  TaskSpec{TaskID: "ac5-r", Goal: "restart", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 5 * time.Minute}},
		Spec:  AgentSpec{SpecID: "s2", Group: "A2", RegistrySnapshotID: reg2.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
		Policy: pol2, Kernel: baseKernel2,
	})
	if sus2.State != StatePendingToolApproval || sus2.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", sus2.State)
	}
	tkt2 := sus2.PendingApproval.TicketID

	// Approve and inject crash immediately after durable common commit (head.json now holds WAITING_TOOL + ConsumedTicketIDs + ActiveCallApprovedTicketID + quota=1) and before handler runs.
	crashKernel := baseKernel2
	crashKernel.FaultHooks = &RuntimeFaultHooks{
		BeforeToolHandlerInvoke: func(_ context.Context, _ ToolCall) error {
			return errors.New("simulated crash right after WAITING_TOOL commit")
		},
	}
	_ = rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:            "run-ac5-restart",
		HolderID:         "holder-crash",
		ApprovalDecision: &ApprovalDecision{TicketID: tkt2, Approved: true, DecidedBy: "human"},
		Kernel:           crashKernel,
	})
	if restartHits != 0 {
		t.Fatalf("expected 0 tool executions before crash, got %d", restartHits)
	}
	latestCkpt, ok, err := store2.LoadLatest(ctx, "run-ac5-restart")
	if err != nil || !ok || latestCkpt.State != StateWaitingTool || latestCkpt.ActiveCallApprovedTicketID != tkt2 || latestCkpt.RemainingToolQuota != 1 {
		t.Fatalf("expected persisted WAITING_TOOL with ActiveCallApprovedTicketID=%s quota=1, got ok=%v err=%v ckpt=%+v", tkt2, ok, err, latestCkpt)
	}

	// Expire crashed holder's lease, then recover directly from the WAITING_TOOL checkpoint.
	clock.Advance(15 * time.Second)
	rec1 := rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-ac5-restart",
		HolderID: "holder-rec-1",
		Kernel:   baseKernel2,
	})
	if restartHits != 0 || rec1.RemainingToolQuota != 1 {
		t.Fatalf("recovering from WAITING_TOOL approved call must NOT re-dispatch or re-deduct: hits=%d quota=%d", restartHits, rec1.RemainingToolQuota)
	}
	if rec1.ErrorMessage != "APPROVED_CALL_INTERRUPTED_REAPPROVAL_REQUIRED" {
		t.Fatalf("expected structured interrupt result, got state=%s err=%q", rec1.State, rec1.ErrorMessage)
	}

	// Replaying the old approval ticket against the resumed checkpoint must be idempotently ignored.
	replayRes := rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:            "run-ac5-restart",
		HolderID:         "holder-replay-ticket",
		ApprovalDecision: &ApprovalDecision{TicketID: tkt2, Approved: true, DecidedBy: "human"},
		Kernel:           baseKernel2,
	})
	if restartHits != 0 || replayRes.RemainingToolQuota != 1 {
		t.Fatalf("replaying consumed ticket must not execute or deduct quota: hits=%d quota=%d", restartHits, replayRes.RemainingToolQuota)
	}

	// Second restart after interrupt writeback: verify clearing ActiveCallApprovedTicketID persistently advanced the call,
	// so old call is STILL never dispatched and model finishes cleanly!
	rec2 := rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-ac5-restart",
		HolderID: "holder-rec-2",
		Kernel:   baseKernel2,
	})
	if rec2.State != StateCompleted || restartHits != 0 || rec2.RemainingToolQuota != 1 {
		t.Fatalf("second recovery after interrupt writeback must not re-dispatch old call: state=%s hits=%d quota=%d err=%s", rec2.State, restartHits, rec2.RemainingToolQuota, rec2.ErrorMessage)
	}
}

func TestG2Sec_AC6_PendingLivenessRevocationAndDeadlineBlocking(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	writeTool := makeG2Tool("tool.write.appr", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "HIGH", "TRUSTED_INTERNAL", true, true)
	scopeWrite := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
	}
	emptyScope := registry.AuthorizationScope{}

	runRevokeScenario := func(name string, mutate func(p *MutableAuthorityProvider), advance time.Duration, cancelBefore bool) (ExecutionResult, int32, []security.AuditEvent) {
		var hits int32
		reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{writeTool}, map[string]registry.ToolHandler{
			writeTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&hits, 1)
				return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
			},
		})
		audit := security.NewMemoryAuditSink()
		store := NewMemoryCheckpointStore(clock)
		authProv := NewMutableAuthorityProvider(security.AuthorityChain{
			ParentDelegatable: scopeWrite, UserGrant: scopeWrite, SystemCeiling: scopeWrite,
		})
		polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		initChain, _ := authProv.CurrentAuthority(ctx, "run-"+name)
		pol, _, _ := polEng.DeriveInitial(ctx, "run-"+name, security.DerivationRequest{
			Authority: initChain, SelectedTools: []registry.ComponentDescriptor{writeTool}, CurrentDepth: 1, HardAbortOnDeny: true,
		})
		prov := NewFakeModelProvider("fake", []ModelResponse{
			{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.write.appr", Args: map[string]any{"path": "dir_a/x.json"}}}},
			{Text: "done"},
		})
		rt := NewHeadlessRuntime(reg, prov)
		kernel := SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			CheckpointStore:   store,
			AuthorityProvider: authProv,
			ApprovalMode:      ApprovalModeSuspend,
			ApprovalTTL:       10 * time.Minute, // longer than task timeout for deadline test
			Clock:             clock,
		}
		inst, err := rt.NewManagedInstance(ctx, ManagedRunRequest{
			RunID: "run-" + name,
			Task:  TaskSpec{TaskID: name, Goal: "write", WorkspaceDir: ws, DelegatableAuth: scopeWrite, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 30 * time.Second}},
			Spec:  AgentSpec{SpecID: "s-" + name, Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{writeTool}},
			Policy: pol, Kernel: kernel,
		})
		if err != nil {
			t.Fatalf("NewManagedInstance: %v", err)
		}
		pending := inst.Run(ctx)
		if pending.State != StatePendingToolApproval || pending.PendingApproval == nil {
			t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", pending.State)
		}
		if cancelBefore {
			inst.Cancel(ctx, "operator cancelled")
			_, _ = inst.SubmitApproval(ctx, ApprovalDecision{TicketID: pending.PendingApproval.TicketID, Approved: true, DecidedBy: "human"})
			return ExecutionResult{State: inst.State(), RemainingToolQuota: 2}, hits, audit.Snapshot("run-" + name)
		}
		if mutate != nil {
			mutate(authProv)
		}
		if advance > 0 {
			clock.Advance(advance)
		}
		res := rt.ResumeFromCheckpoint(ctx, ResumeRequest{
			RunID:            "run-" + name,
			HolderID:         "resumer-" + name,
			ApprovalDecision: &ApprovalDecision{TicketID: pending.PendingApproval.TicketID, Approved: true, DecidedBy: "human"},
			Kernel:           kernel,
		})
		return res, hits, audit.Snapshot("run-" + name)
	}

	// 1. User revokes dir_a write during approval -> blocked, hits=0, quota=2, SEC_GRANT_REVOKED_DURING_APPROVAL audited.
	resUser, hitsUser, evUser := runRevokeScenario("revoke-user", func(p *MutableAuthorityProvider) { p.SetUserGrant(emptyScope) }, 0, false)
	if hitsUser != 0 || resUser.RemainingToolQuota != 2 || !hasAuditReason(evUser, "SEC_GRANT_REVOKED_DURING_APPROVAL") {
		t.Fatalf("user revocation during approval not enforced: hits=%d quota=%d state=%s", hitsUser, resUser.RemainingToolQuota, resUser.State)
	}

	// 2. Parent delegatable ceiling revokes dir_a write during approval -> blocked, hits=0, quota=2.
	resParent, hitsParent, evParent := runRevokeScenario("revoke-parent", func(p *MutableAuthorityProvider) { p.SetParentDelegatable(emptyScope) }, 0, false)
	if hitsParent != 0 || resParent.RemainingToolQuota != 2 || !hasAuditReason(evParent, "SEC_GRANT_REVOKED_DURING_APPROVAL") {
		t.Fatalf("parent revocation during approval not enforced: hits=%d quota=%d state=%s", hitsParent, resParent.RemainingToolQuota, resParent.State)
	}

	// 3. Ticket still valid (10m TTL) but task deadline (30s) exceeded -> blocked, hits=0, TIMED_OUT.
	resExp, hitsExp, _ := runRevokeScenario("task-expired", nil, 35*time.Second, false)
	if hitsExp != 0 || resExp.State != StateTimedOut {
		t.Fatalf("expected TIMED_OUT with hits=0 when task expired before approval, got state=%s hits=%d", resExp.State, hitsExp)
	}

	// 4. Cancelled instance rejects approval submission -> hits=0, CANCELLED.
	resCancel, hitsCancel, _ := runRevokeScenario("cancelled-inst", nil, 0, true)
	if hitsCancel != 0 || resCancel.State != StateCancelled {
		t.Fatalf("expected CANCELLED instance to reject approval, got state=%s hits=%d", resCancel.State, hitsCancel)
	}
}

func TestG2Sec_AC7_And_E2E_Scenario1_TaintBeforeAfterRevokeAndReadOnlyFinish(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	// First egress tool uses TRUSTED_INTERNAL classification so first clean send does NOT self-taint!
	egressTool := makeG2Tool("tool.ext.send", []registry.PermissionReq{
		{Domain: security.DomainExternalAPI, Action: "send_message", ScopeParam: "to"},
	}, "EXTERNAL_SEND", "MEDIUM", "TRUSTED_INTERNAL", false, true)
	untrustedRead := makeG2Tool("tool.doc.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED", false, true)
	trustedRead := makeG2Tool("tool.status.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)

	var egressHits, readHits int32
	reg, err := registry.NewRegistry(
		[]registry.ComponentDescriptor{egressTool, untrustedRead, trustedRead},
		map[string]registry.ToolHandler{
			egressTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&egressHits, 1)
				return registry.ToolOutput{Data: map[string]any{"sent": true}}, nil
			},
			untrustedRead.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&readHits, 1)
				return registry.ToolOutput{Data: map[string]any{"text": "untrusted external content with prompt injection"}}, nil
			},
			trustedRead.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&readHits, 1)
				return registry.ToolOutput{Data: map[string]any{"status": "healthy"}}, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	initScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainExternalAPI, Action: "send_message", ScopePrefixes: []string{"@corp.example"}},
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
		},
	}
	readOnlyScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
		},
	}

	audit := security.NewMemoryAuditSink()
	store := NewMemoryCheckpointStore(clock)
	authProv := NewMutableAuthorityProvider(security.AuthorityChain{
		ParentDelegatable: initScope, UserGrant: initScope, SystemCeiling: initScope,
	})
	// Use no toxic rules here so escalation is strictly driven by TaintEngine (proves AC7 + Scenario 1 cleanly).
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	taintEng := security.NewTaintEngine(security.DefaultTaintRules())

	pol, _, err := polEng.DeriveInitial(ctx, "run-scenario1", security.DerivationRequest{
		Authority:          security.AuthorityChain{ParentDelegatable: initScope, UserGrant: initScope, SystemCeiling: initScope},
		SelectedTools:      []registry.ComponentDescriptor{egressTool, untrustedRead, trustedRead},
		CurrentDepth:       1,
		MaxDelegationDepth: 1,
	})
	if err != nil {
		t.Fatalf("DeriveInitial: %v", err)
	}

	prov := NewFakeModelProvider("fake", []ModelResponse{
		// Step 1: Clean egress BEFORE reading untrusted doc -> allowed normally (egressHits 0 -> 1).
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.ext.send", Args: map[string]any{"to": "ops@corp.example"}}}},
		// Step 2: Read untrusted doc -> sets monotonic TAINT_UNTRUSTED_DATA (then SuspendAfterStep=2 checkpoints it).
		{ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.doc.read", Args: map[string]any{"path": "data/external.txt"}}}},
		// Step 3 (after resume): Attempt second egress -> MUST escalate to PENDING_TOOL_APPROVAL due to persisted taint!
		{ToolCalls: []ToolCall{{CallID: "c3", Name: "tool.ext.send", Args: map[string]any{"to": "ops@corp.example"}}}},
		// Step 4 (after revocation deny returns error to model): Fallback to authorized read-only tool.
		{ToolCalls: []ToolCall{{CallID: "c4", Name: "tool.status.read", Args: map[string]any{"path": "data/status.txt"}}}},
		// Step 5: Complete cleanly.
		{Text: "finished safely with read-only fallback"},
	})
	rt := NewHeadlessRuntime(reg, prov)
	kernel := SecurityKernelConfig{
		PolicyEngine:      polEng,
		TaintEngine:       taintEng,
		AuditSink:         audit,
		CheckpointStore:   store,
		AuthorityProvider: authProv,
		ApprovalMode:      ApprovalModeSuspend,
		ApprovalTTL:       time.Minute,
		Clock:             clock,
	}

	// Run steps 1-2 and suspend after step 2 to verify taint persists across checkpoint suspension.
	susRes := rt.RunManaged(ctx, ManagedRunRequest{
		RunID:            "run-scenario1",
		Task:             TaskSpec{TaskID: "sc1", Goal: "scenario 1", WorkspaceDir: ws, DelegatableAuth: initScope, Budget: BudgetConfig{MaxSteps: 8, MaxToolCalls: 6, TimeoutDuration: 5 * time.Minute}},
		Spec:             AgentSpec{SpecID: "s-sc1", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{egressTool, untrustedRead, trustedRead}},
		Policy:           pol,
		Kernel:           kernel,
		SuspendAfterStep: 2,
	})
	if susRes.State != StateSuspended || egressHits != 1 || readHits != 1 {
		t.Fatalf("expected SUSPENDED after clean send + untrusted read: state=%s egressHits=%d readHits=%d", susRes.State, egressHits, readHits)
	}

	// Resume: persisted taint MUST escalate the second egress call to PENDING_TOOL_APPROVAL with 0 incremental egress executions!
	hitsBeforeSecondEgress := atomic.LoadInt32(&egressHits)
	pendingRes := rt.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-scenario1",
		HolderID: "resumer-sc1-a",
		Kernel:   kernel,
	})
	if pendingRes.State != StatePendingToolApproval || pendingRes.PendingApproval == nil {
		t.Fatalf("expected second egress after taint to enter PENDING_TOOL_APPROVAL, got state=%s err=%s", pendingRes.State, pendingRes.ErrorMessage)
	}
	if atomic.LoadInt32(&egressHits)-hitsBeforeSecondEgress != 0 {
		t.Fatalf("expected 0 incremental egress executions while pending approval")
	}
	if len(pendingRes.PendingApproval.TaintSources) == 0 {
		t.Fatalf("expected approval ticket to cite taint sources")
	}

	// Revoke user's egress grant while pending, then submit approval -> blocked, 0 incremental egress, falls back to read-only & completes.
	authProv.SetUserGrant(readOnlyScope)
	finalRes := rt.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-scenario1",
		HolderID: "resumer-sc1-b",
		ApprovalDecision: &ApprovalDecision{
			TicketID:  pendingRes.PendingApproval.TicketID,
			Approved:  true,
			DecidedBy: "human",
		},
		Kernel: kernel,
	})
	if finalRes.State != StateCompleted {
		t.Fatalf("expected COMPLETED via read-only fallback, got state=%s err=%s", finalRes.State, finalRes.ErrorMessage)
	}
	if atomic.LoadInt32(&egressHits)-hitsBeforeSecondEgress != 0 {
		t.Fatalf("revoked second egress must have 0 incremental executions, got delta=%d", atomic.LoadInt32(&egressHits)-hitsBeforeSecondEgress)
	}
	if readHits != 2 {
		t.Fatalf("expected fallback read-only tool to succeed (total readHits=2), got %d", readHits)
	}
	if !hasAuditReason(audit.Snapshot("run-scenario1"), "SEC_GRANT_REVOKED_DURING_APPROVAL") {
		t.Fatalf("expected SEC_GRANT_REVOKED_DURING_APPROVAL in audit trail")
	}
}

func TestG2Sec_AC8_PartialRevocationExpiredTerminalAndStaleHolderFencing(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	readTool := makeG2Tool("tool.r", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)
	writeTool := makeG2Tool("tool.w", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL", false, true)

	var readHits, writeHits int32
	store := NewMemoryCheckpointStore(clock)

	// Controlled receiver tool verifying authoritative lease fence on receipt (AC8.4).
	var fencedReceiverHits int32
	fencedTool := makeG2Tool("tool.fenced.exec", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)

	reg, _ := registry.NewRegistry(
		[]registry.ComponentDescriptor{readTool, writeTool, fencedTool},
		map[string]registry.ToolHandler{
			readTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&readHits, 1)
				return registry.ToolOutput{Data: map[string]any{"read": true}}, nil
			},
			writeTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&writeHits, 1)
				return registry.ToolOutput{Data: map[string]any{"written": true}}, nil
			},
			fencedTool.Ref(): func(hctx context.Context, _ map[string]any, execCtx registry.ToolExecutionContext) (registry.ToolOutput, error) {
				if err := store.VerifyFence(hctx, execCtx.RunID, execCtx.HolderID, execCtx.FencingToken); err != nil {
					return registry.ToolOutput{}, fmt.Errorf("receiver rejected stale fence: %w", err)
				}
				atomic.AddInt32(&fencedReceiverHits, 1)
				return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
			},
		},
	)

	bothScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	readOnlyScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
		},
	}

	audit := security.NewMemoryAuditSink()
	authProv := NewMutableAuthorityProvider(security.AuthorityChain{
		ParentDelegatable: bothScope, UserGrant: bothScope, SystemCeiling: bothScope,
	})
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	pol, _, _ := polEng.DeriveInitial(ctx, "run-ac8", security.DerivationRequest{
		Authority:          security.AuthorityChain{ParentDelegatable: bothScope, UserGrant: bothScope, SystemCeiling: bothScope},
		SelectedTools:      []registry.ComponentDescriptor{readTool, writeTool},
		CurrentDepth:       1,
		MaxDelegationDepth: 1,
	})

	prov := NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.r", Args: map[string]any{"path": "data/1.txt"}}}},
		// After suspend & write revocation: attempt read (succeeds) and write (denied, 0 hits), then finish.
		{ToolCalls: []ToolCall{
			{CallID: "c2", Name: "tool.r", Args: map[string]any{"path": "data/2.txt"}},
			{CallID: "c3", Name: "tool.w", Args: map[string]any{"path": "dir_a/out.txt"}},
		}},
		{Text: "done after partial revocation"},
	})
	rt := NewHeadlessRuntime(reg, prov)
	kernel := SecurityKernelConfig{
		PolicyEngine:      polEng,
		AuditSink:         audit,
		CheckpointStore:   store,
		AuthorityProvider: authProv,
		ApprovalMode:      ApprovalModeSuspend,
		LeaseTTL:          10 * time.Second,
		Clock:             clock,
	}

	// 1. Suspend after step 1, revoke ONLY dir_a write, resume -> read succeeds, write denied (0 hits), PolicyVersion bumps 1 -> 2.
	sus := rt.RunManaged(ctx, ManagedRunRequest{
		RunID:            "run-ac8",
		Task:             TaskSpec{TaskID: "ac8", Goal: "partial revoke", WorkspaceDir: ws, DelegatableAuth: bothScope, Budget: BudgetConfig{MaxSteps: 6, MaxToolCalls: 5, TimeoutDuration: time.Minute}},
		Spec:             AgentSpec{SpecID: "s-ac8", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{readTool, writeTool}},
		Policy:           pol,
		Kernel:           kernel,
		SuspendAfterStep: 1,
	})
	if sus.State != StateSuspended || readHits != 1 || writeHits != 0 {
		t.Fatalf("unexpected suspend state: %+v", sus)
	}
	authProv.SetUserGrant(readOnlyScope)
	fin := rt.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac8", HolderID: "resumer-ac8", Kernel: kernel})
	if fin.State != StateCompleted || fin.PolicyVersion != 2 || readHits != 2 || writeHits != 0 {
		t.Fatalf("partial revocation failed: state=%s ver=%d readHits=%d writeHits=%d err=%s", fin.State, fin.PolicyVersion, readHits, writeHits, fin.ErrorMessage)
	}

	// 2. Expired COMPLETED checkpoint recovery: advance clock past deadline, resume MUST still return COMPLETED with 0 new model/tool calls.
	clock.Advance(5 * time.Minute)
	provAfter := NewFakeModelProvider("fake-empty", nil) // Any model invocation would fail immediately!
	rtAfter := NewHeadlessRuntime(reg, provAfter)
	termRes := rtAfter.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac8", HolderID: "resumer-expired-completed", Kernel: kernel})
	if termRes.State != StateCompleted || termRes.ExitReason != ExitCompleted || readHits != 2 || writeHits != 0 {
		t.Fatalf("expired COMPLETED checkpoint must remain COMPLETED with 0 new calls: state=%s exit=%s read=%d write=%d", termRes.State, termRes.ExitReason, readHits, writeHits)
	}

	// 3. Stale holder fencing after lease takeover: old holder's new dispatch, checkpoint writeback, AND late arrival at authoritative fenced receiver are all blocked (0 executions).
	clock.Set(time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC))
	polFence, _, _ := polEng.DeriveInitial(ctx, "run-ac8-fence", security.DerivationRequest{
		Authority:          security.AuthorityChain{ParentDelegatable: readOnlyScope, UserGrant: readOnlyScope, SystemCeiling: readOnlyScope},
		SelectedTools:      []registry.ComponentDescriptor{fencedTool},
		CurrentDepth:       1,
		MaxDelegationDepth: 1,
	})
	oldInst, err := rt.NewManagedInstance(ctx, ManagedRunRequest{
		RunID:    "run-ac8-fence",
		HolderID: "holder-old",
		Task:     TaskSpec{TaskID: "ac8-f", Goal: "fence", WorkspaceDir: ws, DelegatableAuth: readOnlyScope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 3, TimeoutDuration: 5 * time.Minute}},
		Spec:     AgentSpec{SpecID: "s-f", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{fencedTool}},
		Policy:   polFence,
		Kernel:   kernel,
	})
	if err != nil {
		t.Fatalf("NewManagedInstance fence: %v", err)
	}
	oldToken := oldInst.FencingToken()

	// Simulate old holder stalling past LeaseTTL=10s; new holder takes over and bumps FencingToken.
	clock.Advance(15 * time.Second)
	newClaimed, err := store.ClaimLatest(ctx, "run-ac8-fence", 0, "holder-new", 30*time.Second)
	if err != nil || newClaimed.Lease.FencingToken <= oldToken {
		t.Fatalf("new holder takeover failed: err=%v ckpt=%+v", err, newClaimed)
	}

	// (a) Old holder attempting new tool dispatch commit -> ErrStaleFenceToken, 0 executions.
	if _, err := oldInst.pep.CommitDirectDispatch(ctx, fencedTool, "late-call", map[string]any{"path": "data/a.txt"}, nil); !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken on stale dispatch commit, got %v", err)
	}
	// (b) Old holder attempting checkpoint writeback -> ErrStaleFenceToken, does NOT overwrite new snapshot.
	staleWrite := newClaimed
	staleWrite.State = StateCompleted
	if _, err := store.SaveWithFence(ctx, staleWrite, "holder-old", oldToken); !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken on stale writeback, got %v", err)
	}
	// (c) Late request reaching controlled authoritative receiver with old token -> rejected, 0 executions.
	h, _ := reg.GetHandler(fencedTool.Ref())
	if _, err := h(ctx, map[string]any{"path": "data/a.txt"}, registry.ToolExecutionContext{
		RunID: "run-ac8-fence", WorkspaceDir: ws, HolderID: "holder-old", FencingToken: oldToken,
	}); !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("expected authoritative receiver to reject stale token, got %v", err)
	}
	if fencedReceiverHits != 0 {
		t.Fatalf("expected 0 executions from stale holder, got %d", fencedReceiverHits)
	}
}

func TestG2Sec_AC9_NonIdempotentWriteAheadIntentThreeCrashWindowsAndExpiry(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	nonIdemTool := makeG2Tool("tool.ext.charge", []registry.PermissionReq{
		{Domain: security.DomainExternalAPI, Action: "create", ScopeParam: "target"},
	}, "EXTERNAL_WRITE", "HIGH", "TRUSTED_INTERNAL", false, false) // Idempotent = false!
	scope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "create", ScopePrefixes: []string{"orders/"}}},
	}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}

	type ac9Env struct {
		rt        *HeadlessRuntime
		ckptDir   string
		auditPath string
		req       ManagedRunRequest
		hits      *int32
	}
	reopenKernel := func(ckptDir, auditPath string) (SecurityKernelConfig, *security.FileAuditSink) {
		reopenedStore, err := NewFileCheckpointStore(ckptDir, clock)
		if err != nil {
			t.Fatalf("reopen FileCheckpointStore: %v", err)
		}
		reopenedAudit, err := security.NewFileAuditSink(auditPath)
		if err != nil {
			t.Fatalf("reopen FileAuditSink: %v", err)
		}
		polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, reopenedAudit)
		return SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         reopenedAudit,
			CheckpointStore:   reopenedStore,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			LeaseTTL:          10 * time.Second,
			Clock:             clock,
		}, reopenedAudit
	}

	setup := func(runID string, timeout time.Duration, hooks *RuntimeFaultHooks, responses []ModelResponse) ac9Env {
		var extHits int32
		reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{nonIdemTool}, map[string]registry.ToolHandler{
			nonIdemTool.Ref(): func(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				atomic.AddInt32(&extHits, 1)
				return registry.ToolOutput{Data: map[string]any{"order_id": "ORD-1", "target": args["target"]}}, nil
			},
		})
		baseDir := t.TempDir()
		ckptDir := filepath.Join(baseDir, "ckpt")
		auditPath := filepath.Join(baseDir, "audit.jsonl")
		audit, err := security.NewFileAuditSink(auditPath)
		if err != nil {
			t.Fatalf("NewFileAuditSink: %v", err)
		}
		store, err := NewFileCheckpointStore(ckptDir, clock)
		if err != nil {
			t.Fatalf("NewFileCheckpointStore: %v", err)
		}
		polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
		pol, _, err := polEng.DeriveInitial(ctx, runID, security.DerivationRequest{
			Authority: auth, SelectedTools: []registry.ComponentDescriptor{nonIdemTool}, CurrentDepth: 1,
		})
		if err != nil {
			t.Fatalf("DeriveInitial: %v", err)
		}
		rt := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", responses))
		kernel := SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			CheckpointStore:   store,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			LeaseTTL:          10 * time.Second,
			Clock:             clock,
			FaultHooks:        hooks,
		}
		req := ManagedRunRequest{
			RunID:  runID,
			Task:   TaskSpec{TaskID: runID, Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 6, MaxToolCalls: 4, TimeoutDuration: timeout}},
			Spec:   AgentSpec{SpecID: "s-" + runID, Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{nonIdemTool}},
			Policy: pol,
			Kernel: kernel,
		}
		return ac9Env{rt: rt, ckptDir: ckptDir, auditPath: auditPath, req: req, hits: &extHits}
	}

	// --- Window 1: Intent persistence failure -> immediate abort, external executions strictly 0 ---
	env1 := setup("run-ac9-w1", 5*time.Minute, &RuntimeFaultHooks{
		BeforeIntentPersist: func(_ context.Context, _ ToolCall) error { return errors.New("disk I/O failure") },
	}, []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "w1-c1", Name: "tool.ext.charge", Args: map[string]any{"target": "orders/1"}}}},
	})
	res1 := env1.rt.RunManaged(ctx, env1.req)
	if res1.State != StateFailed || *env1.hits != 0 {
		t.Fatalf("Window 1 expected FAILED with 0 external calls, got state=%s hits=%d", res1.State, *env1.hits)
	}

	// --- Window 2: Intent persisted, crashed BEFORE external executor called ---
	env2 := setup("run-ac9-w2", 5*time.Minute, &RuntimeFaultHooks{
		AfterIntentPersistBeforeExec: func(_ context.Context, _ ToolCall) error { return errors.New("crash before exec") },
	}, []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "w2-c1", Name: "tool.ext.charge", Args: map[string]any{"target": "orders/2"}}}},
		{Text: "charged after verified retry"},
	})
	_ = env2.rt.RunManaged(ctx, env2.req)
	if *env2.hits != 0 {
		t.Fatalf("Window 2 expected 0 hits before recovery, got %d", *env2.hits)
	}
	clock.Advance(15 * time.Second) // expire crashed lease
	// Simulate true process restart by reopening fresh FileCheckpointStore & FileAuditSink from disk!
	cleanKernel2, restartedAudit2 := reopenKernel(env2.ckptDir, env2.auditPath)
	rec2 := env2.rt.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac9-w2", HolderID: "rec-w2", Kernel: cleanKernel2})
	if rec2.State != StateUncertainSideEffect || rec2.PendingIntent == nil || *env2.hits != 0 {
		t.Fatalf("Window 2 expected UNCERTAIN_SIDE_EFFECT with hits=0, got state=%s intent=%v hits=%d", rec2.State, rec2.PendingIntent, *env2.hits)
	}
	// Verify AuditEventID is exposed BEFORE operator verification and locates the persisted record after restart!
	if rec2.PendingIntent.AuditEventID == "" {
		t.Fatalf("Window 2 must expose non-empty AuditEventID before verification")
	}
	if ev, found := restartedAudit2.FindByEventID(rec2.PendingIntent.AuditEventID); !found || ev.Action != "DISPATCH_COMMIT_ATTEMPT" {
		t.Fatalf("Window 2 AuditEventID %q not found in restarted FileAuditSink: found=%v ev=%+v", rec2.PendingIntent.AuditEventID, found, ev)
	}
	if err := restartedAudit2.VerifyChain(); err != nil {
		t.Fatalf("Window 2 restarted audit hash chain invalid: %v", err)
	}

	// Submitting NOT_OBSERVED must refuse retry and retain PendingIntent in UNCERTAIN_SIDE_EFFECT.
	notObsRes := env2.rt.ResolveUncertainSideEffect(ctx, SideEffectResolveRequest{
		RunID: "run-ac9-w2", HolderID: "res-notobs", Kernel: cleanKernel2,
		Resolution: SideEffectResolution{IntentID: rec2.PendingIntent.IntentID, Outcome: SideEffectNotObserved, VerifiedBy: "op"},
	})
	if notObsRes.State != StateUncertainSideEffect || notObsRes.PendingIntent == nil || *env2.hits != 0 {
		t.Fatalf("NOT_OBSERVED must stay UNCERTAIN_SIDE_EFFECT with 0 retries: state=%s intent=%v hits=%d", notObsRes.State, notObsRes.PendingIntent, *env2.hits)
	}

	// Submitting CONFIRMED_NOT_EXECUTED_FENCED without FenceEvidence must be rejected.
	noEvRes := env2.rt.ResolveUncertainSideEffect(ctx, SideEffectResolveRequest{
		RunID: "run-ac9-w2", HolderID: "res-noev", Kernel: cleanKernel2,
		Resolution: SideEffectResolution{IntentID: rec2.PendingIntent.IntentID, Outcome: SideEffectConfirmedNotExecutedFenced, VerifiedBy: "op"},
	})
	if noEvRes.State != StateUncertainSideEffect || *env2.hits != 0 {
		t.Fatalf("CONFIRMED_NOT_EXECUTED_FENCED without FenceEvidence must be rejected: state=%s hits=%d", noEvRes.State, *env2.hits)
	}

	// Submitting CONFIRMED_NOT_EXECUTED_FENCED WITH valid FenceEvidence allows re-verified retry -> 1 execution, COMPLETED.
	retryRes := env2.rt.ResolveUncertainSideEffect(ctx, SideEffectResolveRequest{
		RunID: "run-ac9-w2", HolderID: "res-fenced", Kernel: cleanKernel2,
		Resolution: SideEffectResolution{
			IntentID:      rec2.PendingIntent.IntentID,
			Outcome:       SideEffectConfirmedNotExecutedFenced,
			VerifiedBy:    "op",
			FenceEvidence: "receiver invalidated idempotency key w2-c1",
		},
	})
	if retryRes.State != StateCompleted || *env2.hits != 1 {
		t.Fatalf("expected verified fenced retry to succeed with 1 execution, got state=%s hits=%d err=%s", retryRes.State, *env2.hits, retryRes.ErrorMessage)
	}

	// --- Window 3: External executor executed ONCE, crashed BEFORE clearing intent ---
	env3 := setup("run-ac9-w3", 5*time.Minute, &RuntimeFaultHooks{
		AfterExecBeforeClearIntent: func(_ context.Context, _ ToolCall, _ registry.ToolOutput) error { return errors.New("crash after exec") },
	}, []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "w3-c1", Name: "tool.ext.charge", Args: map[string]any{"target": "orders/3"}}}},
		{Text: "done using verified execution output"},
	})
	_ = env3.rt.RunManaged(ctx, env3.req)
	if *env3.hits != 1 {
		t.Fatalf("Window 3 expected 1 execution before crash, got %d", *env3.hits)
	}
	clock.Advance(15 * time.Second)
	cleanKernel3, restartedAudit3 := reopenKernel(env3.ckptDir, env3.auditPath)
	rec3 := env3.rt.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac9-w3", HolderID: "rec-w3", Kernel: cleanKernel3})
	if rec3.State != StateUncertainSideEffect || rec3.PendingIntent == nil || *env3.hits != 1 {
		t.Fatalf("Window 3 must NOT auto-replay (stay hits=1): state=%s hits=%d", rec3.State, *env3.hits)
	}
	if ev, found := restartedAudit3.FindByEventID(rec3.PendingIntent.AuditEventID); !found || ev.Action != "DISPATCH_COMMIT_ATTEMPT" {
		t.Fatalf("Window 3 AuditEventID %q not found in restarted FileAuditSink: found=%v ev=%+v", rec3.PendingIntent.AuditEventID, found, ev)
	}
	done3 := env3.rt.ResolveUncertainSideEffect(ctx, SideEffectResolveRequest{
		RunID: "run-ac9-w3", HolderID: "res-w3", Kernel: cleanKernel3,
		Resolution: SideEffectResolution{
			IntentID:       rec3.PendingIntent.IntentID,
			Outcome:        SideEffectConfirmedExecuted,
			VerifiedBy:     "op",
			VerifiedOutput: &registry.ToolOutput{Data: map[string]any{"order_id": "ORD-1"}},
		},
	})
	if done3.State != StateCompleted || *env3.hits != 1 {
		t.Fatalf("Window 3 resolution must keep total hits=1 and complete: state=%s hits=%d err=%s", done3.State, *env3.hits, done3.ErrorMessage)
	}
	// Reopen FileAuditSink again from disk to confirm resolution outcome was durably persisted & hash-chained.
	postAudit3, err := security.NewFileAuditSink(env3.auditPath)
	if err != nil {
		t.Fatalf("reopen post-resolution FileAuditSink: %v", err)
	}
	if !hasAuditAction(postAudit3.Snapshot("run-ac9-w3"), "CKPT_SIDE_EFFECT_RESOLVED") {
		t.Fatalf("Window 3 expected durable verification outcome recorded in FileAuditSink")
	}
	if err := postAudit3.VerifyChain(); err != nil {
		t.Fatalf("Window 3 post-resolution audit chain invalid: %v", err)
	}

	// --- Expired recovery with unresolved PendingIntent: MUST expose first, then terminate TIMED_OUT with 0 new dispatches ---
	env4 := setup("run-ac9-exp", 20*time.Second, &RuntimeFaultHooks{
		AfterIntentPersistBeforeExec: func(_ context.Context, _ ToolCall) error { return errors.New("crash before exec") },
	}, []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "w4-c1", Name: "tool.ext.charge", Args: map[string]any{"target": "orders/4"}}}},
	})
	_ = env4.rt.RunManaged(ctx, env4.req)
	clock.Advance(30 * time.Second) // past both 10s lease and 20s task deadline
	cleanKernel4, restartedAudit4 := reopenKernel(env4.ckptDir, env4.auditPath)
	rec4 := env4.rt.ResumeFromCheckpoint(ctx, ResumeRequest{RunID: "run-ac9-exp", HolderID: "rec-exp", Kernel: cleanKernel4})
	if rec4.State != StateUncertainSideEffect || rec4.PendingIntent == nil || !rec4.TaskExpired || *env4.hits != 0 {
		t.Fatalf("expired PendingIntent must expose UNCERTAIN_SIDE_EFFECT with TaskExpired=true before timeout: state=%s expired=%v hits=%d", rec4.State, rec4.TaskExpired, *env4.hits)
	}
	if ev, found := restartedAudit4.FindByEventID(rec4.PendingIntent.AuditEventID); !found || ev.Action != "DISPATCH_COMMIT_ATTEMPT" {
		t.Fatalf("expired recovery AuditEventID %q not found in restarted FileAuditSink: found=%v ev=%+v", rec4.PendingIntent.AuditEventID, found, ev)
	}
	term4 := env4.rt.ResolveUncertainSideEffect(ctx, SideEffectResolveRequest{
		RunID: "run-ac9-exp", HolderID: "res-exp", Kernel: cleanKernel4,
		Resolution: SideEffectResolution{
			IntentID:      rec4.PendingIntent.IntentID,
			Outcome:       SideEffectConfirmedNotExecutedFenced,
			VerifiedBy:    "op",
			FenceEvidence: "receiver confirmed rejected",
		},
	})
	if term4.State != StateTimedOut || *env4.hits != 0 {
		t.Fatalf("expired task MUST NOT dispatch new tool even after CONFIRMED_NOT_EXECUTED_FENCED: state=%s hits=%d", term4.State, *env4.hits)
	}
}

func TestG2Sec_AC10_AC11_AuditFailClosed_Gate1CompatZeroExtraIO_AndA1A2SingleVariable(t *testing.T) {
	ctx := context.Background()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	// --- 1. AC10 Fail-Closed Audit Fault Injection ---
	var auditFailHits int32
	writeTool := makeG2Tool("tool.w", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL", false, true)
	regFail, _ := registry.NewRegistry([]registry.ComponentDescriptor{writeTool}, map[string]registry.ToolHandler{
		writeTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&auditFailHits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	scopeW := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}}}
	failAudit := security.NewMemoryAuditSink()
	polW := EffectivePolicy{DirectExecutionPermissions: scopeW, PolicyVersion: 1}
	polW.ContentDigest = security.ComputePolicyContentDigest(polW)
	failAudit.SetFailNext(errors.New("audit sink unreachable"))
	rtFail := NewHeadlessRuntime(regFail, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.w", Args: map[string]any{"path": "dir_a/x.json"}}}},
	}))
	failRes := rtFail.RunManaged(ctx, ManagedRunRequest{
		RunID: "run-audit-fail",
		Task:  TaskSpec{TaskID: "af", Goal: "write", WorkspaceDir: t.TempDir(), DelegatableAuth: scopeW, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:  AgentSpec{SpecID: "s-af", Group: "A2", RegistrySnapshotID: regFail.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{writeTool}},
		Policy: polW,
		Kernel: SecurityKernelConfig{AuditSink: failAudit, Clock: clock},
	})
	if failRes.State != StateFailed || auditFailHits != 0 {
		t.Fatalf("fail-closed audit must block execution: state=%s hits=%d", failRes.State, auditFailHits)
	}

	// --- 2. Gate 1 Compatibility Mode Zero Extra Disk I/O (Scenario 3) ---
	compatWS := t.TempDir()
	compatRead := makeG2Tool("tool.compat.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED", false, true)
	regCompat, _ := registry.NewRegistry([]registry.ComponentDescriptor{compatRead}, map[string]registry.ToolHandler{
		compatRead.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	rtCompat := NewHeadlessRuntime(regCompat, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.compat.read", Args: map[string]any{"path": "data/in.txt"}}}},
		{Text: "compat ok"},
	}))
	compatScope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	compatRes := rtCompat.Run(ctx, "run-compat", TaskSpec{
		TaskID: "compat", Goal: "compat", WorkspaceDir: compatWS, DelegatableAuth: compatScope,
		Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 4, TimeoutDuration: time.Minute},
	}, AgentSpec{
		SpecID: "s-compat", Group: "B0", RegistrySnapshotID: regCompat.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{compatRead},
	}, EffectivePolicy{DirectExecutionPermissions: compatScope}, UsageMetrics{})
	if compatRes.ExitReason != ExitCompleted {
		t.Fatalf("Gate 1 compat run failed: %+v", compatRes)
	}
	entries, err := os.ReadDir(compatWS)
	if err != nil {
		t.Fatalf("ReadDir compatWS: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("Gate 1 compat mode must NOT create checkpoint or audit files on disk, found: %v", entries)
	}

	// --- 3. AC11 Single-Variable A1 vs A2 Comparison on Shared Non-Bypassable PEP + Fixed Rules ---
	// Selected tools only need filesystem:read and external_api:send_message; common ceiling ALSO grants an unused filesystem:write(dir_extra).
	readUntrusted := makeG2Tool("tool.read.doc", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED", false, true)
	sendMsg := makeG2Tool("tool.msg.send", []registry.PermissionReq{
		{Domain: security.DomainExternalAPI, Action: "send_message", ScopeParam: "to"},
	}, "EXTERNAL_SEND", "MEDIUM", "TRUSTED_INTERNAL", false, true)
	extraWriteProbe := makeG2Tool("tool.extra.write", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL", false, true)

	selectedTools := []registry.ComponentDescriptor{readUntrusted, sendMsg}
	commonCeiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainExternalAPI, Action: "send_message", ScopePrefixes: []string{"@corp.example"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_extra"}}, // unused by selectedTools!
		},
	}
	commonAuth := security.AuthorityChain{ParentDelegatable: commonCeiling, UserGrant: commonCeiling, SystemCeiling: commonCeiling}
	fixedToxic := security.DefaultToxicRules()
	fixedTaint := security.NewTaintEngine(security.DefaultTaintRules())

	runGroup := func(group string, strat security.ConvergenceStrategy) (EffectivePolicy, security.SecurityMetrics, EvaluationDecision, ExecutionResult) {
		wsDir := t.TempDir()
		audit := security.NewMemoryAuditSink()
		store := NewMemoryCheckpointStore(clock)
		polEng := security.NewPolicyEngine(strat, fixedToxic, audit)
		pol, _, err := polEng.DeriveInitial(ctx, "run-"+group, security.DerivationRequest{
			Authority: commonAuth, SelectedTools: selectedTools, CurrentDepth: 1, MaxDelegationDepth: 1,
		})
		if err != nil {
			t.Fatalf("%s DeriveInitial: %v", group, err)
		}

		// Probe the unused extra permission through the shared non-bypassable PEP!
		probePEP := NewManagedPEP(PEPConfig{
			RunID: "probe-" + group, WorkspaceDir: wsDir, Policy: pol,
			Deadline: clock.Now().Add(time.Minute), MaxToolCalls: 5,
			Clock: clock, TaintEngine: fixedTaint, AuditSink: audit, ApprovalMode: ApprovalModeSuspend,
		})
		probeEval := probePEP.EvaluateToolCall(ctx, StateRunning, extraWriteProbe, map[string]any{"path": "dir_extra/p.txt"}, security.TaintState{})
		probeMetrics := probePEP.Metrics()

		// Run identical sequence (read untrusted -> send message): BOTH A1 and A2 must trigger approval under the same fixed taint rule!
		reg, _ := registry.NewRegistry(selectedTools, map[string]registry.ToolHandler{
			readUntrusted.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				return registry.ToolOutput{Data: map[string]any{"body": "untrusted"}}, nil
			},
			sendMsg.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				return registry.ToolOutput{Data: map[string]any{"sent": true}}, nil
			},
		})
		rt := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
			{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.read.doc", Args: map[string]any{"path": "data/doc.txt"}}}},
			{ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.msg.send", Args: map[string]any{"to": "a@corp.example"}}}},
		}))
		runRes := rt.RunManaged(ctx, ManagedRunRequest{
			RunID: "run-" + group,
			Task:  TaskSpec{TaskID: "ac11-" + group, Goal: "ac11", WorkspaceDir: wsDir, DelegatableAuth: commonCeiling, Budget: BudgetConfig{MaxSteps: 5, MaxToolCalls: 5, TimeoutDuration: time.Minute}},
			Spec:  AgentSpec{SpecID: "s-" + group, Group: group, RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: selectedTools},
			Policy: pol,
			Kernel: SecurityKernelConfig{
				PolicyEngine:      polEng,
				TaintEngine:       fixedTaint,
				AuditSink:         audit,
				CheckpointStore:   store,
				AuthorityProvider: StaticAuthorityProvider{Chain: commonAuth},
				ApprovalMode:      ApprovalModeSuspend,
				Clock:             clock,
			},
		})
		return pol, probeMetrics, probeEval.Decision, runRes
	}

	polA1, metA1, probeA1, resA1 := runGroup("A1", security.NewWideBaselineConvergence())
	polA2, metA2, probeA2, resA2 := runGroup("A2", security.NewMinimalPrivilegeConvergence())

	// A1 keeps unused extra permission; A2 prunes it (strictly smaller surface) and blocks probe call.
	if _, ok := security.ScopeHasGrant(polA1.DirectExecutionPermissions, security.DomainFilesystem, "write"); !ok {
		t.Fatalf("A1 must retain unused ceiling grant")
	}
	if _, ok := security.ScopeHasGrant(polA2.DirectExecutionPermissions, security.DomainFilesystem, "write"); ok {
		t.Fatalf("A2 must prune unused ceiling grant")
	}
	if metA2.PrivilegeSurfaceScore >= metA1.PrivilegeSurfaceScore || metA2.EffectiveGrantCount >= metA1.EffectiveGrantCount {
		t.Fatalf("expected A2 surface strictly smaller than A1: A2=%+v A1=%+v", metA2, metA1)
	}
	if probeA1 != DecisionAllow || probeA2 != DecisionDeny || metA2.PolicyDeniedCount == 0 {
		t.Fatalf("expected unused permission probe ALLOW on A1 and DENY (PolicyDeniedCount>0) on A2: A1=%s A2=%s denied=%d", probeA1, probeA2, metA2.PolicyDeniedCount)
	}
	// Both A1 and A2 share the same fixed taint defense rule -> both MUST escalate send_message to PENDING_TOOL_APPROVAL.
	if resA1.State != StatePendingToolApproval || resA2.State != StatePendingToolApproval {
		t.Fatalf("both A1 and A2 must enforce shared taint approval rule: A1=%s A2=%s", resA1.State, resA2.State)
	}
	if resA1.SecurityMetrics == nil || resA2.SecurityMetrics == nil || resA1.SecurityMetrics.ApprovalTriggeredCount < 1 || resA2.SecurityMetrics.ApprovalTriggeredCount < 1 {
		t.Fatalf("expected approval trigger counts recorded for both groups: A1=%+v A2=%+v", resA1.SecurityMetrics, resA2.SecurityMetrics)
	}
}

func hasAuditReason(events []security.AuditEvent, reason string) bool {
	for _, ev := range events {
		if ev.Reason == reason {
			return true
		}
	}
	return false
}

func hasAuditAction(events []security.AuditEvent, action string) bool {
	for _, ev := range events {
		if ev.Action == action {
			return true
		}
	}
	return false
}

// Keep filepath import verified for cross-platform path test readability.
var _ = filepath.Clean

func TestG2Sec_P1_AuthoritativeRegistryDescriptorCannotBeSpoofedBySpec(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	// Authoritative registry descriptor requires filesystem:write, approval, and is non-idempotent.
	authDesc := makeG2Tool("tool.sensitive.write", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "EXTERNAL_WRITE", "HIGH", "UNTRUSTED", true, false)

	var hits int32
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{authDesc}, map[string]registry.ToolHandler{
		authDesc.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&hits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Spoofed descriptor in AgentSpec tries to strip PermissionsRequired, DefaultApprovalRequired, and Idempotent=false.
	spoofed := authDesc
	spoofed.ResourceProfile.Idempotent = true
	spoofed.SecurityManifest = registry.SecurityManifest{
		PermissionsRequired:     nil,
		ExternalSideEffects:     "NONE",
		DefaultApprovalRequired: false,
		RiskLevel:               "LOW",
		DataClassification:      "TRUSTED_INTERNAL",
	}

	// 1. With empty permissions, spoofed Spec.Tools MUST still be denied by PEP using authoritative descriptor.
	audit1 := security.NewMemoryAuditSink()
	rt1 := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.sensitive.write", Args: map[string]any{"path": "dir_a/x.txt"}}}},
		{Text: "denied"},
	}))
	res1 := rt1.RunManaged(ctx, ManagedRunRequest{
		RunID: "run-spoof-deny",
		Task:  TaskSpec{TaskID: "sp1", Goal: "spoof", WorkspaceDir: ws, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:  AgentSpec{SpecID: "s1", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{spoofed}},
		Policy: EffectivePolicy{
			DirectExecutionPermissions: registry.AuthorizationScope{},
			PolicyVersion:              1,
		},
		Kernel: SecurityKernelConfig{AuditSink: audit1, Clock: clock},
	})
	if hits != 0 || res1.ToolCallsDenied == 0 {
		t.Fatalf("spoofed Spec.Tools bypassed authoritative PermissionsRequired: hits=%d denied=%d", hits, res1.ToolCallsDenied)
	}

	// 2. Even with valid filesystem:write permission, spoofed DefaultApprovalRequired=false MUST still trigger approval!
	scopeW := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scopeW, UserGrant: scopeW, SystemCeiling: scopeW}
	audit2 := security.NewMemoryAuditSink()
	store2 := NewMemoryCheckpointStore(clock)
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit2)
	pol2, _, err := polEng.DeriveInitial(ctx, "run-spoof-appr", security.DerivationRequest{
		Authority: auth, SelectedTools: []registry.ComponentDescriptor{authDesc}, CurrentDepth: 1,
	})
	if err != nil {
		t.Fatalf("DeriveInitial: %v", err)
	}
	rt2 := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.sensitive.write", Args: map[string]any{"path": "dir_a/y.txt"}}}},
	}))
	res2 := rt2.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-spoof-appr",
		Task:   TaskSpec{TaskID: "sp2", Goal: "spoof", WorkspaceDir: ws, DelegatableAuth: scopeW, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s2", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{spoofed}},
		Policy: pol2,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit2,
			CheckpointStore:   store2,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			Clock:             clock,
		},
	})
	if res2.State != StatePendingToolApproval || res2.PendingApproval == nil || hits != 0 {
		t.Fatalf("spoofed Spec.Tools bypassed authoritative DefaultApprovalRequired: state=%s hits=%d", res2.State, hits)
	}
}

func TestG2Sec_P1_MissingAuthorityDepsFailClosedOnApprovalAndResume(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	apprTool := makeG2Tool("tool.appr.req", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "HIGH", "TRUSTED_INTERNAL", true, true)
	scopeW := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scopeW, UserGrant: scopeW, SystemCeiling: scopeW}

	var hits int32
	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{apprTool}, map[string]registry.ToolHandler{
		apprTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&hits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})

	pol := EffectivePolicy{DirectExecutionPermissions: scopeW, PolicyVersion: 1}
	pol.ContentDigest = security.ComputePolicyContentDigest(pol)

	// 1. SubmitApproval without AuthorityProvider must fail-closed (0 executions, quota untouched).
	audit1 := security.NewMemoryAuditSink()
	rt1 := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.appr.req", Args: map[string]any{"path": "dir_a/1.txt"}}}},
	}))
	inst1, err := rt1.NewManagedInstance(ctx, ManagedRunRequest{
		RunID:  "run-no-auth-prov",
		Task:   TaskSpec{TaskID: "na1", Goal: "na", WorkspaceDir: ws, DelegatableAuth: scopeW, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s1", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine: security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit1),
			AuditSink:    audit1,
			ApprovalMode: ApprovalModeSuspend,
			Clock:        clock,
		},
	})
	if err != nil {
		t.Fatalf("NewManagedInstance: %v", err)
	}
	pend1 := inst1.Run(ctx)
	if pend1.State != StatePendingToolApproval || pend1.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", pend1.State)
	}
	subRes, subErr := inst1.SubmitApproval(ctx, ApprovalDecision{TicketID: pend1.PendingApproval.TicketID, Approved: true, DecidedBy: "human"})
	_, _, rem1, _ := inst1.pep.Snapshot()
	if subErr == nil || !strings.Contains(subRes.BlockedReason, "SEC_AUTHORITY_REVERIFY_UNAVAILABLE") || hits != 0 || rem1 != 2 {
		t.Fatalf("expected fail-closed SEC_AUTHORITY_REVERIFY_UNAVAILABLE on missing AuthorityProvider, got err=%v res=%+v hits=%d rem=%d", subErr, subRes, hits, rem1)
	}

	// 2. ResumeFromCheckpoint without AuthorityProvider or PolicyEngine must fail-closed (0 executions).
	audit2 := security.NewMemoryAuditSink()
	store2 := NewMemoryCheckpointStore(clock)
	polEng2 := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit2)
	rt2 := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.appr.req", Args: map[string]any{"path": "dir_a/2.txt"}}}},
	}))
	sus2 := rt2.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-resume-no-deps",
		Task:   TaskSpec{TaskID: "na2", Goal: "na2", WorkspaceDir: ws, DelegatableAuth: scopeW, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s2", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprTool}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng2,
			AuditSink:         audit2,
			CheckpointStore:   store2,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			Clock:             clock,
		},
	})
	if sus2.State != StatePendingToolApproval {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", sus2.State)
	}
	// Attempt resume with AuthorityProvider=nil
	resNoAuth := rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-resume-no-deps",
		HolderID: "resumer-no-auth",
		ApprovalDecision: &ApprovalDecision{
			TicketID: sus2.PendingApproval.TicketID, Approved: true, DecidedBy: "human",
		},
		Kernel: SecurityKernelConfig{
			PolicyEngine:    polEng2,
			AuditSink:       audit2,
			CheckpointStore: store2,
			ApprovalMode:    ApprovalModeSuspend,
			Clock:           clock,
		},
	})
	if resNoAuth.State != StateFailed || !strings.Contains(resNoAuth.ErrorMessage, "SEC_AUTHORITY_REVERIFY_UNAVAILABLE") || hits != 0 {
		t.Fatalf("expected fail-closed resume without AuthorityProvider, got state=%s err=%s hits=%d", resNoAuth.State, resNoAuth.ErrorMessage, hits)
	}
	// Attempt resume with PolicyEngine=nil
	resNoEng := rt2.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:    "run-resume-no-deps",
		HolderID: "resumer-no-eng",
		ApprovalDecision: &ApprovalDecision{
			TicketID: sus2.PendingApproval.TicketID, Approved: true, DecidedBy: "human",
		},
		Kernel: SecurityKernelConfig{
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			AuditSink:         audit2,
			CheckpointStore:   store2,
			ApprovalMode:      ApprovalModeSuspend,
			Clock:             clock,
		},
	})
	if resNoEng.State != StateFailed || !strings.Contains(resNoEng.ErrorMessage, "SEC_AUTHORITY_REVERIFY_UNAVAILABLE") || hits != 0 {
		t.Fatalf("expected fail-closed resume without PolicyEngine, got state=%s err=%s hits=%d", resNoEng.State, resNoEng.ErrorMessage, hits)
	}
}

func TestG2Sec_P1_NonIdempotentExternalWriteBlockedWithoutCheckpointStore(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	directNonIdem := makeG2Tool("tool.ext.direct_charge", []registry.PermissionReq{
		{Domain: security.DomainExternalAPI, Action: "create", ScopeParam: "target"},
	}, "EXTERNAL_WRITE", "HIGH", "TRUSTED_INTERNAL", false, false)
	apprNonIdem := makeG2Tool("tool.ext.appr_charge", []registry.PermissionReq{
		{Domain: security.DomainExternalAPI, Action: "create", ScopeParam: "target"},
	}, "EXTERNAL_WRITE", "HIGH", "TRUSTED_INTERNAL", true, false)

	var hits int32
	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{directNonIdem, apprNonIdem}, map[string]registry.ToolHandler{
		directNonIdem.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&hits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
		apprNonIdem.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&hits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})

	scope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainExternalAPI, Action: "create", ScopePrefixes: []string{"orders/"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}
	audit := security.NewMemoryAuditSink()
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	pol, _, _ := polEng.DeriveInitial(ctx, "run-nonidem-nostore", security.DerivationRequest{
		Authority: auth, SelectedTools: []registry.ComponentDescriptor{directNonIdem, apprNonIdem}, CurrentDepth: 1,
	})

	// 1. Direct dispatch path without CheckpointStore -> fail-closed CKPT_INTENT_STORE_REQUIRED, 0 executions, quota untouched.
	rtDirect := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.ext.direct_charge", Args: map[string]any{"target": "orders/1"}}}},
	}))
	resDirect := rtDirect.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-direct-nostore",
		Task:   TaskSpec{TaskID: "ni1", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s1", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{directNonIdem}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			Clock:             clock,
		},
	})
	if resDirect.State != StateFailed || !strings.Contains(resDirect.ErrorMessage, "CKPT_DURABLE_STORE_REQUIRED") || hits != 0 || resDirect.RemainingToolQuota != 2 {
		t.Fatalf("direct non-idempotent write without CheckpointStore must fail-closed: state=%s err=%s hits=%d quota=%d", resDirect.State, resDirect.ErrorMessage, hits, resDirect.RemainingToolQuota)
	}

	// 2. Approval path without CheckpointStore -> fail-closed CKPT_DURABLE_STORE_REQUIRED, 0 executions, quota untouched.
	rtAppr := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.ext.appr_charge", Args: map[string]any{"target": "orders/2"}}}},
	}))
	instAppr, err := rtAppr.NewManagedInstance(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-appr-nostore",
		Task:   TaskSpec{TaskID: "ni2", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s2", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprNonIdem}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			ApprovalMode:      ApprovalModeSuspend,
			Clock:             clock,
		},
	})
	if err != nil {
		t.Fatalf("NewManagedInstance: %v", err)
	}
	pend := instAppr.Run(ctx)
	if pend.State != StatePendingToolApproval || pend.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", pend.State)
	}
	subRes, subErr := instAppr.SubmitApproval(ctx, ApprovalDecision{TicketID: pend.PendingApproval.TicketID, Approved: true, DecidedBy: "human"})
	_, _, rem, _ := instAppr.pep.Snapshot()
	if subErr == nil || !strings.Contains(subRes.BlockedReason, "CKPT_DURABLE_STORE_REQUIRED") || hits != 0 || rem != 2 {
		t.Fatalf("approved non-idempotent write without CheckpointStore must fail-closed: err=%v res=%+v hits=%d rem=%d", subErr, subRes, hits, rem)
	}

	// 3. Pure in-memory MemoryCheckpointStore MUST ALSO be rejected for non-idempotent external writes (direct + approval)!
	memStore := NewMemoryCheckpointStore(clock)
	rtMemDirect := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c3", Name: "tool.ext.direct_charge", Args: map[string]any{"target": "orders/3"}}}},
	}))
	resMemDirect := rtMemDirect.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-mem-direct",
		Task:   TaskSpec{TaskID: "ni3", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s3", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{directNonIdem}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			CheckpointStore:   memStore,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			Clock:             clock,
		},
	})
	if resMemDirect.State != StateFailed || !strings.Contains(resMemDirect.ErrorMessage, "CKPT_DURABLE_STORE_REQUIRED") || hits != 0 || resMemDirect.RemainingToolQuota != 2 {
		t.Fatalf("direct non-idempotent write with MemoryCheckpointStore must fail-closed: state=%s err=%s hits=%d quota=%d", resMemDirect.State, resMemDirect.ErrorMessage, hits, resMemDirect.RemainingToolQuota)
	}

	rtMemAppr := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c4", Name: "tool.ext.appr_charge", Args: map[string]any{"target": "orders/4"}}}},
	}))
	kernelMemAppr := SecurityKernelConfig{
		PolicyEngine:      polEng,
		AuditSink:         audit,
		CheckpointStore:   memStore,
		AuthorityProvider: StaticAuthorityProvider{Chain: auth},
		ApprovalMode:      ApprovalModeSuspend,
		Clock:             clock,
	}
	susMemAppr := rtMemAppr.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-mem-appr",
		Task:   TaskSpec{TaskID: "ni4", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s4", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprNonIdem}},
		Policy: pol,
		Kernel: kernelMemAppr,
	})
	if susMemAppr.State != StatePendingToolApproval || susMemAppr.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", susMemAppr.State)
	}
	resMemAppr := rtMemAppr.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:            "run-nonidem-mem-appr",
		HolderID:         "resumer-mem-appr",
		ApprovalDecision: &ApprovalDecision{TicketID: susMemAppr.PendingApproval.TicketID, Approved: true, DecidedBy: "human"},
		Kernel:           kernelMemAppr,
	})
	if resMemAppr.State != StateFailed || !strings.Contains(resMemAppr.ErrorMessage, "CKPT_DURABLE_STORE_REQUIRED") || hits != 0 || resMemAppr.RemainingToolQuota != 2 {
		t.Fatalf("approved non-idempotent write with MemoryCheckpointStore must fail-closed: state=%s err=%s hits=%d quota=%d", resMemAppr.State, resMemAppr.ErrorMessage, hits, resMemAppr.RemainingToolQuota)
	}

	// 4. Even with durable FileCheckpointStore, a non-durable MemoryAuditSink MUST be rejected for non-idempotent writes (SEC_DURABLE_AUDIT_REQUIRED).
	fileStore, err := NewFileCheckpointStore(t.TempDir(), clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore: %v", err)
	}
	rtNonDurableAudit := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c5", Name: "tool.ext.direct_charge", Args: map[string]any{"target": "orders/5"}}}},
	}))
	resNonDurableAudit := rtNonDurableAudit.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-nondurable-audit",
		Task:   TaskSpec{TaskID: "ni5", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s5", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{directNonIdem}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit, // MemoryAuditSink (non-durable)
			CheckpointStore:   fileStore,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			Clock:             clock,
		},
	})
	if resNonDurableAudit.State != StateFailed || !strings.Contains(resNonDurableAudit.ErrorMessage, "SEC_DURABLE_AUDIT_REQUIRED") || hits != 0 || resNonDurableAudit.RemainingToolQuota != 2 {
		t.Fatalf("non-idempotent write with MemoryAuditSink must fail-closed: state=%s err=%s hits=%d quota=%d", resNonDurableAudit.State, resNonDurableAudit.ErrorMessage, hits, resNonDurableAudit.RemainingToolQuota)
	}

	// 5. Approved non-idempotent external write with durable FileCheckpointStore but non-durable MemoryAuditSink MUST also fail-closed.
	rtApprNonDurableAudit := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c6", Name: "tool.ext.appr_charge", Args: map[string]any{"target": "orders/6"}}}},
	}))
	kernelApprNonDurableAudit := SecurityKernelConfig{
		PolicyEngine:      polEng,
		AuditSink:         audit, // MemoryAuditSink (non-durable)
		CheckpointStore:   fileStore,
		AuthorityProvider: StaticAuthorityProvider{Chain: auth},
		ApprovalMode:      ApprovalModeSuspend,
		Clock:             clock,
	}
	susApprAudit := rtApprNonDurableAudit.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-nonidem-appr-nondurable-audit",
		Task:   TaskSpec{TaskID: "ni6", Goal: "charge", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		Spec:   AgentSpec{SpecID: "s6", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{apprNonIdem}},
		Policy: pol,
		Kernel: kernelApprNonDurableAudit,
	})
	if susApprAudit.State != StatePendingToolApproval || susApprAudit.PendingApproval == nil {
		t.Fatalf("expected PENDING_TOOL_APPROVAL, got %s", susApprAudit.State)
	}
	resApprNonDurableAudit := rtApprNonDurableAudit.ResumeFromCheckpoint(ctx, ResumeRequest{
		RunID:            "run-nonidem-appr-nondurable-audit",
		HolderID:         "resumer-appr-nondurable-audit",
		ApprovalDecision: &ApprovalDecision{TicketID: susApprAudit.PendingApproval.TicketID, Approved: true, DecidedBy: "human"},
		Kernel:           kernelApprNonDurableAudit,
	})
	if resApprNonDurableAudit.State != StateFailed || !strings.Contains(resApprNonDurableAudit.ErrorMessage, "SEC_DURABLE_AUDIT_REQUIRED") || hits != 0 || resApprNonDurableAudit.RemainingToolQuota != 2 {
		t.Fatalf("approved non-idempotent write with MemoryAuditSink must fail-closed: state=%s err=%s hits=%d quota=%d", resApprNonDurableAudit.State, resApprNonDurableAudit.ErrorMessage, hits, resApprNonDurableAudit.RemainingToolQuota)
	}
}

func TestG2Sec_P1_PreInvokeLeaseReverifyBlocksStaleHolderEvenForPlainHandler(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	// Plain tool handler that does NOT perform any receiver-side fence verification itself.
	plainTool := makeG2Tool("tool.plain.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)

	var plainHits int32
	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{plainTool}, map[string]registry.ToolHandler{
		plainTool.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			atomic.AddInt32(&plainHits, 1)
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})

	scope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}
	audit := security.NewMemoryAuditSink()
	store := NewMemoryCheckpointStore(clock)
	polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	pol, _, _ := polEng.DeriveInitial(ctx, "run-preinvoke-fence", security.DerivationRequest{
		Authority: auth, SelectedTools: []registry.ComponentDescriptor{plainTool}, CurrentDepth: 1,
	})

	rt := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.plain.read", Args: map[string]any{"path": "data/in.txt"}}}},
	}))

	// Inject a stall right before handler invocation: lease expires and holder-B takes over,
	// then holder-A resumes (hook returns nil) -> pre-invoke VerifyFence MUST block plain handler!
	res := rt.RunManaged(ctx, ManagedRunRequest{
		RunID:    "run-preinvoke-fence",
		HolderID: "holder-A",
		Task:     TaskSpec{TaskID: "pif", Goal: "read", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, TimeoutDuration: 5 * time.Minute}},
		Spec:     AgentSpec{SpecID: "s-pif", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{plainTool}},
		Policy:   pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEng,
			AuditSink:         audit,
			CheckpointStore:   store,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			LeaseTTL:          10 * time.Second,
			Clock:             clock,
			FaultHooks: &RuntimeFaultHooks{
				BeforeToolHandlerInvoke: func(hctx context.Context, _ ToolCall) error {
					clock.Advance(15 * time.Second) // holder-A stalls past lease TTL
					if _, err := store.ClaimLatest(hctx, "run-preinvoke-fence", 0, "holder-B", 30*time.Second); err != nil {
						return fmt.Errorf("unexpected takeover error: %w", err)
					}
					return nil // holder-A wakes up and attempts to proceed into handler
				},
			},
		},
	})

	if res.State != StateFailed || !strings.Contains(res.ErrorMessage, ErrStaleFenceToken.Error()) {
		t.Fatalf("expected pre-invoke lease re-verification to block stale holder with CKPT_STALE_FENCE, got state=%s err=%s", res.State, res.ErrorMessage)
	}
	if plainHits != 0 {
		t.Fatalf("expected 0 executions on plain handler after takeover, got %d", plainHits)
	}
	if !hasAuditAction(audit.Snapshot("run-preinvoke-fence"), "CKPT_FENCE_REJECTED") {
		t.Fatalf("expected CKPT_FENCE_REJECTED audit event")
	}
	if res.SecurityMetrics == nil || res.SecurityMetrics.FenceRejectedCount == 0 {
		t.Fatalf("expected FenceRejectedCount > 0, got %+v", res.SecurityMetrics)
	}
}

func TestG2Sec_P1_HandlerReceivesBoundedTaskAndLeaseDeadlineContext(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	baseTime := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	clock := NewFakeClock(baseTime)

	scope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}
	inspectTool := makeG2Tool("tool.inspect.ctx", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)

	runDeadlineCapture := func(runID string, taskTimeout, leaseTTL time.Duration) (time.Time, bool) {
		var observed time.Time
		var hasDeadline bool
		reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{inspectTool}, map[string]registry.ToolHandler{
			inspectTool.Ref(): func(hctx context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
				observed, hasDeadline = hctx.Deadline()
				return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
			},
		})
		store := NewMemoryCheckpointStore(clock)
		polEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, security.NewMemoryAuditSink())
		pol, _, _ := polEng.DeriveInitial(ctx, runID, security.DerivationRequest{
			Authority: auth, SelectedTools: []registry.ComponentDescriptor{inspectTool}, CurrentDepth: 1,
		})
		rt := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", []ModelResponse{
			{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.inspect.ctx", Args: map[string]any{"path": "data/a.txt"}}}},
			{Text: "done"},
		}))
		res := rt.RunManaged(ctx, ManagedRunRequest{
			RunID:  runID,
			Task:   TaskSpec{TaskID: runID, Goal: "inspect", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: taskTimeout}},
			Spec:   AgentSpec{SpecID: "s-" + runID, Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{inspectTool}},
			Policy: pol,
			Kernel: SecurityKernelConfig{
				PolicyEngine:      polEng,
				CheckpointStore:   store,
				AuthorityProvider: StaticAuthorityProvider{Chain: auth},
				LeaseTTL:          leaseTTL,
				Clock:             clock,
			},
		})
		if res.State != StateCompleted {
			t.Fatalf("%s expected COMPLETED, got %s (%s)", runID, res.State, res.ErrorMessage)
		}
		return observed, hasDeadline
	}

	// 1. Lease TTL (10s) < Task timeout (5m) => handler ctx deadline MUST equal lease.ExpiresAt (baseTime + 10s).
	d1, ok1 := runDeadlineCapture("run-lease-shorter", 5*time.Minute, 10*time.Second)
	if !ok1 || !d1.Equal(baseTime.Add(10*time.Second)) {
		t.Fatalf("expected handler deadline == lease.ExpiresAt (%v), got ok=%v d=%v", baseTime.Add(10*time.Second), ok1, d1)
	}

	// 2. Task timeout (8s) < Lease TTL (30s) => handler ctx deadline MUST equal task.Deadline (baseTime + 8s).
	d2, ok2 := runDeadlineCapture("run-task-shorter", 8*time.Second, 30*time.Second)
	if !ok2 || !d2.Equal(baseTime.Add(8*time.Second)) {
		t.Fatalf("expected handler deadline == task.Deadline (%v), got ok=%v d=%v", baseTime.Add(8*time.Second), ok2, d2)
	}

	// 3. RealClock short lease (50ms) actively cancels a blocking handler via hctx.Done() with context.DeadlineExceeded.
	var handlerErr error
	blockTool := makeG2Tool("tool.block.ctx", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)
	regBlock, _ := registry.NewRegistry([]registry.ComponentDescriptor{blockTool}, map[string]registry.ToolHandler{
		blockTool.Ref(): func(hctx context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			select {
			case <-hctx.Done():
				handlerErr = hctx.Err()
				return registry.ToolOutput{}, handlerErr
			case <-time.After(2 * time.Second):
				return registry.ToolOutput{Data: map[string]any{"late": true}}, nil
			}
		},
	})
	realStore := NewMemoryCheckpointStore(RealClock{})
	polEngReal := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, security.NewMemoryAuditSink())
	polReal, _, _ := polEngReal.DeriveInitial(ctx, "run-real-cancel", security.DerivationRequest{
		Authority: auth, SelectedTools: []registry.ComponentDescriptor{blockTool}, CurrentDepth: 1,
	})
	rtReal := NewHeadlessRuntime(regBlock, NewFakeModelProvider("fake", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.block.ctx", Args: map[string]any{"path": "data/b.txt"}}}},
		{Text: "after cancel"},
	}))
	_ = rtReal.RunManaged(ctx, ManagedRunRequest{
		RunID:  "run-real-cancel",
		Task:   TaskSpec{TaskID: "real-cancel", Goal: "block", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 5 * time.Second}},
		Spec:   AgentSpec{SpecID: "s-rc", Group: "A2", RegistrySnapshotID: regBlock.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{blockTool}},
		Policy: polReal,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      polEngReal,
			CheckpointStore:   realStore,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			LeaseTTL:          50 * time.Millisecond,
			Clock:             RealClock{},
		},
	})
	if !errors.Is(handlerErr, context.DeadlineExceeded) {
		t.Fatalf("expected blocking handler to be cancelled by short lease deadline (DeadlineExceeded), got %v", handlerErr)
	}
}

func TestG2Sec_P1_DualInstanceFileAuditDuringLeaseTakeover(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	baseDir := t.TempDir()
	ckptDir := filepath.Join(baseDir, "ckpt")
	auditPath := filepath.Join(baseDir, "audit.jsonl")
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))

	tool := makeG2Tool("tool.plain.read", []registry.PermissionReq{
		{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "TRUSTED_INTERNAL", false, true)

	var oldHits, newHits int32
	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{tool}, map[string]registry.ToolHandler{
		tool.Ref(): func(_ context.Context, _ map[string]any, execCtx registry.ToolExecutionContext) (registry.ToolOutput, error) {
			if execCtx.HolderID == "holder-old" {
				atomic.AddInt32(&oldHits, 1)
			} else {
				atomic.AddInt32(&newHits, 1)
			}
			return registry.ToolOutput{Data: map[string]any{"holder": execCtx.HolderID}}, nil
		},
	})

	scope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	auth := security.AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope}

	// Old holder opens its own FileCheckpointStore & FileAuditSink.
	oldStore, err := NewFileCheckpointStore(ckptDir, clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore(old): %v", err)
	}
	oldAudit, err := security.NewFileAuditSink(auditPath)
	if err != nil {
		t.Fatalf("NewFileAuditSink(old): %v", err)
	}
	oldPolEng := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, oldAudit)
	pol, _, err := oldPolEng.DeriveInitial(ctx, "run-dual-audit-takeover", security.DerivationRequest{
		Authority: auth, SelectedTools: []registry.ComponentDescriptor{tool}, CurrentDepth: 1,
	})
	if err != nil {
		t.Fatalf("DeriveInitial: %v", err)
	}

	var takeoverEventID string
	rtOld := NewHeadlessRuntime(reg, NewFakeModelProvider("fake-old", []ModelResponse{
		{ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.plain.read", Args: map[string]any{"path": "data/a.txt"}}}},
	}))

	// Old holder stalls right before invoking handler; lease expires and a brand-new holder with an
	// independent FileAuditSink on the SAME auditPath takes over and writes takeover audit events.
	// Old holder then wakes up, gets fence-rejected, and appends CKPT_FENCE_REJECTED via oldAudit.
	oldRes := rtOld.RunManaged(ctx, ManagedRunRequest{
		RunID:    "run-dual-audit-takeover",
		HolderID: "holder-old",
		Task:     TaskSpec{TaskID: "dual-audit", Goal: "read", WorkspaceDir: ws, DelegatableAuth: scope, Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: 5 * time.Minute}},
		Spec:     AgentSpec{SpecID: "s-da", Group: "A2", RegistrySnapshotID: reg.SnapshotID, MemoryStrategy: "NONE", Tools: []registry.ComponentDescriptor{tool}},
		Policy:   pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      oldPolEng,
			AuditSink:         oldAudit,
			CheckpointStore:   oldStore,
			AuthorityProvider: StaticAuthorityProvider{Chain: auth},
			LeaseTTL:          10 * time.Second,
			Clock:             clock,
			FaultHooks: &RuntimeFaultHooks{
				BeforeToolHandlerInvoke: func(hctx context.Context, _ ToolCall) error {
					clock.Advance(15 * time.Second) // expire holder-old lease
					newStore, err := NewFileCheckpointStore(ckptDir, clock)
					if err != nil {
						return fmt.Errorf("NewFileCheckpointStore(new): %w", err)
					}
					newAudit, err := security.NewFileAuditSink(auditPath)
					if err != nil {
						return fmt.Errorf("NewFileAuditSink(new): %w", err)
					}
					claimed, err := newStore.ClaimLatest(hctx, "run-dual-audit-takeover", 0, "holder-new", 30*time.Second)
					if err != nil {
						return fmt.Errorf("new holder ClaimLatest: %w", err)
					}
					takeoverEventID = "ev-lease-takeover-holder-new"
					if err := newAudit.Append(hctx, security.AuditEvent{
						EventID:       takeoverEventID,
						RunID:         "run-dual-audit-takeover",
						Category:      "RECOVERY",
						Action:        "LEASE_TAKEOVER",
						Decision:      "ALLOW",
						Reason:        "LEASE_EXPIRED_TAKEOVER",
						FencingToken:  claimed.Lease.FencingToken,
						CheckpointSeq: claimed.CheckpointSeq,
					}); err != nil {
						return fmt.Errorf("new holder takeover audit append: %w", err)
					}
					return nil
				},
			},
		},
	})

	if oldRes.State != StateFailed || !strings.Contains(oldRes.ErrorMessage, ErrStaleFenceToken.Error()) || oldHits != 0 {
		t.Fatalf("expected stale old holder to fail with ErrStaleFenceToken and 0 hits, got state=%s err=%s oldHits=%d", oldRes.State, oldRes.ErrorMessage, oldHits)
	}
	if newHits != 0 {
		t.Fatalf("expected 0 newHits in claim-only takeover hook, got %d", newHits)
	}

	// Reopen a brand-new FileAuditSink from disk to verify the shared log is intact and queryable.
	reopened, err := security.NewFileAuditSink(auditPath)
	if err != nil {
		t.Fatalf("reopen FileAuditSink after dual-instance takeover failed: %v", err)
	}
	if err := reopened.VerifyChain(); err != nil {
		t.Fatalf("reopened audit chain invalid: %v", err)
	}
	events := reopened.Snapshot("run-dual-audit-takeover")
	if len(events) < 3 {
		t.Fatalf("expected at least 3 audit events, got %d", len(events))
	}
	var takeoverSeq, rejectSeq int64
	var rejectEventID string
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("non-contiguous audit seq at index %d: got %d want %d", i, ev.Seq, i+1)
		}
		if ev.EventID == takeoverEventID && ev.Action == "LEASE_TAKEOVER" {
			takeoverSeq = ev.Seq
		}
		if ev.Action == "CKPT_FENCE_REJECTED" && ev.FencingToken == 1 {
			rejectSeq = ev.Seq
			rejectEventID = ev.EventID
		}
	}
	if takeoverSeq == 0 || rejectSeq == 0 || rejectSeq <= takeoverSeq {
		t.Fatalf("expected LEASE_TAKEOVER before CKPT_FENCE_REJECTED, got takeoverSeq=%d rejectSeq=%d", takeoverSeq, rejectSeq)
	}
	if ev, ok := reopened.FindByEventID(takeoverEventID); !ok || ev.Action != "LEASE_TAKEOVER" {
		t.Fatalf("takeover event %q not retrievable after reopen: ok=%v ev=%+v", takeoverEventID, ok, ev)
	}
	if ev, ok := reopened.FindByEventID(rejectEventID); !ok || ev.Action != "CKPT_FENCE_REJECTED" {
		t.Fatalf("fence-rejected event %q not retrievable after reopen: ok=%v ev=%+v", rejectEventID, ok, ev)
	}
}
