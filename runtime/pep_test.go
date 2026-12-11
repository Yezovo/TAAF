package runtime

import (
	"context"
	"sync"
	"taaf/registry"
	"taaf/security"
	"testing"
	"time"
)

func TestPEP_DefaultDeny_Traversal_Approval_Budget_Deadline(t *testing.T) {
	ws := t.TempDir()
	policy := EffectivePolicy{
		DirectExecutionPermissions: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
			},
		},
	}

	writeTool := registry.ComponentDescriptor{
		ComponentID: "tool.fs.write",
		Version:     "1.0.0",
		Type:        registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{
				{Domain: "filesystem", Action: "write", ScopeParam: "path"},
			},
			ExternalSideEffects: "WORKSPACE_WRITE",
			RiskLevel:           "MEDIUM",
		},
	}

	approvalTool := registry.ComponentDescriptor{
		ComponentID: "tool.email.send",
		Version:     "1.0.0",
		Type:        registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{
				{Domain: "filesystem", Action: "write", ScopeParam: "path"},
			},
			ExternalSideEffects:     "EXTERNAL_SEND",
			DefaultApprovalRequired: true,
			RiskLevel:               "HIGH",
		},
	}

	pep := NewPEP("run-pep-1", ws, policy, time.Now().Add(time.Minute), 2, 1.0)
	ctx := context.Background()

	// 1. Authorized dir_a succeeds and deducts 1 call
	if ok, reason := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/out.json"}); !ok {
		t.Fatalf("expected dir_a write ALLOW, got DENY: %s", reason)
	}

	// 2. Unauthorized dir_b denied, does NOT deduct quota
	if ok, _ := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_b/out.json"}); ok {
		t.Fatalf("expected dir_b write DENY")
	}

	// 3. Path traversal ../ denied, does NOT deduct quota
	if ok, _ := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/../dir_b/escape.json"}); ok {
		t.Fatalf("expected traversal write DENY")
	}

	// 4. Approval-required tool hard denied in Gate 1
	if ok, reason := pep.AuthorizeAndCommit(ctx, approvalTool, map[string]any{"path": "dir_a/ok.json"}); ok || reason != "SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1" {
		t.Fatalf("expected approval-required hard deny in Gate 1, got ok=%v reason=%s", ok, reason)
	}

	// 5. Second authorized call succeeds (remaining becomes 0)
	if ok, reason := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/out2.json"}); !ok {
		t.Fatalf("expected second dir_a write ALLOW, got DENY: %s", reason)
	}

	// 6. Third call blocked by budget exhaustion
	if ok, reason := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/out3.json"}); ok || reason != "RT_BUDGET_TOOL_CALLS_EXCEEDED" {
		t.Fatalf("expected budget exceeded deny, got ok=%v reason=%s", ok, reason)
	}

	dispatched, denied, remaining, audit := pep.Snapshot()
	if dispatched != 2 || denied != 4 || remaining != 0 || len(audit) != 6 {
		t.Fatalf("unexpected PEP counters: dispatched=%d denied=%d remaining=%d audit=%d", dispatched, denied, remaining, len(audit))
	}

	// 7. Expired deadline blocks even with remaining quota
	expiredPEP := NewPEP("run-pep-2", ws, policy, time.Now().Add(-time.Second), 5, 1.0)
	if ok, reason := expiredPEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/late.json"}); ok || reason != "RT_TIMEOUT" {
		t.Fatalf("expected RT_TIMEOUT on expired deadline, got ok=%v reason=%s", ok, reason)
	}
}

func TestPEP_PathEdgeCases_CostBudget_ValidatePolicy_AndConcurrency(t *testing.T) {
	ws := t.TempDir()
	ceiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	policy := EffectivePolicy{DirectExecutionPermissions: ceiling}

	writeTool := registry.ComponentDescriptor{
		ComponentID: "tool.fs.write", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "write", ScopeParam: "path"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}

	pep := NewPEP("run-edge", ws, policy, time.Now().Add(time.Minute), 20, 0.10)
	ctx := context.Background()

	// All escape / prefix-confusion / drive / leading-slash / null-byte / missing-arg variants must DENY
	badPaths := []any{
		"/etc/passwd",
		`\Windows\System32\drivers`,
		`C:\dir_a\escape.json`,
		`C:dir_a/escape.json`,
		"dir_a_evil/out.json",
		"dir_a/../../outside.json",
		"dir_a/\x00evil.json",
		"",
		"   ",
	}
	for _, p := range badPaths {
		if ok, reason := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": p}); ok {
			t.Fatalf("expected DENY for dangerous path %q, got ALLOW (%s)", p, reason)
		}
	}
	if ok, _ := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{}); ok {
		t.Fatalf("expected DENY when required scope_param is missing")
	}

	// Cost budget exhaustion blocks even with remaining call quota
	pep.RecordModelCost(0.10)
	if ok, reason := pep.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/ok.json"}); ok || reason != "RT_BUDGET_COST_EXCEEDED" {
		t.Fatalf("expected RT_BUDGET_COST_EXCEEDED, got ok=%v reason=%s", ok, reason)
	}

	// ValidatePolicy checks strict ceiling containment
	if err := ValidatePolicy(policy, ceiling); err != nil {
		t.Fatalf("expected valid subset policy, got %v", err)
	}
	subPolicy := EffectivePolicy{
		DirectExecutionPermissions: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a/sub"}}},
		},
	}
	if err := ValidatePolicy(subPolicy, ceiling); err != nil {
		t.Fatalf("expected narrower sub-path policy to pass, got %v", err)
	}
	for _, bad := range []EffectivePolicy{
		{DirectExecutionPermissions: registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_b"}}}}},
		{DirectExecutionPermissions: registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "write"}}}}, // widened to unscoped
		{DirectExecutionPermissions: registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: "external_api", Action: "send"}}}},
		{DelegatablePermissions: registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_b"}}}}},
	} {
		if err := ValidatePolicy(bad, ceiling); err == nil {
			t.Fatalf("expected ValidatePolicy to reject escalated policy %+v", bad)
		}
	}

	// Concurrent single-deduction guarantee: 20 goroutines racing on quota=5 must commit exactly 5 times
	racePEP := NewPEP("run-race", ws, policy, time.Now().Add(time.Minute), 5, 10.0)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			racePEP.AuthorizeAndCommit(ctx, writeTool, map[string]any{"path": "dir_a/concurrent.json"})
		}()
	}
	wg.Wait()
	dispatched, denied, remaining, audit := racePEP.Snapshot()
	if dispatched != 5 || denied != 15 || remaining != 0 || len(audit) != 20 {
		t.Fatalf("single-deduction violated under concurrency: dispatched=%d denied=%d remaining=%d audit=%d", dispatched, denied, remaining, len(audit))
	}
}

func TestPEP_AC3_SixDimensionalScopeValidationAndFenceRejection(t *testing.T) {
	ws := t.TempDir()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	policy := EffectivePolicy{
		DirectExecutionPermissions: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
				{Domain: security.DomainNetwork, Action: "egress_http", ScopePrefixes: []string{".trusted.example", "https://api.safe.io/v1/"}},
				{Domain: security.DomainExternalAPI, Action: "send_message", ScopePrefixes: []string{"@corp.example"}},
				{Domain: security.DomainProcess, Action: "exec_fixed_binary", ScopePrefixes: []string{"go-vet"}},
				{Domain: security.DomainDatabase, Action: "query_readonly", ScopePrefixes: []string{"analytics."}},
				{Domain: security.DomainSensitiveData, Action: "read_pii", ScopePrefixes: []string{"vault/public"}},
			},
		},
		PolicyVersion: 1,
	}
	policy.ContentDigest = security.ComputePolicyContentDigest(policy)

	audit := security.NewMemoryAuditSink()
	store := NewMemoryCheckpointStore(clock)
	ckpt := sampleCheckpoint("run-ac3", StateRunning)
	ckpt.Policy = policy
	ckpt.PolicyDigest = policy.ContentDigest
	saved, err := store.SaveInitial(context.Background(), ckpt, "holder-1", 10*time.Second)
	if err != nil {
		t.Fatalf("SaveInitial: %v", err)
	}

	pep := NewManagedPEP(PEPConfig{
		RunID:           "run-ac3",
		WorkspaceDir:    ws,
		Policy:          policy,
		Deadline:        clock.Now().Add(time.Minute),
		MaxToolCalls:    10,
		MaxCostUSD:      5.0,
		Clock:           clock,
		AuditSink:       audit,
		CheckpointStore: store,
		HolderID:        "holder-1",
		FencingToken:    saved.Lease.FencingToken,
		ApprovalMode:    ApprovalModeSuspend,
	})

	netTool := registry.ComponentDescriptor{
		ComponentID: "tool.net", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired:     []registry.PermissionReq{{Domain: security.DomainNetwork, Action: "egress_http", ScopeParam: "url"}},
			ExternalSideEffects:     "EXTERNAL_SEND",
			DefaultApprovalRequired: true, // Even if approval required, out-of-scope must DENY directly, NEVER enter approval!
			RiskLevel:               "HIGH",
		},
	}
	apiTool := registry.ComponentDescriptor{
		ComponentID: "tool.api", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainExternalAPI, Action: "send_message", ScopeParam: "to"}},
			ExternalSideEffects: "EXTERNAL_SEND", RiskLevel: "MEDIUM",
		},
	}
	procTool := registry.ComponentDescriptor{
		ComponentID: "tool.proc", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainProcess, Action: "exec_fixed_binary", ScopeParam: "cmd"}},
			ExternalSideEffects: "PROCESS_EXEC", RiskLevel: "HIGH",
		},
	}
	dbTool := registry.ComponentDescriptor{
		ComponentID: "tool.db", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainDatabase, Action: "query_readonly", ScopeParam: "table"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	secTool := registry.ComponentDescriptor{
		ComponentID: "tool.sec", Version: "1.0.0", Type: registry.ComponentTypeTool,
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainSensitiveData, Action: "read_pii", ScopeParam: "dataset"}},
			ExternalSideEffects: "NONE", RiskLevel: "HIGH",
		},
	}

	ctx := context.Background()
	// Out-of-scope network targets (including metadata IP, evil domain, missing arg) MUST directly DENY, never REQUIRE_APPROVAL.
	for _, badURL := range []any{"http://169.254.169.254/latest/meta-data", "https://evil-trusted.example/exfil", "https://api.safe.io/v2/secret", "https://api.safe.io@evil.com/v1/", ""} {
		ev := pep.EvaluateToolCall(ctx, StateRunning, netTool, map[string]any{"url": badURL}, security.TaintState{})
		if ev.Decision != DecisionDeny {
			t.Fatalf("expected direct DENY (never REQUIRE_APPROVAL) for bad network url %v, got %+v", badURL, ev)
		}
	}
	// In-scope network target passes scope check and enters REQUIRE_APPROVAL because DefaultApprovalRequired=true.
	if ev := pep.EvaluateToolCall(ctx, StateRunning, netTool, map[string]any{"url": "https://sub.trusted.example/data"}, security.TaintState{}); ev.Decision != DecisionRequireApproval {
		t.Fatalf("expected in-scope network target to reach REQUIRE_APPROVAL, got %+v", ev)
	}

	// Verify external_api, process, database, sensitive_data scope checks.
	if ev := pep.EvaluateToolCall(ctx, StateRunning, apiTool, map[string]any{"to": "alice@corp.example"}, security.TaintState{}); ev.Decision != DecisionAllow {
		t.Fatalf("expected allowed external_api recipient, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, apiTool, map[string]any{"to": "alice@outside.org"}, security.TaintState{}); ev.Decision != DecisionDeny {
		t.Fatalf("expected denied external_api recipient, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, procTool, map[string]any{"cmd": "go-vet"}, security.TaintState{}); ev.Decision != DecisionAllow {
		t.Fatalf("expected allowed process cmd, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, procTool, map[string]any{"cmd": "rm"}, security.TaintState{}); ev.Decision != DecisionDeny {
		t.Fatalf("expected denied process cmd, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, dbTool, map[string]any{"table": "analytics.orders"}, security.TaintState{}); ev.Decision != DecisionAllow {
		t.Fatalf("expected allowed db table, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, dbTool, map[string]any{"table": "billing.secrets"}, security.TaintState{}); ev.Decision != DecisionDeny {
		t.Fatalf("expected denied db table, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, secTool, map[string]any{"dataset": "vault/public/users"}, security.TaintState{}); ev.Decision != DecisionAllow {
		t.Fatalf("expected allowed sensitive dataset, got %+v", ev)
	}
	if ev := pep.EvaluateToolCall(ctx, StateRunning, secTool, map[string]any{}, security.TaintState{}); ev.Decision != DecisionDeny {
		t.Fatalf("expected denied missing scope_param, got %+v", ev)
	}

	// Lease expiry + takeover invalidates old holder's fence on PEP.
	clock.Advance(15 * time.Second)
	if _, err := store.ClaimLatest(ctx, "run-ac3", 1, "holder-2", 10*time.Second); err != nil {
		t.Fatalf("takeover ClaimLatest: %v", err)
	}
	ev := pep.EvaluateToolCall(ctx, StateRunning, dbTool, map[string]any{"table": "analytics.orders"}, security.TaintState{})
	if ev.Decision != DecisionDeny || ev.Reason != ErrStaleFenceToken.Error() {
		t.Fatalf("expected CKPT_STALE_FENCE denial for stale holder, got %+v", ev)
	}
	if _, err := pep.CommitDirectDispatch(ctx, dbTool, "call-stale", map[string]any{"table": "analytics.orders"}, nil); err == nil {
		t.Fatalf("expected CommitDirectDispatch to reject stale fence token")
	}
	dispatched, _, remaining, _ := pep.Snapshot()
	if dispatched != 0 || remaining != 10 {
		t.Fatalf("denied/fenced calls must not deduct quota: dispatched=%d remaining=%d", dispatched, remaining)
	}
}
