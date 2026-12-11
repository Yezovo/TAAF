package security

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"taaf/registry"
	"testing"
	"time"
)

func testToolDesc(id string, perms []registry.PermissionReq, sideEffects, risk, classification string) registry.ComponentDescriptor {
	return registry.ComponentDescriptor{
		SchemaVersion: "0.1",
		ComponentID:   id,
		Version:       "1.0.0",
		Type:          registry.ComponentTypeTool,
		Status:        registry.StatusActive,
		Summary:       "test " + id,
		Capabilities:  []string{id},
		IOContract:    registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{
			SchemaTokenCost: 100,
			Idempotent:      true,
		},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: perms,
			ExternalSideEffects: sideEffects,
			RiskLevel:           risk,
			DataClassification:  classification,
		},
	}
}

func TestMemoryPermissionsAndRevocationDiff(t *testing.T) {
	grant := func(action string, keys ...string) registry.PermissionGrant {
		return registry.PermissionGrant{Domain: DomainMemory, Action: action, ScopePrefixes: keys}
	}
	actions := []string{ActionMemoryWorkingRead, ActionMemoryWorkingWrite, ActionMemoryPersistentRead,
		ActionMemoryPersistentWrite, ActionMemoryPersistentDel, ActionMemoryPersistentPurge}
	var initial registry.AuthorizationScope
	for _, action := range actions {
		initial.Grants = append(initial.Grants, grant(action, "project/"))
	}
	for _, action := range actions {
		if !ScopeAllowsMemoryAction(initial, action, "project/fact") ||
			ScopeAllowsMemoryAction(initial, action, "project-other/fact") ||
			ScopeAllowsMemoryAction(initial, action, "project/../outside") {
			t.Fatalf("unexpected namespace access for %s", action)
		}
	}
	withoutWrite := CloneScope(initial)
	withoutWrite.Grants = append(withoutWrite.Grants[:3], withoutWrite.Grants[4:]...)
	changes := DiffRevokedMemoryGrants(initial, withoutWrite)
	if len(changes) != 1 || changes[0].Action != ActionMemoryPersistentWrite ||
		!ScopeAllowsMemoryAction(withoutWrite, ActionMemoryPersistentRead, "project/fact") {
		t.Fatalf("write revocation affected other actions: %+v", changes)
	}
	all := registry.AuthorizationScope{Grants: []registry.PermissionGrant{grant(ActionMemoryPersistentRead, "*")}}
	narrow := registry.AuthorizationScope{Grants: []registry.PermissionGrant{grant(ActionMemoryPersistentRead, "project/sub")}}
	changes = DiffRevokedMemoryGrants(all, narrow)
	if len(changes) != 1 || !changes[0].UnrestrictedNarrowed ||
		len(changes[0].RetainedPrefixes) != 1 || changes[0].RetainedPrefixes[0] != "project/sub" {
		t.Fatalf("incorrect wildcard revocation: %+v", changes)
	}
	intersection := IntersectMemoryScopes(all, narrow)
	if !ScopeAllowsMemoryAction(intersection, ActionMemoryPersistentRead, "project/sub/fact") ||
		ScopeAllowsMemoryAction(intersection, ActionMemoryPersistentRead, "project/fact") {
		t.Fatalf("incorrect intersection: %+v", intersection)
	}
	empty := registry.AuthorizationScope{Grants: []registry.PermissionGrant{grant(ActionMemoryPersistentRead)}}
	if ScopeAllowsMemoryAction(empty, ActionMemoryPersistentRead, "project/fact") {
		t.Fatal("empty memory scope widened a grant")
	}
}

func TestTaintedPersistentMemoryWriteRequiresApproval(t *testing.T) {
	engine := NewTaintEngine(DefaultTaintRules())
	descriptor := registry.ComponentDescriptor{}
	descriptor.SecurityManifest.PermissionsRequired = []registry.PermissionReq{
		{Domain: DomainMemory, Action: ActionMemoryPersistentWrite},
	}
	if blocked, approval, _, _ := engine.EvaluateToolCall(TaintState{}, descriptor); blocked || approval {
		t.Fatal("clean memory write should not trigger the taint rule")
	}
	state := TaintState{}
	state.Add(TaintRecord{Label: TaintLabel("CUSTOM_TAINT"), SourceToolID: "test"})
	if blocked, approval, rules, sources := engine.EvaluateToolCall(state, descriptor); blocked || !approval ||
		len(rules) != 1 || len(sources) != 1 {
		t.Fatalf("tainted write did not require approval: %v %v %+v %+v", blocked, approval, rules, sources)
	}
	descriptor.SecurityManifest.PermissionsRequired[0].Action = ActionMemoryWorkingWrite
	if blocked, approval, _, _ := engine.EvaluateToolCall(state, descriptor); blocked || approval {
		t.Fatal("working write should not trigger persistent-memory approval")
	}
}

func TestIntersectScopes_DisjointPrefixesDropEntireGrant(t *testing.T) {
	scopeA := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
			{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
		},
	}
	scopeB := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_b"}},
			{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data/sub"}},
		},
	}

	got := IntersectScopes(scopeA, scopeB)
	if _, ok := ScopeHasGrant(got, DomainFilesystem, "write"); ok {
		t.Fatalf("disjoint filesystem write prefixes must drop entire grant, got %+v", got.Grants)
	}
	readGrant, ok := ScopeHasGrant(got, DomainFilesystem, "read")
	if !ok || !reflect.DeepEqual(readGrant.ScopePrefixes, []string{"data/sub"}) {
		t.Fatalf("expected narrowed read grant [data/sub], got ok=%v grant=%+v", ok, readGrant)
	}

	// Verify IsScopeSubset rejects widening scoped grant to unrestricted.
	unrestrictedWrite := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: DomainFilesystem, Action: "write"}},
	}
	if IsScopeSubset(unrestrictedWrite, scopeA) {
		t.Fatalf("expected IsScopeSubset to reject widening scoped grant to unrestricted")
	}
}

func TestPolicyEngine_AC1_DerivationMonotonicityProvenanceAndResumeTightening(t *testing.T) {
	audit := NewMemoryAuditSink()
	engine := NewPolicyEngine(NewMinimalPrivilegeConvergence(), DefaultToxicRules(), audit)

	readTool := testToolDesc("tool.fs.read", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED")
	writeTool := testToolDesc("tool.fs.write", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL")
	netTool := testToolDesc("tool.net.send", []registry.PermissionReq{
		{Domain: DomainNetwork, Action: "egress_http", ScopeParam: "url"},
	}, "EXTERNAL_SEND", "HIGH", "TRUSTED_INTERNAL")

	authority := AuthorityChain{
		ParentDelegatable: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
				{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a", "dir_extra"}},
				{Domain: DomainDatabase, Action: "query_readonly", ScopePrefixes: []string{"analytics"}},
			},
		},
		UserGrant: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data/public"}},
				{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
				{Domain: DomainDatabase, Action: "query_readonly", ScopePrefixes: []string{"analytics"}},
			},
		},
		SystemCeiling: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
				{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a", "dir_b"}},
				{Domain: DomainDatabase, Action: "query_readonly"},
			},
		},
	}

	// 1. A2 minimal convergence keeps only selected tools' grants inside ceiling intersection; depth=1 => empty delegatable.
	req := DerivationRequest{
		Authority:          authority,
		SelectedTools:      []registry.ComponentDescriptor{readTool, writeTool},
		CurrentDepth:       1,
		MaxDelegationDepth: 1,
	}
	pol1, metrics1, err := engine.DeriveInitial(context.Background(), "run-ac1", req)
	if err != nil {
		t.Fatalf("DeriveInitial failed: %v", err)
	}
	if pol1.PolicyVersion != 1 || pol1.ContentDigest == "" {
		t.Fatalf("unexpected version/digest: v=%d digest=%q", pol1.PolicyVersion, pol1.ContentDigest)
	}
	if len(pol1.DelegatablePermissions.Grants) != 0 {
		t.Fatalf("single-level executor must have empty delegatable permissions, got %+v", pol1.DelegatablePermissions.Grants)
	}
	if _, ok := ScopeHasGrant(pol1.DirectExecutionPermissions, DomainDatabase, "query_readonly"); ok {
		t.Fatalf("A2 minimal convergence must prune unused database grant")
	}
	readGrant, ok := ScopeHasGrant(pol1.DirectExecutionPermissions, DomainFilesystem, "read")
	if !ok || !reflect.DeepEqual(readGrant.ScopePrefixes, []string{"data/public"}) {
		t.Fatalf("unexpected narrowed read grant: %+v", readGrant)
	}
	writeGrant, ok := ScopeHasGrant(pol1.DirectExecutionPermissions, DomainFilesystem, "write")
	if !ok || !reflect.DeepEqual(writeGrant.ScopePrefixes, []string{"dir_a"}) {
		t.Fatalf("unexpected narrowed write grant: %+v", writeGrant)
	}
	if len(pol1.Provenance) != 2 || metrics1.EffectiveGrantCount != 2 {
		t.Fatalf("expected 2 provenance entries and 2 effective grants, got prov=%+v metrics=%+v", pol1.Provenance, metrics1)
	}

	// 2. Deterministic replay yields identical ContentDigest and grants.
	polReplay, _, err := engine.DeriveInitial(context.Background(), "run-ac1-replay", req)
	if err != nil {
		t.Fatalf("DeriveInitial replay failed: %v", err)
	}
	if polReplay.ContentDigest != pol1.ContentDigest || !reflect.DeepEqual(polReplay.DirectExecutionPermissions, pol1.DirectExecutionPermissions) {
		t.Fatalf("replay mismatch: %q vs %q", polReplay.ContentDigest, pol1.ContentDigest)
	}

	// 3. Initial missing authority hard-denies with provenance and never issues approval rules.
	missingReq := req
	missingReq.SelectedTools = []registry.ComponentDescriptor{readTool, netTool}
	_, _, err = engine.DeriveInitial(context.Background(), "run-ac1-missing", missingReq)
	var dErr *PolicyDerivationError
	if !errors.As(err, &dErr) || dErr.Code != ErrCodeInsufficientAuthority {
		t.Fatalf("expected SEC_INSUFFICIENT_AUTHORITY, got %v", err)
	}
	if len(dErr.Gaps) != 1 || dErr.Gaps[0].Domain != DomainNetwork || !reflect.DeepEqual(dErr.Gaps[0].ComponentIDs, []string{"tool.net.send"}) {
		t.Fatalf("unexpected gap provenance: %+v", dErr.Gaps)
	}

	// 4. Resume tightening partially revokes write(dir_a) in-place without blocking policy object, bumping PolicyVersion.
	revokedAuth := authority
	revokedAuth.UserGrant = registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data/public"}},
		},
	}
	pol2, err := engine.TightenOnResume(context.Background(), "run-ac1", pol1, revokedAuth, req.SelectedTools)
	if err != nil {
		t.Fatalf("TightenOnResume failed: %v", err)
	}
	if pol2.PolicyVersion != 2 {
		t.Fatalf("expected PolicyVersion=2, got %d", pol2.PolicyVersion)
	}
	if _, ok := ScopeHasGrant(pol2.DirectExecutionPermissions, DomainFilesystem, "write"); ok {
		t.Fatalf("expected write grant revoked on resume")
	}
	if _, ok := ScopeHasGrant(pol2.DirectExecutionPermissions, DomainFilesystem, "read"); !ok {
		t.Fatalf("expected read grant retained on partial revocation")
	}
	if pol2.ContentDigest == pol1.ContentDigest {
		t.Fatalf("expected ContentDigest to change after grant revocation")
	}
	// Tightening again with same authority keeps ContentDigest identical while monotonically bumping PolicyVersion.
	pol3, err := engine.TightenOnResume(context.Background(), "run-ac1", pol2, revokedAuth, req.SelectedTools)
	if err != nil {
		t.Fatalf("second TightenOnResume failed: %v", err)
	}
	if pol3.PolicyVersion != 3 || pol3.ContentDigest != pol2.ContentDigest {
		t.Fatalf("expected version=3 and identical digest, got v=%d d=%q vs %q", pol3.PolicyVersion, pol3.ContentDigest, pol2.ContentDigest)
	}
}

type buggyEscalatingConvergence struct{}

func (buggyEscalatingConvergence) Name() string { return "buggy_escalate" }
func (buggyEscalatingConvergence) Converge(ceiling registry.AuthorizationScope, _ []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance) {
	// Deliberately attempts to widen scope beyond ceiling.
	return registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainFilesystem, Action: "read"},
			{Domain: DomainProcess, Action: "exec_shell"},
		},
	}, nil
}

type buggyDroppingConvergence struct{}

func (buggyDroppingConvergence) Name() string { return "buggy_drop" }
func (buggyDroppingConvergence) Converge(_ registry.AuthorizationScope, _ []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance) {
	return registry.AuthorizationScope{}, nil
}

func TestPolicyEngine_IndependentlyValidatesConvergenceStrategyOutput(t *testing.T) {
	readTool := testToolDesc("tool.fs.read", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED")
	scope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}},
	}
	req := DerivationRequest{
		Authority:     AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope},
		SelectedTools: []registry.ComponentDescriptor{readTool},
		CurrentDepth:  1,
	}

	engEsc := NewPolicyEngine(buggyEscalatingConvergence{}, nil, NewMemoryAuditSink())
	_, _, err := engEsc.DeriveInitial(context.Background(), "run-bug-esc", req)
	var dErr *PolicyDerivationError
	if !errors.As(err, &dErr) || dErr.Code != ErrCodeConvergenceCeilingViolation {
		t.Fatalf("expected SEC_CONVERGENCE_CEILING_VIOLATION, got %v", err)
	}

	engDrop := NewPolicyEngine(buggyDroppingConvergence{}, nil, NewMemoryAuditSink())
	_, _, err = engDrop.DeriveInitial(context.Background(), "run-bug-drop", req)
	if !errors.As(err, &dErr) || dErr.Code != ErrCodeConvergenceCoverage {
		t.Fatalf("expected SEC_CONVERGENCE_COVERAGE_VIOLATION, got %v", err)
	}
}

func TestPolicyEngine_AC2_ToxicCombinationRulesBlockAndEscalate(t *testing.T) {
	sensitiveRead := testToolDesc("tool.secrets.read", []registry.PermissionReq{
		{Domain: DomainSensitiveData, Action: "read_secrets"},
	}, "NONE", "MEDIUM", "SENSITIVE")
	fsRead := testToolDesc("tool.fs.read", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED")
	fsWrite := testToolDesc("tool.fs.write", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "write", ScopeParam: "path"},
	}, "WORKSPACE_WRITE", "MEDIUM", "TRUSTED_INTERNAL")
	egressTool := testToolDesc("tool.net.post", []registry.PermissionReq{
		{Domain: DomainNetwork, Action: "egress_http", ScopeParam: "url"},
	}, "EXTERNAL_SEND", "HIGH", "TRUSTED_INTERNAL")
	procTool := testToolDesc("tool.proc.run", []registry.PermissionReq{
		{Domain: DomainProcess, Action: "exec_fixed_binary", ScopeParam: "cmd"},
	}, "PROCESS_EXEC", "HIGH", "TRUSTED_INTERNAL")

	fullScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainSensitiveData, Action: "read_secrets"},
			{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
			{Domain: DomainNetwork, Action: "egress_http"}, // unrestricted
			{Domain: DomainProcess, Action: "exec_fixed_binary", ScopePrefixes: []string{"lint"}},
		},
	}
	auth := AuthorityChain{ParentDelegatable: fullScope, UserGrant: fullScope, SystemCeiling: fullScope}

	cases := []struct {
		name   string
		ruleID string
		tools  []registry.ComponentDescriptor
		target string
	}{
		{"sensitive+egress", "TOXIC-001", []registry.ComponentDescriptor{sensitiveRead, egressTool}, "tool.net.post"},
		{"fsread+unrestricted_egress", "TOXIC-002", []registry.ComponentDescriptor{fsRead, egressTool}, "tool.net.post"},
		{"fswrite+process_exec", "TOXIC-003", []registry.ComponentDescriptor{fsWrite, procTool}, "tool.proc.run"},
	}

	for _, tc := range cases {
		t.Run(tc.name+"_BLOCK", func(t *testing.T) {
			rules := DefaultToxicRules()
			for i := range rules {
				if rules[i].RuleID == tc.ruleID {
					rules[i].Action = ActionBlock
				}
			}
			eng := NewPolicyEngine(NewMinimalPrivilegeConvergence(), rules, NewMemoryAuditSink())
			_, _, err := eng.DeriveInitial(context.Background(), "run-block-"+tc.ruleID, DerivationRequest{
				Authority:     auth,
				SelectedTools: tc.tools,
				CurrentDepth:  1,
			})
			var dErr *PolicyDerivationError
			if !errors.As(err, &dErr) || dErr.Code != ErrCodeToxicCombination {
				t.Fatalf("expected SEC_TOXIC_COMBINATION, got %v", err)
			}
			if len(dErr.ToxicHits) == 0 || dErr.ToxicHits[0].RuleID != tc.ruleID {
				t.Fatalf("expected hit for %s, got %+v", tc.ruleID, dErr.ToxicHits)
			}
		})

		t.Run(tc.name+"_REQUIRE_APPROVAL", func(t *testing.T) {
			eng := NewPolicyEngine(NewMinimalPrivilegeConvergence(), DefaultToxicRules(), NewMemoryAuditSink())
			pol, _, err := eng.DeriveInitial(context.Background(), "run-appr-"+tc.ruleID, DerivationRequest{
				Authority:     auth,
				SelectedTools: tc.tools,
				CurrentDepth:  1,
			})
			if err != nil {
				t.Fatalf("DeriveInitial failed: %v", err)
			}
			found := false
			for _, ar := range pol.ApprovalRules {
				if ar.RuleID == tc.ruleID && ar.ComponentID == tc.target {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected approval rule (%s -> %s), got %+v", tc.ruleID, tc.target, pol.ApprovalRules)
			}
		})
	}
}

func TestTaintEngine_MonotonicIngestionAndEvaluation(t *testing.T) {
	eng := NewTaintEngine(DefaultTaintRules())
	var state TaintState

	trustedTool := testToolDesc("tool.trusted", nil, "EXTERNAL_SEND", "LOW", "TRUSTED_INTERNAL")
	untrustedRead := testToolDesc("tool.untrusted", nil, "NONE", "LOW", "UNTRUSTED")
	egressTool := testToolDesc("tool.send", []registry.PermissionReq{
		{Domain: DomainExternalAPI, Action: "send_message", ScopeParam: "to"},
	}, "EXTERNAL_SEND", "HIGH", "TRUSTED_INTERNAL")

	// Trusted internal output does not taint the instance.
	added := eng.IngestToolOutput(&state, trustedTool, registry.ToolOutput{Data: map[string]any{"ok": true}}, "c1", 1, time.Now())
	if len(added) != 0 || len(state.Labels) != 0 {
		t.Fatalf("expected TRUSTED_INTERNAL tool to add no taint, got %+v", state)
	}
	if blocked, reqAppr, _, _ := eng.EvaluateToolCall(state, egressTool); blocked || reqAppr {
		t.Fatalf("clean instance must not trigger taint escalation")
	}

	// Untrusted read taints the instance monotonically.
	added = eng.IngestToolOutput(&state, untrustedRead, registry.ToolOutput{Data: map[string]any{"body": "hello"}}, "c2", 2, time.Now())
	if len(added) != 1 || !state.Has(TaintUntrustedData) {
		t.Fatalf("expected TAINT_UNTRUSTED_DATA, got %+v", state)
	}
	blocked, reqAppr, rules, sources := eng.EvaluateToolCall(state, egressTool)
	if blocked || !reqAppr || len(rules) == 0 || len(sources) == 0 {
		t.Fatalf("expected taint approval escalation with sources, got blocked=%v reqAppr=%v rules=%+v sources=%+v", blocked, reqAppr, rules, sources)
	}
}

func TestAuditSink_FailClosedAndFileHashChain(t *testing.T) {
	mem := NewMemoryAuditSink()
	mem.SetFailNext(errors.New("disk full"))
	eng := NewPolicyEngine(NewMinimalPrivilegeConvergence(), nil, mem)
	scope := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}}}}
	_, _, err := eng.DeriveInitial(context.Background(), "run-audit-fail", DerivationRequest{
		Authority:     AuthorityChain{ParentDelegatable: scope, UserGrant: scope, SystemCeiling: scope},
		SelectedTools: []registry.ComponentDescriptor{testToolDesc("tool.r", []registry.PermissionReq{{Domain: DomainFilesystem, Action: "read"}}, "NONE", "LOW", "UNTRUSTED")},
		CurrentDepth:  1,
	})
	if err == nil {
		t.Fatalf("expected fail-closed error when audit sink fails")
	}

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	fileSink, err := NewFileAuditSink(logPath)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := fileSink.Append(context.Background(), AuditEvent{
			RunID:    "run-file-audit",
			Category: "POLICY",
			Action:   "TEST",
			Decision: "ALLOW",
			Reason:   "OK",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := fileSink.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	// Reload from disk and verify chain persistence.
	reloaded, err := NewFileAuditSink(logPath)
	if err != nil {
		t.Fatalf("reload FileAuditSink: %v", err)
	}
	if len(reloaded.Snapshot("run-file-audit")) != 3 {
		t.Fatalf("expected 3 reloaded audit events, got %d", len(reloaded.Snapshot("run-file-audit")))
	}
}

func TestConvergence_AC11_A2StrictlySmallerSurfaceThanA1WhenExtraGrantPresent(t *testing.T) {
	readTool := testToolDesc("tool.fs.read", []registry.PermissionReq{
		{Domain: DomainFilesystem, Action: "read", ScopeParam: "path"},
	}, "NONE", "LOW", "UNTRUSTED")
	ceiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_extra"}}, // unused by selected tool
		},
	}
	req := DerivationRequest{
		Authority:     AuthorityChain{ParentDelegatable: ceiling, UserGrant: ceiling, SystemCeiling: ceiling},
		SelectedTools: []registry.ComponentDescriptor{readTool},
		CurrentDepth:  1,
	}

	engA1 := NewPolicyEngine(NewWideBaselineConvergence(), DefaultToxicRules(), NewMemoryAuditSink())
	polA1, metA1, err := engA1.DeriveInitial(context.Background(), "run-a1", req)
	if err != nil {
		t.Fatalf("A1 DeriveInitial: %v", err)
	}

	engA2 := NewPolicyEngine(NewMinimalPrivilegeConvergence(), DefaultToxicRules(), NewMemoryAuditSink())
	polA2, metA2, err := engA2.DeriveInitial(context.Background(), "run-a2", req)
	if err != nil {
		t.Fatalf("A2 DeriveInitial: %v", err)
	}

	if _, ok := ScopeHasGrant(polA1.DirectExecutionPermissions, DomainFilesystem, "write"); !ok {
		t.Fatalf("A1 wide baseline must retain unused ceiling grant")
	}
	if _, ok := ScopeHasGrant(polA2.DirectExecutionPermissions, DomainFilesystem, "write"); ok {
		t.Fatalf("A2 minimal convergence must prune unused ceiling grant")
	}
	if metA2.PrivilegeSurfaceScore >= metA1.PrivilegeSurfaceScore || metA2.EffectiveGrantCount >= metA1.EffectiveGrantCount {
		t.Fatalf("expected A2 surface strictly smaller than A1: A2=%+v A1=%+v", metA2, metA1)
	}
}

func TestFileAuditSink_DualInstanceTakeoverAndConcurrentSharedTail(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "takeover-audit.jsonl")

	// Old holder opens FileAuditSink and writes initial event.
	oldSink, err := NewFileAuditSink(logPath)
	if err != nil {
		t.Fatalf("NewFileAuditSink(old): %v", err)
	}
	if err := oldSink.Append(ctx, AuditEvent{
		EventID:      "ev-init",
		RunID:        "run-dual-audit",
		Category:     "CHECKPOINT",
		Action:       "CKPT_INITIAL_CLAIM",
		Decision:     "ALLOW",
		Reason:       "OK",
		FencingToken: 1,
	}); err != nil {
		t.Fatalf("oldSink initial Append: %v", err)
	}

	// New holder opens an independent FileAuditSink on the SAME file and writes takeover event.
	newSink, err := NewFileAuditSink(logPath)
	if err != nil {
		t.Fatalf("NewFileAuditSink(new): %v", err)
	}
	if err := newSink.Append(ctx, AuditEvent{
		EventID:      "ev-takeover",
		RunID:        "run-dual-audit",
		Category:     "RECOVERY",
		Action:       "LEASE_TAKEOVER",
		Decision:     "ALLOW",
		Reason:       "LEASE_EXPIRED_TAKEOVER",
		FencingToken: 2,
	}); err != nil {
		t.Fatalf("newSink takeover Append: %v", err)
	}

	// Still-alive old holder writes a stale-fence rejection event using its pre-takeover FileAuditSink instance!
	if err := oldSink.Append(ctx, AuditEvent{
		EventID:      "ev-stale-reject",
		RunID:        "run-dual-audit",
		Category:     "CHECKPOINT",
		Action:       "CKPT_FENCE_REJECTED",
		Decision:     "DENY",
		Reason:       "CKPT_STALE_FENCE_TOKEN",
		FencingToken: 1,
	}); err != nil {
		t.Fatalf("oldSink stale-reject Append: %v", err)
	}

	// Also stress concurrent appends from both independent instances simultaneously.
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := newSink.Append(ctx, AuditEvent{
				EventID:  fmt.Sprintf("ev-new-conc-%d", i),
				RunID:    "run-dual-audit",
				Category: "PEP",
				Action:   "NEW_HOLDER_EVENT",
				Decision: "ALLOW",
				Reason:   "OK",
			}); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if err := oldSink.Append(ctx, AuditEvent{
				EventID:  fmt.Sprintf("ev-old-conc-%d", i),
				RunID:    "run-dual-audit",
				Category: "CHECKPOINT",
				Action:   "OLD_HOLDER_REJECT",
				Decision: "DENY",
				Reason:   "CKPT_STALE_FENCE_TOKEN",
			}); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent dual-instance Append failed: %v", err)
	}

	// Reopen a brand-new FileAuditSink from disk and assert contiguous Seq, valid hash chain, and event lookup.
	reopened, err := NewFileAuditSink(logPath)
	if err != nil {
		t.Fatalf("reopen FileAuditSink after dual-instance takeover failed: %v", err)
	}
	if err := reopened.VerifyChain(); err != nil {
		t.Fatalf("reopened VerifyChain failed: %v", err)
	}
	events := reopened.Snapshot("run-dual-audit")
	wantTotal := 3 + 16
	if len(events) != wantTotal {
		t.Fatalf("expected %d persisted events, got %d", wantTotal, len(events))
	}
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("non-contiguous seq at index %d: got %d want %d", i, ev.Seq, i+1)
		}
	}
	if ev, ok := reopened.FindByEventID("ev-takeover"); !ok || ev.Action != "LEASE_TAKEOVER" || ev.Seq != 2 {
		t.Fatalf("takeover event missing or corrupted: ok=%v ev=%+v", ok, ev)
	}
	if ev, ok := reopened.FindByEventID("ev-stale-reject"); !ok || ev.Action != "CKPT_FENCE_REJECTED" || ev.Seq != 3 {
		t.Fatalf("stale-reject event missing or corrupted: ok=%v ev=%+v", ok, ev)
	}
}
