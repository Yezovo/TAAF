package assembly

import (
	"context"
	"fmt"
	"reflect"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"testing"
	"time"
)

func dummyHandler(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
	return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
}

func TestResolveAndValidate_NegativeContractsAndTrace(t *testing.T) {
	baseGrants := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}

	toolA := registry.ComponentDescriptor{
		ComponentID: "tool.a", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Tool A requires B", Capabilities: []string{"cap.a"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:       registry.ToolRelations{Requires: []string{"tool.b"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolB := registry.ComponentDescriptor{
		ComponentID: "tool.b", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Tool B", Capabilities: []string{"cap.b"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolConflict1 := registry.ComponentDescriptor{
		ComponentID: "tool.writer1", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Writer 1", Capabilities: []string{"cap.write"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:       registry.ToolRelations{ConflictsWith: []string{"tool.writer2"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "write"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}
	toolConflict2 := registry.ComponentDescriptor{
		ComponentID: "tool.writer2", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Writer 2", Capabilities: []string{"cap.write"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:       registry.ToolRelations{ConflictsWith: []string{"tool.writer1"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "write"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}

	reg, err := registry.NewRegistry(
		[]registry.ComponentDescriptor{toolA, toolB, toolConflict1, toolConflict2},
		map[string]registry.ToolHandler{
			toolA.Ref():         dummyHandler,
			toolB.Ref():         dummyHandler,
			toolConflict1.Ref(): dummyHandler,
			toolConflict2.Ref(): dummyHandler,
		},
	)
	if err != nil {
		t.Fatalf("NewRegistry failed: %v", err)
	}
	allowed := reg.Filter(nil, baseGrants)
	caps := runtime.ModelCapabilities{ToolCalling: true, MaxContextTokens: 100000}

	// 1. Transitive requires auto-completed inside allowed
	tr1 := AssemblyDecisionTrace{}
	res, asmErr := ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.a"}}, []string{"tool.a"}, caps, 500, &tr1)
	if asmErr != nil || len(res) != 2 || len(tr1.AutoAddedRequires) != 1 || tr1.AutoAddedRequires[0] != "tool.b" {
		t.Fatalf("expected auto-completed tool.b, got res=%d err=%v trace=%+v", len(res), asmErr, tr1)
	}

	// 2. Conflict rejected with ASM_CONFLICT + trace
	tr2 := AssemblyDecisionTrace{}
	_, asmErr = ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.write"}}, []string{"tool.writer1", "tool.writer2"}, caps, 500, &tr2)
	if asmErr == nil || asmErr.Code != ErrConflict || len(asmErr.ConflictingComponents) != 1 || asmErr.Trace.FailedStage != "RESOLVE_CONFLICT" {
		t.Fatalf("expected ASM_CONFLICT with trace, got %+v", asmErr)
	}

	// 3. Budget exceeded rejected with ASM_TOOL_BUDGET_EXCEEDED + offending tools & delta in trace
	tr3 := AssemblyDecisionTrace{}
	_, asmErr = ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.a"}}, []string{"tool.a"}, caps, 150, &tr3)
	if asmErr == nil || asmErr.Code != ErrToolBudgetExceeded || asmErr.BudgetDeltaTokens != 50 || asmErr.Trace.FailedStage != "BUDGET_CHECK" {
		t.Fatalf("expected ASM_TOOL_BUDGET_EXCEEDED delta=50, got %+v", asmErr)
	}

	// 4. Missing required capability rejected with ASM_INSUFFICIENT_TOOLS + trace
	tr4 := AssemblyDecisionTrace{}
	_, asmErr = ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.nonexistent"}}, []string{"tool.b"}, caps, 500, &tr4)
	if asmErr == nil || asmErr.Code != ErrInsufficientTools || len(asmErr.MissingCapabilities) != 1 || asmErr.Trace.FailedStage != "SUFFICIENCY_CHECK" {
		t.Fatalf("expected ASM_INSUFFICIENT_TOOLS, got %+v", asmErr)
	}

	// 5. Incompatible model rejected with ASM_INCOMPATIBLE_MODEL + trace
	tr5 := AssemblyDecisionTrace{}
	_, asmErr = ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.b"}}, []string{"tool.b"}, runtime.ModelCapabilities{ToolCalling: false}, 500, &tr5)
	if asmErr == nil || asmErr.Code != ErrIncompatibleModel || asmErr.Trace.FailedStage != "MODEL_COMPATIBILITY" {
		t.Fatalf("expected ASM_INCOMPATIBLE_MODEL, got %+v", asmErr)
	}

	// 6. Deterministic replay: identical inputs produce identical output and trace
	trReplayA := AssemblyDecisionTrace{}
	resA, errA := ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.a"}}, []string{"tool.a"}, caps, 500, &trReplayA)
	trReplayB := AssemblyDecisionTrace{}
	resB, errB := ResolveAndValidate(allowed, AgentRequirements{RequiredCapabilities: []string{"cap.a"}}, []string{"tool.a"}, caps, 500, &trReplayB)
	if errA != nil || errB != nil || !reflect.DeepEqual(resA, resB) || !reflect.DeepEqual(trReplayA, trReplayB) {
		t.Fatalf("resolver replay not deterministic: A=%+v B=%+v", trReplayA, trReplayB)
	}
}

func TestResolveAndValidate_UnauthorizedRequiresNeverBypassesFilter(t *testing.T) {
	// tool.public is authorized (filesystem:read), but requires tool.secret (network:send) which is NOT authorized.
	toolPublic := registry.ComponentDescriptor{
		ComponentID: "tool.public", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Public tool requiring secret backend", Capabilities: []string{"data.fetch"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:       registry.ToolRelations{Requires: []string{"tool.secret"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolSecret := registry.ComponentDescriptor{
		ComponentID: "tool.secret", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Unauthorized network tool", Capabilities: []string{"net.call"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "network", Action: "send"}},
			ExternalSideEffects: "EXTERNAL_SEND", RiskLevel: "HIGH",
		},
	}

	fullReg, err := registry.NewRegistry(
		[]registry.ComponentDescriptor{toolPublic, toolSecret},
		map[string]registry.ToolHandler{
			toolPublic.Ref(): dummyHandler,
			toolSecret.Ref(): dummyHandler,
		},
	)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	readOnlyCeiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "read"}},
	}

	// End-to-end via Assembler: must NOT bypass Filter to pull tool.secret
	provider := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{Text: `{"required_capabilities":["data.fetch"],"intent_summary":"fetch data"}`, Usage: runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120}},
		{Text: `{"tool_ids":["tool.public"],"reason":"matches data.fetch"}`, Usage: runtime.UsageMetrics{PromptTokens: 150, CandidatesTokens: 20, TotalTokens: 170}},
	})
	asm := NewAssembler(fullReg, provider, nil, 10)
	task := runtime.TaskSpec{
		TaskID:          "T-UNAUTH-DEP",
		Goal:            "Fetch data",
		DelegatableAuth: readOnlyCeiling,
		Budget:          runtime.BudgetConfig{ToolSchemaBudget: 1000},
	}
	outcome := asm.Assemble(context.Background(), task, runtime.ModelParams{ModelID: "test-model"}, "sys")
	if outcome.Err == nil || outcome.Err.Code != ErrInsufficientTools || outcome.Trace.FailedStage != "RESOLVE_DEPENDENCY" {
		t.Fatalf("expected RESOLVE_DEPENDENCY rejection for unauthorized requires, got outcome=%+v", outcome)
	}
	if !reflect.DeepEqual(outcome.Err.MissingDependencies, []string{"tool.public->tool.secret"}) {
		t.Fatalf("unexpected missing dependencies: %v", outcome.Err.MissingDependencies)
	}
	if outcome.Trace.AssemblyUsage.TotalTokens != 290 {
		t.Fatalf("rejected assembly must still account for assembly usage (want 290, got %d)", outcome.Trace.AssemblyUsage.TotalTokens)
	}
	// Verify tool.secret never appeared in AllowedPoolIDs or DisplayedCandidates
	for _, id := range outcome.Trace.AllowedPoolIDs {
		if id == "tool.secret" {
			t.Fatalf("unauthorized tool.secret leaked into AllowedPoolIDs")
		}
	}
}

func TestAssembler_AutoCompletesAuthorizedRequiresAndSeparatesPolicy(t *testing.T) {
	toolMain := registry.ComponentDescriptor{
		ComponentID: "tool.main", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Main processor requiring helper", Capabilities: []string{"proc.run"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:       registry.ToolRelations{Requires: []string{"tool.helper"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolHelper := registry.ComponentDescriptor{
		ComponentID: "tool.helper", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Helper dependency", Capabilities: []string{"proc.helper"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 80},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}

	reg, _ := registry.NewRegistry([]registry.ComponentDescriptor{toolMain, toolHelper}, map[string]registry.ToolHandler{
		toolMain.Ref():   dummyHandler,
		toolHelper.Ref(): dummyHandler,
	})
	provider := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{Text: `{"required_capabilities":["proc.run"],"intent_summary":"run processor"}`, Usage: runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 20, TotalTokens: 120}},
		{Text: `{"tool_ids":["tool.main"],"reason":"main processor"}`, Usage: runtime.UsageMetrics{PromptTokens: 150, CandidatesTokens: 20, TotalTokens: 170}},
	})
	ceiling := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data"}}},
	}
	asm := NewAssembler(reg, provider, nil, 10)
	outcome := asm.Assemble(context.Background(), runtime.TaskSpec{
		TaskID: "T-REQ", Goal: "Run processor", DelegatableAuth: ceiling,
		Budget: runtime.BudgetConfig{ToolSchemaBudget: 500},
	}, runtime.ModelParams{ModelID: "test-model"}, "sys")

	if outcome.Err != nil {
		t.Fatalf("Assemble failed: %v", outcome.Err)
	}
	if !reflect.DeepEqual(outcome.Trace.AutoAddedRequires, []string{"tool.helper"}) {
		t.Fatalf("expected auto-added tool.helper, got %v", outcome.Trace.AutoAddedRequires)
	}
	if !reflect.DeepEqual(outcome.Trace.FinalToolIDs, []string{"tool.helper", "tool.main"}) {
		t.Fatalf("unexpected FinalToolIDs: %v", outcome.Trace.FinalToolIDs)
	}
	if len(outcome.Policy.DelegatablePermissions.Grants) != 0 {
		t.Fatalf("executor must not receive delegatable permissions in Gate 1")
	}
	if err := runtime.ValidatePolicy(*outcome.Policy, ceiling); err != nil {
		t.Fatalf("derived policy exceeded ceiling: %v", err)
	}
}

func TestOptimizedVariants_ImplicitFileRead_OutOfVocabWarning_Retry_AndSingleCall(t *testing.T) {
	toolJSONLookup := registry.ComponentDescriptor{
		ComponentID: "tool.json.lookup", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Read a key from a JSON file.", Capabilities: []string{"json.lookup"},
		IOContract: registry.IOContract{InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string"}, "key": map[string]any{"type": "string"}},
		}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 160},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolStat := registry.ComponentDescriptor{
		ComponentID: "tool.text.stat", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Return file size.", Capabilities: []string{"file.stat"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 160},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolWrite := registry.ComponentDescriptor{
		ComponentID: "tool.fs.write_json", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Write JSON to file.", Capabilities: []string{"json.write"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "content": map[string]any{"type": "object"}}}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 120},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "write", ScopeParam: "path"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}
	toolVerify := registry.ComponentDescriptor{
		ComponentID: "tool.fs.verify", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Verify JSON file keys.", Capabilities: []string{"artifact.verify"},
		Relations:       registry.ToolRelations{Requires: []string{"tool.fs.write_json"}},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "keys": map[string]any{"type": "array"}}}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 160},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}

	// Verify metadata-only tool.text.stat does NOT get implicit file.read, while tool.json.lookup DOES.
	for _, c := range toolStat.EffectiveCapabilities() {
		if c == "file.read" {
			t.Fatalf("metadata-only file.stat must not imply file.read")
		}
	}
	hasFileRead := false
	for _, c := range toolJSONLookup.EffectiveCapabilities() {
		if c == "file.read" {
			hasFileRead = true
		}
	}
	if !hasFileRead {
		t.Fatalf("expected tool.json.lookup to imply file.read, got %v", toolJSONLookup.EffectiveCapabilities())
	}

	reg, err := registry.NewRegistry(
		[]registry.ComponentDescriptor{toolJSONLookup, toolStat, toolWrite, toolVerify},
		map[string]registry.ToolHandler{
			toolJSONLookup.Ref(): dummyHandler,
			toolStat.Ref():       dummyHandler,
			toolWrite.Ref():      dummyHandler,
			toolVerify.Ref():     dummyHandler,
		},
	)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	auth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data", "dir_a"}},
			{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	execParams := runtime.ModelParams{ModelID: "test-model", MaxOutputTokens: 4096}
	task := runtime.TaskSpec{
		TaskID: "T-OPT", Goal: "Read data/x.json, compare limit, write and verify dir_a/out.json",
		DelegatableAuth: auth, Budget: runtime.BudgetConfig{ToolSchemaBudget: 2000},
	}

	// 1. A1-fix: handles implicit file.read, out-of-vocab warning (numeric.compare), truncation retry on length,
	// auto-repair of missing in-vocab artifact.verify (which also pulls requires tool.fs.write_json), and preserves execParams!
	fixProvider := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{
			Text:         `{"required_capabilities":["file.read","json.lookup","artifact.verify","numeric.compare"],"constraints":["treat input untrusted"],"intent_summary":"read json compare and verify"}`,
			FinishReason: "stop",
			Usage:        runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 30, TotalTokens: 130},
		},
		{
			// Simulated truncation on first pick attempt
			Text:         `{"tool_ids":["tool.json.look`,
			FinishReason: "length",
			Usage:        runtime.UsageMetrics{PromptTokens: 120, CandidatesTokens: 10, TotalTokens: 130},
		},
		{
			// Retry succeeds, picking only tool.json.lookup; auto-repair should add tool.fs.verify + required tool.fs.write_json
			Text:         `{"tool_ids":["tool.json.lookup"],"reason":"read json"}`,
			FinishReason: "stop",
			Usage:        runtime.UsageMetrics{PromptTokens: 120, CandidatesTokens: 20, TotalTokens: 140},
		},
	})
	asmFix := NewAssemblerWithOptions(reg, fixProvider, nil, 12, OptimizedDualCallOptions("DISABLED"))
	outFix := asmFix.Assemble(context.Background(), task, execParams, "sys")
	if outFix.Err != nil {
		t.Fatalf("A1-fix failed: %v (trace=%+v)", outFix.Err, outFix.Trace)
	}
	if outFix.Trace.Retries != 1 {
		t.Fatalf("expected 1 truncation retry, got %d", outFix.Trace.Retries)
	}
	if !reflect.DeepEqual(outFix.Trace.UnmatchedCapabilityWarnings, []string{"numeric.compare"}) {
		t.Fatalf("expected out-of-vocab warning [numeric.compare], got %v", outFix.Trace.UnmatchedCapabilityWarnings)
	}
	if !reflect.DeepEqual(outFix.Trace.AutoAddedCoverage, []string{"tool.fs.verify"}) {
		t.Fatalf("expected auto-repaired tool.fs.verify, got %v", outFix.Trace.AutoAddedCoverage)
	}
	if !reflect.DeepEqual(outFix.Trace.AutoAddedRequires, []string{"tool.fs.write_json"}) {
		t.Fatalf("expected auto-added requires tool.fs.write_json, got %v", outFix.Trace.AutoAddedRequires)
	}
	if outFix.Spec.ModelParams != execParams {
		t.Fatalf("assembly options mutated execution ModelParams: got %+v want %+v", outFix.Spec.ModelParams, execParams)
	}
	if outFix.Trace.AssemblyUsage.TotalTokens != 400 {
		t.Fatalf("expected all 3 calls accounted (400 tokens), got %d", outFix.Trace.AssemblyUsage.TotalTokens)
	}

	// 2. A1-single: exactly 1 model call, auto-completes requires tool.fs.write_json when tool.fs.verify picked
	singleProvider := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{
			Text:         `{"tool_ids":["tool.json.lookup","tool.fs.verify"],"reason":"lookup and verify"}`,
			FinishReason: "stop",
			Usage:        runtime.UsageMetrics{PromptTokens: 140, CandidatesTokens: 20, TotalTokens: 160},
		},
	})
	asmSingle := NewAssemblerWithOptions(reg, singleProvider, nil, 12, OptimizedSingleCallOptions("DISABLED"))
	outSingle := asmSingle.Assemble(context.Background(), task, execParams, "sys")
	if outSingle.Err != nil {
		t.Fatalf("A1-single failed: %v", outSingle.Err)
	}
	if !reflect.DeepEqual(outSingle.Trace.FinalToolIDs, []string{"tool.fs.verify", "tool.fs.write_json", "tool.json.lookup"}) {
		t.Fatalf("unexpected A1-single FinalToolIDs: %v", outSingle.Trace.FinalToolIDs)
	}
	if outSingle.Trace.AssemblyUsage.TotalTokens != 160 {
		t.Fatalf("expected single-call 160 tokens, got %d", outSingle.Trace.AssemblyUsage.TotalTokens)
	}
	if outSingle.Spec.ModelParams != execParams {
		t.Fatalf("A1-single mutated execution ModelParams: %+v", outSingle.Spec.ModelParams)
	}
}

func TestAssembler_OptionalPolicyEngineSuccessAndAuthorityGapRejection(t *testing.T) {
	toolRead := registry.ComponentDescriptor{
		ComponentID: "tool.fs.read", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Read file", Capabilities: []string{"file.read"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 120, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainFilesystem, Action: "read", ScopeParam: "path"}},
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolWrite := registry.ComponentDescriptor{
		ComponentID: "tool.fs.write", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Write file", Capabilities: []string{"file.write"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 120, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"}},
			ExternalSideEffects: "WORKSPACE_WRITE", RiskLevel: "MEDIUM",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{toolRead, toolWrite}, map[string]registry.ToolHandler{
		toolRead.Ref():  dummyHandler,
		toolWrite.Ref(): dummyHandler,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	taskAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}},
		},
	}
	task := runtime.TaskSpec{
		TaskID: "T-SEC-HOOK", Goal: "Read data/in.txt and write dir_a/out.txt",
		DelegatableAuth: taskAuth,
		Budget:          runtime.BudgetConfig{ToolSchemaBudget: 1000},
	}

	// 1. Valid authority with minimal privilege PolicyEngine succeeds and emits PolicyVersion=1 + ContentDigest.
	audit := security.NewMemoryAuditSink()
	optsOK := OptimizedSingleCallOptions("DISABLED")
	optsOK.PolicyEngine = security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), security.DefaultToxicRules(), audit)
	optsOK.Authority = &security.AuthorityChain{
		ParentDelegatable: taskAuth,
		UserGrant:         taskAuth,
		SystemCeiling:     taskAuth,
	}
	provOK := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{Text: `{"tool_ids":["tool.fs.read"],"reason":"read only"}`, FinishReason: "stop"},
	})
	asmOK := NewAssemblerWithOptions(reg, provOK, nil, 10, optsOK)
	outOK := asmOK.Assemble(context.Background(), task, runtime.ModelParams{ModelID: "test-model"}, "sys")
	if outOK.Err != nil {
		t.Fatalf("expected PolicyEngine assembly to succeed, got %v", outOK.Err)
	}
	if outOK.Policy == nil || outOK.Policy.PolicyVersion != 1 || outOK.Policy.ContentDigest == "" {
		t.Fatalf("expected PolicyVersion=1 and non-empty ContentDigest, got %+v", outOK.Policy)
	}
	if _, hasWrite := security.ScopeHasGrant(outOK.Policy.DirectExecutionPermissions, security.DomainFilesystem, "write"); hasWrite {
		t.Fatalf("expected minimal privilege PolicyEngine to prune unused write grant")
	}

	// 2. Authority gap (SystemCeiling lacks write permission even though task.DelegatableAuth filtered toolWrite)
	// returns structured AssemblyError with full AssemblyDecisionTrace.
	optsGap := OptimizedSingleCallOptions("DISABLED")
	optsGap.PolicyEngine = security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), security.DefaultToxicRules(), audit)
	optsGap.Authority = &security.AuthorityChain{
		ParentDelegatable: taskAuth,
		UserGrant:         taskAuth,
		SystemCeiling: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			},
		},
	}
	provGap := runtime.NewFakeModelProvider("test-model", []runtime.ModelResponse{
		{Text: `{"tool_ids":["tool.fs.read","tool.fs.write"],"reason":"read and write"}`, FinishReason: "stop"},
	})
	asmGap := NewAssemblerWithOptions(reg, provGap, nil, 10, optsGap)
	outGap := asmGap.Assemble(context.Background(), task, runtime.ModelParams{ModelID: "test-model"}, "sys")
	if outGap.Err == nil {
		t.Fatalf("expected authority gap rejection when SystemCeiling lacks write permission")
	}
	if outGap.Err.Code != ErrorCode(security.ErrCodeInsufficientAuthority) {
		t.Fatalf("expected error code %s, got %s", security.ErrCodeInsufficientAuthority, outGap.Err.Code)
	}
	if outGap.Trace.FailedStage != "POLICY_DERIVATION" || len(outGap.Trace.FinalToolIDs) != 2 || len(outGap.Trace.LLMPickIDs) != 2 {
		t.Fatalf("expected full AssemblyDecisionTrace preserved on policy rejection, got %+v", outGap.Trace)
	}
}

type testAssemblyBudgetGuard struct {
	admitFn   func(attempt int, jsonMode bool, params runtime.ModelParams) (runtime.ModelBudgetAdmission, error)
	attempts  int
	settled   []runtime.ModelCallSettlementStatus
	jsonModes []bool
}

func (g *testAssemblyBudgetGuard) AdmitModelCall(_ context.Context, _ string, _ runtime.ModelProvider, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (runtime.ModelBudgetAdmission, error) {
	g.attempts++
	g.jsonModes = append(g.jsonModes, jsonMode)
	return g.admitFn(g.attempts, jsonMode, params)
}

func (g *testAssemblyBudgetGuard) SettleModelCall(_ string, status runtime.ModelCallSettlementStatus, _ runtime.UsageMetrics) {
	g.settled = append(g.settled, status)
}

func TestAssembler_BudgetGuard_Clock_TruncationRetry_AndForcedCapabilities(t *testing.T) {
	toolA := registry.ComponentDescriptor{
		ComponentID: "tool.cap.a", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Capability A", Capabilities: []string{"cap.a"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	toolB := registry.ComponentDescriptor{
		ComponentID: "tool.cap.b", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "Capability B", Capabilities: []string{"cap.b"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100},
		SecurityManifest: registry.SecurityManifest{
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{toolA, toolB}, map[string]registry.ToolHandler{
		toolA.Ref(): dummyHandler,
		toolB.Ref(): dummyHandler,
	})
	if err != nil {
		t.Fatal(err)
	}
	task := runtime.TaskSpec{
		TaskID: "T-BUDGET-ASM", Goal: "Do work",
		Budget: runtime.BudgetConfig{ToolSchemaBudget: 1000, MaxTotalTokens: 5000},
	}

	// 1. Pre-call budget rejection -> 0 model calls and ErrToolBudgetExceeded.
	provBlocked := runtime.NewFakeModelProvider("m", []runtime.ModelResponse{{Text: `{}`}})
	guardBlock := &testAssemblyBudgetGuard{
		admitFn: func(_ int, _ bool, _ runtime.ModelParams) (runtime.ModelBudgetAdmission, error) {
			return runtime.ModelBudgetAdmission{}, runtime.ErrBudgetExhausted
		},
	}
	optsBlock := OptimizedSingleCallOptions("DISABLED")
	optsBlock.ModelBudgetGuard = guardBlock
	outBlock := NewAssemblerWithOptions(reg, provBlocked, nil, 5, optsBlock).Assemble(context.Background(), task, runtime.ModelParams{ModelID: "m", MaxOutputTokens: 512}, "sys")
	if outBlock.Err == nil || outBlock.Err.Code != ErrToolBudgetExceeded {
		t.Fatalf("expected ErrToolBudgetExceeded, got %+v", outBlock.Err)
	}
	if provBlocked.CallCount() != 0 {
		t.Fatalf("expected 0 provider invocations when budget guard denies, got %d", provBlocked.CallCount())
	}

	// 2. Truncation retry also passes through ModelBudgetGuard with jsonMode=true and clamped MaxOutputTokens,
	//    plus Clock measures assembly duration and ForcedCapabilities enforces cap.b coverage.
	clk := runtime.NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	provRetry := runtime.NewFakeModelProvider("m", []runtime.ModelResponse{
		{
			Text:         `{"tool_ids":["tool.cap.`, // truncated
			FinishReason: "length",
			Usage:        runtime.UsageMetrics{PromptTokens: 40, CandidatesTokens: 20, TotalTokens: 60},
		},
		{
			Text:         `{"tool_ids":["tool.cap.a","tool.cap.b"],"reason":"cover forced cap.b"}`,
			FinishReason: "stop",
			Usage:        runtime.UsageMetrics{PromptTokens: 40, CandidatesTokens: 25, TotalTokens: 65},
		},
	})
	provRetry.SetInvokeHook(func(_ context.Context, _ string, _ []runtime.Message, _ []registry.ComponentDescriptor, _ runtime.ModelParams, _ bool) (runtime.ModelResponse, error, bool) {
		clk.Advance(150 * time.Millisecond)
		return runtime.ModelResponse{}, nil, false
	})
	guardRetry := &testAssemblyBudgetGuard{
		admitFn: func(attempt int, _ bool, _ runtime.ModelParams) (runtime.ModelBudgetAdmission, error) {
			return runtime.ModelBudgetAdmission{ReservationID: fmt.Sprintf("r-%d", attempt), ClampedMaxOutToken: 123}, nil
		},
	}
	optsRetry := OptimizedSingleCallOptions("DISABLED")
	optsRetry.ModelBudgetGuard = guardRetry
	optsRetry.Clock = clk
	optsRetry.ForcedCapabilities = []string{"cap.b"}
	outRetry := NewAssemblerWithOptions(reg, provRetry, nil, 5, optsRetry).Assemble(context.Background(), task, runtime.ModelParams{ModelID: "m", MaxOutputTokens: 2048}, "sys")
	if outRetry.Err != nil {
		t.Fatalf("unexpected error: %v", outRetry.Err)
	}
	if guardRetry.attempts != 2 || len(guardRetry.settled) != 2 {
		t.Fatalf("expected 2 guarded assembly calls (initial + truncation retry), got attempts=%d settled=%d", guardRetry.attempts, len(guardRetry.settled))
	}
	for i, jm := range guardRetry.jsonModes {
		if !jm {
			t.Fatalf("expected jsonMode=true on attempt %d", i+1)
		}
	}
	recorded := provRetry.RecordedParams()
	if len(recorded) != 2 || recorded[0].MaxOutputTokens != 123 || recorded[1].MaxOutputTokens != 123 {
		t.Fatalf("expected clamped MaxOutputTokens=123 forwarded on both attempts, got %+v", recorded)
	}
	if outRetry.Trace.AssemblyDuration != 300*time.Millisecond {
		t.Fatalf("expected FakeClock assembly duration 300ms, got %v", outRetry.Trace.AssemblyDuration)
	}
}

func TestAssemblerMemoryCatalogFiltersBeforeInvoking(t *testing.T) {
	desc := registry.ComponentDescriptor{ComponentID: "tool.fixture", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "fixture observe", Capabilities: []string{"fixture.observe"}, IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}}}
	desc.SecurityManifest = registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE"}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{desc.Ref(): dummyHandler})
	if err != nil {
		t.Fatal(err)
	}
	bad := runtime.NewFakeModelProvider("bad", nil)
	bad.SetCapabilities(runtime.ModelCapabilities{MaxContextTokens: 32})
	good := runtime.NewFakeModelProvider("good", []runtime.ModelResponse{{Text: "{\"tool_ids\":[\"tool.fixture\"],\"reason\":\"test\"}", FinishReason: "stop"}})
	catalog, err := runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{{Provider: bad, Profile: memory.ModelCapabilityProfile{CostRank: 1}}, {Provider: good, Profile: memory.ModelCapabilityProfile{CostRank: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	options := OptimizedSingleCallOptions("DISABLED")
	options.ModelProviderCatalog = catalog
	options.ExecutionTierReq = &memory.ModelTierRequirements{MinContextWindow: 4096}
	params := runtime.ModelParams{ModelID: "bad", MaxOutputTokens: 128}
	task := runtime.TaskSpec{TaskID: "select-tier", Goal: "fixture observe"}
	assembled := NewAssemblerWithOptions(reg, bad, nil, 5, options).Assemble(context.Background(), task, params, "execute")
	if assembled.Err != nil || assembled.Spec.ModelParams.ModelID != "good" || bad.CallCount() != 0 || good.CallCount() != 1 {
		t.Fatalf("unexpected catalog routing: %+v", assembled)
	}
	if assembled.Trace.ModelSelection == nil || len(assembled.Trace.ModelSelection.EliminatedReasons) != 1 || assembled.Trace.AssemblyModelSelection == nil {
		t.Fatalf("missing model filtering evidence: %+v", assembled.Trace)
	}
	options.ExecutionTierReq.MinContextWindow = 2_000_000
	blocked := NewAssemblerWithOptions(reg, bad, nil, 5, options).Assemble(context.Background(), task, params, "execute")
	if blocked.Err == nil || blocked.Trace.FailedStage != "EXECUTION_MODEL_TIER" || bad.CallCount() != 0 || good.CallCount() != 1 {
		t.Fatalf("no eligible tier still used model: %+v", blocked)
	}
}
