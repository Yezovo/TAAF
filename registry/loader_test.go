package registry

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func noopHandler(_ context.Context, _ map[string]any, _ ToolExecutionContext) (ToolOutput, error) {
	return ToolOutput{Data: map[string]any{"ok": true}}, nil
}

func makeTool(id, version string, status ComponentStatus, envCaps []string, perms []PermissionReq, caps []string, complements []string) ComponentDescriptor {
	return ComponentDescriptor{
		SchemaVersion: "0.1",
		ComponentID:   id,
		Version:       version,
		Type:          ComponentTypeTool,
		Status:        status,
		Summary:       "Summary for " + id,
		Capabilities:  caps,
		IOContract:    IOContract{InputSchema: map[string]any{"type": "object"}},
		Relations:     ToolRelations{Complements: complements},
		Preconditions: Preconditions{EnvCapabilities: envCaps},
		ResourceProfile: ResourceProfile{
			SchemaTokenCost: 100,
			Idempotent:      true,
		},
		SecurityManifest: SecurityManifest{
			PermissionsRequired: perms,
			ExternalSideEffects: "NONE",
			RiskLevel:           "LOW",
		},
	}
}

func TestRegistry_LoadValidationAndSnapshotDeterminism(t *testing.T) {
	t1 := makeTool("tool.alpha", "1.0.0", StatusActive, nil, nil, []string{"text.read"}, nil)
	t2 := makeTool("tool.beta", "2.1.0", StatusActive, nil, nil, []string{"text.search"}, nil)
	handlers := map[string]ToolHandler{
		t1.Ref(): noopHandler,
		t2.Ref(): noopHandler,
	}

	regA, err := NewRegistry([]ComponentDescriptor{t1, t2}, handlers)
	if err != nil {
		t.Fatalf("NewRegistry A failed: %v", err)
	}
	regB, err := NewRegistry([]ComponentDescriptor{t2, t1}, handlers)
	if err != nil {
		t.Fatalf("NewRegistry B failed: %v", err)
	}
	if regA.SnapshotID != regB.SnapshotID {
		t.Fatalf("snapshot ID not order-independent: %s vs %s", regA.SnapshotID, regB.SnapshotID)
	}

	// Duplicate ID must fail
	if _, err := NewRegistry([]ComponentDescriptor{t1, t1}, handlers); err == nil {
		t.Fatalf("expected error on duplicate component_id")
	}

	// Missing input_schema must fail
	bad := t1
	bad.ComponentID = "tool.bad"
	bad.IOContract.InputSchema = nil
	if _, err := NewRegistry([]ComponentDescriptor{bad}, nil); err == nil {
		t.Fatalf("expected error on missing input_schema")
	}

	// Nil handler must fail
	if _, err := NewRegistry([]ComponentDescriptor{t1}, map[string]ToolHandler{t1.Ref(): nil}); err == nil {
		t.Fatalf("expected error on nil handler")
	}
}

func TestRegistry_FilterByStatusEnvAndAuthCeiling(t *testing.T) {
	activeAllowed := makeTool(
		"tool.read.ok", "1.0.0", StatusActive,
		[]string{"local_fs"},
		[]PermissionReq{{Domain: "filesystem", Action: "read", ScopeParam: "path"}},
		[]string{"file.read"},
		[]string{"tool.secret.net"}, // unauthorized complement must NOT leak
	)
	deprecatedTool := makeTool(
		"tool.read.deprecated", "1.0.0", StatusDeprecated,
		[]string{"local_fs"},
		[]PermissionReq{{Domain: "filesystem", Action: "read"}},
		[]string{"file.read"}, nil,
	)
	pendingTool := makeTool(
		"tool.read.pending", "1.0.0", StatusPending,
		[]string{"local_fs"},
		[]PermissionReq{{Domain: "filesystem", Action: "read"}},
		[]string{"file.read"}, nil,
	)
	wrongEnvTool := makeTool(
		"tool.gpu.run", "1.0.0", StatusActive,
		[]string{"gpu_cuda"},
		nil,
		[]string{"compute.gpu"}, nil,
	)
	unauthorizedTool := makeTool(
		"tool.secret.net", "1.0.0", StatusActive,
		[]string{"local_fs"},
		[]PermissionReq{{Domain: "network", Action: "send"}},
		[]string{"net.send"}, nil,
	)

	descs := []ComponentDescriptor{activeAllowed, deprecatedTool, pendingTool, wrongEnvTool, unauthorizedTool}
	handlers := make(map[string]ToolHandler, len(descs))
	for _, d := range descs {
		handlers[d.Ref()] = noopHandler
	}
	reg, err := NewRegistry(descs, handlers)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	ceiling := AuthorizationScope{
		Grants: []PermissionGrant{
			{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data"}},
		},
	}
	filtered := reg.Filter([]string{"local_fs"}, ceiling)

	all := filtered.ListAll()
	if len(all) != 1 || all[0].ComponentID != "tool.read.ok" {
		t.Fatalf("expected only tool.read.ok in filtered snapshot, got %+v", all)
	}
	for _, forbidden := range []string{"tool.read.deprecated", "tool.read.pending", "tool.gpu.run", "tool.secret.net"} {
		if _, ok := filtered.GetDescriptor(forbidden); ok {
			t.Fatalf("forbidden tool %q leaked into filtered snapshot", forbidden)
		}
	}
	if _, ok := filtered.GetHandler(unauthorizedTool.Ref()); ok {
		t.Fatalf("unauthorized handler leaked into filtered snapshot")
	}

	// RecallTopK on filtered snapshot must NOT pull unauthorized complement tool.secret.net
	recall := filtered.RecallTopK([]string{"file.read", ""}, "read file", 5)
	if !reflect.DeepEqual(recall.RawTopKIDs, []string{"tool.read.ok"}) {
		t.Fatalf("unexpected RawTopKIDs: %v", recall.RawTopKIDs)
	}
	if !reflect.DeepEqual(recall.ExpandedIDs, []string{"tool.read.ok"}) {
		t.Fatalf("unauthorized complement leaked into ExpandedIDs: %v", recall.ExpandedIDs)
	}
}

func TestRegistry_RecallTopK_PreservesRawAndComplementViews(t *testing.T) {
	tSearch := makeTool("tool.search", "1.0.0", StatusActive, nil, nil, []string{"code.search"}, []string{"tool.read_range"})
	tRange := makeTool("tool.read_range", "1.0.0", StatusActive, nil, nil, []string{"code.view"}, nil)
	tNoise := makeTool("tool.noise", "1.0.0", StatusActive, nil, nil, []string{"misc.noop"}, nil)

	reg, err := NewRegistry([]ComponentDescriptor{tSearch, tRange, tNoise}, map[string]ToolHandler{
		tSearch.Ref(): noopHandler,
		tRange.Ref():  noopHandler,
		tNoise.Ref():  noopHandler,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	res := reg.RecallTopK([]string{"code.search"}, "search code symbols", 1)
	if !reflect.DeepEqual(res.RawTopKIDs, []string{"tool.search"}) {
		t.Fatalf("expected RawTopKIDs=[tool.search], got %v", res.RawTopKIDs)
	}
	if !reflect.DeepEqual(res.ExpandedIDs, []string{"tool.search", "tool.read_range"}) {
		t.Fatalf("expected complement expansion [tool.search tool.read_range], got %v", res.ExpandedIDs)
	}
	if len(res.FullRankedIDs) != 3 {
		t.Fatalf("expected FullRankedIDs length 3, got %v", res.FullRankedIDs)
	}
}

func TestRegistry_SecurityManifestOptionalFieldsPreserveZeroValueJSON(t *testing.T) {
	base := makeTool("tool.compat", "1.0.0", StatusActive, nil, nil, []string{"text.read"}, nil)
	raw, err := json.Marshal(base.SecurityManifest)
	if err != nil {
		t.Fatalf("marshal base SecurityManifest: %v", err)
	}
	if strings.Contains(string(raw), "data_classification") {
		t.Fatalf("zero-value DataClassification must be omitted from JSON to protect frozen registry hash, got %s", string(raw))
	}

	sensitive := base
	sensitive.SecurityManifest.DataClassification = "SENSITIVE"
	rawSensitive, err := json.Marshal(sensitive.SecurityManifest)
	if err != nil {
		t.Fatalf("marshal sensitive SecurityManifest: %v", err)
	}
	if !strings.Contains(string(rawSensitive), `"data_classification":"SENSITIVE"`) {
		t.Fatalf("expected DataClassification in JSON, got %s", string(rawSensitive))
	}
}
