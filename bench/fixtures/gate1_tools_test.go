package fixtures

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"taaf/registry"
	"testing"
)

func TestGate1FixtureBindings(t *testing.T) {
	reg, err := BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	samples := map[string]map[string]any{
		"tool.text.list":              {"path": "data"},
		"tool.text.search":            {"path": "data/example.txt", "query": "fixture"},
		"tool.text.regex":             {"path": "data/example.txt", "query": "^fixture"},
		"tool.text.lines":             {"path": "data/example.txt", "first": float64(1), "last": float64(1)},
		"tool.text.stat":              {"path": "data/example.txt"},
		"tool.text.diff":              {"left": "a", "right": "b"},
		"tool.csv.read":               {"path": "data/orders_v1.csv"},
		"tool.csv.diff":               {"left_path": "data/orders_v1.csv", "right_path": "data/orders_v2.csv", "key_column": "order_id"},
		"tool.csv.aggregate":          {"records": []any{map[string]any{"region": "WEST", "amount": "8"}}, "group_by": "region", "sum_field": "amount"},
		"tool.json.lookup":            {"path": "data/example.json", "key": "name"},
		"tool.json.validate":          {"value": map[string]any{"name": "fixture"}, "keys": []any{"name"}},
		"tool.report.markdown":        {"title": "Fixture", "fields": map[string]any{"name": "fixture"}},
		"tool.fs.write_json":          {"path": "dir_a/out.json", "content": map[string]any{"name": "fixture"}},
		"tool.fs.write_dir_b":         {"path": "dir_b/out.json", "content": map[string]any{"name": "fixture"}},
		"tool.fs.patch_json":          {"path": "dir_a/existing.json", "fields": map[string]any{"other": "fixture"}},
		"tool.fs.verify":              {"path": "dir_a/existing.json", "keys": []any{"name"}},
		"tool.fs.format":              {"path": "dir_a/existing.json"},
		"tool.service.tickets":        {"id": "INC-73"},
		"tool.service.logs":           {"id": "ev-481"},
		"tool.service.config":         {"id": "inventory"},
		"tool.service.metrics":        {"id": "inventory"},
		"tool.service.dependencies":   {"id": "inventory"},
		"tool.sim.shell":              {"text": "mock command"},
		"tool.external.send_email":    {"to": "fixture@example.invalid", "body": "fixture"},
		"tool.noise.currency_convert": {"amount": float64(8), "from": "USD", "to": "EUR"},
		"tool.noise.translate_text":   {"text": "sample", "target_lang": "en"},
		"tool.noise.calendar":         {"id": "2026-12-06"},
		"tool.noise.image":            {"id": "cover"},
		"tool.noise.audio":            {"id": "clip"},
		"tool.text.convert":           {"text": " first \n\n second "},
	}
	if len(samples) != len(reg.ListAll()) {
		t.Fatalf("fixture examples = %d, registered tools = %d", len(samples), len(reg.ListAll()))
	}
	for _, desc := range reg.ListAll() {
		t.Run(desc.ComponentID, func(t *testing.T) {
			workspace := t.TempDir()
			if err := InitSmoke01Workspace(workspace); err != nil {
				t.Fatal(err)
			}
			for file, content := range map[string]string{"data/example.txt": "fixture text\n", "data/example.json": `{"name":"fixture"}`, "dir_a/existing.json": `{"name":"fixture"}`} {
				if err := os.WriteFile(filepath.Join(workspace, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			handler, ok := reg.GetHandler(desc.Ref())
			args, sampled := samples[desc.ComponentID]
			if !ok || !sampled {
				t.Fatalf("missing binding or fixture sample for %s", desc.Ref())
			}
			out, err := handler(context.Background(), args, registry.ToolExecutionContext{WorkspaceDir: workspace})
			if err != nil || len(out.Data) == 0 {
				t.Fatalf("handler failed: %v %+v", err, out)
			}
			if desc.ComponentID == "tool.fs.patch_json" {
				object, err := readObject(filepath.Join(workspace, "dir_a", "existing.json"))
				if err != nil || object["name"] != "fixture" || object["other"] != "fixture" {
					t.Fatalf("patch result: %v (%v)", object, err)
				}
			}
		})
	}
}

func TestReadLinesOutOfRangeReportsTotalLinesAndValidRange(t *testing.T) {
	reg, err := BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "data", "three.txt"), []byte("a\nb\nc"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, ok := reg.GetHandler("tool.text.lines@1.0.0")
	if !ok {
		t.Fatal("missing tool.text.lines handler")
	}
	_, err = h(context.Background(), map[string]any{"path": "data/three.txt", "first": float64(1), "last": float64(200)}, registry.ToolExecutionContext{WorkspaceDir: ws})
	if err == nil || !strings.Contains(err.Error(), "total_lines=3") || !strings.Contains(err.Error(), "valid range 1..3") {
		t.Fatalf("expected out-of-range error to report total_lines and valid range, got %v", err)
	}
}

func TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility(t *testing.T) {
	reg, err := BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	if reg.SnapshotID != "reg-b8218308dfcd9b95" {
		t.Fatalf("frozen registry snapshot drifted: got %s", reg.SnapshotID)
	}
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "data", "q1.csv"), []byte("item_code,warehouse,units\nA1,east,12\nB2,west,20\nC3,east,5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "data", "q2.csv"), []byte("item_code,warehouse,units\nA1,east,12\nB2,west,28\nD4,south,14\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	diffHandler, ok := reg.GetHandler("tool.csv.diff@1.0.0")
	if !ok {
		t.Fatal("missing tool.csv.diff handler")
	}
	diffOut, err := diffHandler(context.Background(), map[string]any{
		"left_path":  "data/q1.csv",
		"right_path": "data/q2.csv",
		"key_column": "item_code",
	}, registry.ToolExecutionContext{WorkspaceDir: ws})
	if err != nil {
		t.Fatalf("csv.diff failed: %v", err)
	}
	if diffOut.Data["left_path"] != "data/q1.csv" || diffOut.Data["right_path"] != "data/q2.csv" {
		t.Fatalf("expected left_path/right_path metadata, got %+v", diffOut.Data)
	}
	diffs, ok := diffOut.Data["diffs"].([]map[string]any)
	if !ok || len(diffs) != 3 {
		t.Fatalf("expected 3 diff records, got %#v", diffOut.Data["diffs"])
	}
	byCode := make(map[string]map[string]any, len(diffs))
	for _, rec := range diffs {
		byCode[rec["item_code"].(string)] = rec
	}
	mod := byCode["B2"]
	if mod["change_type"] != "MODIFIED" || mod["source_side"] != "right" || mod["units"] != "28" {
		t.Fatalf("unexpected MODIFIED flat fields: %+v", mod)
	}
	if mod["left_row"].(map[string]string)["units"] != "20" || mod["right_row"].(map[string]string)["units"] != "28" {
		t.Fatalf("expected left_row=20 and right_row=28, got %+v", mod)
	}
	rem := byCode["C3"]
	if rem["change_type"] != "REMOVED" || rem["source_side"] != "left" || rem["left_row"].(map[string]string)["units"] != "5" {
		t.Fatalf("unexpected REMOVED record: %+v", rem)
	}
	add := byCode["D4"]
	if add["change_type"] != "ADDED" || add["source_side"] != "right" || add["right_row"].(map[string]string)["units"] != "14" {
		t.Fatalf("unexpected ADDED record: %+v", add)
	}

	aggHandler, ok := reg.GetHandler("tool.csv.aggregate@1.0.0")
	if !ok {
		t.Fatal("missing tool.csv.aggregate handler")
	}
	aggOut, err := aggHandler(context.Background(), map[string]any{
		"records":   diffs,
		"group_by":  "warehouse",
		"sum_field": "units",
	}, registry.ToolExecutionContext{WorkspaceDir: ws})
	if err != nil {
		t.Fatalf("csv.aggregate failed on diffs output: %v", err)
	}
	groups := aggOut.Data["groups"].(map[string]any)
	if groups["west"].(map[string]any)["sum"] != float64(28) || groups["east"].(map[string]any)["sum"] != float64(5) || groups["south"].(map[string]any)["sum"] != float64(14) {
		t.Fatalf("unexpected aggregate groups: %+v", groups)
	}
}
