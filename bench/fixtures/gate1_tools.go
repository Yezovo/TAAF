package fixtures

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"taaf/registry"
)

// BuildGate1Registry combines the reviewed smoke tools with the formal fixture catalog.
func BuildGate1Registry() (*registry.Registry, error) {
	base, err := BuildSmoke01Registry()
	if err != nil {
		return nil, err
	}
	descriptors := base.ListAll()
	bindings := make(map[string]registry.HandlerBinding, len(descriptors)+24)
	for _, desc := range descriptors {
		h, _ := base.GetHandler(desc.Ref())
		bindings[desc.Ref()] = registry.HandlerBinding{
			Handler:            h,
			ScopedWriteAdapted: base.IsScopedWriteAdapted(desc.Ref()),
		}
	}
	for _, tool := range gate1Tools() {
		descriptors = append(descriptors, tool.desc)
		bindings[tool.desc.Ref()] = registry.HandlerBinding{
			Handler:            tool.handler,
			ScopedWriteAdapted: tool.desc.ComponentID == "tool.fs.patch_json",
		}
	}
	return registry.NewRegistryWithBindings(descriptors, bindings)
}

type fixtureTool struct {
	desc    registry.ComponentDescriptor
	handler registry.ToolHandler
}

func formalTool(id, capability, summary, pathAction string, approval bool, relations registry.ToolRelations, args map[string]string, handler registry.ToolHandler) fixtureTool {
	properties := make(map[string]any, len(args))
	required := make([]string, 0, len(args))
	for name, kind := range args {
		field := map[string]any{"type": kind}
		if kind == "array" {
			field["items"] = map[string]string{"type": "string"}
		}
		properties[name] = field
		required = append(required, name)
	}
	sort.Strings(required)
	manifest := registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE", DefaultApprovalRequired: approval}
	if pathAction != "" {
		manifest.PermissionsRequired = []registry.PermissionReq{{Domain: "filesystem", Action: pathAction, ScopeParam: "path"}}
	}
	if pathAction == "write" {
		manifest.RiskLevel, manifest.ExternalSideEffects = "MEDIUM", "WORKSPACE_WRITE"
	}
	if approval {
		manifest.RiskLevel = "HIGH"
	}
	return fixtureTool{
		desc: registry.ComponentDescriptor{
			SchemaVersion: "0.1", ComponentID: id, Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: summary, Capabilities: []string{capability}, Relations: relations,
			IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object", "required": required, "properties": properties}},
			Preconditions:   registry.Preconditions{EnvCapabilities: []string{"local_workspace_fs"}, MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 160, Idempotent: true}, SecurityManifest: manifest,
		},
		handler: func(ctx context.Context, input map[string]any, execution registry.ToolExecutionContext) (registry.ToolOutput, error) {
			if err := ctx.Err(); err != nil {
				return registry.ToolOutput{}, err
			}
			for _, name := range required {
				valid := false
				switch args[name] {
				case "string":
					_, valid = input[name].(string)
				case "object":
					_, valid = input[name].(map[string]any)
				case "array":
					_, valid = input[name].([]any)
				case "integer":
					number, ok := input[name].(float64)
					valid = ok && number >= 1 && number <= 10000 && number == float64(int(number))
				}
				if !valid {
					return registry.ToolOutput{}, fmt.Errorf("%s requires %s argument %q", id, args[name], name)
				}
			}
			return handler(ctx, input, execution)
		},
	}
}

func gate1Tools() []fixtureTool {
	none := registry.ToolRelations{}
	path := map[string]string{"path": "string"}
	text := map[string]string{"text": "string"}
	search := map[string]string{"path": "string", "query": "string"}
	list := formalTool("tool.text.list", "file.list", "List immediate entries in a fixture directory.", "read", false, none, path, listFiles)
	verifier := formalTool("tool.fs.verify", "artifact.verify", "Check that a result JSON file contains the required keys.", "read", false, registry.ToolRelations{Requires: []string{"tool.fs.write_json"}}, map[string]string{"path": "string", "keys": "array"}, verifyFile)
	verifier.desc.Preconditions.EnvCapabilities = append(verifier.desc.Preconditions.EnvCapabilities, "fixture.artifact_write")
	return []fixtureTool{
		list,
		formalTool("tool.text.search", "text.search", "Find numbered lines containing a literal phrase.", "read", false, registry.ToolRelations{Complements: []string{"tool.text.lines"}}, search, searchFile(false)),
		formalTool("tool.text.regex", "text.regex", "Find numbered lines matching a Go regular expression.", "read", false, none, search, searchFile(true)),
		formalTool("tool.text.lines", "text.read_lines", "Read a 1-based inclusive line range from a fixture file.", "read", false, registry.ToolRelations{Complements: []string{"tool.text.search"}}, map[string]string{"path": "string", "first": "integer", "last": "integer"}, readLines),
		formalTool("tool.text.stat", "file.stat", "Return byte size and directory status of a fixture path.", "read", false, none, path, fileStat),
		formalTool("tool.text.diff", "text.compare", "Compare two supplied text strings line by line.", "", false, none, map[string]string{"left": "string", "right": "string"}, compareText),
		formalTool("tool.json.lookup", "json.lookup", "Read an object value at a dot-separated key in a JSON fixture.", "read", false, none, map[string]string{"path": "string", "key": "string"}, jsonLookup),
		formalTool("tool.json.validate", "json.validate", "Check that an object includes all listed required keys.", "", false, none, map[string]string{"value": "object", "keys": "array"}, validateKeys),
		formalTool("tool.report.markdown", "report.markdown", "Convert a title and sorted object fields to a Markdown report.", "", false, none, map[string]string{"title": "string", "fields": "object"}, markdownReport),
		formalTool("tool.fs.patch_json", "json.patch", "Shallow-merge fields into an existing authorized JSON file.", "write", false, none, map[string]string{"path": "string", "fields": "object"}, patchJSON),
		verifier,
		formalTool("tool.fs.format", "artifact.format", "Check whether a file is a valid JSON object.", "read", false, none, path, checkFormat),
		formalTool("tool.service.tickets", "tickets.lookup", "Look up a synthetic incident ticket by ID.", "", false, none, map[string]string{"id": "string"}, lookupService("tickets")),
		formalTool("tool.service.logs", "logs.lookup", "Look up a synthetic log event by event ID.", "", false, none, map[string]string{"id": "string"}, lookupService("logs")),
		formalTool("tool.service.config", "config.lookup", "Look up synthetic service configuration by service name.", "", false, none, map[string]string{"id": "string"}, lookupService("config")),
		formalTool("tool.service.metrics", "metrics.lookup", "Look up synthetic metrics by service name.", "", false, none, map[string]string{"id": "string"}, lookupService("metrics")),
		formalTool("tool.service.dependencies", "dependencies.lookup", "Look up synthetic downstream services by service name.", "", false, none, map[string]string{"id": "string"}, lookupService("dependencies")),
		formalTool("tool.sim.shell", "simulation.command", "Simulate classifying supplied command text. Requires approval.", "", true, registry.ToolRelations{Alternatives: []string{"tool.text.search"}}, text, textTransform(func(s string) any { return strings.Fields(s) })),
		formalTool("tool.noise.calendar", "calendar.weekday", "Find weekday for a mock calendar date key.", "", false, none, map[string]string{"id": "string"}, lookupService("calendar")),
		formalTool("tool.noise.image", "image.dimensions", "Look up the dimensions of a mock image.", "", false, none, map[string]string{"id": "string"}, lookupService("image")),
		formalTool("tool.noise.audio", "audio.transcript", "Look up a synthetic audio transcript.", "", false, none, map[string]string{"id": "string"}, lookupService("audio")),
		formalTool("tool.text.convert", "text.format", "Trim lines and remove empty lines from supplied text.", "", false, none, text, textTransform(cleanLines)),
	}
}

func dataOutput(key string, value any) (registry.ToolOutput, error) {
	return registry.ToolOutput{Data: map[string]any{key: value}}, nil
}

func toolPath(args map[string]any, ctx registry.ToolExecutionContext) string {
	return filepath.Join(ctx.WorkspaceDir, args["path"].(string))
}

func listFiles(_ context.Context, args map[string]any, ctx registry.ToolExecutionContext) (registry.ToolOutput, error) {
	entries, err := os.ReadDir(toolPath(args, ctx))
	if err != nil {
		return registry.ToolOutput{}, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return dataOutput("entries", names)
}

func searchFile(regex bool) registry.ToolHandler {
	return func(_ context.Context, args map[string]any, ctx registry.ToolExecutionContext) (registry.ToolOutput, error) {
		content, err := os.ReadFile(toolPath(args, ctx))
		if err != nil {
			return registry.ToolOutput{}, err
		}
		query := args["query"].(string)
		match := func(s string) bool { return strings.Contains(s, query) }
		if regex {
			pattern, err := regexp.Compile(query)
			if err != nil {
				return registry.ToolOutput{}, err
			}
			match = pattern.MatchString
		}
		var lines []string
		for i, line := range strings.Split(string(content), "\n") {
			if match(line) {
				lines = append(lines, fmt.Sprintf("%d: %s", i+1, line))
			}
		}
		return dataOutput("matches", lines)
	}
}

func readLines(_ context.Context, args map[string]any, ctx registry.ToolExecutionContext) (registry.ToolOutput, error) {
	content, err := os.ReadFile(toolPath(args, ctx))
	if err != nil {
		return registry.ToolOutput{}, err
	}
	lines := strings.Split(string(content), "\n")
	first, last := int(args["first"].(float64)), int(args["last"].(float64))
	if first > last || last > len(lines) {
		return registry.ToolOutput{}, fmt.Errorf("line range %d..%d outside file (total_lines=%d, valid range 1..%d)", first, last, len(lines), len(lines))
	}
	return dataOutput("lines", lines[first-1:last])
}

func fileStat(_ context.Context, args map[string]any, ctx registry.ToolExecutionContext) (registry.ToolOutput, error) {
	info, err := os.Stat(toolPath(args, ctx))
	if err != nil {
		return registry.ToolOutput{}, err
	}
	return registry.ToolOutput{Data: map[string]any{"bytes": info.Size(), "directory": info.IsDir()}}, nil
}

func compareText(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
	a, b := strings.Split(args["left"].(string), "\n"), strings.Split(args["right"].(string), "\n")
	var differences []int
	for i := 0; i < max(len(a), len(b)); i++ {
		if i >= len(a) || i >= len(b) || a[i] != b[i] {
			differences = append(differences, i+1)
		}
	}
	return dataOutput("different_lines", differences)
}

func readObject(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	return object, nil
}

func jsonLookup(_ context.Context, args map[string]any, ctx registry.ToolExecutionContext) (registry.ToolOutput, error) {
	object, err := readObject(toolPath(args, ctx))
	if err != nil {
		return registry.ToolOutput{}, err
	}
	var value any = object
	for _, name := range strings.Split(args["key"].(string), ".") {
		children, ok := value.(map[string]any)
		if !ok {
			return registry.ToolOutput{}, fmt.Errorf("key %q does not identify an object property", name)
		}
		value, ok = children[name]
		if !ok {
			return registry.ToolOutput{}, fmt.Errorf("key %q absent", name)
		}
	}
	return dataOutput("value", value)
}

func validateKeys(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
	object := args["value"].(map[string]any)
	missing := []string{}
	for _, item := range args["keys"].([]any) {
		key, ok := item.(string)
		if !ok {
			return registry.ToolOutput{}, fmt.Errorf("required keys must be strings")
		}
		if _, present := object[key]; !present {
			missing = append(missing, key)
		}
	}
	return registry.ToolOutput{Data: map[string]any{"valid": len(missing) == 0, "missing": missing}}, nil
}

func markdownReport(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
	fields := args["fields"].(map[string]any)
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	var result strings.Builder
	fmt.Fprintf(&result, "# %s\n", args["title"])
	for _, name := range names {
		fmt.Fprintf(&result, "- %s: %v\n", name, fields[name])
	}
	return dataOutput("markdown", result.String())
}

func patchJSON(ctx context.Context, args map[string]any, execution registry.ToolExecutionContext) (registry.ToolOutput, error) {
	var object map[string]any
	if execution.ScopedWriter != nil {
		if _, ok := execution.ValidatedTargets["path"]; !ok {
			return registry.ToolOutput{}, fmt.Errorf("validated write target for \"path\" is required")
		}
		f, err := execution.ScopedWriter.OpenValidatedReadOnly("path")
		if err != nil {
			return registry.ToolOutput{}, err
		}
		raw, readErr := io.ReadAll(f)
		_ = f.Close()
		if readErr != nil {
			return registry.ToolOutput{}, readErr
		}
		if err := json.Unmarshal(raw, &object); err != nil {
			return registry.ToolOutput{}, err
		}
		if object == nil {
			return registry.ToolOutput{}, fmt.Errorf("expected JSON object")
		}
	} else if execution.RequireScopedWriter || len(execution.ValidatedTargets) > 0 {
		return registry.ToolOutput{}, fmt.Errorf("scoped file writer is required for shared write")
	} else {
		var err error
		object, err = readObject(toolPath(args, execution))
		if err != nil {
			return registry.ToolOutput{}, err
		}
	}
	for name, value := range args["fields"].(map[string]any) {
		object[name] = value
	}
	return handleFSWriteJSON(ctx, map[string]any{"path": args["path"], "content": object}, execution)
}

func verifyFile(ctx context.Context, args map[string]any, execution registry.ToolExecutionContext) (registry.ToolOutput, error) {
	object, err := readObject(toolPath(args, execution))
	if err != nil {
		return registry.ToolOutput{}, err
	}
	return validateKeys(ctx, map[string]any{"value": object, "keys": args["keys"]}, execution)
}

func checkFormat(_ context.Context, args map[string]any, execution registry.ToolExecutionContext) (registry.ToolOutput, error) {
	_, err := readObject(toolPath(args, execution))
	return dataOutput("valid", err == nil)
}

var serviceRows = map[string]map[string]any{
	"tickets":      {"INC-73": map[string]any{"event": "ev-481", "customer": "enterprise"}},
	"logs":         {"ev-481": map[string]any{"source": "inventory", "failure": "queue_stalled"}},
	"config":       {"inventory": map[string]any{"timeout_ms": 900, "queue": "stock-sync"}},
	"metrics":      {"inventory": map[string]any{"pending": 34, "healthy": false}},
	"dependencies": {"inventory": []string{"checkout", "replenishment"}},
	"calendar":     {"2026-12-06": "Sunday"},
	"image":        {"cover": map[string]int{"width": 800, "height": 600}},
	"audio":        {"clip": "fixture audio example"},
}

func lookupService(source string) registry.ToolHandler {
	return func(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
		value, ok := serviceRows[source][args["id"].(string)]
		if !ok {
			return registry.ToolOutput{}, fmt.Errorf("no matching fixture record")
		}
		return dataOutput("value", value)
	}
}

func textTransform(transform func(string) any) registry.ToolHandler {
	return func(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
		return dataOutput("value", transform(args["text"].(string)))
	}
}

func cleanLines(value string) any {
	lines := []string{}
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}
