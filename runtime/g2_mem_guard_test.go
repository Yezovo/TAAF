package runtime

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"taaf/memory"
	"taaf/security"
)

func TestG2MemGuardRemovesCheckpointAndAuditPlaintext(t *testing.T) {
	const secret = "unique-working-memory-token-432"
	store := memory.NewWorkingMemoryStore("root", nil)
	entry, err := store.Write("root", "key", map[string]any{"secret": secret}, nil, security.TaintState{})
	if err != nil {
		t.Fatal(err)
	}
	guard := NewWorkingMemoryCheckpointGuard(store, "root")
	guard.RecordIngress(store.Ingress(entry, "auto_inject"))
	args, refs, err := guard.ExtractAndBindWorkingSources(map[string]any{"value": "data: " + secret})
	if err != nil || len(refs) != 1 {
		t.Fatalf("source capture: %+v, %v", refs, err)
	}
	ckpt := Checkpoint{Messages: []Message{{Text: secret}}, PendingToolCalls: []ToolCall{{Args: args}}, FinalText: secret}
	if err := guard.ScrubCheckpoint(&ckpt); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ckpt)
	if strings.Contains(string(raw), secret) {
		t.Fatal("checkpoint includes working memory")
	}
	restored, err := guard.ResolveWorkingSources(ckpt.PendingToolCalls[0].Args, refs)
	if err != nil || restored["value"] != "data: "+secret {
		t.Fatalf("source restore: %+v, %v", restored, err)
	}
	newGuard := NewWorkingMemoryCheckpointGuard(memory.NewWorkingMemoryStore("root", nil), "root")
	if _, err := newGuard.ResolveWorkingSources(args, refs); err != memory.ErrWorkingSourceExpired {
		t.Fatalf("stale source: %v", err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	inner, err := security.NewFileAuditSink(path)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := NewWorkingMemoryRedactingAuditSink(inner, guard).(*WorkingMemoryRedactingAuditSink)
	if !security.IsDurableAuditSink(wrapped) {
		t.Fatal("wrapper lost durability")
	}
	if err := wrapped.Append(context.Background(), security.AuditEvent{EventID: "event", Reason: secret, Details: map[string]any{"value": secret}}); err != nil {
		t.Fatal(err)
	}
	reopened, err := security.NewFileAuditSink(path)
	if err != nil {
		t.Fatal(err)
	}
	reopenedWrapped := NewWorkingMemoryRedactingAuditSink(reopened, newGuard).(*WorkingMemoryRedactingAuditSink)
	event, ok := reopenedWrapped.FindByEventID("event")
	encoded, _ := json.Marshal(event)
	if !ok || strings.Contains(string(encoded), secret) {
		t.Fatalf("reopened audit mismatch: %t", ok)
	}
	if security.IsDurableAuditSink(NewWorkingMemoryRedactingAuditSink(security.NewMemoryAuditSink(), guard)) {
		t.Fatal("memory sink unexpectedly durable")
	}
}

func TestG2MemGuardRemovesWorkingWritePayloadBeforeFirstRead(t *testing.T) {
	const marker = "ephemeral-write-only-5628"
	guard := NewWorkingMemoryCheckpointGuard(memory.NewWorkingMemoryStore("root", nil), "root")
	call := ToolCall{CallID: "write", Name: "sys.mem.working_write", Args: map[string]any{"key": "item", "value": map[string]any{"secret": marker}}}
	ckpt := Checkpoint{Messages: []Message{{Role: "model", ToolCalls: []ToolCall{call}, RawModelParts: []map[string]any{{"functionCall": map[string]any{"name": "sys.mem.working_write", "args": call.Args}}}}}, PendingToolCalls: []ToolCall{call}}
	if err := guard.ScrubCheckpoint(&ckpt); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ckpt)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), marker) || ckpt.PendingToolCalls[0].Args["key"] != "item" || ckpt.PendingToolCalls[0].CallID != "write" {
		t.Fatalf("checkpoint retained the body or lost control state: %s", raw)
	}
	if _, ok := call.Args["value"]; !ok {
		t.Fatal("projection mutated in-memory arguments")
	}
}
