package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

type workingLiteral struct {
	value string
	ref   memory.WorkingMemorySourceRef
}

type WorkingMemoryCheckpointGuard struct {
	mu        sync.RWMutex
	store     *memory.WorkingMemoryStore
	rootRunID string
	literals  map[string]workingLiteral
}

func NewWorkingMemoryCheckpointGuard(store *memory.WorkingMemoryStore, rootRunID string) *WorkingMemoryCheckpointGuard {
	return &WorkingMemoryCheckpointGuard{store: store, rootRunID: rootRunID, literals: make(map[string]workingLiteral)}
}

func (g *WorkingMemoryCheckpointGuard) RecordIngress(ing memory.WorkingMemoryIngress) {
	if g == nil || g.store == nil || ing.ProcessNonce != g.store.ProcessSessionNonce() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, value := range ing.PlaintextLiterals {
		if value == "" {
			continue
		}
		marker := "<working-memory:" + memory.SHA256([]byte(ing.ProcessNonce+"\x00"+ing.WorkingKey+"\x00"+value)) + ">"
		g.literals[marker] = workingLiteral{value: value, ref: memory.WorkingMemorySourceRef{
			WorkingKey: ing.WorkingKey, WorkingVer: ing.WorkingVersion, ContentSHA256: ing.ContentSHA256,
			ProcessNonce: ing.ProcessNonce, Placeholder: marker,
		}}
	}
}

func (g *WorkingMemoryCheckpointGuard) RecordToolIngress(ref registry.WorkingMemoryIngressRef) {
	g.RecordIngress(memory.WorkingMemoryIngress{Channel: ref.Channel, WorkingKey: ref.WorkingKey,
		ContentSHA256: ref.ContentSHA256, ProcessNonce: ref.ProcessNonce, WorkingVersion: ref.WorkingVersion,
		PlaintextLiterals: ref.PlaintextLiterals})
}

func (g *WorkingMemoryCheckpointGuard) literalsSnapshot() []workingLiteral {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]workingLiteral, 0, len(g.literals))
	for _, literal := range g.literals {
		out = append(out, literal)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].value) != len(out[j].value) {
			return len(out[i].value) > len(out[j].value)
		}
		return out[i].ref.Placeholder < out[j].ref.Placeholder
	})
	return out
}

func (g *WorkingMemoryCheckpointGuard) ExtractAndBindWorkingSources(args map[string]any) (map[string]any, []memory.WorkingMemorySourceRef, error) {
	literals := g.literalsSnapshot()
	if len(literals) == 0 {
		return args, nil, nil
	}
	var refs []memory.WorkingMemorySourceRef
	seen := make(map[string]bool)
	rewrite := func(value string) string {
		var pairs []string
		for _, literal := range literals {
			if strings.Contains(value, literal.value) {
				pairs = append(pairs, literal.value, literal.ref.Placeholder)
				if !seen[literal.ref.Placeholder] {
					refs = append(refs, literal.ref)
					seen[literal.ref.Placeholder] = true
				}
			}
		}
		return strings.NewReplacer(pairs...).Replace(value)
	}
	projected, err := projectWorkingStrings(args, rewrite)
	sort.Slice(refs, func(i, j int) bool { return refs[i].Placeholder < refs[j].Placeholder })
	return projected, refs, err
}

func (g *WorkingMemoryCheckpointGuard) ResolveWorkingSources(args map[string]any, refs []memory.WorkingMemorySourceRef) (map[string]any, error) {
	if len(refs) == 0 {
		return args, nil
	}
	if g == nil || g.store == nil {
		return nil, memory.ErrWorkingSourceExpired
	}
	var pairs []string
	for _, ref := range refs {
		if _, err := g.store.ResolveWorkingSource(g.rootRunID, ref); err != nil {
			return nil, err
		}
		g.mu.RLock()
		literal, ok := g.literals[ref.Placeholder]
		g.mu.RUnlock()
		if !ok || literal.ref != ref {
			return nil, memory.ErrWorkingSourceExpired
		}
		pairs = append(pairs, ref.Placeholder, literal.value)
	}
	return projectWorkingStrings(args, strings.NewReplacer(pairs...).Replace)
}

func workingMemoryScrubber(literals []workingLiteral) func(string) string {
	var pairs []string
	for _, literal := range literals {
		pairs = append(pairs, literal.value, "[working memory omitted]")
	}
	return strings.NewReplacer(pairs...).Replace
}

func (g *WorkingMemoryCheckpointGuard) ScrubCheckpoint(ckpt *Checkpoint) error {
	literals := g.literalsSnapshot()
	redact := workingMemoryScrubber(literals)
	// Preserve identifiers and approval bindings. Payloads that carry binding markers
	// have already been projected by the binder.
	for index := range ckpt.Messages {
		message := &ckpt.Messages[index]
		message.Text = redact(message.Text)
		var err error
		message.RawModelParts, err = projectWorkingStrings(message.RawModelParts, redact)
		if err != nil {
			return err
		}
		for _, call := range message.ToolCalls {
			if call.Name == "sys.mem.working_write" {
				// Provider-native parts can duplicate a working-write payload.
				// The normalized tool call retains the control data for replay.
				message.RawModelParts = nil
				break
			}
		}
		message.ToolCalls, err = scrubToolCalls(message.ToolCalls, redact)
		if err != nil {
			return err
		}
		if message.ToolResult != nil {
			reply := *message.ToolResult
			if message.EphemeralWorkingMemory {
				reply.Output = map[string]any{"working_memory_content_removed": true}
			} else {
				reply.Output, err = projectWorkingStrings(reply.Output, redact)
				if err != nil {
					return err
				}
			}
			reply.Error = redact(reply.Error)
			message.ToolResult = &reply
		}
	}
	var err error
	ckpt.PendingToolCalls, err = scrubToolCalls(ckpt.PendingToolCalls, redact)
	if err != nil {
		return err
	}
	if ckpt.PendingApproval != nil {
		ckpt.PendingApproval.Args, err = projectWorkingStrings(ckpt.PendingApproval.Args, redact)
		if err != nil {
			return err
		}
		ckpt.PendingApproval.DecisionNote = redact(ckpt.PendingApproval.DecisionNote)
	}
	if ckpt.PendingIntent != nil {
		ckpt.PendingIntent.Args, err = projectWorkingStrings(ckpt.PendingIntent.Args, redact)
		if err != nil {
			return err
		}
	}
	ckpt.FinalText, ckpt.ErrorMessage = redact(ckpt.FinalText), redact(ckpt.ErrorMessage)
	return nil
}

func scrubToolCalls(calls []ToolCall, redact func(string) string) ([]ToolCall, error) {
	out := append([]ToolCall(nil), calls...)
	for index := range out {
		input := out[index].Args
		if out[index].Name == "sys.mem.working_write" {
			input = cloneArgs(input)
			delete(input, "value")
		}
		args, err := projectWorkingStrings(input, redact)
		if err != nil {
			return nil, err
		}
		out[index].Args = args
	}
	return out, nil
}

func projectWorkingStrings[T any](input T, rewrite func(string) string) (out T, err error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return out, err
	}
	var data any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		return out, err
	}
	data = rewriteWorkingStrings(data, rewrite)
	raw, err = json.Marshal(data)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}

func rewriteWorkingStrings(data any, rewrite func(string) string) any {
	switch value := data.(type) {
	case string:
		return rewrite(value)
	case []any:
		for index, entry := range value {
			value[index] = rewriteWorkingStrings(entry, rewrite)
		}
	case map[string]any:
		copy := make(map[string]any, len(value))
		for key, entry := range value {
			copy[rewrite(key)] = rewriteWorkingStrings(entry, rewrite)
		}
		return copy
	}
	return data
}

type WorkingMemoryRedactingAuditSink struct {
	inner security.AuditSink
	guard *WorkingMemoryCheckpointGuard
}

var _ security.DurableAuditSink = (*WorkingMemoryRedactingAuditSink)(nil)

func NewWorkingMemoryRedactingAuditSink(inner security.AuditSink, guard *WorkingMemoryCheckpointGuard) security.AuditSink {
	if inner == nil || guard == nil {
		return inner
	}
	return &WorkingMemoryRedactingAuditSink{inner: inner, guard: guard}
}

func (s *WorkingMemoryRedactingAuditSink) Append(ctx context.Context, event security.AuditEvent) error {
	if literals := s.guard.literalsSnapshot(); len(literals) > 0 {
		redact := workingMemoryScrubber(literals)
		event.Reason = redact(event.Reason)
		details, err := projectWorkingStrings(event.Details, redact)
		if err != nil {
			return err
		}
		event.Details = details
	}
	return s.inner.Append(ctx, event)
}

func (s *WorkingMemoryRedactingAuditSink) Snapshot(runID string) []security.AuditEvent {
	return s.inner.Snapshot(runID)
}

func (s *WorkingMemoryRedactingAuditSink) IsDurable() bool {
	return security.IsDurableAuditSink(s.inner)
}

func (s *WorkingMemoryRedactingAuditSink) FindByEventID(id string) (security.AuditEvent, bool) {
	if finder, ok := s.inner.(interface {
		FindByEventID(string) (security.AuditEvent, bool)
	}); ok {
		return finder.FindByEventID(id)
	}
	for _, event := range s.inner.Snapshot("") {
		if event.EventID == id {
			return event, true
		}
	}
	return security.AuditEvent{}, false
}

func (g *WorkingMemoryCheckpointGuard) Clear() {
	g.mu.Lock()
	clear(g.literals)
	g.mu.Unlock()
}
