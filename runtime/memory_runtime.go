package runtime

import (
	"context"
	"fmt"
	"strings"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

type boundMemoryMutationKey struct{}

func WithBoundMemoryMutation(ctx context.Context, binding *memory.MemoryMutationBinding) context.Context {
	if binding == nil {
		return ctx
	}
	return context.WithValue(ctx, boundMemoryMutationKey{}, cloneMemoryBinding(binding))
}

func BoundMemoryMutationFromContext(ctx context.Context) *memory.MemoryMutationBinding {
	binding, _ := ctx.Value(boundMemoryMutationKey{}).(*memory.MemoryMutationBinding)
	return cloneMemoryBinding(binding)
}

func cloneMemoryBinding(in *memory.MemoryMutationBinding) *memory.MemoryMutationBinding {
	if in == nil {
		return nil
	}
	out := *in
	out.WorkingSources = append([]memory.WorkingMemorySourceRef(nil), in.WorkingSources...)
	if in.ExpiresAt != nil {
		v := *in.ExpiresAt
		out.ExpiresAt = &v
	}
	if in.ExpectedVersion != nil {
		v := *in.ExpectedVersion
		out.ExpectedVersion = &v
	}
	if in.ExpectedEpoch != nil {
		v := *in.ExpectedEpoch
		out.ExpectedEpoch = &v
	}
	if in.PurgeCutoffSeq != nil {
		v := *in.PurgeCutoffSeq
		out.PurgeCutoffSeq = &v
	}
	return &out
}

func (rt *HeadlessRuntime) authoritativeToolRegistry(kernel SecurityKernelConfig, id string) *registry.Registry {
	if strings.HasPrefix(id, "sys.mem.") {
		if kernel.KernelPrimitives == nil {
			return &registry.Registry{}
		}
		return kernel.KernelPrimitives
	}
	if kernel.KernelPrimitives != nil {
		if id == "sys.orch.read_artifact" {
			if _, ok := kernel.KernelPrimitives.GetDescriptor(id); ok {
				return kernel.KernelPrimitives
			}
		}
	}
	return rt.registry
}

func isMemoryMutation(desc registry.ComponentDescriptor) bool {
	for _, req := range desc.SecurityManifest.PermissionsRequired {
		if req.Domain != security.DomainMemory {
			continue
		}
		switch req.Action {
		case security.ActionMemoryPersistentWrite, security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge:
			return true
		}
	}
	return false
}

// bindMemoryCallLocked returns with the instance lock held. The fact-store
// binder runs without that lock and the caller's identity is rechecked before use.
func (m *ManagedInstance) bindMemoryCallLocked(ctx context.Context, call ToolCall, desc registry.ComponentDescriptor) (ToolCall, *memory.MemoryMutationBinding, error) {
	binder := m.kernel.MemoryMutationBinder
	if binder == nil {
		return call, nil, fmt.Errorf("MEM_MUTATION_BINDER_UNAVAILABLE")
	}
	index, holder, token := m.activeCallIndex, m.holderID, m.fencingToken
	projected := call
	call.Args = cloneArgs(call.Args)
	var sources []memory.WorkingMemorySourceRef
	var err error
	if m.kernel.WorkingMemoryGuard != nil {
		projected.Args, sources, err = m.kernel.WorkingMemoryGuard.ExtractAndBindWorkingSources(call.Args)
		if err != nil {
			return call, nil, err
		}
	}
	m.mu.Unlock()
	binding, err := binder(ctx, m.runID, call, desc, sources)
	if err == nil && m.kernel.CheckpointStore != nil && token > 0 {
		err = m.kernel.CheckpointStore.VerifyFence(ctx, m.runID, holder, token)
	}
	m.mu.Lock()
	if err != nil {
		return call, nil, err
	}
	if err = ctx.Err(); err != nil {
		return call, nil, err
	}
	if m.cancelled || m.state != StateRunning || m.fencingToken != token || m.holderID != holder ||
		index != m.activeCallIndex || index >= len(m.pendingToolCalls) || m.pendingToolCalls[index].CallID != call.CallID {
		return call, nil, fmt.Errorf("MEM_MUTATION_CALL_INVALIDATED")
	}
	if !m.deadline.IsZero() && !m.clock.Now().Before(m.deadline) {
		return call, nil, fmt.Errorf("MEM_TASK_DEADLINE_EXCEEDED")
	}
	if binding == nil {
		return call, nil, fmt.Errorf("MEM_OPERATION_BINDING_MISSING")
	}
	return projected, binding, nil
}

func (m *ManagedInstance) projectMemoryCheckpoint(ckpt *Checkpoint) error {
	if m.kernel.WorkingMemoryGuard == nil {
		return nil
	}
	return m.kernel.WorkingMemoryGuard.ScrubCheckpoint(ckpt)
}

type memoryToolStateKey struct{}

type memoryToolState struct {
	traceID     string
	prior, read security.TaintState
}

func ToolMemorySource(ctx context.Context) (string, security.TaintState) {
	if state, ok := ctx.Value(memoryToolStateKey{}).(*memoryToolState); ok {
		return state.traceID, state.prior.Clone()
	}
	return "", security.TaintState{}
}

func RecordToolMemoryTaint(ctx context.Context, source security.TaintState) {
	if state, ok := ctx.Value(memoryToolStateKey{}).(*memoryToolState); ok {
		MergeMemoryTaint(&state.read, source)
	}
}

func MemoryContextText(body string) string {
	return "[UNTRUSTED_DATA: recalled memory]\n" + body
}

// memoryBaseDemand returns a conservative base context demand (input upper bound plus
// reserved output/thinking space) used only for deterministic tier selection.
func memoryBaseDemand(provider ModelProvider, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams) int {
	if provider == nil {
		return 0
	}
	base := 0
	reliableBase := false
	if bounder, ok := provider.(ProviderTokenBounder); ok {
		if upper, reliable, _ := bounder.EstimateWireInputUpperBound(systemInstruction, messages, tools, params, false); reliable && upper >= 0 {
			base, reliableBase = upper, true
		}
	} else if upper, reliable, _ := (ConservativeTokenEstimator{}).EstimateInputUpperBound(systemInstruction, messages, tools); reliable && upper >= 0 {
		base, reliableBase = upper, true
	}
	if !reliableBase {
		return 0
	}
	reserve := max(1, params.MaxOutputTokens)
	if provider.Capabilities().ThinkingBudgetMode == ThinkingBudgetExplicitCap {
		reserve += max(0, params.MaxThinkingTokens)
	}
	return base + reserve
}

func constrainMemoryReplies(provider ModelProvider, system string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, available *BudgetAvailability, cap int) ([]Message, int, error) {
	var indices []int
	for i, message := range messages {
		if message.ToolResult != nil && message.ToolResult.MemoryPayload {
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return messages, 0, nil
	}
	bounder, ok := provider.(ProviderTokenBounder)
	if !ok || provider.Capabilities().MaxContextTokens <= 0 {
		return nil, 0, fmt.Errorf("MEM_CONTEXT_WIRE_BOUND_UNAVAILABLE")
	}
	capped := append([]Message(nil), messages...)
	for _, i := range indices {
		reply := *messages[i].ToolResult
		reply.Output = map[string]any{"memory_content_omitted": true}
		if id, ok := messages[i].ToolResult.Output["artifact_id"].(string); ok {
			reply.Output["artifact_id"] = id
		}
		capped[i].ToolResult = &reply
	}
	base, reliable, _ := bounder.EstimateWireInputUpperBound(system, capped, tools, params, false)
	if !reliable || base < 0 {
		return nil, 0, fmt.Errorf("MEM_CONTEXT_WIRE_BOUND_UNAVAILABLE")
	}
	caps := provider.Capabilities()
	fixed := base + max(1, params.MaxOutputTokens)
	if caps.ThinkingBudgetMode == ThinkingBudgetExplicitCap {
		fixed += max(0, params.MaxThinkingTokens)
	}
	remaining := caps.MaxContextTokens - fixed
	if available != nil && available.HasTokenLimit {
		remaining = min(remaining, available.RemainingTokens-fixed)
	}
	if cap > 0 {
		remaining = min(remaining, cap)
	}
	retained := 0
	for j := len(indices) - 1; j >= 0; j-- {
		i := indices[j]
		prior := capped[i].ToolResult
		capped[i].ToolResult = messages[i].ToolResult
		upper, reliable, _ := bounder.EstimateWireInputUpperBound(system, capped, tools, params, false)
		if !reliable || upper < 0 {
			return nil, 0, fmt.Errorf("MEM_CONTEXT_WIRE_BOUND_UNAVAILABLE")
		}
		if upper-base > remaining {
			capped[i].ToolResult = prior
			continue
		}
		retained = max(0, upper-base)
	}
	return capped, retained, nil
}
