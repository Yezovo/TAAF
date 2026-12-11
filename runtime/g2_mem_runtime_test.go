package runtime

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

func TestG2MemBinderStopsBeforeApprovalAfterParentCancel(t *testing.T) {
	ctx := context.Background()
	clock := NewFakeClock(time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	checkpoints, err := NewFileCheckpointStore(t.TempDir(), clock)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := security.NewFileAuditSink(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	desc := registry.ComponentDescriptor{
		ComponentID: "sys.mem.fact_write", Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive, Summary: "test memory write",
		SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "PERSISTENT_WRITE", PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite, ScopeParam: "key"}}},
		IOContract:       registry.IOContract{InputSchema: map[string]any{"type": "object"}},
	}
	calls := 0
	primitives, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{desc.Ref(): func(context.Context, map[string]any, registry.ToolExecutionContext) (registry.ToolOutput, error) {
		calls++
		return registry.ToolOutput{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	business, err := registry.NewRegistry(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewFakeModelProvider("binder", []ModelResponse{{ToolCalls: []ToolCall{{CallID: "call", Name: desc.ComponentID, Args: map[string]any{"key": "target"}}}}})
	grants := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{Domain: security.DomainMemory, Action: security.ActionMemoryPersistentWrite}}}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	instance, err := NewHeadlessRuntime(business, provider).NewManagedInstance(ctx, ManagedRunRequest{
		RunID: "child", ParentRunID: "parent", Task: TaskSpec{TaskID: "child", DelegatableAuth: grants, Budget: BudgetConfig{MaxToolCalls: 2, TimeoutDuration: time.Minute}},
		InitialTaint: security.TaintState{Labels: []security.TaintLabel{security.TaintUntrustedData}},
		Spec:         AgentSpec{Tools: []registry.ComponentDescriptor{desc}}, Policy: EffectivePolicy{DirectExecutionPermissions: grants},
		Kernel: SecurityKernelConfig{Clock: clock, CheckpointStore: checkpoints, AuditSink: audit, KernelPrimitives: primitives, MemoryMutationBinder: func(context.Context, string, ToolCall, registry.ComponentDescriptor, []memory.WorkingMemorySourceRef) (*memory.MemoryMutationBinding, error) {
			close(entered)
			<-release
			return &memory.MemoryMutationBinding{OperationID: "bound"}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan ExecutionResult, 1)
	go func() { result <- instance.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("binder did not enter")
	}
	if err := checkpoints.MarkParentCancelled(ctx, "parent", "cancelled", clock.Now()); err != nil {
		t.Fatal(err)
	}
	close(release)
	var observed ExecutionResult
	select {
	case observed = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("binder did not exit")
	}
	if observed.State != StateCancelled || calls != 0 || observed.ToolCallsDispatched != 0 || observed.PendingApproval != nil {
		t.Fatalf("stale binder admitted approval or dispatch: state=%s calls=%d result=%+v", observed.State, calls, observed)
	}
	for _, event := range audit.Snapshot("child") {
		if event.Action == "TICKET_ISSUED" {
			t.Fatal("ticket issued after cancellation")
		}
	}
	if err = checkpoints.VerifyFence(ctx, "child", instance.holderID, instance.fencingToken); !errors.Is(err, ErrParentCancelled) && !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("unexpected fence state: %v", err)
	}
}
