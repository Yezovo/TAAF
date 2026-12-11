package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"taaf/registry"
	"taaf/security"
	"testing"
	"time"
)

type stubToolQuotaCommitter struct {
	mu         sync.Mutex
	limit      int
	confirmed  int
	pending    map[string]bool
	reconciled map[string]int
	seq        int
}

func newStubToolQuotaCommitter(limit int) *stubToolQuotaCommitter {
	return &stubToolQuotaCommitter{
		limit:      limit,
		pending:    make(map[string]bool),
		reconciled: make(map[string]int),
	}
}

func (c *stubToolQuotaCommitter) CanCommitToolCall() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.confirmed+len(c.pending) < c.limit
}

func (c *stubToolQuotaCommitter) ReserveToolCall() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.confirmed+len(c.pending) >= c.limit {
		return "", errors.New("quota exceeded")
	}
	c.seq++
	tok := fmt.Sprintf("tok-%d", c.seq)
	c.pending[tok] = true
	return tok, nil
}

func (c *stubToolQuotaCommitter) ConfirmToolCall(tokenID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[tokenID] {
		delete(c.pending, tokenID)
		c.confirmed++
	}
}

func (c *stubToolQuotaCommitter) RollbackToolCall(tokenID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, tokenID)
}

func (c *stubToolQuotaCommitter) ReconcileRunToolCalls(runID string, authoritativeDispatched int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if authoritativeDispatched > c.reconciled[runID] {
		c.reconciled[runID] = authoritativeDispatched
	}
	if authoritativeDispatched > c.confirmed {
		c.confirmed = authoritativeDispatched
	}
}

type stubModelGuard struct {
	mu           sync.Mutex
	clampedMax   int
	admitted     int
	settled      []ModelCallSettlementStatus
	lastParams   ModelParams
	rejectAdmit  error
}

func (g *stubModelGuard) AdmitModelCall(_ context.Context, _ string, _ ModelProvider, _ string, _ []Message, _ []registry.ComponentDescriptor, params ModelParams, _ bool) (ModelBudgetAdmission, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastParams = params
	if g.rejectAdmit != nil {
		return ModelBudgetAdmission{}, g.rejectAdmit
	}
	g.admitted++
	return ModelBudgetAdmission{
		ReservationID:      fmt.Sprintf("res-%d", g.admitted),
		ClampedMaxOutToken: g.clampedMax,
		ReservedSteps:      1,
	}, nil
}

func (g *stubModelGuard) SettleModelCall(_ string, status ModelCallSettlementStatus, _ UsageMetrics) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.settled = append(g.settled, status)
}

func TestG2OrchRuntime_ParentCancelAfterLeaseClaimBeforeModelInvoke(t *testing.T) {
	ctx := context.Background()
	clk := NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store, err := NewFileCheckpointStore(t.TempDir(), clk)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewMemoryAuditSink()

	toolCount := 0
	desc := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.demo.read", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "demo read", Capabilities: []string{"demo.read"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 50, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{
		desc.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			toolCount++
			return registry.ToolOutput{Data: map[string]any{"ok": true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step 1 executes one tool call then suspends after step 1.
	fp := NewFakeModelProvider("fake", []ModelResponse{
		{
			ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.demo.read", Args: map[string]any{}}},
			Usage:     UsageMetrics{PromptTokens: 10, CandidatesTokens: 5, TotalTokens: 15},
		},
		{
			ToolCalls: []ToolCall{{CallID: "c2", Name: "tool.demo.read", Args: map[string]any{}}},
			Usage:     UsageMetrics{PromptTokens: 10, CandidatesTokens: 5, TotalTokens: 15},
		},
	})
	rt := NewHeadlessRuntime(reg, fp)
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	auth := StaticAuthorityProvider{}
	pol := EffectivePolicy{PolicyVersion: 1}
	pol.ContentDigest = security.ComputePolicyContentDigest(pol)

	res1 := rt.RunManaged(ctx, ManagedRunRequest{
		RunID:            "sub-cancel-before-model",
		ParentRunID:      "root-cancel-1",
		DelegationDepth:  1,
		SuspendAfterStep: 1,
		Task: TaskSpec{
			TaskID: "t1", Goal: "run", WorkspaceDir: t.TempDir(),
			Budget: BudgetConfig{MaxSteps: 5, MaxToolCalls: 5, TimeoutDuration: time.Minute},
		},
		Spec:   AgentSpec{SpecID: "s1", Group: "A2", Tools: []registry.ComponentDescriptor{desc}},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			PolicyEngine:      pe,
			AuditSink:         audit,
			CheckpointStore:   store,
			AuthorityProvider: auth,
			Clock:             clk,
		},
	})
	if res1.State != StateSuspended {
		t.Fatalf("expected SUSPENDED after step 1, got %s (%s)", res1.State, res1.ErrorMessage)
	}
	modelCallsBefore := fp.CallCount()
	toolCallsBefore := toolCount

	// Resume claims lease cleanly BEFORE parent cancel, then pauses at BeforeModelInvoke.
	enteredHook := make(chan struct{})
	releaseHook := make(chan struct{})
	done := make(chan ExecutionResult, 1)
	go func() {
		done <- rt.ResumeFromCheckpoint(ctx, ResumeRequest{
			RunID: "sub-cancel-before-model",
			Kernel: SecurityKernelConfig{
				PolicyEngine:      pe,
				AuditSink:         audit,
				CheckpointStore:   store,
				AuthorityProvider: auth,
				Clock:             clk,
				FaultHooks: &RuntimeFaultHooks{
					BeforeModelInvoke: func(_ context.Context, _ int) error {
						close(enteredHook)
						<-releaseHook
						return nil
					},
				},
			},
		})
	}()

	<-enteredHook
	// Publish authoritative parent cancel marker while resume holds lease and is paused before first Invoke.
	if err := store.MarkParentCancelled(ctx, "root-cancel-1", "PARENT_CANCELLED", clk.Now()); err != nil {
		t.Fatal(err)
	}
	close(releaseHook)

	res2 := <-done
	if res2.State != StateCancelled {
		t.Fatalf("expected CANCELLED on pre-model parent cancel, got %s (%s)", res2.State, res2.ErrorMessage)
	}
	if fp.CallCount()-modelCallsBefore != 0 {
		t.Fatalf("expected 0 model call delta after parent cancel, got %d", fp.CallCount()-modelCallsBefore)
	}
	if toolCount-toolCallsBefore != 0 {
		t.Fatalf("expected 0 tool call delta after parent cancel, got %d", toolCount-toolCallsBefore)
	}
}

func TestG2OrchRuntime_ModelGuardClampingAndToolQuotaCommitter(t *testing.T) {
	ctx := context.Background()
	clk := NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	desc := registry.ComponentDescriptor{
		SchemaVersion: "0.2", ComponentID: "tool.demo.echo", Version: "1.0.0",
		Type: registry.ComponentTypeTool, Status: registry.StatusActive,
		Summary: "echo", Capabilities: []string{"demo.echo"},
		IOContract:      registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 50, Idempotent: true},
		SecurityManifest: registry.SecurityManifest{
			ExternalSideEffects: "NONE", RiskLevel: "LOW",
		},
	}
	reg, err := registry.NewRegistry([]registry.ComponentDescriptor{desc}, map[string]registry.ToolHandler{
		desc.Ref(): func(_ context.Context, _ map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return registry.ToolOutput{Data: map[string]any{"echo": "ok"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fp := NewFakeModelProvider("fake", []ModelResponse{
		{
			ToolCalls: []ToolCall{{CallID: "c1", Name: "tool.demo.echo", Args: map[string]any{}}},
			Usage:     UsageMetrics{PromptTokens: 20, CandidatesTokens: 10, TotalTokens: 30},
		},
		{
			Text:  "done",
			Usage: UsageMetrics{PromptTokens: 20, CandidatesTokens: 10, TotalTokens: 30},
		},
	})
	rt := NewHeadlessRuntime(reg, fp)
	guard := &stubModelGuard{clampedMax: 77}
	committer := newStubToolQuotaCommitter(2)
	pol := EffectivePolicy{PolicyVersion: 1}
	pol.ContentDigest = security.ComputePolicyContentDigest(pol)

	res := rt.RunManaged(ctx, ManagedRunRequest{
		RunID:            "run-clamp-quota",
		DelegationDepth:  1,
		ModelBudgetGuard: guard,
		Task: TaskSpec{
			TaskID: "t-clamp", Goal: "echo", WorkspaceDir: t.TempDir(),
			Budget: BudgetConfig{MaxSteps: 4, MaxToolCalls: 2, TimeoutDuration: time.Minute},
		},
		Spec: AgentSpec{
			SpecID: "s1", Group: "A2",
			ModelParams: ModelParams{ModelID: "fake", MaxOutputTokens: 2048},
			Tools:       []registry.ComponentDescriptor{desc},
		},
		Policy: pol,
		Kernel: SecurityKernelConfig{
			Clock:              clk,
			ToolQuotaCommitter: committer,
		},
	})
	if res.State != StateCompleted {
		t.Fatalf("expected COMPLETED, got %s (%s)", res.State, res.ErrorMessage)
	}
	recorded := fp.RecordedParams()
	if len(recorded) != 2 || recorded[0].MaxOutputTokens != 77 || recorded[1].MaxOutputTokens != 77 {
		t.Fatalf("expected clamped MaxOutputTokens=77 forwarded to provider.Invoke, got %+v", recorded)
	}
	if committer.confirmed != 1 || len(committer.pending) != 0 {
		t.Fatalf("expected 1 confirmed tool call and 0 pending, got confirmed=%d pending=%d", committer.confirmed, len(committer.pending))
	}
	if len(res.ExecutedTools) != 1 || res.ExecutedTools[0].ToolID != "tool.demo.echo" {
		t.Fatalf("expected objective ExecutedTools recorded, got %+v", res.ExecutedTools)
	}
}

func TestG2OrchRuntime_UnderProvisionedUnionSetDiffAndConstraints(t *testing.T) {
	toolX := registry.ComponentDescriptor{ComponentID: "tool.x", Capabilities: []string{"cap.x"}}
	toolY := registry.ComponentDescriptor{ComponentID: "tool.y", Capabilities: []string{"cap.y"}}

	cfg := &UnderProvisionedConfig{
		Enabled:                  true,
		LogicalSubtaskID:         "sub-1",
		TaskExpectedCapabilities: []string{"cap.x", "cap.y"},
		RegistryCapabilityVocab:  map[string]bool{"cap.x": true, "cap.y": true},
	}

	// 1. Two tools together cover [cap.x, cap.y] -> union difference is empty -> REJECT.
	rep, reject := evaluateUnderProvisionedReport(cfg, []registry.ComponentDescriptor{toolX, toolY}, nil, map[string]any{
		"missing_capabilities": []any{"cap.x", "cap.y"},
		"reason":               "need both",
	})
	if rep != nil || !strings.Contains(reject, "already covered") {
		t.Fatalf("expected union coverage rejection, got rep=%+v reject=%q", rep, reject)
	}

	// 2. Only toolX mounted -> reporting [cap.x, cap.y] yields only delta [cap.y].
	rep, reject = evaluateUnderProvisionedReport(cfg, []registry.ComponentDescriptor{toolX}, nil, map[string]any{
		"missing_capabilities": []any{"cap.x", "cap.y"},
		"reason":               "missing y",
	})
	if reject != "" || rep == nil || len(rep.VerifiedMissingCapabilities) != 1 || rep.VerifiedMissingCapabilities[0] != "cap.y" {
		t.Fatalf("expected verified delta [cap.y], got rep=%+v reject=%q", rep, reject)
	}

	// 3. Unconstrained noisy tag rejected even with non-empty reason.
	rep, reject = evaluateUnderProvisionedReport(cfg, []registry.ComponentDescriptor{toolX}, nil, map[string]any{
		"missing_capabilities": []any{"noise.magic"},
		"reason":               "very persuasive free-text reason",
	})
	if rep != nil || !strings.Contains(reject, "trusted task relevance") {
		t.Fatalf("expected unconstrained noisy tag rejected, got rep=%+v reject=%q", rep, reject)
	}
}

func TestG2OrchRuntime_RecordSideEffectVerificationOnly_AllSixRows(t *testing.T) {
	ctx := context.Background()
	clk := NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	store, err := NewFileCheckpointStore(dir, clk)
	if err != nil {
		t.Fatal(err)
	}
	audit := security.NewMemoryAuditSink()
	reg, err := registry.NewRegistry(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := NewHeadlessRuntime(reg, NewFakeModelProvider("fake", nil))

	seedRun := func(runID, parentID string, deadline time.Time) {
		pol := EffectivePolicy{PolicyVersion: 1}
		pol.ContentDigest = security.ComputePolicyContentDigest(pol)
		ckpt := Checkpoint{
			RunID:       runID,
			ParentRunID: parentID,
			State:       StateUncertainSideEffect,
			Deadline:    deadline,
			Policy:      pol,
			PendingIntent: &PendingSideEffectIntent{
				IntentID:     "intent-" + runID,
				CallID:       "call-1",
				ToolID:       "tool.external.send_email",
				AuditEventID: "evt-1",
			},
		}
		saved, err := store.SaveInitial(ctx, ckpt, "init-holder", 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.ReleaseLease(ctx, runID, "init-holder", saved.Lease.FencingToken); err != nil {
			t.Fatal(err)
		}
	}

	kernel := SecurityKernelConfig{AuditSink: audit, CheckpointStore: store, Clock: clk}
	future := clk.Now().Add(time.Hour)

	// Row 1: Active + NOT_OBSERVED -> keeps PendingIntent, stays StateUncertainSideEffect.
	seedRun("row1", "p-active", future)
	r1 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row1", Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row1", Outcome: SideEffectNotObserved, VerifiedBy: "op"},
	})
	if r1.State != StateUncertainSideEffect || r1.PendingIntent == nil {
		t.Fatalf("Row 1 mismatch: state=%s intent=%+v err=%s", r1.State, r1.PendingIntent, r1.ErrorMessage)
	}

	// Row 3: Active + CONFIRMED_EXECUTED -> REJECTED (must use resume entry).
	r3 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row1", Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row1", Outcome: SideEffectConfirmedExecuted, VerifiedBy: "op"},
	})
	if r3.ExitReason != ExitFailed || !strings.Contains(r3.ErrorMessage, "ORCH_AUDIT_ONLY_REJECTED_ACTIVE_RECOVERABLE") {
		t.Fatalf("Row 3 expected rejection, got %+v", r3)
	}

	// Row 2: Active + ABORTED -> clears PendingIntent, StateCancelled, ResumeForbidden=true.
	r2 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row1", Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row1", Outcome: SideEffectAborted, VerifiedBy: "op"},
	})
	if r2.State != StateCancelled || r2.PendingIntent != nil {
		t.Fatalf("Row 2 mismatch: state=%s intent=%+v err=%s", r2.State, r2.PendingIntent, r2.ErrorMessage)
	}

	// Row 4 + Row 6 & Row 5: seed runs BEFORE parent cancel marker is published.
	seedRun("row46", "p-cancelled", future)
	seedRun("row5", "p-cancelled", future)
	if err := store.MarkParentCancelled(ctx, "p-cancelled", "USER_CANCEL", clk.Now()); err != nil {
		t.Fatal(err)
	}
	r4 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row46", ParentCancelled: true, Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row46", Outcome: SideEffectNotObserved, VerifiedBy: "op"},
	})
	if r4.State != StateCancelled || r4.PendingIntent == nil {
		t.Fatalf("Row 4 mismatch: state=%s intent=%+v err=%s", r4.State, r4.PendingIntent, r4.ErrorMessage)
	}
	r6 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row46", ParentCancelled: true, Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row46", Outcome: SideEffectConfirmedExecuted, VerifiedBy: "op"},
	})
	if r6.State != StateCancelled || r6.PendingIntent != nil {
		t.Fatalf("Row 6 mismatch: state=%s intent=%+v err=%s", r6.State, r6.PendingIntent, r6.ErrorMessage)
	}

	// Row 5: Parent cancelled + ABORTED -> clears PendingIntent, StateCancelled.
	r5 := rt.RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest{
		RunID: "row5", ParentCancelled: true, Kernel: kernel,
		Resolution: SideEffectResolution{IntentID: "intent-row5", Outcome: SideEffectAborted, VerifiedBy: "op"},
	})
	if r5.State != StateCancelled || r5.PendingIntent != nil {
		t.Fatalf("Row 5 mismatch: state=%s intent=%+v err=%s", r5.State, r5.PendingIntent, r5.ErrorMessage)
	}

	// Reopen from disk -> ClaimLatest permanently rejected.
	reopened, err := NewFileCheckpointStore(dir, clk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ClaimLatest(ctx, "row46", 0, "after-reopen", 30*time.Second); err == nil {
		t.Fatalf("expected ClaimLatest rejected after reopen on cancelled/audit-only run")
	}
}
