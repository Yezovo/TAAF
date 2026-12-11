package orchestrator

import (
	"context"
	"sync"
	"taaf/registry"
	"taaf/runtime"
	"testing"
	"time"
)

func TestBudgetLedger_FourBucketConservationAndInFlightProtection(t *testing.T) {
	rootBudget := runtime.BudgetConfig{
		MaxSteps:       10,
		MaxToolCalls:   6,
		MaxTotalTokens: 4000,
		MaxCostUSD:     0.10,
	}
	ledger := NewBudgetLedger(rootBudget, time.Now().Add(time.Minute), nil)

	fp := runtime.NewFakeModelProvider("m", nil)
	fp.SetPriceSheet(runtime.PriceSheet{ModelID: "m", InputPerMTokUSD: 1.0, OutputPerMTokUSD: 2.0})
	fp.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
		return 500, true, ""
	})

	// 1. Main Agent reserves in-flight model call: 500 input + 1000 max output = 1500 tokens.
	mainGuard := ledger.MainModelGuard()
	adm, err := mainGuard.AdmitModelCall(context.Background(), "main_agent", fp, "sys", nil, nil, runtime.ModelParams{MaxOutputTokens: 1000}, false)
	if err != nil {
		t.Fatalf("main AdmitModelCall failed: %v", err)
	}
	if adm.ReservedTokens != 1500 {
		t.Fatalf("expected 1500 reserved tokens, got %d", adm.ReservedTokens)
	}

	// While Main Agent call is in-flight (remaining allocatable = 2500), subtask requesting 3000 MUST be rejected.
	if _, err := ledger.ReserveSubtask("sub-too-big", &runtime.BudgetConfig{MaxSteps: 2, MaxToolCalls: 2, MaxTotalTokens: 3000, MaxCostUSD: 0.05}); err == nil {
		t.Fatalf("expected subtask reservation exceeding remaining allocatable during main in-flight to be rejected")
	}

	// Subtask requesting 2000 succeeds; remaining allocatable becomes 500.
	if _, err := ledger.ReserveSubtask("sub-1", &runtime.BudgetConfig{MaxSteps: 3, MaxToolCalls: 2, MaxTotalTokens: 2000, MaxCostUSD: 0.04}); err != nil {
		t.Fatalf("ReserveSubtask sub-1 failed: %v", err)
	}
	snap := ledger.Snapshot()
	if snap.MainInFlight.Tokens != 1500 || snap.ActiveSubtasksReserved.Tokens != 2000 || snap.RemainingAllocatable.Tokens != 500 {
		t.Fatalf("four-bucket conservation mismatch: %+v", snap)
	}

	// Main Agent settles with actual usage 600 tokens -> 900 tokens immediately refunded to root allocatable.
	mainGuard.SettleModelCall(adm.ReservationID, runtime.CallUsageKnown, runtime.UsageMetrics{
		PromptTokens: 400, CandidatesTokens: 200, TotalTokens: 600, EstimatedCostUSD: 0.0008,
	})
	snap = ledger.Snapshot()
	if snap.MainSettled.Tokens != 600 || snap.MainInFlight.Tokens != 0 || snap.RemainingAllocatable.Tokens != 1400 {
		t.Fatalf("post-main-settle conservation mismatch: %+v", snap)
	}

	// 2. Subtask 3-state settlement:
	//    (a) CallNotInvoked -> full refund (0 charged)
	//    (b) CallUsageKnown -> actual charged
	//    (c) CallUsageUnknown -> fail-closed max(actual, reserved) charged
	subGuard := ledger.SubtaskModelGuard("sub-1")
	admNotInv, err := subGuard.AdmitModelCall(context.Background(), "assembly:pick", fp, "sys", nil, nil, runtime.ModelParams{MaxOutputTokens: 200}, true)
	if err != nil {
		t.Fatal(err)
	}
	subGuard.SettleModelCall(admNotInv.ReservationID, runtime.CallNotInvoked, runtime.UsageMetrics{})

	admKnown, err := subGuard.AdmitModelCall(context.Background(), "assembly:pick", fp, "sys", nil, nil, runtime.ModelParams{MaxOutputTokens: 200}, true)
	if err != nil {
		t.Fatal(err)
	}
	subGuard.SettleModelCall(admKnown.ReservationID, runtime.CallUsageKnown, runtime.UsageMetrics{
		PromptTokens: 250, CandidatesTokens: 50, TotalTokens: 300, EstimatedCostUSD: 0.00035,
	})

	admUnk, err := subGuard.AdmitModelCall(context.Background(), "subagent", fp, "sys", nil, nil, runtime.ModelParams{MaxOutputTokens: 200}, false)
	if err != nil {
		t.Fatal(err)
	}
	subGuard.SettleModelCall(admUnk.ReservationID, runtime.CallUsageUnknown, runtime.UsageMetrics{})

	// Tool quota 2-phase commit: reserve + rollback = 0; reserve + confirm = 1; reconcile idempotent.
	qc := ledger.SubtaskToolQuotaCommitter("sub-1")
	tok1, err := qc.ReserveToolCall()
	if err != nil {
		t.Fatal(err)
	}
	qc.RollbackToolCall(tok1)
	tok2, err := qc.ReserveToolCall()
	if err != nil {
		t.Fatal(err)
	}
	qc.ConfirmToolCall(tok2)
	qc.ReconcileRunToolCalls("run-1", 1)

	// Settle sub-1: moves consumed (300 + 700 = 1000 tokens, 2 steps, 1 tool) to settledSubtasks & refunds unused 1000 tokens.
	asmU, execU, refunded := ledger.SettleSubtask("sub-1")
	if asmU.TotalTokens != 300 || execU.TotalTokens != 700 {
		t.Fatalf("unexpected usage split: asm=%+v exec=%+v", asmU, execU)
	}
	if refunded.MaxTotalTokens != 1000 || refunded.MaxToolCalls != 1 {
		t.Fatalf("unexpected refund: %+v", refunded)
	}
	snap = ledger.Snapshot()
	if snap.UnknownUsageCharged != 1 {
		t.Fatalf("expected UnknownUsageCharged=1, got %d", snap.UnknownUsageCharged)
	}
	totalAccounted := snap.MainSettled.Tokens + snap.MainInFlight.Tokens + snap.SettledSubtasks.Tokens + snap.ActiveSubtasksReserved.Tokens + snap.RemainingAllocatable.Tokens
	if totalAccounted != rootBudget.MaxTotalTokens {
		t.Fatalf("token conservation violated: accounted=%d root=%d snap=%+v", totalAccounted, rootBudget.MaxTotalTokens, snap)
	}
}

func TestBudgetLedger_ConcurrentRaceSafety(t *testing.T) {
	ledger := NewBudgetLedger(runtime.BudgetConfig{
		MaxSteps: 100, MaxToolCalls: 100, MaxTotalTokens: 100_000, MaxCostUSD: 10.0,
	}, time.Now().Add(time.Minute), nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		id := "sub-" + string(rune('a'+i))
		go func(subID string) {
			defer wg.Done()
			if _, err := ledger.ReserveSubtask(subID, &runtime.BudgetConfig{MaxSteps: 5, MaxToolCalls: 5, MaxTotalTokens: 5000, MaxCostUSD: 0.5}); err != nil {
				t.Errorf("ReserveSubtask %s failed: %v", subID, err)
				return
			}
			qc := ledger.SubtaskToolQuotaCommitter(subID)
			tok, err := qc.ReserveToolCall()
			if err == nil {
				qc.ConfirmToolCall(tok)
			}
			_ = ledger.Snapshot()
			ledger.SettleSubtask(subID)
		}(id)
	}
	wg.Wait()

	snap := ledger.Snapshot()
	if snap.ActiveSubtaskCount != 0 || snap.SettledSubtasks.ToolCalls != 8 {
		t.Fatalf("expected 0 active subtasks and 8 settled tool calls, got %+v", snap)
	}
}
