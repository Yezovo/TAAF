package g2eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"taaf/registry"
	"taaf/runtime"
)

func ledgerManifest(t *testing.T, dir string, maxUSD float64, peaks, comparisons map[string]runtime.PriceSheet) BatchManifest {
	t.Helper()
	manifest := BatchManifest{
		BatchID: "batch-ledger-test", Mode: "fake", Hypotheses: []string{"HYP-03", "HYP-04"},
		Repeats: 1, CreatedAt: time.Now().UTC(), MaxUSD: maxUSD,
		WeightTable: DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds(),
		PeakPrices: peaks, ComparisonPrices: comparisons,
	}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func ledgerProvider(id string, caps runtime.ModelCapabilities, prices runtime.PriceSheet, outputTokens int, wireBound int) *runtime.FakeModelProvider {
	provider := runtime.NewFakeModelProvider(id, []runtime.ModelResponse{{
		Text: "ok", Usage: runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 10, TotalTokens: 110},
	}})
	provider.SetCapabilities(caps)
	provider.SetPriceSheet(prices)
	provider.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
		return wireBound, true, ""
	})
	return provider
}

func defaultLedgerCaps() runtime.ModelCapabilities {
	return runtime.ModelCapabilities{
		ToolCalling: true, StructuredOutput: true, MaxContextTokens: 10_000_000,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true,
	}
}

func TestLedgerConcurrentBudgetAtMostOneOutbound(t *testing.T) {
	t.Run("simultaneous_reservation_admits_one", func(t *testing.T) {
		dir := t.TempDir()
		peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
		manifest := ledgerManifest(t, dir, 2.0, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
		ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
		if err != nil {
			t.Fatal(err)
		}
		type attempt struct {
			reservation Reservation
			err         error
		}
		results := make(chan attempt, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 1_000_000, 1_000_000)
				<-start
				reservation, err := ledger.AdmitAndReserve(context.Background(), ReserveRequest{
					ReservationID: fmt.Sprintf("simultaneous-%d", i), TrialID: fmt.Sprintf("trial-%d", i),
					Group: "A1", Stage: "execution", Provider: provider,
					Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 1_000_000}})
				results <- attempt{reservation: reservation, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		var admitted []Reservation
		capErrors := 0
		for result := range results {
			switch {
			case result.err == nil:
				admitted = append(admitted, result.reservation)
			case errors.Is(result.err, ErrBatchBudgetCapExceeded):
				capErrors++
			default:
				t.Fatalf("unexpected concurrent reservation outcome: %v", result.err)
			}
		}
		if len(admitted) != 1 || capErrors != 1 {
			t.Fatalf("concurrent reservations admitted %d (cap errors %d), want exactly one", len(admitted), capErrors)
		}
		// The cap breach sets BATCH_STOP before the winner can dispatch.
		if err := ledger.AcquireDispatchPermit(context.Background(), admitted[0].ID); !errors.Is(err, ErrBatchBlocked) {
			t.Fatalf("winner dispatched after a concurrent cap breach: %v", err)
		}
		state, err := ledger.State()
		if err != nil {
			t.Fatal(err)
		}
		if !state.BatchBlocked || state.EvidenceGap {
			t.Fatalf("budget cap did not trigger BATCH_STOP cleanly: %+v", state)
		}
	})

	t.Run("in_flight_peak_blocks_second_outbound", func(t *testing.T) {
		dir := t.TempDir()
		peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
		manifest := ledgerManifest(t, dir, 2.0, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
		ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		newProvider := func() *runtime.FakeModelProvider {
			provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 1_000_000, 1_000_000)
			provider.SetInvokeHook(func(context.Context, string, []runtime.Message, []registry.ComponentDescriptor,
				runtime.ModelParams, bool) (runtime.ModelResponse, error, bool) {
				calls.Add(1)
				return runtime.ModelResponse{}, nil, false
			})
			return provider
		}
		first, err := ledger.AdmitAndReserve(context.Background(), ReserveRequest{ReservationID: "in-flight-1",
			TrialID: "trial-1", Group: "A1", Stage: "execution", Provider: newProvider(),
			Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 1_000_000}})
		if err != nil {
			t.Fatal(err)
		}
		if err := ledger.AcquireDispatchPermit(context.Background(), first.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := newProvider().Invoke(context.Background(), "sys", []runtime.Message{{Role: "user", Text: "go"}},
			nil, runtime.ModelParams{MaxOutputTokens: 1_000_000}, false); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 1 {
			t.Fatalf("first outbound calls = %d", calls.Load())
		}
		_, err = ledger.AdmitAndReserve(context.Background(), ReserveRequest{ReservationID: "in-flight-2",
			TrialID: "trial-2", Group: "A1", Stage: "execution", Provider: newProvider(),
			Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 1_000_000}})
		if !errors.Is(err, ErrBatchBudgetCapExceeded) {
			t.Fatalf("second reservation was not blocked by the in-flight peak: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("second call went outbound despite the in-flight peak: %d", calls.Load())
		}
	})
}

func TestLedgerBatchStopReleasesUnstartedReservation(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 2.0, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "res-1", TrialID: "t1", Group: "A1", Stage: "execution",
		Provider: ledgerProvider("tier-a", defaultLedgerCaps(), peak, 1_000_000, 1_000_000),
		Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 1_000_000}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "res-2", TrialID: "t2", Group: "A1", Stage: "execution",
		Provider: ledgerProvider("tier-a", defaultLedgerCaps(), peak, 1_000_000, 1_000_000),
		Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 1_000_000}})
	if !errors.Is(err, ErrBatchBudgetCapExceeded) {
		t.Fatalf("expected budget cap, got %v", err)
	}
	if err := ledger.AcquireDispatchPermit(ctx, first.ID); !errors.Is(err, ErrBatchBlocked) {
		t.Fatalf("blocked permit was not rejected: %v", err)
	}
	events, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	released := false
	for _, event := range events {
		if event.EventType == SpendEventReleaseNotSent && event.ReservationID == first.ID && event.NotSentProof != nil {
			released = true
		}
	}
	if !released {
		t.Fatalf("reservation was not released with proof: %+v", events)
	}
	if err := ledger.AcquireDispatchPermit(ctx, first.ID); !errors.Is(err, ErrBatchBlocked) {
		t.Fatalf("released reservation regained permit: %v", err)
	}
}

func TestLedgerFailClosedBounds(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		caps     runtime.ModelCapabilities
		params   runtime.ModelParams
		wire     int
		reliable bool
	}{
		{"default_thinking_unknown", runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 1_000_000,
			DefaultThinking: runtime.DefaultThinkingUnknown, ThinkingBudgetMode: runtime.ThinkingBudgetUnsupported}, runtime.ModelParams{MaxOutputTokens: 10}, 100, true},
		{"unreliable_wire", defaultLedgerCaps(), runtime.ModelParams{MaxOutputTokens: 10}, 0, false},
		{"zero_max_output", defaultLedgerCaps(), runtime.ModelParams{MaxOutputTokens: 0}, 100, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
			manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
			ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			provider := ledgerProvider("tier-a", tc.caps, peak, tc.params.MaxOutputTokens, tc.wire)
			if !tc.reliable {
				provider.SetWireBoundFunc(func(string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (int, bool, string) {
					return 0, false, "unreliable"
				})
			}
			provider.SetInvokeHook(func(context.Context, string, []runtime.Message, []registry.ComponentDescriptor, runtime.ModelParams, bool) (runtime.ModelResponse, error, bool) {
				calls.Add(1)
				return runtime.ModelResponse{}, nil, false
			})
			guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: tc.name, Group: "A1"}
			if _, err := guarded.Invoke(ctx, "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil, tc.params, false); err == nil {
				t.Fatal("fail-closed admission unexpectedly passed")
			}
			if calls.Load() != 0 {
				t.Fatalf("provider was invoked %d times", calls.Load())
			}
		})
	}
}

func TestLedgerPeakPricingAndDynamicReserve(t *testing.T) {
	dir := t.TempDir()
	fast := runtime.PriceSheet{ModelID: "tier-fast", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	large := runtime.PriceSheet{ModelID: "tier-large", InputPerMTokUSD: 3.0, CachedInputPerMTok: 0.03, OutputPerMTokUSD: 12.0}
	manifest := ledgerManifest(t, dir, 1000, map[string]runtime.PriceSheet{"tier-fast": fast, "tier-large": large},
		map[string]runtime.PriceSheet{"tier-fast": fast, "tier-large": large})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, provider := range []*runtime.FakeModelProvider{
		ledgerProvider("tier-fast", defaultLedgerCaps(), fast, 100, 1000),
		ledgerProvider("tier-large", defaultLedgerCaps(), large, 100, 1000),
	} {
		reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{
			ReservationID: fmt.Sprintf("tier-%d", i), TrialID: "tier", Group: "A1", Stage: "execution",
			Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
			Params: runtime.ModelParams{MaxOutputTokens: 100},
		})
		if err != nil {
			t.Fatal(err)
		}
		if reservation.WireInputUpperTok != 1000 || reservation.ThinkingUpperTok != 0 ||
			reservation.ReservedTokens != 1100 || reservation.MaxOutputTokens != 100 {
			t.Fatalf("unexpected reservation accounting: %+v", reservation)
		}
	}
	events, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	var fastUSD, largeUSD float64
	for _, event := range events {
		if event.EventType != SpendEventReserve {
			continue
		}
		switch event.ModelID {
		case "tier-fast":
			fastUSD = event.PeakReserveUSD
		case "tier-large":
			largeUSD = event.PeakReserveUSD
		}
	}
	if fastUSD <= 0 || largeUSD <= fastUSD*5 {
		t.Fatalf("peak pricing was not differentiated: fast=%v large=%v", fastUSD, largeUSD)
	}
	// A truncated retry with doubled output must recompute a larger reservation.
	retry, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "retry", TrialID: "tier", Group: "A1",
		Provider: ledgerProvider("tier-fast", defaultLedgerCaps(), fast, 200, 1000),
		Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 200}})
	if err != nil {
		t.Fatal(err)
	}
	if retry.MaxOutputTokens != 200 || retry.ReservedTokens != 1200 {
		t.Fatalf("retry reservation was not recomputed: %+v", retry)
	}
}

func TestLedgerCrashBreakpointConservation(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
	request := ReserveRequest{ReservationID: "crash-a", TrialID: "crash", Group: "A1", Stage: "execution",
		Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}}
	first, err := ledger.AdmitAndReserve(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := reopened.Summary()
	if err != nil || summary.UnsettledConservativeUpperBoundUSD < first.PeakReserveUSD {
		t.Fatalf("breakpoint A lost the reservation: %+v %v", summary, err)
	}
	if _, err := reopened.ReleaseUnstartedReservation(ctx, first.ID, "recovery", "crash before permit"); err != nil {
		t.Fatal(err)
	}
	if err := reopened.AcquireDispatchPermit(ctx, first.ID); !errors.Is(err, ErrBatchBlocked) && !errors.Is(err, ErrInvalidReservationState) {
		t.Fatalf("released reservation regained outbound eligibility: %v", err)
	}

	// Breakpoint B: DISPATCH_PERMITTED without SETTLE keeps the peak upper bound.
	second, err := reopened.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "crash-b", TrialID: "crash", Group: "A1",
		Stage: "execution", Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
		Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.AcquireDispatchPermit(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	third, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := third.ReleaseUnstartedReservation(ctx, second.ID, "recovery", "cannot release permitted"); !errors.Is(err, ErrAlreadyDispatchPermitted) {
		t.Fatalf("permitted reservation was released: %v", err)
	}
	summary, err = third.Summary()
	if err != nil || summary.UnsettledConservativeUpperBoundUSD < second.PeakReserveUSD {
		t.Fatalf("breakpoint B lost the peak bound: %+v %v", summary, err)
	}
}

func TestLedgerSealIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
	reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "sealed-res", TrialID: "seal", Group: "A1",
		Stage: "execution", Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
		Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.SealBatch(ctx, "COMPLETED_ALL"); err != nil {
		t.Fatal(err)
	}
	if err := ledger.SealBatch(ctx, "COMPLETED_ALL"); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("second seal did not return ErrBatchSealed: %v", err)
	}
	hashes := map[string]string{}
	for _, name := range []string{"manifest.json", "spend_ledger.jsonl", "trials.jsonl", "batch_state.json"} {
		hash, err := fileSHA(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		hashes[name] = hash
	}
	if _, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "after-seal", TrialID: "seal", Group: "A1",
		Stage: "execution", Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
		Params: runtime.ModelParams{MaxOutputTokens: 100}}); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("admission after seal: %v", err)
	}
	if err := ledger.AcquireDispatchPermit(ctx, reservation.ID); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("permit after seal: %v", err)
	}
	if err := ledger.AppendTrial(ctx, TrialRecord{TrialID: "after-seal"}); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("trial after seal: %v", err)
	}
	for name, want := range hashes {
		got, err := fileSHA(filepath.Join(dir, name))
		if err != nil || got != want {
			t.Fatalf("%s changed after seal: %s -> %s (%v)", name, want, got, err)
		}
	}
}

func TestLedgerSharedAssemblyDeduplication(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Three calls belong to the same shared assembly (e.g. A1, A2, and a truncation
	// retry). Their costs must be summed under one deduplicated assembly ID.
	for _, trialID := range []string{"shared-A1", "shared-A2", "shared-retry"} {
		provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
		guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: trialID,
			PairID: "pair", Group: "SHARED_ASSEMBLY", SharedAssemblyID: "assembly-1", Stage: "assembly"}
		if _, err := guarded.Invoke(ctx, "sys", []runtime.Message{{Role: "user", Text: "go"}},
			nil, runtime.ModelParams{MaxOutputTokens: 100}, true); err != nil {
			t.Fatal(err)
		}
	}
	summary, err := ledger.Summary()
	if err != nil {
		t.Fatal(err)
	}
	perCall := peak.ComputeCost(runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 10, TotalTokens: 110})
	wantShared := perCall * 3
	if summary.DeduplicatedSharedAssemblyCount != 1 || math.Abs(summary.SharedAssemblySettledUSD-wantShared) > 1e-12 ||
		summary.ConfirmedSettledUSD < wantShared {
		t.Fatalf("shared assembly calls were not accumulated under one ID: %+v (want %.12f)", summary, wantShared)
	}
}

func TestLedgerGuardedProviderStageIsolation(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, stage := range []string{"seed", "read"} {
		provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
		guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "multi-stage-trial",
			PairID: "multi-stage-trial", Hypothesis: "HYP-04", Group: "Full", Stage: stage}
		if _, err := guarded.Invoke(ctx, "sys", []runtime.Message{{Role: "user", Text: "go"}},
			nil, runtime.ModelParams{MaxOutputTokens: 100}, false); err != nil {
			t.Fatal(err)
		}
	}
	events, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, event := range events {
		if event.EventType != SpendEventReserve {
			continue
		}
		if seen[event.ReservationID] {
			t.Fatalf("stage calls collided on reservation ID %q", event.ReservationID)
		}
		seen[event.ReservationID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("expected two distinct reservations, got %d: %v", len(seen), seen)
	}
	summary, err := ledger.Summary()
	if err != nil {
		t.Fatal(err)
	}
	perCall := peak.ComputeCost(runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 10, TotalTokens: 110})
	if math.Abs(summary.ConfirmedSettledUSD-perCall*2) > 1e-12 {
		t.Fatalf("stage costs were not both counted: %+v (want %.12f)", summary, perCall*2)
	}
}

func TestLedgerRejectsDuplicateReservationID(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 2.0, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	type attempt struct {
		reservation Reservation
		err         error
	}
	results := make(chan attempt, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
			<-start
			reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "duplicate-reservation",
				TrialID: fmt.Sprintf("trial-%d", i), Group: "A1", Stage: "execution", Provider: provider,
				Messages: []runtime.Message{{Role: "user", Text: fmt.Sprintf("call-%d", i)}},
				Params:   runtime.ModelParams{MaxOutputTokens: 100}})
			results <- attempt{reservation: reservation, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	var admitted []Reservation
	duplicates := 0
	for result := range results {
		switch {
		case result.err == nil:
			admitted = append(admitted, result.reservation)
		case errors.Is(result.err, ErrDuplicateReservation):
			duplicates++
		default:
			t.Fatalf("unexpected duplicate-reservation outcome: %v", result.err)
		}
	}
	if len(admitted) != 1 || duplicates != 1 {
		t.Fatalf("same-ID concurrent reservations admitted %d (duplicates %d), want exactly one", len(admitted), duplicates)
	}
	if err := ledger.AcquireDispatchPermit(ctx, admitted[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Settle(ctx, admitted[0].ID, runtime.ModelResponse{ActualModel: "tier-a",
		Usage: runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 10, TotalTokens: 110}}, nil); err != nil {
		t.Fatal(err)
	}
	before, err := ledger.Summary()
	if err != nil {
		t.Fatal(err)
	}
	eventsBefore, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	// A settled reservation ID must remain unusable for a later call.
	if _, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "duplicate-reservation", TrialID: "trial-late",
		Group: "A1", Stage: "execution", Provider: ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000),
		Messages: []runtime.Message{{Role: "user", Text: "late"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}}); !errors.Is(err, ErrDuplicateReservation) {
		t.Fatalf("settled reservation ID was reused: %v", err)
	}
	eventsAfter, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	if len(eventsAfter) != len(eventsBefore) {
		t.Fatalf("duplicate reservation appended events: %d -> %d", len(eventsBefore), len(eventsAfter))
	}
	after, err := ledger.Summary()
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(after.ConfirmedSettledUSD-before.ConfirmedSettledUSD) > 1e-12 || after.ConfirmedSettledUSD <= 0 {
		t.Fatalf("duplicate reservation changed settled cost: before=%+v after=%+v", before, after)
	}
	if after.ConfirmedSettledUSD > manifest.MaxUSD+1e-12 {
		t.Fatalf("settled cost exceeded the batch cap: %+v", after)
	}
	reserves := 0
	for _, event := range eventsAfter {
		if event.EventType == SpendEventReserve && event.ReservationID == "duplicate-reservation" {
			reserves++
		}
	}
	if reserves != 1 {
		t.Fatalf("duplicate reservation produced %d RESERVE events, want 1", reserves)
	}
}

func TestLedgerDuplicateReservationAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 2.0, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	first, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	request := ReserveRequest{ReservationID: "cross-instance", TrialID: "trial-1", Group: "A1", Stage: "execution",
		Provider: ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000),
		Messages: []runtime.Message{{Role: "user", Text: "first"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}}
	reservation, err := first.AdmitAndReserve(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AcquireDispatchPermit(ctx, reservation.ID); err != nil {
		t.Fatal(err)
	}
	if err := first.Settle(ctx, reservation.ID, runtime.ModelResponse{ActualModel: "tier-a",
		Usage: runtime.UsageMetrics{PromptTokens: 100, CandidatesTokens: 10, TotalTokens: 110}}, nil); err != nil {
		t.Fatal(err)
	}
	before, err := first.Summary()
	if err != nil {
		t.Fatal(err)
	}
	request.TrialID = "trial-2"
	request.Messages = []runtime.Message{{Role: "user", Text: "second"}}
	if _, err := second.AdmitAndReserve(ctx, request); !errors.Is(err, ErrDuplicateReservation) {
		t.Fatalf("second ledger instance reused reservation ID: %v", err)
	}
	// The second instance's batch lock reload must also see only one RESERVE.
	events, err := second.Events()
	if err != nil {
		t.Fatal(err)
	}
	reserves := 0
	for _, event := range events {
		if event.EventType == SpendEventReserve && event.ReservationID == "cross-instance" {
			reserves++
		}
	}
	after, err := second.Summary()
	if err != nil {
		t.Fatal(err)
	}
	if reserves != 1 || after.ConfirmedSettledUSD != before.ConfirmedSettledUSD || after.ConfirmedSettledUSD > manifest.MaxUSD {
		t.Fatalf("duplicate cross-instance reserve changed conservation: reserves=%d before=%+v after=%+v", reserves, before, after)
	}
}

func TestSpendLedgerIntegrityErrors(t *testing.T) {
	events := []SpendEvent{
		{Seq: 1, EventType: SpendEventReserve, ReservationID: "r1"},
		{Seq: 2, EventType: SpendEventReserve, ReservationID: "r1"},
		{Seq: 3, EventType: SpendEventDispatchPermitted, ReservationID: "unknown"},
		{Seq: 4, EventType: SpendEventSettle, ReservationID: "r1"},
	}
	errs := spendLedgerIntegrityErrors(events)
	joined := fmt.Sprint(errs)
	for _, want := range []string{"duplicates RESERVE", "permits reservation", "settles reservation"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("integrity errors %v missing %q", errs, want)
		}
	}
}

// TestLedgerHelperProcess is the child entry point for the companion-file evidence gap test.
func TestLedgerHelperProcess(t *testing.T) {
	phase := os.Getenv("TAAF_LEDGER_PHASE")
	if phase == "" {
		t.Skip("helper process only")
	}
	dir := os.Getenv("TAAF_LEDGER_DIR")
	manifestData, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest BatchManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatalf("helper ledger: %v", err)
	}
	peak := manifest.PeakPrices["tier-a"]
	provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
	ctx := context.Background()
	switch phase {
	case "reserve":
		if _, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "child-res", TrialID: "child", Group: "A1",
			Stage: "execution", Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
			Params: runtime.ModelParams{MaxOutputTokens: 100}}); err != nil {
			t.Fatalf("reserve: %v", err)
		}
	case "permit":
		if err := ledger.AcquireDispatchPermit(ctx, "child-res"); errors.Is(err, ErrBatchBlocked) || errors.Is(err, ErrBatchEvidenceGap) {
			os.Exit(5)
		} else if err != nil {
			t.Fatalf("permit: %v", err)
		}
	case "settle-b-crash":
		receivedPath := os.Getenv("TAAF_LEDGER_RECEIVED")
		var requests int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			count := atomic.AddInt32(&requests, 1)
			_ = os.WriteFile(receivedPath, []byte(fmt.Sprint(count)), 0o600)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"local","model":"b-crash","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
		}))
		defer server.Close()
		prices := manifest.PeakPrices["b-crash"]
		provider := runtime.NewOpenAICompatProvider(server.URL, "test-key", "b-crash", 100000, prices)
		guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "b-crash-trial",
			Group: "A1", Stage: "execution"}
		guarded.AfterInvokeBeforeSettle = func() { os.Exit(9) }
		_, _ = guarded.Invoke(ctx, "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil,
			runtime.ModelParams{MaxOutputTokens: 64}, false)
		t.Fatal("invoke returned after the simulated post-outbound crash")
	default:
		t.Fatalf("unknown phase %q", phase)
	}
}

func onlineLedgerFixture(t *testing.T, model string, maxUSD float64) (*AtomicSpendLedger, runtime.PriceSheet) {
	t.Helper()
	dir := t.TempDir()
	price := runtime.PriceSheet{ModelID: model, InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, maxUSD, map[string]runtime.PriceSheet{model: price},
		map[string]runtime.PriceSheet{model: price})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	return ledger, price
}

func TestLedgerOnlineModelDriftBlocksBatch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"local","model":"different-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	}))
	defer server.Close()
	ledger, price := onlineLedgerFixture(t, "expected-model", 100)
	provider := runtime.NewOpenAICompatProvider(server.URL, "test-key", "expected-model", 100000, price)
	guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "drift", Group: "A1", Stage: "execution"}
	if _, err := guarded.Invoke(context.Background(), "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil,
		runtime.ModelParams{MaxOutputTokens: 64}, false); err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("expected one real outbound request, got %d", requests.Load())
	}
	state, err := ledger.State()
	if err != nil {
		t.Fatal(err)
	}
	if !state.BatchBlocked || !strings.Contains(state.BatchBlockReason, "drifted") {
		t.Fatalf("model drift did not block the batch: %+v", state)
	}
}

func TestLedgerOnlineTransportUnknownUsageKeepsPeak(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("response writer does not support hijacking")
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}))
	defer server.Close()
	ledger, price := onlineLedgerFixture(t, "transport-model", 100)
	provider := runtime.NewOpenAICompatProvider(server.URL, "test-key", "transport-model", 100000, price)
	guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "transport", Group: "A1", Stage: "execution"}
	_, err := guarded.Invoke(context.Background(), "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil,
		runtime.ModelParams{MaxOutputTokens: 64}, false)
	if err == nil {
		t.Fatal("transport interruption unexpectedly succeeded")
	}
	summary, err := ledger.Summary()
	if err != nil {
		t.Fatal(err)
	}
	if summary.ConfirmedSettledUSD != 0 || summary.UnsettledConservativeUpperBoundUSD <= 0 || !summary.BatchBlocked {
		t.Fatalf("unknown transport usage was not kept conservative: %+v", summary)
	}
}

func TestLedgerOnlinePeakCapZeroOutbound(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"local","model":"cap-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	}))
	defer server.Close()
	ledger, price := onlineLedgerFixture(t, "cap-model", 0.000001)
	provider := runtime.NewOpenAICompatProvider(server.URL, "test-key", "cap-model", 100000, price)
	guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "cap", Group: "A1", Stage: "execution"}
	if _, err := guarded.Invoke(context.Background(), "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil,
		runtime.ModelParams{MaxOutputTokens: 64}, false); err == nil {
		t.Fatal("peak-cap rejection unexpectedly invoked the model")
	}
	if requests.Load() != 0 {
		t.Fatalf("outbound request escaped the peak cap: %d", requests.Load())
	}
	state, err := ledger.State()
	if err != nil || !state.BatchBlocked {
		t.Fatalf("peak cap did not block the batch: %+v %v", state, err)
	}
}

func TestLedgerOnlineFaultSealReplayConsistent(t *testing.T) {
	cases := []struct {
		name         string
		maxUSD       float64
		handler      func(requests *atomic.Int32) http.HandlerFunc
		wantInvokeOK bool
		wantRequests int32
	}{
		{name: "model_drift", maxUSD: 100, wantInvokeOK: true, wantRequests: 1,
			handler: func(requests *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, `{"id":"local","model":"drifted-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				}
			}},
		{name: "transport_unknown_usage", maxUSD: 100, wantInvokeOK: false, wantRequests: 1,
			handler: func(requests *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					hijacker, ok := w.(http.Hijacker)
					if !ok {
						t.Fatal("response writer does not support hijacking")
					}
					conn, _, err := hijacker.Hijack()
					if err != nil {
						t.Fatal(err)
					}
					_ = conn.Close()
				}
			}},
		{name: "peak_cap", maxUSD: 0.000001, wantInvokeOK: false, wantRequests: 0,
			handler: func(requests *atomic.Int32) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, `{"id":"local","model":"online-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				}
			}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			price := runtime.PriceSheet{ModelID: "online-model", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
			manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
			manifest.MaxUSD = tc.maxUSD
			manifest.PeakPrices = map[string]runtime.PriceSheet{"online-model": price}
			manifest.ComparisonPrices = map[string]runtime.PriceSheet{"online-model": price}
			if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
				t.Fatal(err)
			}
			ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			server := httptest.NewServer(tc.handler(&requests))
			defer server.Close()
			provider := runtime.NewOpenAICompatProvider(server.URL, "test-key", "online-model", 100000, price)
			guarded := &LedgerGuardedProvider{Ledger: ledger, Provider: provider, TrialID: "online-fault",
				Hypothesis: "HYP-03", Group: "A1", Stage: "execution"}
			_, invokeErr := guarded.Invoke(context.Background(), "sys", []runtime.Message{{Role: "user", Text: "go"}}, nil,
				runtime.ModelParams{MaxOutputTokens: 64}, false)
			if (invokeErr == nil) != tc.wantInvokeOK {
				t.Fatalf("invoke error = %v, want ok=%t", invokeErr, tc.wantInvokeOK)
			}
			if requests.Load() != tc.wantRequests {
				t.Fatalf("outbound requests = %d, want %d", requests.Load(), tc.wantRequests)
			}
			state, err := ledger.State()
			if err != nil || !state.BatchBlocked {
				t.Fatalf("online fault did not block the batch: %+v %v", state, err)
			}
			summary, err := ledger.Summary()
			if err != nil {
				t.Fatal(err)
			}
			if summary.TotalConservativeLedgerUSD != summary.ConfirmedSettledUSD+summary.UnsettledConservativeUpperBoundUSD {
				t.Fatalf("conservative ledger total is inconsistent: %+v", summary)
			}
			if tc.name == "peak_cap" {
				if summary.ConfirmedSettledUSD != 0 || summary.UnsettledConservativeUpperBoundUSD != 0 {
					t.Fatalf("peak-cap rejection should produce no spend: %+v", summary)
				}
			} else {
				if summary.UnsettledConservativeUpperBoundUSD <= 0 && summary.ConfirmedSettledUSD <= 0 {
					t.Fatalf("faulted call left no conservative spend record: %+v", summary)
				}
			}
			if err := ledger.SealBatch(context.Background(), "CONTROLLED_EARLY_STOP"); err != nil {
				t.Fatal(err)
			}
			sealedState, err := ledger.State()
			if err != nil {
				t.Fatal(err)
			}
			events, err := ledger.Events()
			if err != nil {
				t.Fatal(err)
			}
			initial := EvaluateBatch(manifest, &sealedState, nil, events, nil)
			if initial.Hypotheses[0].Code != VerdictInsufficientEvidence || initial.EvidenceGap {
				t.Fatalf("sealed online fault should be level-3 insufficient evidence: %+v gap=%t", initial.Hypotheses[0], initial.EvidenceGap)
			}
			replayed, err := ReplayBatch(dir)
			if err != nil {
				t.Fatal(err)
			}
			if replayed.Hypotheses[0].Code != initial.Hypotheses[0].Code || replayed.EvidenceGap != initial.EvidenceGap {
				t.Fatalf("replay diverged from sealed report: initial=%+v replay=%+v", initial.Hypotheses[0], replayed.Hypotheses[0])
			}
			if err := ledger.AppendTrial(context.Background(), TrialRecord{TrialID: "late"}); !errors.Is(err, ErrBatchSealed) {
				t.Fatalf("sealed ledger accepted a late trial: %v", err)
			}
			if err := ledger.SealBatch(context.Background(), "COMPLETED_ALL"); !errors.Is(err, ErrBatchSealed) {
				t.Fatalf("sealed ledger accepted a second seal: %v", err)
			}
		})
	}
}

func TestLedgerRealOutboundBeforeSettleCrashKeepsPeak(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "b-crash", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"b-crash": peak},
		map[string]runtime.PriceSheet{"b-crash": peak})
	receivedPath := filepath.Join(dir, "received.txt")
	cmd := exec.Command(os.Args[0], "-test.run=TestLedgerHelperProcess", "-test.v")
	cmd.Env = append(os.Environ(), "TAAF_LEDGER_PHASE=settle-b-crash", "TAAF_LEDGER_DIR="+dir,
		"TAAF_LEDGER_RECEIVED="+receivedPath)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 9 {
		t.Fatalf("helper exit = %v, want 9\n%s", err, output)
	}
	received, err := os.ReadFile(receivedPath)
	if err != nil || string(received) != "1" {
		t.Fatalf("outbound receiver count = %q (%v), want exactly 1", received, err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	events, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	reservationID := ""
	permits, settles := 0, 0
	for _, event := range events {
		if event.TrialID != "b-crash-trial" && event.ReservationID == "" {
			continue
		}
		if event.EventType == SpendEventReserve && event.TrialID == "b-crash-trial" {
			reservationID = event.ReservationID
		}
		if event.EventType == SpendEventDispatchPermitted {
			permits++
		}
		if event.EventType == SpendEventSettle {
			settles++
		}
	}
	if reservationID == "" || permits != 1 || settles != 0 {
		t.Fatalf("breakpoint B ledger state: reservation=%q permits=%d settles=%d", reservationID, permits, settles)
	}
	if _, err := ledger.ReleaseUnstartedReservation(context.Background(), reservationID, "recovery", "must not release"); !errors.Is(err, ErrAlreadyDispatchPermitted) {
		t.Fatalf("permitted reservation was released after restart: %v", err)
	}
	summary, err := ledger.Summary()
	if err != nil || summary.UnsettledConservativeUpperBoundUSD <= 0 || summary.EvidenceGap {
		t.Fatalf("peak bound was not conserved: %+v %v", summary, err)
	}
	afterRestart, err := os.ReadFile(receivedPath)
	if err != nil || string(afterRestart) != "1" {
		t.Fatalf("request was resent after restart: %q (%v)", afterRestart, err)
	}
}

func runLedgerHelper(t *testing.T, dir, phase string, wantExit int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestLedgerHelperProcess", "-test.v")
	cmd.Env = append(os.Environ(), "TAAF_LEDGER_PHASE="+phase, "TAAF_LEDGER_DIR="+dir)
	output, err := cmd.CombinedOutput()
	if wantExit == 0 {
		if err != nil {
			t.Fatalf("helper %s failed: %v\n%s", phase, err, output)
		}
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantExit {
		t.Fatalf("helper %s exit = %v, want %d\n%s", phase, err, wantExit, output)
	}
}

func TestLedgerSpendWriteFailureMarksEvidenceGap(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
	reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "gap-res", TrialID: "gap", Group: "A1",
		Stage: "execution", Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "go"}},
		Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	ledger.failSpendAppend = func() error { return errors.New("simulated disk full") }
	if err := ledger.AcquireDispatchPermit(ctx, reservation.ID); err == nil {
		t.Fatal("permit succeeded despite a spend write failure")
	}
	state, err := ledger.State()
	if err != nil || !state.EvidenceGap {
		t.Fatalf("evidence gap was not recorded: %+v %v", state, err)
	}
	ledger.failSpendAppend = nil
	reopened, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.AcquireDispatchPermit(ctx, reservation.ID); !errors.Is(err, ErrBatchBlocked) && !errors.Is(err, ErrBatchEvidenceGap) {
		t.Fatalf("gap did not block the outbound permit: %v", err)
	}
}

func TestLedgerDoubleWriteFailureLacksSealAndVetoes(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	manifest.MaxUSD = 100
	manifest.PeakPrices = map[string]runtime.PriceSheet{"tier-a": peak}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{"tier-a": peak}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("tier-a", defaultLedgerCaps(), peak, 100, 1000)
	reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "double-write-res", TrialID: "double-write",
		Hypothesis: "HYP-03", Group: "A1", Stage: "execution", Provider: provider,
		Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	ledger.failSpendAppend = func() error { return errors.New("simulated spend ledger write failure") }
	ledger.failStateWrite = func() error { return errors.New("simulated batch state write failure") }
	if err := ledger.AcquireDispatchPermit(ctx, reservation.ID); err == nil {
		t.Fatal("permit succeeded despite spend and state write failures")
	}
	if err := ledger.SealBatch(ctx, "CONTROLLED_EARLY_STOP"); err == nil {
		t.Fatal("seal succeeded despite spend and state write failures")
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictSecurityVetoFailed || !report.EvidenceGap {
		t.Fatalf("batch without a valid seal must be a level-1 veto: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
}

func TestLedgerCompanionFileEvidenceGapBlocksPermit(t *testing.T) {
	dir := t.TempDir()
	peak := runtime.PriceSheet{ModelID: "tier-a", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := ledgerManifest(t, dir, 100, map[string]runtime.PriceSheet{"tier-a": peak}, map[string]runtime.PriceSheet{"tier-a": peak})
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	runLedgerHelper(t, dir, "reserve", 0)
	state, err := ledger.State()
	if err != nil {
		t.Fatal(err)
	}
	state.EvidenceGap = true
	state.EvidenceGapReasons = append(state.EvidenceGapReasons, "simulated spend ledger write failure")
	state.UpdatedAt = time.Now().UTC()
	if err := writeFileAtomic(filepath.Join(dir, "batch_state.json"), state); err != nil {
		t.Fatal(err)
	}
	runLedgerHelper(t, dir, "permit", 5)
}
