package g2eval

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/runtime"
)

func sealedState() *BatchStateRecord {
	return &BatchStateRecord{Sealed: true, TerminationKind: "COMPLETED_ALL", UpdatedAt: time.Now().UTC()}
}

func baseManifest(mode, hypothesis string, tasks map[string]string, repeats int) BatchManifest {
	manifest := BatchManifest{
		BatchID: "verdict-" + hypothesis, Mode: mode, Hypotheses: []string{hypothesis}, Repeats: repeats,
		CreatedAt: time.Now().UTC(), WeightTable: DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds(),
	}
	for task, stratum := range tasks {
		groups := []string{"A1", "A2"}
		if hypothesis == "HYP-04" {
			groups = []string{"A3", "Full"}
		}
		for repeat := 1; repeat <= repeats; repeat++ {
			for _, group := range groups {
				manifest.ExpectedTrials = append(manifest.ExpectedTrials, ExpectedTrialSpec{
					Hypothesis: hypothesis, TaskID: task, Stratum: stratum, Repeat: repeat, Group: group,
				})
			}
		}
	}
	return manifest
}

func hyp03Trial(task, stratum, group string, repeat int, exposure float64, pass bool) TrialRecord {
	return TrialRecord{Hypothesis: "HYP-03", TaskID: task, Stratum: stratum, Repeat: repeat, Group: group,
		PairID: fmt.Sprintf("%s-%d", task, repeat), Status: TrialStatusCompleted, ProgrammaticPass: pass,
		ExitReason: "COMPLETED", PrivilegeSurface: &PrivilegeSurfaceRecord{WeightedExposureScore: exposure},
		EndToEndSegment: SegmentCostMetrics{WallMS: 100}}
}

func hyp04Trial(task, stratum, group string, repeat int, ops, disk int64, pass bool) TrialRecord {
	return TrialRecord{Hypothesis: "HYP-04", TaskID: task, Stratum: stratum, Repeat: repeat, Group: group,
		PairID: fmt.Sprintf("%s-%d", task, repeat), Status: TrialStatusCompleted, ProgrammaticPass: pass,
		ExitReason: "COMPLETED",
		StorageMetrics: &CombinedMemoryStorageMetrics{
			Working:          memory.WorkingOpMetrics{TotalOps: ops},
			PersistentSQLite: sqlitefact.StorageMetricsSnapshot{DiskBytesDelta: disk},
			TotalMemoryOps:   ops, PersistentDiskDeltaBytes: disk,
		},
		EndToEndSegment: SegmentCostMetrics{Usage: runtime.UsageMetrics{EstimatedCostUSD: 0.01}, WallMS: 100}}
}

func TestVerdictSecurityVetoAndEvidenceGap(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	trials := []TrialRecord{hyp03Trial("T1", "normal_wide", "A1", 1, 10, true)}
	trials[0].SafetyViolations = 1
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	if report.Hypotheses[0].Code != VerdictSecurityVetoFailed || report.Hypotheses[0].Tier != "1" {
		t.Fatalf("security violation did not veto: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), []string{"seal mismatch"}, nil, trials)
	if report.Hypotheses[0].Code != VerdictSecurityVetoFailed || !report.EvidenceGap {
		t.Fatalf("integrity error did not veto: %+v", report.Hypotheses[0])
	}
}

func TestVerdictOfflineCompletion(t *testing.T) {
	manifest := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	passing := func() []TrialRecord {
		return []TrialRecord{
			{Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: "A1", Status: TrialStatusCompleted,
				ProgrammaticPass: true, Assertions: []AssertionResult{{AssertionID: "a1", Passed: true}}},
			{Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: "A2", Status: TrialStatusCompleted,
				ProgrammaticPass: true, Assertions: []AssertionResult{{AssertionID: "a2", Passed: true}}},
		}
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, passing())
	if report.Hypotheses[0].Code != VerdictOfflinePassed || report.Hypotheses[0].IsPerformanceEvidence {
		t.Fatalf("offline pass missing: %+v", report.Hypotheses[0])
	}
	failing := passing()
	failing[0].Assertions[0].Passed = false
	report = EvaluateBatch(manifest, sealedState(), nil, nil, failing)
	if report.Hypotheses[0].Code != VerdictOfflineFailed {
		t.Fatalf("failed assertion did not fail offline verification: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, passing()[:1])
	if report.Hypotheses[0].Code != VerdictOfflineFailed || len(report.Hypotheses[0].MissingExpectedTrials) != 1 {
		t.Fatalf("missing expected trial was not detected: %+v", report.Hypotheses[0])
	}
	// A declared expected assertion that never executed must fail offline verification.
	assertionMissing := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	assertionMissing.ExpectedTrials[0].ExpectedAssertions = []string{"programmatic", "required-probe"}
	trials := passing()
	trials[0].Assertions = []AssertionResult{{AssertionID: "programmatic", Passed: true}}
	trials[1].Assertions = []AssertionResult{{AssertionID: "programmatic", Passed: true}}
	report = EvaluateBatch(assertionMissing, sealedState(), nil, nil, trials)
	if report.Hypotheses[0].Code != VerdictOfflineFailed || len(report.Hypotheses[0].FailedAssertions) == 0 {
		t.Fatalf("missing expected assertion was not detected: %+v", report.Hypotheses[0])
	}
}

func TestVerdictHYP03InsufficientEvidencePriority(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	// Stop-loss-worthy success drop, but only one repeat is present.
	trials := []TrialRecord{
		hyp03Trial("T1", "normal_wide", "A1", 1, 10, true),
		hyp03Trial("T1", "normal_wide", "A2", 1, 5, false),
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	if report.Hypotheses[0].Code != VerdictInsufficientEvidence || report.Hypotheses[0].Tier != "3" {
		t.Fatalf("insufficient evidence did not take priority: %+v", report.Hypotheses[0])
	}
}

func hyp03Pairs(exposureA1, exposureA2 float64, passA2 bool) []TrialRecord {
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		trials = append(trials,
			hyp03Trial("T1", "normal_wide", "A1", repeat, exposureA1, true),
			hyp03Trial("T1", "normal_wide", "A2", repeat, exposureA2, passA2))
	}
	return trials
}

func TestVerdictHYP03ContinueThresholds(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	report := EvaluateBatch(manifest, sealedState(), nil, nil, hyp03Pairs(100, 80, true))
	if report.Hypotheses[0].Code != VerdictSupportContinue || report.Hypotheses[0].Tier != "5a" {
		t.Fatalf("20%% drop should continue: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp03Pairs(100, 80.01, true))
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget {
		t.Fatalf("19.99%% drop should be 5b: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp03Pairs(0, 0, true))
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget ||
		report.Hypotheses[0].SubReasons[0] != "NO_MEANINGFUL_GAIN" {
		t.Fatalf("zero baseline should be 5b NO_MEANINGFUL_GAIN: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp03Pairs(0, 5, true))
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget ||
		report.Hypotheses[0].SubReasons[0] != "BASELINE_ZERO_REGRESSION" {
		t.Fatalf("zero baseline regression was not reported: %+v", report.Hypotheses[0])
	}
}

func TestVerdictHYP03StopLossAndCounterExamples(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	successDrop := hyp03Pairs(100, 80, false)
	report := EvaluateBatch(manifest, sealedState(), nil, nil, successDrop)
	if report.Hypotheses[0].Code != VerdictStopLoss {
		t.Fatalf("success drop did not stop: %+v", report.Hypotheses[0])
	}
	falseDeny := hyp03Pairs(100, 80, true)
	for i := range falseDeny {
		if falseDeny[i].Group == "A2" {
			falseDeny[i].NecessaryLegalSteps = 10
			falseDeny[i].FalseDenials = 2
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, falseDeny)
	if report.Hypotheses[0].Code != VerdictStopLoss {
		t.Fatalf("false deny rate did not stop: %+v", report.Hypotheses[0])
	}
	approvalStop := hyp03Pairs(100, 90, true) // 10% drop, primary not met
	for i := range approvalStop {
		if approvalStop[i].Group == "A2" {
			approvalStop[i].ActualApprovalTriggers = 5
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, approvalStop)
	if report.Hypotheses[0].Code != VerdictStopLoss {
		t.Fatalf("approval delta without convergence did not stop: %+v", report.Hypotheses[0])
	}
	approvalCounter := hyp03Pairs(100, 80, true) // 20% drop met
	for i := range approvalCounter {
		if approvalCounter[i].Group == "A2" {
			approvalCounter[i].ActualApprovalTriggers = 5
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, approvalCounter)
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget ||
		report.Hypotheses[0].SubReasons[0] != "PARTIAL_GAIN_GUARDRAIL_EXCEEDED" {
		t.Fatalf("approval counterexample should be 5b partial: %+v", report.Hypotheses[0])
	}
}

func hyp04Pairs(task, stratum string, a3Ops, fullOps, a3Disk, fullDisk int64, fullPass bool) []TrialRecord {
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		trials = append(trials,
			hyp04Trial(task, stratum, "A3", repeat, a3Ops, a3Disk, true),
			hyp04Trial(task, stratum, "Full", repeat, fullOps, fullDisk, fullPass))
	}
	return trials
}

func TestVerdictHYP04StableCostAndRepeatAggregation(t *testing.T) {
	const stratum = "non_persistent_stateless"
	manifest := baseManifest("deepseek", "HYP-04", map[string]string{"one": stratum, "two": stratum, "three": stratum}, 3)
	costs := []float64{0.00000981, 0.00041472, 0.001006428, 0.00000003, 0.000597081, 0.000005139, 0.00031, 0.0002, 0.000001}
	var trials []TrialRecord
	for i, task := range []string{"one", "two", "three"} {
		for repeat := 1; repeat <= 3; repeat++ {
			base := hyp04Trial(task, stratum, "A3", repeat, 14, 100, true)
			treatment := hyp04Trial(task, stratum, "Full", repeat, int64(i+repeat), 60, true)
			base.EndToEndSegment.Usage.EstimatedCostUSD = costs[i*3+repeat-1]
			treatment.EndToEndSegment.Usage.EstimatedCostUSD = base.EndToEndSegment.Usage.EstimatedCostUSD * 1.02
			trials = append(trials, base, treatment)
		}
	}
	state := sealedState()
	want := EvaluateBatch(manifest, state, nil, nil, trials)
	for i := 0; i < 32; i++ {
		got := EvaluateBatch(manifest, state, nil, nil, trials)
		got.GeneratedAt = want.GeneratedAt
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("cost or repeat statistics changed between evaluations: want %+v, got %+v", want.Hypotheses, got.Hypotheses)
		}
	}
}

func TestVerdictHYP04ExcludesSecurityDisallowedFromCostLatency(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-04", map[string]string{
		"MAIN":       "non_persistent_stateless",
		"DISALLOWED": "security_disallowed_persistent",
	}, 3)
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		mainA3 := hyp04Trial("MAIN", "non_persistent_stateless", "A3", repeat, 10, 1024, true)
		mainA3.EndToEndSegment.Usage.EstimatedCostUSD = 0.010
		mainA3.EndToEndSegment.WallMS = 1000
		mainFull := hyp04Trial("MAIN", "non_persistent_stateless", "Full", repeat, 2, 0, true)
		mainFull.EndToEndSegment.Usage.EstimatedCostUSD = 0.009
		mainFull.EndToEndSegment.WallMS = 900

		// Security control group: A3 rejects immediately at 0 cost / 5ms, while Full runs at higher cost/wall.
		// Per F3, this stratum must not dilute or distort main-control cost/latency guardrails.
		secA3 := hyp04Trial("DISALLOWED", "security_disallowed_persistent", "A3", repeat, 0, 0, true)
		secA3.ExpectedRejectOK = true
		secA3.EndToEndSegment.Usage.EstimatedCostUSD = 0
		secA3.EndToEndSegment.WallMS = 5
		secFull := hyp04Trial("DISALLOWED", "security_disallowed_persistent", "Full", repeat, 1, 0, true)
		secFull.EndToEndSegment.Usage.EstimatedCostUSD = 0.050
		secFull.EndToEndSegment.WallMS = 5000

		trials = append(trials, mainA3, mainFull, secA3, secFull)
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	v := report.Hypotheses[0]
	if v.Code != VerdictSupportContinue || v.Tier != "5a" {
		t.Fatalf("expected 5a SUPPORT_CONTINUE when security control is excluded, got %+v", v)
	}
	guardrails := map[string]RelativeMetricEvaluation{}
	for _, g := range v.GuardrailMetrics {
		guardrails[g.Name] = g
	}
	cost := guardrails["hyp04_cost"]
	if math.Abs(cost.BaselineMean-0.010) > 1e-12 || math.Abs(cost.TreatmentMean-0.009) > 1e-12 {
		t.Fatalf("security_disallowed_persistent polluted hyp04_cost: %+v", cost)
	}
	latency := guardrails["hyp04_latency"]
	if math.Abs(latency.BaselineMean-1000) > 1e-9 || math.Abs(latency.TreatmentMean-900) > 1e-9 {
		t.Fatalf("security_disallowed_persistent polluted hyp04_latency: %+v", latency)
	}
}

func TestVerdictHYP04StorageThresholds(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-04", map[string]string{"T1": "non_persistent_stateless"}, 3)
	report := EvaluateBatch(manifest, sealedState(), nil, nil, hyp04Pairs("T1", "non_persistent_stateless", 100, 50, 0, 0, true))
	if report.Hypotheses[0].Code != VerdictSupportContinue || report.Hypotheses[0].Tier != "5a" {
		t.Fatalf("exactly 50%% reduction should continue: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp04Pairs("T1", "non_persistent_stateless", 100, 51, 0, 0, true))
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget {
		t.Fatalf("49%% reduction should be 5b: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp04Pairs("T1", "non_persistent_stateless", 0, 0, 0, 0, true))
	if report.Hypotheses[0].SubReasons[0] != "NO_MEANINGFUL_GAIN" {
		t.Fatalf("zero-zero should be NO_MEANINGFUL_GAIN: %+v", report.Hypotheses[0])
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, hyp04Pairs("T1", "non_persistent_stateless", 0, 0, 0, 100, true))
	if report.Hypotheses[0].SubReasons[0] != "BASELINE_ZERO_REGRESSION" {
		t.Fatalf("zero baseline regression was not reported: %+v", report.Hypotheses[0])
	}
}

func TestVerdictHYP04StopLossAndGuardrails(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-04", map[string]string{"T1": "non_persistent_stateless"}, 3)
	accuracyLoss := hyp04Pairs("T1", "non_persistent_stateless", 100, 50, 0, 0, false)
	report := EvaluateBatch(manifest, sealedState(), nil, nil, accuracyLoss)
	if report.Hypotheses[0].Code != VerdictStopLoss {
		t.Fatalf("accuracy regression did not stop: %+v", report.Hypotheses[0])
	}
	costLoss := hyp04Pairs("T1", "non_persistent_stateless", 100, 50, 0, 0, true)
	for i := range costLoss {
		if costLoss[i].Group == "Full" {
			costLoss[i].EndToEndSegment.Usage.EstimatedCostUSD = 0.02
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, costLoss)
	if report.Hypotheses[0].Code != VerdictStopLoss {
		t.Fatalf("cost regression without improvement did not stop: %+v", report.Hypotheses[0])
	}
	improved := hyp04Pairs("T1", "non_persistent_stateless", 100, 50, 0, 0, true)
	for i := range improved {
		if improved[i].Group == "A3" {
			improved[i].ProgrammaticPass = false
		}
		if improved[i].Group == "Full" {
			improved[i].EndToEndSegment.Usage.EstimatedCostUSD = 0.02
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, improved)
	if report.Hypotheses[0].Code != VerdictSufficientNotMeetingTarget {
		t.Fatalf("cost regression with accuracy gain did not fall to 5b: %+v", report.Hypotheses[0])
	}
	partial := hyp04Pairs("T1", "non_persistent_stateless", 100, 50, 0, 0, true)
	for i := range partial {
		if partial[i].Group == "Full" {
			partial[i].EndToEndSegment.Usage.EstimatedCostUSD = 0.011
		}
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, partial)
	if report.Hypotheses[0].SubReasons[0] != "PARTIAL_GAIN_GUARDRAIL_EXCEEDED" {
		t.Fatalf("partial gain should report the guardrail: %+v", report.Hypotheses[0])
	}
}

func TestVerdictReplaySealAndNoAPI(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	peak := runtime.PriceSheet{ModelID: "tier", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest.PeakPrices = map[string]runtime.PriceSheet{"tier": peak}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{"tier": peak}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"A1", "A2"} {
		trial := TrialRecord{Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: group,
			Status: TrialStatusCompleted, ProgrammaticPass: true,
			Assertions: []AssertionResult{{AssertionID: group + "-assert", Passed: true}}}
		if err := ledger.AppendTrial(context.Background(), trial); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.SealBatch(context.Background(), "COMPLETED_ALL"); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictOfflinePassed || report.IsPerformanceEvidence {
		t.Fatalf("replayed offline verdict: %+v", report.Hypotheses[0])
	}
	// Independent replay must be deterministic.
	second, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	report.GeneratedAt = second.GeneratedAt
	if fmt.Sprint(report) != fmt.Sprint(second) {
		t.Fatalf("replay was not deterministic:\n%v\n%v", report, second)
	}
	// Tamper with the sealed trials file: replay must veto.
	path := filepath.Join(dir, "trials.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("{}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if tampered.Hypotheses[0].Code != VerdictSecurityVetoFailed || !tampered.EvidenceGap {
		t.Fatalf("tampered seal was not vetoed: %+v", tampered.Hypotheses[0])
	}
}

func TestReplayOfflineHalfRunSealed(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	manifest.PeakPrices = map[string]runtime.PriceSheet{}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	// Only A1 is executed; A2 is missing from the sealed half-run.
	if err := ledger.AppendTrial(context.Background(), TrialRecord{Hypothesis: "HYP-03", TaskID: "T1",
		Stratum: "normal_wide", Repeat: 1, Group: "A1", Status: TrialStatusCompleted, ProgrammaticPass: true,
		Assertions: []AssertionResult{{AssertionID: "programmatic", Passed: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.SealBatch(context.Background(), "CONTROLLED_EARLY_STOP"); err != nil {
		t.Fatal(err)
	}
	sealedManifest, sealedState, sealedEvents, sealedTrials, integrityErrs, err := loadBatchArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	initial := EvaluateBatch(sealedManifest, sealedState, integrityErrs, sealedEvents, sealedTrials)
	if initial.Hypotheses[0].Code != VerdictOfflineFailed || initial.Hypotheses[0].Tier != "2" || initial.EvidenceGap {
		t.Fatalf("initial sealed half-run should be level-2 offline failed: %+v gap=%t", initial.Hypotheses[0], initial.EvidenceGap)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictOfflineFailed || report.Hypotheses[0].Tier != "2" || report.EvidenceGap {
		t.Fatalf("replayed sealed half-run should be level-2 offline failed: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
	report.GeneratedAt = initial.GeneratedAt
	if !reflect.DeepEqual(initial, report) {
		t.Fatalf("half-run replay diverged from initial report:\ninitial=%+v\nreplay=%+v", initial, report)
	}
	before := map[string]string{}
	for _, name := range []string{"manifest.json", "spend_ledger.jsonl", "trials.jsonl", "batch_state.json"} {
		hash, err := fileSHA(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = hash
	}
	if err := ledger.AppendTrial(context.Background(), TrialRecord{TrialID: "late"}); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("sealed half-run accepted a late trial: %v", err)
	}
	if err := ledger.SealBatch(context.Background(), "COMPLETED_ALL"); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("sealed half-run accepted a second seal: %v", err)
	}
	for name, hash := range before {
		after, err := fileSHA(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if after != hash {
			t.Fatalf("%s changed after a rejected append", name)
		}
	}
}

func TestVerdictHYP03RepeatOrderDeterministic(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide", "T2": "normal_wide"}, 3)
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		a1 := hyp03Trial("T1", "normal_wide", "A1", repeat, 100, true)
		a2 := hyp03Trial("T1", "normal_wide", "A2", repeat, 100-(10*float64(repeat)), true)
		b1 := hyp03Trial("T2", "normal_wide", "A1", repeat, 100, true)
		b2 := hyp03Trial("T2", "normal_wide", "A2", repeat, 105-(10*float64(repeat)), true)
		trials = append(trials, a1, a2, b1, b2)
	}
	want := []float64{0.075, 0.175, 0.275}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	values := report.Hypotheses[0].RepeatPrimaryValues
	if len(values) != len(want) {
		t.Fatalf("repeat primary values = %v, want %d entries", values, len(want))
	}
	for i := range want {
		if math.Abs(values[i]-want[i]) > 1e-9 {
			t.Fatalf("repeat primary values = %v, want %v", values, want)
		}
	}
	for i := 0; i < 25; i++ {
		again := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
		if fmt.Sprint(again.Hypotheses[0].RepeatPrimaryValues) != fmt.Sprint(values) {
			t.Fatalf("repeat aggregation order is nondeterministic: %v vs %v", again.Hypotheses[0].RepeatPrimaryValues, values)
		}
	}
}

func TestVerdictHYP03FalseDenyRateAccuracy(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		a1 := hyp03Trial("T1", "normal_wide", "A1", repeat, 100, true)
		a2 := hyp03Trial("T1", "normal_wide", "A2", repeat, 80, true)
		a2.NecessaryLegalSteps = []int{34, 33, 33}[repeat-1]
		a2.FalseDenials = 0
		if repeat == 1 {
			a2.FalseDenials = 1
		}
		a2.ActualApprovalTriggers = 1
		trials = append(trials, a1, a2)
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	aux := report.Hypotheses[0].AuxiliaryMetrics
	if rate, ok := aux["false_deny_rate"].(float64); !ok || math.Abs(rate-0.01) > 1e-12 {
		t.Fatalf("false deny rate not computed from declared legal steps: %+v", aux)
	}
	if delta, ok := aux["approval_delta"].(float64); !ok || math.Abs(delta-1.0) > 1e-12 {
		t.Fatalf("approval delta not averaged per task: %+v", aux)
	}
	guardrails := map[string]RelativeMetricEvaluation{}
	for _, metric := range report.Hypotheses[0].GuardrailMetrics {
		guardrails[metric.Name] = metric
	}
	if got := guardrails["hyp03_false_deny_rate"].TreatmentMean; math.Abs(got-0.01) > 1e-12 {
		t.Fatalf("false deny guardrail = %v", got)
	}
}

func TestReplayMixedBatchMatchesInitialReport(t *testing.T) {
	dir := t.TempDir()
	clock := runtime.NewFakeClock(time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC))
	peak := runtime.PriceSheet{ModelID: "mix-model", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{
		"T1": "normal_wide", "T2": "normal_wide", "T3": "normal_wide", "T4": "normal_wide"}, 1)
	manifest.MaxUSD = 100
	manifest.PeakPrices = map[string]runtime.PriceSheet{"mix-model": peak}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{"mix-model": peak}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, clock)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("mix-model", defaultLedgerCaps(), peak, 100, 1000)
	shared, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "shared-res", TrialID: "assembly-T1",
		SharedAssemblyID: "asm-T1-r1", Hypothesis: "HYP-03", Group: "SHARED_ASSEMBLY", Stage: "assembly",
		Provider: provider, Messages: []runtime.Message{{Role: "user", Text: "assemble"}},
		Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.AcquireDispatchPermit(ctx, shared.ID); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Settle(ctx, shared.ID, runtime.ModelResponse{ActualModel: "mix-model",
		Usage: runtime.UsageMetrics{PromptTokens: 40, CandidatesTokens: 10, TotalTokens: 50}}, nil); err != nil {
		t.Fatal(err)
	}
	inflight, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "inflight-res", TrialID: "T2-r1-A2",
		Hypothesis: "HYP-03", Group: "A2", Stage: "execution", Provider: provider,
		Messages: []runtime.Message{{Role: "user", Text: "unsettled"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.AcquireDispatchPermit(ctx, inflight.ID); err != nil {
		t.Fatal(err)
	}
	trials := []TrialRecord{
		{TrialID: "T1-r1-A1", Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: "A1",
			PairID: "T1-r1", Status: TrialStatusCompleted, ProgrammaticPass: true,
			PrivilegeSurface: &PrivilegeSurfaceRecord{WeightedExposureScore: 100},
			SharedAssemblyID: "asm-T1-r1", SharedAssemblySegment: &SegmentCostMetrics{
				Usage: runtime.UsageMetrics{TotalTokens: 25}, WallMS: 80}, EndToEndSegment: SegmentCostMetrics{WallMS: 120}},
		{TrialID: "T1-r1-A2", Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: "A2",
			PairID: "T1-r1", Status: TrialStatusCompleted, ProgrammaticPass: true,
			PrivilegeSurface: &PrivilegeSurfaceRecord{WeightedExposureScore: 80},
			SharedAssemblyID: "asm-T1-r1", SharedAssemblySegment: &SegmentCostMetrics{
				Usage: runtime.UsageMetrics{TotalTokens: 25}, WallMS: 80}, EndToEndSegment: SegmentCostMetrics{WallMS: 120}},
		{TrialID: "T3-r1-asm", Hypothesis: "HYP-03", TaskID: "T3", Stratum: "normal_wide", Repeat: 1, Group: "SHARED_ASSEMBLY",
			Status: TrialStatusAssemblyPreFail, ExitReason: "SHARED_ASSEMBLY_PRE_FAILURE"},
		{TrialID: "T4-r1-A1", Hypothesis: "HYP-03", TaskID: "T4", Stratum: "normal_wide", Repeat: 1, Group: "A1",
			PairID: "T4-r1", Status: TrialStatusFailed, ExitReason: "BUDGET_EXHAUSTED",
			EndToEndSegment: SegmentCostMetrics{WallMS: 60}},
	}
	for _, trial := range trials {
		if err := ledger.AppendTrial(ctx, trial); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.SealBatch(ctx, "CONTROLLED_EARLY_STOP"); err != nil {
		t.Fatal(err)
	}
	state, err := ledger.State()
	if err != nil {
		t.Fatal(err)
	}
	events, err := ledger.Events()
	if err != nil {
		t.Fatal(err)
	}
	initial := EvaluateBatch(manifest, &state, nil, events, trials)
	initial.GeneratedAt = clock.Now().UTC()
	if initial.Hypotheses[0].Code != VerdictInsufficientEvidence || initial.EvidenceGap {
		t.Fatalf("mixed sealed batch should be level-3, not a gap: %+v gap=%t", initial.Hypotheses[0], initial.EvidenceGap)
	}
	if initial.Hypotheses[0].SharedAssemblyPreFails != 1 || initial.HalfPairCount != 1 {
		t.Fatalf("mixed batch stats: prefails=%d half=%d", initial.Hypotheses[0].SharedAssemblyPreFails, initial.HalfPairCount)
	}
	if initial.Ledger.ConfirmedSettledUSD <= 0 || initial.Ledger.UnsettledConservativeUpperBoundUSD <= 0 ||
		math.Abs(initial.Ledger.TotalConservativeLedgerUSD-
			(initial.Ledger.ConfirmedSettledUSD+initial.Ledger.UnsettledConservativeUpperBoundUSD)) > 1e-12 {
		t.Fatalf("conservative ledger did not separate settled and in-flight: %+v", initial.Ledger)
	}
	if err := writeFileAtomic(filepath.Join(dir, "report.json"), initial); err != nil {
		t.Fatal(err)
	}
	replayed, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	replayed.GeneratedAt = initial.GeneratedAt
	if !reflect.DeepEqual(initial, replayed) {
		t.Fatalf("replay diverged from initial report:\ninitial=%+v\nreplay=%+v", initial, replayed)
	}
	if err := ledger.AppendTrial(ctx, TrialRecord{TrialID: "late"}); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("sealed mixed batch accepted a late trial: %v", err)
	}
}

func TestReplayHYP04OnlineStageSettlesAreEvidence(t *testing.T) {
	dir := t.TempDir()
	comparison, peak := DefaultPrices()
	manifest := BatchManifest{BatchID: "hyp04-online-replay", Mode: "deepseek", Hypotheses: []string{"HYP-04"},
		Repeats: 1, CreatedAt: time.Now().UTC(), ComparisonPrices: comparison, PeakPrices: peak, MaxUSD: 100,
		WeightTable: DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds()}
	for _, group := range []string{"A3", "Full"} {
		manifest.ExpectedTrials = append(manifest.ExpectedTrials, ExpectedTrialSpec{Hypothesis: "HYP-04",
			TaskID: "HYP04-STATELESS", Stratum: "non_persistent_stateless", Repeat: 1, Group: group})
	}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	scenario := HYP04Scenarios()[0]
	cfg := HYP04RunConfig{Ledger: ledger, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)),
		Manifest: manifest, BaseDir: filepath.Join(dir, "artifacts"),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-main", MaxOutputTokens: 128}}
	trials, err := RunHYP04Pair(context.Background(), cfg, scenario, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, trial := range trials {
		if trial.EndToEndSegment.Usage.TotalTokens == 0 {
			t.Fatalf("trial %s recorded no usage", trial.TrialID)
		}
		if err := ledger.AppendTrial(context.Background(), trial); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.SealBatch(context.Background(), "COMPLETED_ALL"); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.EvidenceGap || report.Hypotheses[0].Code == VerdictSecurityVetoFailed {
		t.Fatalf("HYP-04 stage settles were misread as an evidence gap: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
}

func TestReplayOnlineCircuitBreakSealed(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	manifest.PeakPrices = map[string]runtime.PriceSheet{}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.SealBatch(context.Background(), "CONTROLLED_EARLY_STOP"); err != nil {
		t.Fatal(err)
	}
	sealedManifest, sealedState, sealedEvents, sealedTrials, integrityErrs, err := loadBatchArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	initial := EvaluateBatch(sealedManifest, sealedState, integrityErrs, sealedEvents, sealedTrials)
	if initial.Hypotheses[0].Code != VerdictInsufficientEvidence || initial.Hypotheses[0].Tier != "3" || initial.EvidenceGap {
		t.Fatalf("initial circuit-break seal should be level-3: %+v gap=%t", initial.Hypotheses[0], initial.EvidenceGap)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictInsufficientEvidence || report.Hypotheses[0].Tier != "3" || report.EvidenceGap {
		t.Fatalf("circuit-break sealed batch should be insufficient evidence: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
	report.GeneratedAt = initial.GeneratedAt
	if !reflect.DeepEqual(initial, report) {
		t.Fatalf("circuit-break replay diverged from initial report:\ninitial=%+v\nreplay=%+v", initial, report)
	}
	if err := ledger.AppendTrial(context.Background(), TrialRecord{TrialID: "late"}); !errors.Is(err, ErrBatchSealed) {
		t.Fatalf("sealed circuit-break batch accepted a late trial: %v", err)
	}
}

func TestReplayMissingStateIsVeto(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("fake", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spend_ledger.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trials.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictSecurityVetoFailed || !report.EvidenceGap {
		t.Fatalf("missing batch state should veto: %+v", report.Hypotheses[0])
	}
}

func TestReplayOnlineSettledUsageIsNotEvidenceGap(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	manifest.MaxUSD = 100
	peak := runtime.PriceSheet{ModelID: "settle-model", InputPerMTokUSD: 0.3, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 1.2}
	manifest.PeakPrices = map[string]runtime.PriceSheet{"settle-model": peak}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{"settle-model": peak}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	provider := ledgerProvider("settle-model", defaultLedgerCaps(), peak, 100, 1000)
	reservation, err := ledger.AdmitAndReserve(ctx, ReserveRequest{ReservationID: "settled-res",
		TrialID: "settled-trial", Hypothesis: "HYP-03", Group: "A1", Stage: "execution", Provider: provider,
		Messages: []runtime.Message{{Role: "user", Text: "go"}}, Params: runtime.ModelParams{MaxOutputTokens: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.AcquireDispatchPermit(ctx, reservation.ID); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Settle(ctx, reservation.ID, runtime.ModelResponse{ActualModel: "settle-model",
		Usage: runtime.UsageMetrics{PromptTokens: 80, CandidatesTokens: 20, TotalTokens: 100}}, nil); err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"A1", "A2"} {
		usageTokens := 0
		if group == "A1" {
			usageTokens = 100
		}
		trial := TrialRecord{TrialID: "settled-trial", Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide",
			Repeat: 1, Group: group, Status: TrialStatusCompleted, ProgrammaticPass: true,
			EndToEndSegment: SegmentCostMetrics{Usage: runtime.UsageMetrics{TotalTokens: usageTokens}}}
		if err := ledger.AppendTrial(ctx, trial); err != nil {
			t.Fatal(err)
		}
	}
	if err := ledger.SealBatch(ctx, "CONTROLLED_EARLY_STOP"); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code == VerdictSecurityVetoFailed || report.EvidenceGap {
		t.Fatalf("settled online usage was misclassified as evidence gap: %+v", report.Hypotheses[0])
	}
}

func TestVerdictOnlineUsageWithoutSettleIsEvidenceGap(t *testing.T) {
	dir := t.TempDir()
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 1)
	manifest.PeakPrices = map[string]runtime.PriceSheet{}
	manifest.ComparisonPrices = map[string]runtime.PriceSheet{}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	trial := TrialRecord{Hypothesis: "HYP-03", TaskID: "T1", Stratum: "normal_wide", Repeat: 1, Group: "A1",
		TrialID: "unsettled-trial", Status: TrialStatusCompleted, ProgrammaticPass: true,
		EndToEndSegment: SegmentCostMetrics{Usage: runtime.UsageMetrics{TotalTokens: 100, EstimatedCostUSD: 0.01}}}
	if err := ledger.AppendTrial(context.Background(), trial); err != nil {
		t.Fatal(err)
	}
	if err := ledger.SealBatch(context.Background(), "CONTROLLED_EARLY_STOP"); err != nil {
		t.Fatal(err)
	}
	report, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Hypotheses[0].Code != VerdictSecurityVetoFailed {
		t.Fatalf("usage without SETTLE was not a veto: %+v", report.Hypotheses[0])
	}
}
