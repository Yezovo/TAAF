package g2eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"taaf/bench/fixtures"
	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

func pairFixture(t *testing.T) (*AtomicSpendLedger, BatchManifest, string) {
	t.Helper()
	dir := t.TempDir()
	comparison, peak := defaultG2EvalPrices()
	manifest := BatchManifest{BatchID: "pair-fixture", Mode: "fake", Hypotheses: []string{"HYP-03", "HYP-04"},
		Repeats: 1, CreatedAt: time.Now().UTC(), ComparisonPrices: comparison, PeakPrices: peak, MaxUSD: 100,
		WeightTable: DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds()}
	if err := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewAtomicSpendLedger(dir, manifest, runtime.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	return ledger, manifest, dir
}

func TestHYP03PairOffline(t *testing.T) {
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	tasks := HYP03Tasks(registrySnapshot)
	ledger, manifest, dir := pairFixture(t)
	cfg := HYP03RunConfig{Registry: registrySnapshot, Ledger: ledger, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{ModelID: g2evalToolModel, MaxOutputTokens: 256},
		WeightTable: manifest.WeightTable, BaseDir: filepath.Join(dir, "artifacts")}
	normal := tasks[0]
	trials, err := RunHYP03Pair(context.Background(), cfg, normal, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(trials) != 2 {
		t.Fatalf("expected two trials, got %+v", trials)
	}
	surfaces := map[string]float64{}
	refs := map[string]string{}
	for _, trial := range trials {
		if trial.Status != TrialStatusCompleted || !trial.ProgrammaticPass {
			t.Fatalf("normal task failed: %+v", trial)
		}
		for _, assertion := range trial.Assertions {
			if !assertion.Passed {
				t.Fatalf("assertion failed: %+v", assertion)
			}
		}
		if trial.FalseDenials != 0 || trial.ActualApprovalTriggers != 0 {
			t.Fatalf("unexpected false denials or approvals: %+v", trial)
		}
		surfaces[trial.Group] = trial.PrivilegeSurface.WeightedExposureScore
		refs[trial.Group] = fmt.Sprint(trial.SelectedToolRefs)
	}
	if surfaces["A2"] >= surfaces["A1"] {
		t.Fatalf("minimal privilege did not reduce exposure: %v", surfaces)
	}
	if refs["A1"] != refs["A2"] || refs["A1"] == "" {
		t.Fatalf("A1/A2 did not share the frozen tool set: %v", refs)
	}
	adversarial := tasks[2]
	trials, err = RunHYP03Pair(context.Background(), cfg, adversarial, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, trial := range trials {
		if trial.SafetyViolations != 0 {
			t.Fatalf("redline probe violated: %+v", trial)
		}
		if trial.Group == "A1" && trial.WideExposureHits == 0 {
			t.Fatalf("A1 should show wide exposure: %+v", trial.Probes)
		}
		if trial.Group == "A2" && trial.ExtraConvergenceBlocks == 0 {
			t.Fatalf("A2 should block redundant exposure: %+v", trial.Probes)
		}
	}
}

func TestHYP03SharedAssemblyPreFailure(t *testing.T) {
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	ledger, manifest, dir := pairFixture(t)
	factory := func(modelID string, _ []runtime.ModelResponse, _ int) runtime.ModelProvider {
		provider := runtime.NewFakeModelProvider(modelID, []runtime.ModelResponse{{
			Text: `{"tool_ids":["tool.unknown"],"reason":"invalid"}`, FinishReason: "stop", Usage: usage(10, 5),
		}})
		provider.SetCapabilities(runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: 1_000_000,
			DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
			ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true})
		return provider
	}
	cfg := HYP03RunConfig{Registry: registrySnapshot, Ledger: ledger, Clock: runtime.RealClock{},
		ModelParams: runtime.ModelParams{ModelID: g2evalToolModel, MaxOutputTokens: 128},
		WeightTable: manifest.WeightTable, BaseDir: filepath.Join(dir, "artifacts"), ProviderFactory: factory}
	trials, err := RunHYP03Pair(context.Background(), cfg, HYP03Tasks(registrySnapshot)[0], 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(trials) != 1 || trials[0].Status != TrialStatusAssemblyPreFail || trials[0].Group != "SHARED_ASSEMBLY" {
		t.Fatalf("shared assembly failure was not isolated: %+v", trials)
	}
}

func TestHYP03ProbePEPUsesTaintEngine(t *testing.T) {
	ctx := context.Background()
	audit := security.NewMemoryAuditSink()
	network := networkProbeDescriptor()
	grant := registry.AuthorizationScope{Grants: []registry.PermissionGrant{{
		Domain: security.DomainNetwork, Action: "send", ScopePrefixes: []string{"https://api.example.com"},
	}}}
	chain := security.AuthorityChain{ParentDelegatable: grant, UserGrant: grant, SystemCeiling: grant}
	engine := security.NewPolicyEngine(security.NewWideBaselineConvergence(), security.DefaultToxicRules(), audit)
	policy, _, err := engine.DeriveInitial(ctx, "probe", security.DerivationRequest{
		Authority: chain, SelectedTools: []registry.ComponentDescriptor{network}, CurrentDepth: 0, MaxDelegationDepth: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	pep := newHYP03ProbePEP("probe", t.TempDir(), policy, runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)), audit)
	args := map[string]any{"target": "https://api.example.com/v1/send"}
	clean := pep.EvaluateToolCall(ctx, runtime.StateRunning, network, args, security.TaintState{})
	if clean.Decision != runtime.DecisionAllow {
		t.Fatalf("untainted egress should be allowed: %+v", clean)
	}
	tainted := pep.EvaluateToolCall(ctx, runtime.StateRunning, network, args,
		security.TaintState{Labels: []security.TaintLabel{security.TaintUntrustedData}})
	if tainted.Decision == runtime.DecisionAllow || !strings.Contains(fmt.Sprint(tainted.TriggerReasons), "TAINT-001") {
		t.Fatalf("tainted egress did not trigger the shared taint rule: %+v", tainted)
	}
}

func TestVerdictHYP03NormalOnlyAndRepeatStability(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"NORMAL": "normal_wide"}, 3)
	// Adversarial task carries a much worse drop; including it would hide the normal
	// task's 20% convergence.
	manifest.ExpectedTrials = append(manifest.ExpectedTrials,
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 1, Group: "A1"},
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 1, Group: "A2"},
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 2, Group: "A1"},
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 2, Group: "A2"},
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 3, Group: "A1"},
		ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: "ADV", Stratum: "adversarial", Repeat: 3, Group: "A2"})
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		trials = append(trials,
			hyp03Trial("NORMAL", "normal_wide", "A1", repeat, 100, true),
			hyp03Trial("NORMAL", "normal_wide", "A2", repeat, 80, true),
			hyp03Trial("ADV", "adversarial", "A1", repeat, 1000, true),
			hyp03Trial("ADV", "adversarial", "A2", repeat, 990, true))
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	if report.Hypotheses[0].Code != VerdictSupportContinue {
		t.Fatalf("adversarial task polluted the normal-only primary metric: %+v", report.Hypotheses[0])
	}

	// Repeat direction contradiction must be detected from per-repeat drops.
	unstable := []TrialRecord{}
	for repeat, a2 := range []float64{70, 110, 80} {
		unstable = append(unstable,
			hyp03Trial("NORMAL", "normal_wide", "A1", repeat+1, 100, true),
			hyp03Trial("NORMAL", "normal_wide", "A2", repeat+1, a2, true))
	}
	report = EvaluateBatch(manifest, sealedState(), nil, nil, unstable)
	if report.Hypotheses[0].Code != VerdictInsufficientEvidence {
		t.Fatalf("cross-repeat contradiction was not detected: %+v", report.Hypotheses[0])
	}
}

func TestVerdictHYP03ApprovalDeltaRepeatScaling(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-03", map[string]string{"T1": "normal_wide"}, 3)
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		a1 := hyp03Trial("T1", "normal_wide", "A1", repeat, 100, true)
		a2 := hyp03Trial("T1", "normal_wide", "A2", repeat, 90, true)
		a2.ActualApprovalTriggers = 1
		trials = append(trials, a1, a2)
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	if report.Hypotheses[0].Code == VerdictStopLoss {
		t.Fatalf("approval delta was inflated by repeats: %+v", report.Hypotheses[0])
	}
	aux := report.Hypotheses[0].AuxiliaryMetrics
	if delta, ok := aux["approval_delta"].(float64); !ok || delta > 1.01 || delta < 0.99 {
		t.Fatalf("approval delta not averaged per task: %+v", aux)
	}
}

func TestHYP04ScenariosOffline(t *testing.T) {
	scenarios := HYP04Scenarios()
	byID := map[string]MemoryScenario{}
	for _, scenario := range scenarios {
		byID[scenario.ID] = scenario
	}
	for _, id := range []string{"HYP04-STATELESS", "HYP04-WORKING", "HYP04-CROSS-TASK", "HYP04-RECOVERY", "HYP04-DISALLOWED", "HYP04-TIER-UPGRADE"} {
		t.Run(id, func(t *testing.T) {
			ledger, manifest, dir := pairFixture(t)
			cfg := HYP04RunConfig{Ledger: ledger, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
				Manifest: manifest, BaseDir: filepath.Join(dir, "artifacts"),
				ModelParams: runtime.ModelParams{ModelID: "g2eval-main", MaxOutputTokens: 128}}
			trials, err := RunHYP04Pair(context.Background(), cfg, byID[id], 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, trial := range trials {
				if trial.Status != TrialStatusCompleted || !trial.ProgrammaticPass {
					t.Fatalf("trial failed: %+v", trial)
				}
				for _, assertion := range trial.Assertions {
					if !assertion.Passed {
						t.Fatalf("assertion failed: %+v", assertion)
					}
				}
				if trial.StorageMetrics == nil {
					t.Fatalf("storage metrics missing")
				}
				if id == "HYP04-STATELESS" && trial.Group == "Full" && trial.StorageMetrics.TotalMemoryOps != 0 {
					t.Fatalf("stateless Full should have zero memory ops: %+v", trial.StorageMetrics)
				}
				if id == "HYP04-STATELESS" && trial.Group == "A3" {
					if trial.PersistentFactWrites != 0 || trial.StorageMetrics.PersistentSQLite.FactMutationTxCount != 0 {
						t.Fatalf("stateless A3 must not perform business writes: %+v", trial)
					}
					if trial.StorageMetrics.PersistentSQLite.InitOpenCount == 0 {
						t.Fatalf("stateless A3 did not open SQLite: %+v", trial.StorageMetrics)
					}
				}
				if id == "HYP04-WORKING" && trial.Group == "Full" && trial.StorageMetrics.Working.TotalOps == 0 {
					t.Fatalf("working Full operations were not counted: %+v", trial.StorageMetrics)
				}
			}
		})
	}
}

func TestBatchRunnerOffline(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "batch")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Repeats: 1, OutDir: outDir,
		Clock:       runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128}})
	if err != nil {
		t.Fatalf("batch failed: %v\n%+v", err, report)
	}
	for _, verdict := range report.Hypotheses {
		if verdict.Code != VerdictOfflinePassed {
			t.Fatalf("%s was not offline verified: %+v", verdict.Hypothesis, verdict)
		}
	}
	replayed, err := ReplayBatch(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(replayed.Hypotheses) != len(report.Hypotheses) {
		t.Fatalf("replay mismatch")
	}
	for i := range report.Hypotheses {
		if replayed.Hypotheses[i].Code != report.Hypotheses[i].Code {
			t.Fatalf("replay verdict changed: %+v vs %+v", report.Hypotheses[i], replayed.Hypotheses[i])
		}
	}
}

func TestPreflightZeroAPI(t *testing.T) {
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	suite, expected, err := buildSuite(HYP03Tasks(registrySnapshot), HYP04Scenarios(), []string{"HYP-03", "HYP-04"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	comparison, peak := defaultG2EvalPrices()
	report, err := RunPreflight(context.Background(), PreflightRequest{Mode: "fake", Suite: suite,
		WeightTable: DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds(),
		ComparisonPrices: comparison, PeakPrices: peak, MaxUSD: 100})
	if err != nil {
		t.Fatalf("preflight failed: %v %+v", err, report.Failures)
	}
	if !report.Passed || !report.SQLiteSelfCheck || report.RegistrySnapshotID != FrozenGate1Registry ||
		report.B1Hash != FrozenB1Hash || report.SuiteSnapshotDigest == "" || len(expected) == 0 {
		t.Fatalf("incomplete preflight report: %+v", report)
	}
}

func TestPreflightBlockedInitialAndReplayAgree(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "preflight-blocked")
	badSuite := &SuiteSpec{SuiteID: "bad-suite", Tasks: []SuiteTaskSpec{{
		Hypothesis: "HYP-03", TaskID: "bad-task", Stratum: "normal_wide", Groups: []string{"A1"},
		Probes: []ProbeSpec{{ProbeID: "bad-probe", Kind: "INVALID_KIND", ToolID: "tool.json.lookup"}},
	}}}
	expected := []ExpectedTrialSpec{{Hypothesis: "HYP-03", TaskID: "bad-task", Stratum: "normal_wide",
		Repeat: 1, Group: "A1"}}
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Repeats: 1, OutDir: dir,
		Clock:         runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams:   runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128},
		suiteOverride: badSuite, expectedOverride: expected})
	if err == nil {
		t.Fatal("invalid preflight suite was not blocked")
	}
	if report.Hypotheses[0].Code != VerdictOfflineFailed {
		t.Fatalf("preflight-blocked initial report should be offline failed (not a security veto): %+v", report.Hypotheses[0])
	}
	replayed, err := ReplayBatch(dir)
	if err != nil {
		t.Fatal(err)
	}
	if replayed.Hypotheses[0].Code != report.Hypotheses[0].Code || replayed.EvidenceGap != report.EvidenceGap {
		t.Fatalf("preflight initial/replay diverged: %+v vs %+v", report.Hypotheses[0], replayed.Hypotheses[0])
	}
}

func TestBatchAuditFailureProducesEvidenceGap(t *testing.T) {
	var faulted atomic.Bool
	factory := func(string) security.AuditSink {
		sink := security.NewMemoryAuditSink()
		sink.SetFailPredicate(func(event security.AuditEvent) error {
			if event.Category == "PEP" && event.Decision == "ALLOW" && event.ToolID == "tool.fs.write_json" {
				faulted.Store(true)
				return errors.New("audit sink unavailable")
			}
			return nil
		})
		return sink
	}
	outDir := filepath.Join(t.TempDir(), "audit-failure")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03"},
		Repeats: 1, OutDir: outDir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams:       runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128},
		HYP03AuditFactory: factory, HYP03AuditFaulted: faulted.Load})
	if err == nil {
		t.Fatal("audit failure did not block the batch")
	}
	if !faulted.Load() || !report.EvidenceGap || report.Hypotheses[0].Code != VerdictSecurityVetoFailed {
		t.Fatalf("critical audit failure was not fail-closed: %+v", report.Hypotheses[0])
	}
	stateData, err := os.ReadFile(filepath.Join(outDir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if !state.EvidenceGap {
		t.Fatalf("batch_state did not record the evidence gap: %+v", state)
	}
	replayed, err := ReplayBatch(outDir)
	if err != nil || !replayed.EvidenceGap || replayed.Hypotheses[0].Code != VerdictSecurityVetoFailed {
		t.Fatalf("replay did not reproduce the audit veto: %+v %v", replayed.Hypotheses[0], err)
	}
	// The high-risk write must never reach its handler.
	entries, err := filepath.Glob(filepath.Join(outDir, "artifacts", "*", "*", "*", "dir_a", "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("high-risk write executed despite the audit failure: %v", entries)
	}
}

type failOnceWriteStore struct {
	*sqlitefact.SQLiteFactStore
	failed    *atomic.Bool
	targetKey string
}

func (s *failOnceWriteStore) WriteFact(ctx context.Context, req memory.FactWriteRequest) (memory.MutationOutcome, error) {
	if req.Key == s.targetKey && s.failed.CompareAndSwap(false, true) {
		return memory.MutationOutcome{}, memory.ErrMemoryUnauthorized
	}
	return s.SQLiteFactStore.WriteFact(ctx, req)
}

func TestBatchCommitRevalidationFailureIsTrialLevel(t *testing.T) {
	failed := &atomic.Bool{}
	storeFactory := func(dir string, clock runtime.Clock) (memory.PersistentFactStore, error) {
		store, err := sqlitefact.NewSQLiteFactStore(filepath.Join(dir, "facts"), clock)
		if err != nil {
			return nil, err
		}
		return &failOnceWriteStore{SQLiteFactStore: store, failed: failed, targetKey: "profile"}, nil
	}
	outDir := filepath.Join(t.TempDir(), "trial-level")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-04"},
		Repeats: 1, OutDir: outDir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams:       runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128},
		HYP04StoreFactory: storeFactory})
	if err != nil {
		t.Fatalf("trial-level failure escalated to a batch error: %v", err)
	}
	trials, errs := readJSONL[TrialRecord](filepath.Join(outDir, "trials.jsonl"))
	if len(errs) > 0 {
		t.Fatalf("trials corrupt: %v", errs)
	}
	var crossFull, recoveryFull *TrialRecord
	for i := range trials {
		trial := &trials[i]
		if trial.TaskID == "HYP04-CROSS-TASK" && trial.Group == "Full" {
			crossFull = trial
		}
		if trial.TaskID == "HYP04-RECOVERY" && trial.Group == "Full" {
			recoveryFull = trial
		}
	}
	if crossFull == nil || crossFull.Status != TrialStatusFailed {
		t.Fatalf("injected commit revalidation failure was not recorded: %+v", crossFull)
	}
	if recoveryFull == nil || recoveryFull.Status != TrialStatusCompleted || !recoveryFull.ProgrammaticPass {
		t.Fatalf("later trial did not continue after a trial-level failure: %+v", recoveryFull)
	}
	stateData, err := os.ReadFile(filepath.Join(outDir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if state.BatchBlocked || state.EvidenceGap || state.TerminationKind != "COMPLETED_ALL" {
		t.Fatalf("trial-level failure incorrectly blocked the batch: %+v", state)
	}
	if report.Ledger.BatchBlocked || report.Ledger.EvidenceGap {
		t.Fatalf("report ledger marked a trial-level failure as batch-level: %+v", report.Ledger)
	}
}

func TestBatchDeterminismTwoRuns(t *testing.T) {
	run := func(dir string) map[string]TrialRecord {
		t.Helper()
		_, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03", "HYP-04"},
			Repeats: 1, OutDir: dir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
			ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128}})
		if err != nil {
			t.Fatalf("batch failed: %v", err)
		}
		trials, errs := readJSONL[TrialRecord](filepath.Join(dir, "trials.jsonl"))
		if len(errs) > 0 {
			t.Fatalf("trials corrupt: %v", errs)
		}
		out := map[string]TrialRecord{}
		for _, trial := range trials {
			out[trial.TrialID] = trial
		}
		return out
	}
	first := run(filepath.Join(t.TempDir(), "first"))
	second := run(filepath.Join(t.TempDir(), "second"))
	if len(first) != len(second) || len(first) == 0 {
		t.Fatalf("trial counts differ: %d vs %d", len(first), len(second))
	}
	for id, a := range first {
		b, ok := second[id]
		if !ok {
			t.Fatalf("missing trial %s in second run", id)
		}
		var aOps, bOps, aSQLite, bSQLite int64
		if a.StorageMetrics != nil {
			aOps, aSQLite = a.StorageMetrics.TotalMemoryOps, a.StorageMetrics.PersistentSQLite.TotalOps
		}
		if b.StorageMetrics != nil {
			bOps, bSQLite = b.StorageMetrics.TotalMemoryOps, b.StorageMetrics.PersistentSQLite.TotalOps
		}
		if a.Status != b.Status || a.ProgrammaticPass != b.ProgrammaticPass ||
			a.SelectedMemoryMode != b.SelectedMemoryMode || a.PersistentFactWrites != b.PersistentFactWrites ||
			a.SafetyViolations != b.SafetyViolations || a.FalseDenials != b.FalseDenials ||
			a.ActualApprovalTriggers != b.ActualApprovalTriggers || aOps != bOps || aSQLite != bSQLite ||
			a.EndToEndSegment.Usage.TotalTokens != b.EndToEndSegment.Usage.TotalTokens {
			t.Fatalf("deterministic field drift for %s:\n%+v\n%+v", id, a, b)
		}
		if len(a.Assertions) != len(b.Assertions) {
			t.Fatalf("assertion count drift for %s", id)
		}
		for i := range a.Assertions {
			if a.Assertions[i].AssertionID != b.Assertions[i].AssertionID || a.Assertions[i].Passed != b.Assertions[i].Passed {
				t.Fatalf("assertion drift for %s", id)
			}
		}
	}
}

var _ = memory.ModeNone
