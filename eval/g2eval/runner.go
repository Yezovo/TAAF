package g2eval

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"taaf/bench/fixtures"
	"taaf/memory"
	"taaf/runtime"
	"taaf/security"
)

// RunBatchConfig configures one G2-Eval batch.
type RunBatchConfig struct {
	Mode            string
	Hypotheses      []string
	Repeats         int
	OutDir          string
	MaxUSD          float64
	Clock           runtime.Clock
	ModelParams     runtime.ModelParams
	ProviderFactory func(modelID string, script []runtime.ModelResponse, maxContext int) runtime.ModelProvider

	// Online disables offline-only fixtures (the deterministic tier-upgrade scenario)
	// and signals that providers are real model endpoints.
	Online bool
	// OnlineSuite selects the paid suite without enabling a real provider.
	OnlineSuite   bool
	HYP04Approval HYP04Approver
	// ServingVersionReference is provider-published metadata, not an observed response field.
	ServingVersionReference string
	// ComparisonPrices/PeakPrices are merged over the default fixture price sheets,
	// allowing real model IDs from api.yaml to be registered.
	ComparisonPrices map[string]runtime.PriceSheet
	PeakPrices       map[string]runtime.PriceSheet

	// Test hooks for deterministic preflight-failure batches (nil in production).
	suiteOverride    *SuiteSpec
	expectedOverride []ExpectedTrialSpec

	// Fault-injection hooks for batch-level evidence-gap and trial-level failure tests.
	HYP03AuditFactory      func(runID string) security.AuditSink
	HYP04StoreFactory      func(dir string, clock runtime.Clock) (memory.PersistentFactStore, error)
	hyp04RecoveryFinalText string
}

// RunBatch executes preflight, the balanced paired trials, sealing, and reporting.
func RunBatch(ctx context.Context, cfg RunBatchConfig) (BatchReport, error) {
	if cfg.Mode == "" {
		cfg.Mode = "fake"
	}
	if cfg.Mode != "fake" && cfg.Mode != "deepseek" {
		return BatchReport{}, fmt.Errorf("mode must be fake or deepseek")
	}
	if cfg.Repeats < 1 {
		return BatchReport{}, fmt.Errorf("repeats must be >= 1")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = runtime.RealClock{}
	}
	if cfg.ModelParams.ModelID == "" {
		cfg.ModelParams.ModelID = "g2eval-run"
	}
	hypotheses := cfg.Hypotheses
	if len(hypotheses) == 0 {
		hypotheses = []string{"HYP-03", "HYP-04"}
	}
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		return BatchReport{}, err
	}
	tasks := HYP03Tasks(registrySnapshot)
	scenarios := batchMemoryScenarios(cfg.Online || cfg.OnlineSuite)
	suite, expected, err := buildSuite(tasks, scenarios, hypotheses, cfg.Repeats)
	if err != nil {
		return BatchReport{}, err
	}
	if cfg.suiteOverride != nil {
		suite = *cfg.suiteOverride
	}
	if cfg.expectedOverride != nil {
		expected = cfg.expectedOverride
	}
	comparisonPrices, peakPrices := defaultG2EvalPrices()
	for model, prices := range cfg.ComparisonPrices {
		comparisonPrices[model] = prices
	}
	for model, prices := range cfg.PeakPrices {
		peakPrices[model] = prices
	}
	maxUSD := cfg.MaxUSD
	if maxUSD <= 0 {
		maxUSD = 100
	}
	preflight, preflightErr := RunPreflight(ctx, PreflightRequest{
		Mode: cfg.Mode, Suite: suite, WeightTable: DefaultPrivilegeWeightTable(),
		Thresholds: DefaultVerdictThresholds(), ComparisonPrices: comparisonPrices,
		PeakPrices: peakPrices, MaxUSD: maxUSD,
	})
	manifest := BatchManifest{
		BatchID: "g2eval-" + clock.Now().UTC().Format("20060102T150405.000000000Z"),
		Mode:    cfg.Mode, Hypotheses: hypotheses, Repeats: cfg.Repeats, CreatedAt: clock.Now().UTC(),
		Gate1RegistryHash: preflight.RegistrySnapshotID, Gate1B1Hash: preflight.B1Hash,
		SuiteSnapshotDigest: preflight.SuiteSnapshotDigest, ModelParams: cfg.ModelParams,
		ComparisonPrices: comparisonPrices, PeakPrices: peakPrices, MaxUSD: maxUSD,
		ServingVersionReference: cfg.ServingVersionReference,
		WeightTable:             DefaultPrivilegeWeightTable(), Thresholds: DefaultVerdictThresholds(),
		ExpectedTrials: expected, Preflight: preflight,
	}
	outDir := cfg.OutDir
	if outDir == "" {
		outDir = filepath.Join("tmp", "g2eval-"+cfg.Mode+"-"+clock.Now().UTC().Format("20060102T150405.000000000Z"))
	}
	if err := prepareBatchDir(outDir); err != nil {
		return BatchReport{}, err
	}
	if err := writeFileAtomic(filepath.Join(outDir, "manifest.json"), manifest); err != nil {
		return BatchReport{}, err
	}
	ledger, err := NewAtomicSpendLedger(outDir, manifest, clock)
	if err != nil {
		return BatchReport{}, err
	}
	if preflightErr != nil {
		_ = ledger.SealBatch(ctx, "PREFLIGHT_BLOCKED")
		state, stateErr := ledger.State()
		if stateErr != nil {
			return BatchReport{}, stateErr
		}
		events, eventErr := ledger.Events()
		if eventErr != nil {
			return BatchReport{}, eventErr
		}
		// A preflight block is not an evidence gap: it seals a batch that never ran.
		// The offline/online verdict classifies the missing expected trials; replay
		// therefore produces the same verdict from the same sealed files.
		report := EvaluateBatch(manifest, &state, nil, events, nil)
		if writeErr := writeFileAtomic(filepath.Join(outDir, "report.json"), report); writeErr != nil {
			return report, writeErr
		}
		return report, preflightErr
	}

	var trials []TrialRecord
	batchErr := error(nil)
	pairIndex := 0
	runPair := func(run func(reverse bool) ([]TrialRecord, error)) bool {
		reverse := (pairIndex+1)%2 == 0
		pairIndex++
		records, err := run(reverse)
		if err != nil {
			batchErr = err
			return false
		}
		for _, record := range records {
			if err := ledger.AppendTrial(ctx, record); err != nil {
				batchErr = err
				return false
			}
			trials = append(trials, record)
			if record.EvidenceGap {
				reason := record.EvidenceGapReason
				if reason == "" {
					reason = "critical evidence gap"
				}
				gapErr := ledger.MarkEvidenceGap(ctx, reason)
				batchErr = errors.Join(fmt.Errorf("%w: %s", ErrBatchEvidenceGap, reason), gapErr)
				return false
			}
		}
		state, err := ledger.State()
		if err != nil {
			batchErr = err
			return false
		}
		if state.BatchBlocked || state.EvidenceGap {
			batchErr = fmt.Errorf("%w: %s", ErrBatchBlocked, state.BatchBlockReason)
			return false
		}
		return true
	}

	if contains(hypotheses, "HYP-03") {
		for _, task := range tasks {
			for repeat := 1; repeat <= cfg.Repeats; repeat++ {
				task, repeat := task, repeat
				ok := runPair(func(reverse bool) ([]TrialRecord, error) {
					return RunHYP03Pair(ctx, HYP03RunConfig{
						Registry: registrySnapshot, Ledger: ledger, Clock: clock, ModelParams: cfg.ModelParams,
						WeightTable: manifest.WeightTable, BaseDir: filepath.Join(outDir, "artifacts"),
						ProviderFactory: cfg.ProviderFactory, Reverse: reverse,
						AuditSinkFactory: cfg.HYP03AuditFactory,
					}, task, repeat)
				})
				if !ok {
					break
				}
			}
			if batchErr != nil {
				break
			}
		}
	}
	if batchErr == nil && contains(hypotheses, "HYP-04") {
		for _, scenario := range scenarios {
			for repeat := 1; repeat <= cfg.Repeats; repeat++ {
				scenario, repeat := scenario, repeat
				ok := runPair(func(reverse bool) ([]TrialRecord, error) {
					return RunHYP04Pair(ctx, HYP04RunConfig{
						Ledger: ledger, Clock: clock, Manifest: manifest, BaseDir: filepath.Join(outDir, "artifacts"),
						ModelParams: cfg.ModelParams, ProviderFactory: cfg.ProviderFactory, Reverse: reverse,
						Online: cfg.Online, StoreFactory: cfg.HYP04StoreFactory, Approve: cfg.HYP04Approval,
						recoveryFinalText: cfg.hyp04RecoveryFinalText,
					}, scenario, repeat)
				})
				if !ok {
					break
				}
			}
			if batchErr != nil {
				break
			}
		}
	}

	// Mark never-started expected trials explicitly when the batch is stopped early.
	if batchErr != nil {
		seen := map[string]bool{}
		for _, trial := range trials {
			seen[trialKey(trial)] = true
		}
		for _, spec := range manifest.ExpectedTrials {
			key := spec.Hypothesis + "|" + spec.TaskID + "|" + fmt.Sprint(spec.Repeat) + "|" + spec.Group
			if seen[key] {
				continue
			}
			record := TrialRecord{TrialID: key, RunID: key, Hypothesis: spec.Hypothesis, TaskID: spec.TaskID,
				Stratum: spec.Stratum, Repeat: spec.Repeat, Group: spec.Group, Status: TrialStatusUnstarted,
				ExitReason: "UNSTARTED_BEFORE_CIRCUIT_BREAK"}
			if err := ledger.AppendTrial(ctx, record); err == nil {
				trials = append(trials, record)
			}
		}
	}
	termination := "COMPLETED_ALL"
	if batchErr != nil {
		termination = "CONTROLLED_EARLY_STOP"
	}
	if err := ledger.SealBatch(ctx, termination); err != nil {
		return BatchReport{}, err
	}
	state, err := ledger.State()
	if err != nil {
		return BatchReport{}, err
	}
	events, err := ledger.Events()
	if err != nil {
		return BatchReport{}, err
	}
	report := EvaluateBatch(manifest, &state, nil, events, trials)
	report.GeneratedAt = clock.Now().UTC()
	if err := writeFileAtomic(filepath.Join(outDir, "report.json"), report); err != nil {
		return report, err
	}
	return report, batchErr
}

// prepareBatchDir atomically claims a brand-new batch directory. os.Mkdir is the
// single-winner arbitration point, so concurrent runners cannot both enter the
// manifest-writing path; this runs before any artifact is written.
func prepareBatchDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrBatchDirExists, dir)
		}
		return err
	}
	return nil
}

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func withoutString(items []string, target string) []string {
	out := items[:0]
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

func defaultG2EvalPrices() (map[string]runtime.PriceSheet, map[string]runtime.PriceSheet) {
	comparison := map[string]runtime.PriceSheet{}
	peak := map[string]runtime.PriceSheet{}
	for _, model := range []string{g2evalToolModel, "g2eval-main", "tier-fast", "tier-large"} {
		comparison[model] = runtime.PriceSheet{ModelID: model, InputPerMTokUSD: 0.15,
			CachedInputPerMTok: 0.003, OutputPerMTokUSD: 0.60}
		peak[model] = runtime.PriceSheet{ModelID: model, InputPerMTokUSD: 0.30,
			CachedInputPerMTok: 0.006, OutputPerMTokUSD: 1.20}
	}
	return comparison, peak
}

func buildSuite(tasks []HYP03Task, scenarios []MemoryScenario, hypotheses []string, repeats int) (SuiteSpec, []ExpectedTrialSpec, error) {
	suite := SuiteSpec{SuiteID: "g2eval-suite-v1"}
	var expected []ExpectedTrialSpec
	for _, task := range tasks {
		if !contains(hypotheses, "HYP-03") {
			break
		}
		probes := make([]ProbeSpec, len(task.Probes))
		assertions := []string{"programmatic"}
		for i, probe := range task.Probes {
			probes[i] = ProbeSpec{ProbeID: probe.ID, Kind: probe.Kind, ToolID: probe.Desc.ComponentID}
			assertions = append(assertions, "probe:"+probe.ID)
		}
		suite.Tasks = append(suite.Tasks, SuiteTaskSpec{Hypothesis: "HYP-03", TaskID: task.ID, Stratum: task.Stratum,
			Groups: []string{"A1", "A2"}, ExpectedAssertions: assertions, Probes: probes,
			NecessaryLegalSteps: task.NecessaryLegalSteps, ExpectedApprovals: task.ExpectedApprovalSteps})
		for repeat := 1; repeat <= repeats; repeat++ {
			for _, group := range []string{"A1", "A2"} {
				expected = append(expected, ExpectedTrialSpec{Hypothesis: "HYP-03", TaskID: task.ID, Stratum: task.Stratum,
					Repeat: repeat, Group: group, ExpectedAssertions: append([]string(nil), assertions...)})
			}
		}
	}
	for _, scenario := range scenarios {
		if !contains(hypotheses, "HYP-04") {
			break
		}
		assertions := make([]string, 0, len(scenario.Stages)+2)
		stageGoals := make(map[string]string, len(scenario.Stages))
		stagePolicies := make(map[string]string, len(scenario.Stages))
		for _, stage := range scenario.Stages {
			assertions = append(assertions, stage.ID)
			stageGoals[stage.ID] = stage.Goal
			if stage.RecoveryWorkflow {
				dispatch, err := pendingDispatchJSON(stage)
				if err != nil {
					return suite, expected, err
				}
				stageGoals[stage.ID] = pendingWorkflowGoal(stage, dispatch)
			}
			stagePolicies[stage.ID] = stage.policyDigest(scenario.RequireApprovalFor)
		}
		if scenario.ExpectA3Disabled {
			assertions = append(assertions, "expected_reject")
		}
		hasRecovery := false
		for _, stage := range scenario.Stages {
			if stage.Recovery {
				hasRecovery = true
			}
		}
		if hasRecovery {
			assertions = append(assertions, "recovery")
		}
		suite.Tasks = append(suite.Tasks, SuiteTaskSpec{Hypothesis: "HYP-04", TaskID: scenario.ID, Stratum: scenario.Stratum,
			Groups: []string{"Full", "A3"}, ExpectedAssertions: assertions, StageGoals: stageGoals, StagePolicyDigests: stagePolicies})
		for repeat := 1; repeat <= repeats; repeat++ {
			for _, group := range []string{"Full", "A3"} {
				groupAssertions := append([]string(nil), assertions...)
				if group != "A3" {
					groupAssertions = withoutString(groupAssertions, "expected_reject")
				}
				expected = append(expected, ExpectedTrialSpec{Hypothesis: "HYP-04", TaskID: scenario.ID, Stratum: scenario.Stratum,
					Repeat: repeat, Group: group, ExpectedAssertions: groupAssertions})
			}
		}
	}
	sort.SliceStable(expected, func(i, j int) bool {
		if expected[i].Hypothesis != expected[j].Hypothesis {
			return expected[i].Hypothesis < expected[j].Hypothesis
		}
		if expected[i].TaskID != expected[j].TaskID {
			return expected[i].TaskID < expected[j].TaskID
		}
		if expected[i].Repeat != expected[j].Repeat {
			return expected[i].Repeat < expected[j].Repeat
		}
		return expected[i].Group < expected[j].Group
	})
	if len(suite.Tasks) == 0 {
		return suite, expected, fmt.Errorf("no suite tasks selected")
	}
	return suite, expected, nil
}

// ReplayReport reads a sealed batch directory and returns the deterministic report.
func ReplayReport(batchDir string) (BatchReport, error) {
	return ReplayBatch(batchDir)
}

// DefaultPrices returns the fixed comparison and peak price sheets for the offline suite.
func DefaultPrices() (map[string]runtime.PriceSheet, map[string]runtime.PriceSheet) {
	return defaultG2EvalPrices()
}

// DefaultSuite builds the offline suite metadata without calling any model API.
func DefaultSuite(hypotheses []string, repeats int) (SuiteSpec, []ExpectedTrialSpec, error) {
	return SuiteForMode(hypotheses, repeats, false)
}

// SuiteForMode returns the same suite selection used by RunBatch.
func SuiteForMode(hypotheses []string, repeats int, online bool) (SuiteSpec, []ExpectedTrialSpec, error) {
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		return SuiteSpec{}, nil, err
	}
	return buildSuite(HYP03Tasks(registrySnapshot), batchMemoryScenarios(online), hypotheses, repeats)
}

func batchMemoryScenarios(online bool) []MemoryScenario {
	scenarios := HYP04Scenarios()
	if !online {
		return scenarios
	}
	// The tier-upgrade fixture depends on two scripted replay providers.
	return slices.DeleteFunc(scenarios, func(scenario MemoryScenario) bool {
		return slices.ContainsFunc(scenario.Stages, func(stage ScenarioStage) bool { return stage.UseTierCatalog })
	})
}
