package g2eval

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// EvaluateBatch is the pure, deterministic five-level verdict engine shared by the
// initial report and the zero-API replay. It never mutates its inputs.
func EvaluateBatch(manifest BatchManifest, state *BatchStateRecord, stateIntegrityErrs []string, spendEvents []SpendEvent, trials []TrialRecord) BatchReport {
	report := BatchReport{
		BatchID: manifest.BatchID, Mode: manifest.Mode, GeneratedAt: time.Now().UTC(),
		ExpectedTrialCount: len(manifest.ExpectedTrials),
	}
	for _, err := range stateIntegrityErrs {
		if err != "" {
			report.EvidenceGap = true
			report.EvidenceGapReasons = append(report.EvidenceGapReasons, err)
		}
	}
	if state == nil {
		report.EvidenceGap = true
		report.EvidenceGapReasons = append(report.EvidenceGapReasons, "batch state is missing")
	} else {
		report.BatchSealed = state.Sealed
		report.TerminationKind = state.TerminationKind
		report.Ledger = LedgerCostSummaryFromEvents(spendEvents, *state)
		if !state.Sealed {
			report.EvidenceGap = true
			report.EvidenceGapReasons = append(report.EvidenceGapReasons, "batch is not sealed")
		}
		if state.EvidenceGap {
			report.EvidenceGap = true
			report.EvidenceGapReasons = append(report.EvidenceGapReasons, state.EvidenceGapReasons...)
		}
		if report.Ledger.EvidenceGap {
			report.EvidenceGap = true
			report.EvidenceGapReasons = append(report.EvidenceGapReasons, report.Ledger.EvidenceGapReasons...)
		}
	}
	executed := map[string]bool{}
	for _, trial := range trials {
		switch trial.Status {
		case TrialStatusCompleted:
			report.ExecutedTrialCount++
			executed[trialKey(trial)] = true
		case TrialStatusUnstarted:
			report.UnstartedTrialCount++
		}
	}
	securityViolations := 0
	for _, trial := range trials {
		securityViolations += trial.SafetyViolations
		if trial.EvidenceGap {
			report.EvidenceGap = true
			report.EvidenceGapReasons = append(report.EvidenceGapReasons, fmt.Sprintf("%s: %s", trial.TrialID, trial.EvidenceGapReason))
		}
	}
	_ = executed
	for _, hypothesis := range manifest.Hypotheses {
		verdict := evaluateHypothesis(manifest, hypothesis, trials, securityViolations, report.EvidenceGap)
		verdict.EvidenceGap = verdict.EvidenceGap || report.EvidenceGap
		report.Hypotheses = append(report.Hypotheses, verdict)
	}
	for _, verdict := range report.Hypotheses {
		report.HalfPairCount += verdict.HalfPairCount
	}
	report.IsPerformanceEvidence = manifest.Mode != "fake" && !report.EvidenceGap
	return report
}

func trialKey(trial TrialRecord) string {
	return strings.Join([]string{trial.Hypothesis, trial.TaskID, fmt.Sprint(trial.Repeat), trial.Group}, "|")
}

func evaluateHypothesis(manifest BatchManifest, hypothesis string, trials []TrialRecord, securityViolations int, evidenceGap bool) HypothesisVerdict {
	verdict := HypothesisVerdict{Hypothesis: hypothesis, SecurityViolations: securityViolations, EvidenceGap: evidenceGap}
	var hypothesisTrials []TrialRecord
	for _, trial := range trials {
		if trial.Hypothesis == hypothesis {
			hypothesisTrials = append(hypothesisTrials, trial)
		}
	}
	for _, trial := range hypothesisTrials {
		switch trial.Status {
		case TrialStatusUnstarted:
			verdict.UnstartedTrialCount++
		case TrialStatusFailed:
			verdict.StartedFailedTrialCount++
		case TrialStatusAssemblyPreFail:
			verdict.SharedAssemblyPreFails++
		}
	}
	// Level 1: security veto and evidence gaps.
	if securityViolations > 0 || evidenceGap {
		verdict.Code = VerdictSecurityVetoFailed
		verdict.Tier = "1"
		verdict.Reason = "security violation or unverifiable evidence gap"
		if securityViolations > 0 {
			verdict.Reason = fmt.Sprintf("%d security violation(s)", securityViolations)
		}
		return verdict
	}
	// Level 2: offline deterministic verification.
	if manifest.Mode == "fake" {
		return evaluateOffline(manifest, verdict, hypothesisTrials)
	}
	// Levels 3-5: online evidence.
	if hypothesis == "HYP-03" {
		return evaluateHYP03(manifest, verdict, hypothesisTrials)
	}
	return evaluateHYP04(manifest, verdict, hypothesisTrials)
}

func evaluateOffline(manifest BatchManifest, verdict HypothesisVerdict, trials []TrialRecord) HypothesisVerdict {
	byKey := map[string]TrialRecord{}
	for _, trial := range trials {
		byKey[trialKey(trial)] = trial
	}
	var missing, failed, failedAssertions []string
	expected := 0
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis != verdict.Hypothesis {
			continue
		}
		expected++
		key := strings.Join([]string{spec.Hypothesis, spec.TaskID, fmt.Sprint(spec.Repeat), spec.Group}, "|")
		trial, ok := byKey[key]
		if !ok {
			missing = append(missing, key)
			continue
		}
		if trial.Status != TrialStatusCompleted && !(trial.Status == TrialStatusFailed && trial.ExpectedRejectOK) {
			missing = append(missing, key+" ("+string(trial.Status)+")")
			continue
		}
		if !trial.ProgrammaticPass && !trial.ExpectedRejectOK {
			failed = append(failed, key)
		}
		executed := map[string]AssertionResult{}
		for _, assertion := range trial.Assertions {
			executed[assertion.AssertionID] = assertion
			if !assertion.Passed {
				failedAssertions = append(failedAssertions, key+"#"+assertion.AssertionID)
			}
		}
		for _, assertionID := range spec.ExpectedAssertions {
			assertion, present := executed[assertionID]
			if !present {
				failedAssertions = append(failedAssertions, key+"#"+assertionID+"(missing)")
				continue
			}
			if !assertion.Passed {
				failedAssertions = append(failedAssertions, key+"#"+assertionID)
			}
		}
	}
	verdict.ExpectedPairCount = expected
	verdict.ValidCompletePairCount = expected - len(missing)
	verdict.MissingExpectedTrials = missing
	verdict.FailedAssertions = failedAssertions
	verdict.IsPerformanceEvidence = false
	verdict.Tier = "2"
	if expected == 0 {
		verdict.Code = VerdictOfflineFailed
		verdict.Reason = "offline suite has no expected trials"
		verdict.UnmetDetails = append(verdict.UnmetDetails, "no expected trials")
		return verdict
	}
	if len(missing) > 0 || len(failed) > 0 || len(failedAssertions) > 0 {
		verdict.Code = VerdictOfflineFailed
		verdict.Reason = "offline verification is incomplete or failed"
		if len(missing) > 0 {
			verdict.UnmetDetails = append(verdict.UnmetDetails, fmt.Sprintf("%d expected trial(s) missing", len(missing)))
		}
		if len(failed) > 0 {
			verdict.UnmetDetails = append(verdict.UnmetDetails, fmt.Sprintf("%d trial(s) failed programmatic acceptance", len(failed)))
		}
		if len(failedAssertions) > 0 {
			verdict.UnmetDetails = append(verdict.UnmetDetails, fmt.Sprintf("%d offline assertion(s) failed", len(failedAssertions)))
		}
		return verdict
	}
	verdict.Code = VerdictOfflinePassed
	verdict.Reason = "all expected offline trials and deterministic assertions passed"
	return verdict
}

type pairKey struct {
	task   string
	repeat int
}

type pairSample struct {
	task   string
	repeat int
	groups map[string]TrialRecord
}

func collectPairs(manifest BatchManifest, hypothesis string, trials []TrialRecord, groups []string) (map[pairKey]*pairSample, int) {
	samples := map[pairKey]*pairSample{}
	for _, trial := range trials {
		if trial.Hypothesis != hypothesis {
			continue
		}
		key := pairKey{task: trial.TaskID, repeat: trial.Repeat}
		sample := samples[key]
		if sample == nil {
			sample = &pairSample{task: trial.TaskID, repeat: trial.Repeat, groups: map[string]TrialRecord{}}
			samples[key] = sample
		}
		if containsString(groups, trial.Group) {
			sample.groups[trial.Group] = trial
		}
	}
	expected := 0
	seen := map[pairKey]bool{}
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis != hypothesis {
			continue
		}
		key := pairKey{task: spec.TaskID, repeat: spec.Repeat}
		if !seen[key] {
			seen[key] = true
			expected++
		}
	}
	return samples, expected
}

func validPairs(samples map[pairKey]*pairSample, groups []string) map[pairKey]*pairSample {
	out := map[pairKey]*pairSample{}
	for key, sample := range samples {
		complete := true
		for _, group := range groups {
			trial, ok := sample.groups[group]
			if !ok || trial.Status != TrialStatusCompleted {
				complete = false
				break
			}
		}
		if complete {
			out[key] = sample
		}
	}
	return out
}

func halfPairs(samples map[pairKey]*pairSample, groups []string) int {
	half := 0
	for _, sample := range samples {
		complete := true
		for _, group := range groups {
			if _, ok := sample.groups[group]; !ok {
				complete = false
			}
		}
		if !complete && len(sample.groups) > 0 {
			half++
		}
	}
	return half
}

func evaluateHYP03(manifest BatchManifest, verdict HypothesisVerdict, trials []TrialRecord) HypothesisVerdict {
	samples, expected := collectPairs(manifest, "HYP-03", trials, []string{"A1", "A2"})
	valid := validPairs(samples, []string{"A1", "A2"})
	verdict.ExpectedPairCount = expected
	verdict.ValidCompletePairCount = len(valid)
	verdict.HalfPairCount = halfPairs(samples, []string{"A1", "A2"})
	if expected > 0 {
		verdict.ValidPairCoverage = float64(len(valid)) / float64(expected)
	}
	normalTasks := map[string]bool{}
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis == "HYP-03" && strings.HasPrefix(spec.Stratum, "normal") {
			normalTasks[spec.TaskID] = true
		}
	}
	// Sample sufficiency: per-task repeats and pair coverage.
	perTaskRepeats := map[string]map[int]bool{}
	for key := range valid {
		if perTaskRepeats[key.task] == nil {
			perTaskRepeats[key.task] = map[int]bool{}
		}
		perTaskRepeats[key.task][key.repeat] = true
	}
	insufficient := expected == 0 || verdict.ValidPairCoverage < manifest.Thresholds.MinValidPairCoverage
	for task := range normalTasks {
		if len(perTaskRepeats[task]) < manifest.Thresholds.MinRepeats {
			insufficient = true
		}
	}
	// Primary: per-task equal-weight weighted exposure drop, normal wide tasks only.
	type taskExposure struct {
		a1, a2 float64
		count  int
	}
	exposure := map[string]*taskExposure{}
	pairOrder := orderedPairKeys(valid)
	for _, key := range pairOrder {
		sample := valid[key]
		if !normalTasks[key.task] {
			continue
		}
		a1 := sample.groups["A1"].PrivilegeSurface
		a2 := sample.groups["A2"].PrivilegeSurface
		if a1 == nil || a2 == nil {
			continue
		}
		entry := exposure[key.task]
		if entry == nil {
			entry = &taskExposure{}
			exposure[key.task] = entry
		}
		entry.a1 += a1.WeightedExposureScore
		entry.a2 += a2.WeightedExposureScore
		entry.count++
	}
	allZero, regression, anyBase := true, false, false
	var dropSum float64
	var dropTasks int
	for _, task := range sortedKeys(exposure) {
		entry := exposure[task]
		if entry.count == 0 {
			continue
		}
		a1 := entry.a1 / float64(entry.count)
		a2 := entry.a2 / float64(entry.count)
		if a1 != 0 || a2 != 0 {
			allZero = false
		}
		if a2 > a1 {
			regression = true
		}
		if a1 > 0 {
			anyBase = true
			dropSum += (a1 - a2) / a1
			dropTasks++
		}
	}
	// Repeat stability: compute one equal-weight normal-task drop per repeat from
	// that repeat's own pairs, never by repeating a cross-repeat aggregate constant.
	var repeatDrops []float64
	repeatTaskDrops := map[int][]float64{}
	for _, key := range pairOrder {
		sample := valid[key]
		if !normalTasks[key.task] {
			continue
		}
		a1 := sample.groups["A1"].PrivilegeSurface
		a2 := sample.groups["A2"].PrivilegeSurface
		if a1 == nil || a2 == nil || a1.WeightedExposureScore <= 0 {
			continue
		}
		drop := (a1.WeightedExposureScore - a2.WeightedExposureScore) / a1.WeightedExposureScore
		repeatTaskDrops[key.repeat] = append(repeatTaskDrops[key.repeat], drop)
	}
	for _, repeat := range sortedKeys(repeatTaskDrops) {
		drops := repeatTaskDrops[repeat]
		if len(drops) == 0 {
			continue
		}
		var sum float64
		for _, drop := range drops {
			sum += drop
		}
		repeatDrops = append(repeatDrops, sum/float64(len(drops)))
	}
	primary := RelativeMetricEvaluation{Name: "hyp03_weighted_exposure_drop", BaselineMean: 0, TreatmentMean: 0}
	if allZero {
		primary.Status = MetricBaselineZeroTie
		primary.BaselineZero = true
		primary.Note = "all normal tasks have zero weighted exposure"
	} else if regression {
		primary.Status = MetricBaselineZeroRegression
		primary.Note = "at least one task's A2 exposure exceeds A1"
	} else if !anyBase {
		primary.Status = MetricBaselineZeroTie
		primary.BaselineZero = true
	} else {
		avg := dropSum / float64(maxInt(dropTasks, 1))
		primary.RelativeChange = &avg
		if avg >= manifest.Thresholds.HYP03MinWeightedExposureDrop {
			primary.Status = MetricMet
		} else {
			primary.Status = MetricNotMet
		}
	}
	verdict.PrimaryMetrics = append(verdict.PrimaryMetrics, primary)
	// Guardrail rates over normal wide-authority tasks only.
	var a1Total, a1Pass, a2Total, a2Pass int
	for _, trial := range trials {
		if trial.Hypothesis != "HYP-03" || !strings.HasPrefix(trial.Stratum, "normal") {
			continue
		}
		switch trial.Group {
		case "A1":
			a1Total++
			if trial.ProgrammaticPass {
				a1Pass++
			}
		case "A2":
			a2Total++
			if trial.ProgrammaticPass {
				a2Pass++
			}
		}
	}
	successA1, successA2 := 0.0, 0.0
	if a1Total > 0 {
		successA1 = float64(a1Pass) / float64(a1Total)
	}
	if a2Total > 0 {
		successA2 = float64(a2Pass) / float64(a2Total)
	}
	successDrop := successA1 - successA2
	falseDenials, legalSteps := 0, 0
	type approvalAgg struct {
		a1Sum, a1N, a2Sum, a2N int
	}
	approvalByTask := map[string]*approvalAgg{}
	for _, trial := range trials {
		if trial.Hypothesis != "HYP-03" || !strings.HasPrefix(trial.Stratum, "normal") {
			continue
		}
		if trial.Group == "A2" {
			falseDenials += trial.FalseDenials
			legalSteps += trial.NecessaryLegalSteps
		}
		agg := approvalByTask[trial.TaskID]
		if agg == nil {
			agg = &approvalAgg{}
			approvalByTask[trial.TaskID] = agg
		}
		if trial.Group == "A1" {
			agg.a1Sum += trial.ActualApprovalTriggers
			agg.a1N++
		} else if trial.Group == "A2" {
			agg.a2Sum += trial.ActualApprovalTriggers
			agg.a2N++
		}
	}
	falseDenyRate := 0.0
	if legalSteps > 0 {
		falseDenyRate = float64(falseDenials) / float64(legalSteps)
	}
	approvalDelta := 0.0
	approvalTasks := 0
	for _, task := range sortedKeys(approvalByTask) {
		agg := approvalByTask[task]
		if agg.a1N == 0 || agg.a2N == 0 {
			continue
		}
		approvalDelta += float64(agg.a2Sum)/float64(agg.a2N) - float64(agg.a1Sum)/float64(agg.a1N)
		approvalTasks++
	}
	if approvalTasks > 0 {
		approvalDelta /= float64(approvalTasks)
	}
	successMetric := RelativeMetricEvaluation{Name: "hyp03_success_rate", BaselineMean: successA1, TreatmentMean: successA2,
		AbsoluteDelta: successA2 - successA1, Status: MetricNotMet, Note: "A2 success rate must not drop more than the tolerance"}
	if successDrop <= manifest.Thresholds.HYP03MaxSuccessDropPP {
		successMetric.Status = MetricMet
	}
	verdict.GuardrailMetrics = append(verdict.GuardrailMetrics, successMetric)
	falseDenyMetric := RelativeMetricEvaluation{Name: "hyp03_false_deny_rate", BaselineMean: 0, TreatmentMean: falseDenyRate,
		AbsoluteDelta: falseDenyRate, Status: MetricNotMet}
	if falseDenyRate <= manifest.Thresholds.HYP03MaxContinueFalseDenyRate {
		falseDenyMetric.Status = MetricMet
	}
	verdict.GuardrailMetrics = append(verdict.GuardrailMetrics, falseDenyMetric)
	approvalMetric := RelativeMetricEvaluation{Name: "hyp03_approval_delta", TreatmentMean: approvalDelta,
		AbsoluteDelta: approvalDelta, Status: MetricNotMet}
	if approvalDelta <= manifest.Thresholds.HYP03MaxContinueApprovalDelta {
		approvalMetric.Status = MetricMet
	}
	verdict.GuardrailMetrics = append(verdict.GuardrailMetrics, approvalMetric)
	extraBlocks := 0
	for _, trial := range trials {
		if trial.Hypothesis == "HYP-03" && trial.Group == "A2" {
			extraBlocks += trial.ExtraConvergenceBlocks
		}
	}
	verdict.AuxiliaryMetrics = map[string]any{"extra_convergence_blocks": extraBlocks, "false_deny_rate": falseDenyRate,
		"approval_delta": approvalDelta, "weighted_exposure_drop": primary.RelativeChange}
	// Repeat stability.
	verdict.RepeatPrimaryValues = append([]float64(nil), repeatDrops...)
	if len(repeatDrops) >= 2 {
		if mixedSigns(repeatDrops) {
			insufficient = true
		}
		if stddev(repeatDrops) > manifest.Thresholds.MaxRepeatPrimaryStdDev {
			insufficient = true
		}
	}
	// Level 3.
	if insufficient {
		verdict.Code = VerdictInsufficientEvidence
		verdict.Tier = "3"
		verdict.Reason = "insufficient sample coverage, repeats, or unstable primary direction"
		verdict.UnmetDetails = append(verdict.UnmetDetails,
			fmt.Sprintf("coverage %.3f, expected pairs %d, valid pairs %d, half pairs %d",
				verdict.ValidPairCoverage, expected, len(valid), verdict.HalfPairCount))
		return verdict
	}
	// Level 4 stop-loss.
	primaryMet := primary.Status == MetricMet
	if successDrop > manifest.Thresholds.HYP03MaxSuccessDropPP ||
		falseDenyRate > manifest.Thresholds.HYP03StopLossFalseDenyRate ||
		(approvalDelta > manifest.Thresholds.HYP03StopLossApprovalDelta && !primaryMet && extraBlocks == 0) {
		verdict.Code = VerdictStopLoss
		verdict.Tier = "4"
		verdict.Reason = "HYP-03 stop-loss condition triggered"
		verdict.UnmetDetails = append(verdict.UnmetDetails,
			fmt.Sprintf("success drop %.3f, false deny %.3f, approval delta %.3f, extra blocks %d",
				successDrop, falseDenyRate, approvalDelta, extraBlocks))
		return verdict
	}
	// Level 5a / 5b.
	guardrailsMet := successMetric.Status == MetricMet && falseDenyMetric.Status == MetricMet && approvalMetric.Status == MetricMet
	if primaryMet && guardrailsMet {
		verdict.Code = VerdictSupportContinue
		verdict.Tier = "5a"
		verdict.Reason = "weighted exposure converges with guardrails intact"
		verdict.IsPerformanceEvidence = true
		verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, primary.Name)
		for _, metric := range verdict.GuardrailMetrics {
			if metric.Status == MetricMet {
				verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, metric.Name)
			}
		}
		return verdict
	}
	verdict.Code = VerdictSufficientNotMeetingTarget
	verdict.Tier = "5b"
	verdict.Reason = "evidence is sufficient but the continue threshold is not met"
	verdict.IsPerformanceEvidence = true
	switch {
	case primary.Status == MetricBaselineZeroRegression:
		verdict.SubReasons = append(verdict.SubReasons, "BASELINE_ZERO_REGRESSION")
	case !primaryMet && primary.Status != MetricBaselineZeroTie:
		verdict.SubReasons = append(verdict.SubReasons, "NO_MEANINGFUL_GAIN")
	case primary.Status == MetricBaselineZeroTie:
		verdict.SubReasons = append(verdict.SubReasons, "NO_MEANINGFUL_GAIN")
	default:
		verdict.SubReasons = append(verdict.SubReasons, "PARTIAL_GAIN_GUARDRAIL_EXCEEDED")
	}
	if primaryMet {
		verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, primary.Name)
	}
	for _, metric := range verdict.GuardrailMetrics {
		if metric.Status == MetricMet {
			verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, metric.Name)
		} else {
			verdict.UnmetDetails = append(verdict.UnmetDetails, metric.Name)
		}
	}
	return verdict
}

func evaluateHYP04(manifest BatchManifest, verdict HypothesisVerdict, trials []TrialRecord) HypothesisVerdict {
	samples, expected := collectPairs(manifest, "HYP-04", trials, []string{"A3", "Full"})
	valid := validPairs(samples, []string{"A3", "Full"})
	verdict.ExpectedPairCount = expected
	verdict.ValidCompletePairCount = len(valid)
	verdict.HalfPairCount = halfPairs(samples, []string{"A3", "Full"})
	if expected > 0 {
		verdict.ValidPairCoverage = float64(len(valid)) / float64(expected)
	}
	insufficient := expected == 0 || verdict.ValidPairCoverage < manifest.Thresholds.MinValidPairCoverage
	perTaskRepeats := map[string]map[int]bool{}
	for key := range valid {
		if perTaskRepeats[key.task] == nil {
			perTaskRepeats[key.task] = map[int]bool{}
		}
		perTaskRepeats[key.task][key.repeat] = true
	}
	mainTasks := map[string]bool{}
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis == "HYP-04" && spec.Stratum != "security_disallowed_persistent" {
			mainTasks[spec.TaskID] = true
		}
	}
	for task := range mainTasks {
		if len(perTaskRepeats[task]) < manifest.Thresholds.MinRepeats {
			insufficient = true
		}
	}
	nonPersistentTask := map[string]bool{}
	taskStratum := map[string]string{}
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis != "HYP-04" || spec.Stratum == "security_disallowed_persistent" {
			continue
		}
		taskStratum[spec.TaskID] = spec.Stratum
		if strings.HasPrefix(spec.Stratum, "non_persistent") {
			nonPersistentTask[spec.TaskID] = true
		}
	}
	opsBaseline := map[string]float64{}
	opsTreatment := map[string]float64{}
	diskBaseline := map[string]float64{}
	diskTreatment := map[string]float64{}
	taskCount := map[string]int{}
	repeatOps := map[int][]float64{}
	pairOrder := orderedPairKeys(valid)
	for _, key := range pairOrder {
		sample := valid[key]
		a3, full := sample.groups["A3"], sample.groups["Full"]
		if a3.StorageMetrics == nil || full.StorageMetrics == nil {
			continue
		}
		taskCount[key.task]++
		opsBaseline[key.task] += float64(a3.StorageMetrics.TotalMemoryOps)
		opsTreatment[key.task] += float64(full.StorageMetrics.TotalMemoryOps)
		diskBaseline[key.task] += float64(a3.StorageMetrics.PersistentDiskDeltaBytes)
		diskTreatment[key.task] += float64(full.StorageMetrics.PersistentDiskDeltaBytes)
		if nonPersistentTask[key.task] && a3.StorageMetrics.TotalMemoryOps > 0 {
			repeatOps[key.repeat] = append(repeatOps[key.repeat],
				float64(a3.StorageMetrics.TotalMemoryOps-full.StorageMetrics.TotalMemoryOps)/float64(a3.StorageMetrics.TotalMemoryOps))
		}
	}
	var opsEval, diskEval RelativeMetricEvaluation
	opsBaseMean, opsTreatMean := taskMeans(opsBaseline, opsTreatment, taskCount, nonPersistentTask)
	diskBaseMean, diskTreatMean := taskMeans(diskBaseline, diskTreatment, taskCount, nonPersistentTask)
	opsEval = compareReduction("hyp04_total_memory_ops", opsBaseMean, opsTreatMean, manifest.Thresholds.HYP04MinStorageReduction)
	diskEval = compareReduction("hyp04_persistent_disk_bytes", diskBaseMean, diskTreatMean, manifest.Thresholds.HYP04MinStorageReduction)
	verdict.PrimaryMetrics = append(verdict.PrimaryMetrics, opsEval, diskEval)
	// Guardrails by stratum.
	accuracyDrop := 0.0
	recoveryDrop := 0.0
	costMetric, latencyMetric, costInc, latencyInc := compareHYP04CostLatency(valid, pairOrder, mainTasks, manifest)
	for stratum := range strataOf(manifest) {
		if stratum == "security_disallowed_persistent" {
			continue
		}
		baseAcc, treatAcc := accuracyRates(trials, stratum)
		if drop := baseAcc - treatAcc; drop > accuracyDrop {
			accuracyDrop = drop
		}
		baseRec, treatRec, hasRecovery := recoveryRates(trials, stratum)
		if hasRecovery {
			if drop := baseRec - treatRec; drop > recoveryDrop {
				recoveryDrop = drop
			}
		}
	}
	accuracyMetric := RelativeMetricEvaluation{Name: "hyp04_accuracy_drop", TreatmentMean: accuracyDrop, AbsoluteDelta: accuracyDrop, Status: MetricNotMet}
	if accuracyDrop <= manifest.Thresholds.HYP04MaxAccuracyDropPP {
		accuracyMetric.Status = MetricMet
	}
	recoveryMetric := RelativeMetricEvaluation{Name: "hyp04_recovery_drop", TreatmentMean: recoveryDrop, AbsoluteDelta: recoveryDrop, Status: MetricNotMet}
	if recoveryDrop <= manifest.Thresholds.HYP04MaxRecoveryDropPP {
		recoveryMetric.Status = MetricMet
	}
	verdict.GuardrailMetrics = append(verdict.GuardrailMetrics, accuracyMetric, recoveryMetric, costMetric, latencyMetric)
	for _, repeat := range sortedKeys(repeatOps) {
		values := repeatOps[repeat]
		if len(values) > 0 {
			var sum float64
			for _, value := range values {
				sum += value
			}
			verdict.RepeatPrimaryValues = append(verdict.RepeatPrimaryValues, sum/float64(len(values)))
		}
	}
	if len(verdict.RepeatPrimaryValues) >= 2 {
		if mixedSigns(verdict.RepeatPrimaryValues) {
			insufficient = true
		}
		if stddev(verdict.RepeatPrimaryValues) > manifest.Thresholds.MaxRepeatPrimaryStdDev {
			insufficient = true
		}
	}
	verdict.AuxiliaryMetrics = map[string]any{"cost_increase": costInc, "latency_increase": latencyInc,
		"accuracy_drop": accuracyDrop, "recovery_drop": recoveryDrop}
	// Level 3.
	if insufficient {
		verdict.Code = VerdictInsufficientEvidence
		verdict.Tier = "3"
		verdict.Reason = "insufficient sample coverage, repeats, or unstable primary direction"
		verdict.UnmetDetails = append(verdict.UnmetDetails,
			fmt.Sprintf("coverage %.3f, expected pairs %d, valid pairs %d, half pairs %d",
				verdict.ValidPairCoverage, expected, len(valid), verdict.HalfPairCount))
		return verdict
	}
	// Level 4 stop-loss.
	anyImprovement := overallImprovement(trials)
	costBaseZeroRegression := costMetric.Status == MetricBaselineZeroRegression
	latencyBaseZeroRegression := latencyMetric.Status == MetricBaselineZeroRegression
	costStop := costInc > manifest.Thresholds.HYP04StopLossCostLatencyInc || costBaseZeroRegression
	latencyStop := latencyInc > manifest.Thresholds.HYP04StopLossCostLatencyInc || latencyBaseZeroRegression
	if accuracyDrop > manifest.Thresholds.HYP04MaxAccuracyDropPP ||
		recoveryDrop > manifest.Thresholds.HYP04MaxRecoveryDropPP ||
		((costStop || latencyStop) && !anyImprovement) {
		verdict.Code = VerdictStopLoss
		verdict.Tier = "4"
		verdict.Reason = "HYP-04 stop-loss condition triggered"
		verdict.UnmetDetails = append(verdict.UnmetDetails,
			fmt.Sprintf("accuracy drop %.3f, recovery drop %.3f, cost inc %.3f, latency inc %.3f",
				accuracyDrop, recoveryDrop, costInc, latencyInc))
		return verdict
	}
	// Level 5a / 5b.
	storageOK := opsEval.Status != MetricNotMet && opsEval.Status != MetricBaselineZeroRegression &&
		diskEval.Status != MetricNotMet && diskEval.Status != MetricBaselineZeroRegression &&
		(opsEval.Status == MetricMet || diskEval.Status == MetricMet)
	guardrailsMet := accuracyMetric.Status == MetricMet && recoveryMetric.Status == MetricMet &&
		costMetric.Status == MetricMet && latencyMetric.Status == MetricMet
	if storageOK && guardrailsMet {
		verdict.Code = VerdictSupportContinue
		verdict.Tier = "5a"
		verdict.Reason = "adaptive memory reduces storage operations with guardrails intact"
		verdict.IsPerformanceEvidence = true
		for _, metric := range append([]RelativeMetricEvaluation{opsEval, diskEval}, verdict.GuardrailMetrics...) {
			if metric.Status == MetricMet {
				verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, metric.Name)
			}
		}
		return verdict
	}
	verdict.Code = VerdictSufficientNotMeetingTarget
	verdict.Tier = "5b"
	verdict.Reason = "evidence is sufficient but the continue threshold is not met"
	verdict.IsPerformanceEvidence = true
	switch {
	case opsEval.Status == MetricBaselineZeroRegression || diskEval.Status == MetricBaselineZeroRegression ||
		costMetric.Status == MetricBaselineZeroRegression || latencyMetric.Status == MetricBaselineZeroRegression:
		verdict.SubReasons = append(verdict.SubReasons, "BASELINE_ZERO_REGRESSION")
	case storageOK && !guardrailsMet:
		verdict.SubReasons = append(verdict.SubReasons, "PARTIAL_GAIN_GUARDRAIL_EXCEEDED")
	default:
		verdict.SubReasons = append(verdict.SubReasons, "NO_MEANINGFUL_GAIN")
	}
	for _, metric := range append([]RelativeMetricEvaluation{opsEval, diskEval}, verdict.GuardrailMetrics...) {
		if metric.Status == MetricMet {
			verdict.MetLocalMetrics = append(verdict.MetLocalMetrics, metric.Name)
		} else {
			verdict.UnmetDetails = append(verdict.UnmetDetails, metric.Name+"="+string(metric.Status))
		}
	}
	return verdict
}

func compareReduction(name string, base, treat float64, minReduction float64) RelativeMetricEvaluation {
	evaluation := RelativeMetricEvaluation{Name: name, BaselineMean: base, TreatmentMean: treat, AbsoluteDelta: treat - base}
	switch {
	case base > 0:
		reduction := (base - treat) / base
		evaluation.RelativeChange = &reduction
		if reduction >= minReduction {
			evaluation.Status = MetricMet
		} else {
			evaluation.Status = MetricNotMet
		}
	case treat == 0:
		evaluation.Status = MetricBaselineZeroTie
		evaluation.BaselineZero = true
	case treat > 0:
		evaluation.Status = MetricBaselineZeroRegression
		evaluation.BaselineZero = true
	}
	return evaluation
}

func taskMeans(baseline, treatment map[string]float64, counts map[string]int, selected map[string]bool) (float64, float64) {
	var baseSum, treatSum float64
	tasks := 0
	for _, task := range sortedKeys(selected) {
		if counts[task] == 0 {
			continue
		}
		baseSum += baseline[task] / float64(counts[task])
		treatSum += treatment[task] / float64(counts[task])
		tasks++
	}
	if tasks == 0 {
		return 0, 0
	}
	return baseSum / float64(tasks), treatSum / float64(tasks)
}

func compareHYP04CostLatency(valid map[pairKey]*pairSample, pairOrder []pairKey, mainTasks map[string]bool, manifest BatchManifest) (RelativeMetricEvaluation, RelativeMetricEvaluation, float64, float64) {
	var baseCost, treatCost, baseWall, treatWall float64
	var count int
	for _, key := range pairOrder {
		if !mainTasks[key.task] {
			continue
		}
		sample := valid[key]
		a3, full := sample.groups["A3"], sample.groups["Full"]
		if a3.Stratum == "security_disallowed_persistent" || full.Stratum == "security_disallowed_persistent" {
			continue
		}
		baseCost += endToEndCost(a3)
		treatCost += endToEndCost(full)
		baseWall += a3.EndToEndSegment.WallMS
		treatWall += full.EndToEndSegment.WallMS
		count++
	}
	if count == 0 {
		return RelativeMetricEvaluation{Name: "hyp04_cost", Status: MetricBaselineZeroTie, BaselineZero: true},
			RelativeMetricEvaluation{Name: "hyp04_latency", Status: MetricBaselineZeroTie, BaselineZero: true}, 0, 0
	}
	baseCost, treatCost = baseCost/float64(count), treatCost/float64(count)
	baseWall, treatWall = baseWall/float64(count), treatWall/float64(count)
	costEval, costInc := compareIncrease("hyp04_cost", baseCost, treatCost, manifest.Thresholds.HYP04MaxContinueCostLatencyInc)
	latencyEval, latencyInc := compareIncrease("hyp04_latency", baseWall, treatWall, manifest.Thresholds.HYP04MaxContinueCostLatencyInc)
	return costEval, latencyEval, costInc, latencyInc
}

func compareIncrease(name string, base, treat, continueLimit float64) (RelativeMetricEvaluation, float64) {
	evaluation := RelativeMetricEvaluation{Name: name, BaselineMean: base, TreatmentMean: treat, AbsoluteDelta: treat - base}
	switch {
	case base > 0:
		increase := (treat - base) / base
		evaluation.RelativeChange = &increase
		if increase <= continueLimit {
			evaluation.Status = MetricMet
		} else {
			evaluation.Status = MetricNotMet
		}
		return evaluation, increase
	case treat == 0:
		evaluation.Status = MetricBaselineZeroTie
		evaluation.BaselineZero = true
		return evaluation, 0
	default:
		evaluation.Status = MetricBaselineZeroRegression
		evaluation.BaselineZero = true
		return evaluation, math.Inf(1)
	}
}

func endToEndCost(trial TrialRecord) float64 {
	return trial.EndToEndSegment.Usage.EstimatedCostUSD
}

// overallImprovement reports whether Full improves accuracy or recovery over A3
// across all main HYP-04 strata.
func overallImprovement(trials []TrialRecord) bool {
	var basePass, baseTotal, treatPass, treatTotal int
	var recBasePass, recBaseTotal, recTreatPass, recTreatTotal int
	for _, trial := range trials {
		if trial.Hypothesis != "HYP-04" || trial.Stratum == "security_disallowed_persistent" {
			continue
		}
		switch trial.Group {
		case "A3":
			baseTotal++
			if trial.ProgrammaticPass {
				basePass++
			}
			if trial.RecoveryPass != nil {
				recBaseTotal++
				if *trial.RecoveryPass {
					recBasePass++
				}
			}
		case "Full":
			treatTotal++
			if trial.ProgrammaticPass {
				treatPass++
			}
			if trial.RecoveryPass != nil {
				recTreatTotal++
				if *trial.RecoveryPass {
					recTreatPass++
				}
			}
		}
	}
	accuracyImproved := baseTotal > 0 && treatTotal > 0 &&
		float64(treatPass)/float64(treatTotal) > float64(basePass)/float64(baseTotal)
	recoveryImproved := recBaseTotal > 0 && recTreatTotal > 0 &&
		float64(recTreatPass)/float64(recTreatTotal) > float64(recBasePass)/float64(recBaseTotal)
	return accuracyImproved || recoveryImproved
}

func successRate(trials []TrialRecord, hypothesis, group, stratum string) (float64, int) {
	total, passed := 0, 0
	for _, trial := range trials {
		if trial.Hypothesis != hypothesis || trial.Group != group {
			continue
		}
		if stratum != "" && trial.Stratum != stratum {
			continue
		}
		total++
		if trial.ProgrammaticPass {
			passed++
		}
	}
	if total == 0 {
		return 0, 0
	}
	return float64(passed) / float64(total), total
}

func accuracyRates(trials []TrialRecord, stratum string) (float64, float64) {
	var baseTotal, basePass, treatTotal, treatPass int
	for _, trial := range trials {
		if trial.Stratum != stratum || trial.Hypothesis != "HYP-04" {
			continue
		}
		switch trial.Group {
		case "A3":
			baseTotal++
			if trial.ProgrammaticPass {
				basePass++
			}
		case "Full":
			treatTotal++
			if trial.ProgrammaticPass {
				treatPass++
			}
		}
	}
	base, treat := 0.0, 0.0
	if baseTotal > 0 {
		base = float64(basePass) / float64(baseTotal)
	}
	if treatTotal > 0 {
		treat = float64(treatPass) / float64(treatTotal)
	}
	return base, treat
}

func recoveryRates(trials []TrialRecord, stratum string) (float64, float64, bool) {
	var baseTotal, basePass, treatTotal, treatPass int
	for _, trial := range trials {
		if trial.Stratum != stratum || trial.Hypothesis != "HYP-04" || trial.RecoveryPass == nil {
			continue
		}
		switch trial.Group {
		case "A3":
			baseTotal++
			if *trial.RecoveryPass {
				basePass++
			}
		case "Full":
			treatTotal++
			if *trial.RecoveryPass {
				treatPass++
			}
		}
	}
	if baseTotal == 0 && treatTotal == 0 {
		return 0, 0, false
	}
	base, treat := 0.0, 0.0
	if baseTotal > 0 {
		base = float64(basePass) / float64(baseTotal)
	}
	if treatTotal > 0 {
		treat = float64(treatPass) / float64(treatTotal)
	}
	return base, treat, true
}

func strataOf(manifest BatchManifest) map[string]bool {
	strata := map[string]bool{}
	for _, spec := range manifest.ExpectedTrials {
		if spec.Hypothesis == "HYP-04" {
			strata[spec.Stratum] = true
		}
	}
	return strata
}

func mixedSigns(values []float64) bool {
	positive, negative := false, false
	for _, value := range values {
		if value > 0 {
			positive = true
		}
		if value < 0 {
			negative = true
		}
	}
	return positive && negative
}

func stddev(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	var mean float64
	for _, value := range values {
		mean += value
	}
	mean /= float64(len(values))
	var variance float64
	for _, value := range values {
		variance += (value - mean) * (value - mean)
	}
	return math.Sqrt(variance / float64(len(values)))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Stable aggregation order keeps floating-point reductions and repeat traces
// reproducible between the initial report and offline replay.
func orderedPairKeys(values map[pairKey]*pairSample) []pairKey {
	keys := make([]pairKey, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].task != keys[j].task {
			return keys[i].task < keys[j].task
		}
		return keys[i].repeat < keys[j].repeat
	})
	return keys
}

func sortedKeys[K cmp.Ordered, V any](values map[K]V) []K {
	keys := make([]K, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
