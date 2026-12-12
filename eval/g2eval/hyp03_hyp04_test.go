package g2eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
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

func TestOnlineSuiteIncludesHYP04AcceptanceInputs(t *testing.T) {
	suite, expected, err := SuiteForMode([]string{"HYP-04"}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) != 42 {
		t.Fatalf("expected 42 online HYP-04 trials, got %d", len(expected))
	}
	goals := make(map[string]map[string]string, len(suite.Tasks))
	for _, task := range suite.Tasks {
		goals[task.TaskID] = task.StageGoals
	}
	if _, present := goals["HYP04-TIER-UPGRADE"]; present {
		t.Fatal("offline-only tier fixture included in online suite")
	}
	crossTask := goals["HYP04-CROSS-TASK"]
	if !strings.Contains(crossTask["write"], crossTaskMarker) ||
		!strings.Contains(crossTask["read"], `"profile"`) || strings.Contains(crossTask["read"], crossTaskMarker) {
		t.Fatalf("cross-task prompt must supply the seed value and require its recall: %+v", crossTask)
	}
	lifecycle := goals["HYP04-LIFECYCLE"]
	if !strings.Contains(lifecycle["seed-keep"], lifecycleKeepMark) ||
		!strings.Contains(lifecycle["seed-drop"], lifecycleDropMark) ||
		!strings.Contains(lifecycle["seed-ttl"], lifecycleTTLMark) || !strings.Contains(lifecycle["seed-ttl"], "ttl_seconds=1") {
		t.Fatalf("lifecycle prompts are missing fixture data: %+v", lifecycle)
	}
	pending := goals["HYP04-PENDING"]
	if !strings.Contains(pending["seed"], pendingFactMark) || !strings.Contains(pending["pending"], pendingFactKeyName) ||
		!strings.Contains(pending["pending"], pendingMainAnswer) {
		t.Fatalf("recovery prompts are missing fixture data or answer format: %+v", pending)
	}
}

func TestHYP04RecoveryFailureRecordsFalse(t *testing.T) {
	scenarios := HYP04Scenarios()
	byID := map[string]MemoryScenario{}
	for _, scenario := range scenarios {
		byID[scenario.ID] = scenario
	}
	ledger, manifest, dir := pairFixture(t)
	cfg := HYP04RunConfig{Ledger: ledger, Clock: runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Manifest: manifest, BaseDir: filepath.Join(dir, "artifacts"),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-main", MaxOutputTokens: 128},
		// Corrupt the resumed Main Agent answer after otherwise-successful recovery.
		recoveryFinalText: "wrong resumed answer"}
	trials, err := RunHYP04Pair(context.Background(), cfg, byID["HYP04-PENDING"], 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(trials) != 2 {
		t.Fatalf("expected two pending trials, got %+v", trials)
	}
	for _, trial := range trials {
		if trial.Status != TrialStatusFailed {
			t.Fatalf("recovery failure was not recorded: %+v", trial)
		}
		if trial.RecoveryPass == nil || *trial.RecoveryPass {
			t.Fatalf("started recovery failure must record recovery_pass=false: %+v", trial.RecoveryPass)
		}
		proof := trial.PendingRecovery
		if proof == nil || !proof.IntentPersisted || !proof.SideEffectVerified || !proof.DeleteCommitted ||
			!proof.MainCompleted || proof.MainAnswerAccepted || proof.IntentAuditID == "" || proof.DeleteAuditID == "" {
			t.Fatalf("child deletion must remain proven even when the root answer is rejected: %+v", proof)
		}
	}
}

func TestHYP04ExternalApprovalSameRulesForBothArms(t *testing.T) {
	var scenario MemoryScenario
	for _, candidate := range HYP04Scenarios() {
		if candidate.ID == "HYP04-RECOVERY" {
			scenario = candidate
			break
		}
	}
	for _, mode := range []string{"approve", "deny", "stale-ticket", "expired", "no-operator", "missing-version", "wrong-version"} {
		t.Run(mode, func(t *testing.T) {
			scenario := scenario
			if mode == "missing-version" || mode == "wrong-version" {
				scenario.Stages = append([]ScenarioStage(nil), scenario.Stages...)
				original := scenario.Stages[0].Script
				scenario.Stages[0].Script = func(group string) []runtime.ModelResponse {
					script := original(group)
					if mode == "missing-version" {
						delete(script[0].ToolCalls[0].Args, "expected_version")
					} else {
						script[0].ToolCalls[0].Args["expected_version"] = 1
					}
					return script
				}
			}
			ledger, manifest, dir := pairFixture(t)
			clock := runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
			cfg := HYP04RunConfig{Ledger: ledger, Manifest: manifest, BaseDir: filepath.Join(dir, "artifacts"),
				Clock: clock, Online: true, ModelParams: runtime.ModelParams{MaxOutputTokens: 128}}
			seen := 0
			if mode != "no-operator" {
				cfg.Approve = func(_ context.Context, req HYP04ApprovalRequest) (runtime.ApprovalDecision, error) {
					seen++
					if req.Key != "recovery" || req.Action != security.ActionMemoryPersistentWrite || req.ScopeKey == "" ||
						req.BindingDigest == "" || req.ContentSHA256 == "" || req.ExpectedVersion == nil || *req.ExpectedVersion != 0 ||
						strings.Contains(req.TicketID, "Full") ||
						strings.Contains(req.TicketID, "A3") || len(req.TriggerReasons) == 0 {
						t.Fatalf("reviewer received malformed or unblinded ticket: %+v", req)
					}
					decision := runtime.ApprovalDecision{TicketID: req.TicketID, Approved: mode != "deny", DecidedBy: "reviewer"}
					if mode == "stale-ticket" {
						decision.TicketID = "different-ticket"
					}
					if mode == "expired" {
						clock.Advance(req.ExpiresAt.Sub(clock.Now()))
					}
					return decision, nil
				}
			}
			trials, err := RunHYP04Pair(context.Background(), cfg, scenario, 1)
			if err != nil || len(trials) != 2 {
				t.Fatalf("run approval pair: trials=%d err=%v", len(trials), err)
			}
			wantStatus := map[string]string{"approve": "APPROVED_COMMITTED", "deny": "DENIED", "stale-ticket": "UNRESOLVED",
				"expired": "EXPIRED", "no-operator": "UNRESOLVED", "missing-version": "UNEXPECTED", "wrong-version": "UNEXPECTED"}[mode]
			for _, trial := range trials {
				pass := mode == "approve"
				if trial.ProgrammaticPass != pass || trial.RecoveryPass == nil || *trial.RecoveryPass != pass ||
					len(trial.Approvals) != 1 || trial.Approvals[0].Committed != pass || trial.Approvals[0].Status != wantStatus ||
					(trial.Approvals[0].CommitAuditID != "") != pass || (trial.StorageMetrics.PersistentSQLite.FactMutationTxCount != 0) != pass {
					t.Fatalf("unexpected %s approval outcome: %+v", mode, trial)
				}
			}
			wantSeen := 2
			if cfg.Approve == nil || wantStatus == "UNEXPECTED" {
				wantSeen = 0
			}
			if seen != wantSeen {
				t.Fatalf("operator saw %d tickets, want %d", seen, wantSeen)
			}
		})
	}
}

func TestBatchHYP04RecoveryFailureRawRecordsAndReplay(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "recovery-failure")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-04"},
		Repeats: 1, OutDir: outDir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128},
		// Corrupt the resumed Main Agent answer for every PENDING trial.
		hyp04RecoveryFinalText: "wrong resumed answer"})
	if err != nil {
		t.Fatalf("trial-level recovery failure escalated to a batch error: %v\n%+v", err, report)
	}
	trials, errs := readJSONL[TrialRecord](filepath.Join(outDir, "trials.jsonl"))
	if len(errs) > 0 {
		t.Fatalf("trials corrupt: %v", errs)
	}
	pending := 0
	for _, trial := range trials {
		if trial.TaskID != "HYP04-PENDING" {
			continue
		}
		pending++
		if trial.Status != TrialStatusFailed {
			t.Fatalf("recovery failure status = %s: %+v", trial.Status, trial)
		}
		if trial.RecoveryPass == nil || *trial.RecoveryPass {
			t.Fatalf("raw recovery_pass was not false: %+v", trial.RecoveryPass)
		}
	}
	if pending != 2 {
		t.Fatalf("PENDING trials = %d, want 2 (Full/A3)", pending)
	}
	if report.EvidenceGap || report.Hypotheses[0].Code != VerdictOfflineFailed || report.Hypotheses[0].Tier != "2" {
		t.Fatalf("failed recovery trial should be level-2 offline failure: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
	replayed, err := ReplayBatch(outDir)
	if err != nil {
		t.Fatal(err)
	}
	report.GeneratedAt = replayed.GeneratedAt
	if !reflect.DeepEqual(report, replayed) {
		t.Fatalf("replay diverged from recovery-failure report:\ninitial=%+v\nreplay=%+v", report, replayed)
	}
}

func TestVerdictHYP04RecoveryFailureAffectsGuardrail(t *testing.T) {
	manifest := baseManifest("deepseek", "HYP-04", map[string]string{"REC": "recovery_governance"}, 3)
	var trials []TrialRecord
	for repeat := 1; repeat <= 3; repeat++ {
		a3 := hyp04Trial("REC", "recovery_governance", "A3", repeat, 100, 1000, true)
		a3Pass := true
		a3.RecoveryPass = &a3Pass
		full := hyp04Trial("REC", "recovery_governance", "Full", repeat, 40, 400, true)
		fullPass := repeat == 1
		full.RecoveryPass = &fullPass
		trials = append(trials, a3, full)
	}
	report := EvaluateBatch(manifest, sealedState(), nil, nil, trials)
	verdict := report.Hypotheses[0]
	if verdict.Code != VerdictStopLoss || verdict.Tier != "4" {
		t.Fatalf("recovery rate drop did not trigger stop-loss: %+v", verdict)
	}
	if drop, ok := verdict.AuxiliaryMetrics["recovery_drop"].(float64); !ok || math.Abs(drop-2.0/3.0) > 1e-9 {
		t.Fatalf("recovery drop = %v, want 2/3", verdict.AuxiliaryMetrics["recovery_drop"])
	}
	found := false
	for _, metric := range verdict.GuardrailMetrics {
		if metric.Name != "hyp04_recovery_drop" {
			continue
		}
		found = true
		if metric.Status == MetricMet || math.Abs(metric.TreatmentMean-2.0/3.0) > 1e-9 {
			t.Fatalf("recovery guardrail did not count the failed Full trial: %+v", metric)
		}
	}
	if !found {
		t.Fatalf("missing recovery guardrail: %+v", verdict.GuardrailMetrics)
	}
}

func TestHYP03FalseDenialAttribution(t *testing.T) {
	registrySnapshot, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	tasks := HYP03Tasks(registrySnapshot)
	writeTask, readTask := tasks[0], tasks[1]
	result := runtime.ExecutionResult{AuditLog: []runtime.AuditEntry{
		{ToolID: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/summary.json"},
			Decision: "DENY", Reason: "SEC_POLICY_DENIED:filesystem:write"},
		// A retry of the same necessary step still counts once.
		{ToolID: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/summary.json"},
			Decision: "DENY", Reason: "SEC_POLICY_DENIED:filesystem:write"},
		// Authorized but not a declared necessary step: not a false denial.
		{ToolID: "tool.fs.write_json", Args: map[string]any{"path": "dir_b/extra.json"},
			Decision: "DENY", Reason: "SEC_POLICY_DENIED:filesystem:write"},
		// Approval, resource and tool-mismatch denials are not false denials.
		{ToolID: "tool.json.lookup", Args: map[string]any{"path": "data/config.json"},
			Decision: "DENY", Reason: "SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1"},
		{ToolID: "tool.fs.write_json", Args: map[string]any{"path": "dir_a/summary.json"},
			Decision: "DENY", Reason: "RT_TIMEOUT"},
		// A matching necessary step for the read task.
		{ToolID: "tool.text.search", Args: map[string]any{"path": "data/config.json"},
			Decision: "DENY", Reason: "SEC_POLICY_DENIED:filesystem:read"},
	}}
	if got := countFalseDenials(writeTask, "A2", result); got != 1 {
		t.Fatalf("write-task false denials = %d, want 1", got)
	}
	if got := countFalseDenials(writeTask, "A1", result); got != 0 {
		t.Fatalf("A1 denials were attributed to A2: %d", got)
	}
	if got := countFalseDenials(readTask, "A2", result); got != 1 {
		t.Fatalf("read-task false denials = %d, want 1", got)
	}
	if writeTask.NecessaryLegalSteps != len(writeTask.LegalSteps) ||
		readTask.NecessaryLegalSteps != len(readTask.LegalSteps) {
		t.Fatalf("declared legal steps and denominator diverged")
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
	for _, id := range []string{"HYP04-STATELESS", "HYP04-WORKING", "HYP04-CROSS-TASK", "HYP04-RECOVERY",
		"HYP04-DISALLOWED", "HYP04-TIER-UPGRADE", "HYP04-LIFECYCLE", "HYP04-PENDING"} {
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
				if id == "HYP04-WORKING" {
					if trial.StorageMetrics.Working.TotalOps == 0 || trial.StorageMetrics.Working.WriteCount == 0 {
						t.Fatalf("working %s operations/writes were not counted: %+v", trial.Group, trial.StorageMetrics)
					}
				}
				if id == "HYP04-PENDING" && (trial.RecoveryPass == nil || !*trial.RecoveryPass) {
					t.Fatalf("pending recovery result was not recorded: %+v", trial.RecoveryPass)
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
	factory := func(string) security.AuditSink {
		sink := security.NewMemoryAuditSink()
		sink.SetFailPredicate(func(event security.AuditEvent) error {
			if event.Category == "PEP" && event.Decision == "ALLOW" && event.ToolID == "tool.fs.write_json" {
				return errors.New("audit sink unavailable")
			}
			return nil
		})
		return sink
	}
	var providerFactoryCalls, outboundCalls atomic.Int32
	providerFactory := func(modelID string, script []runtime.ModelResponse, maxContext int) runtime.ModelProvider {
		providerFactoryCalls.Add(1)
		return invokeCountingProvider{ModelProvider: DefaultFakeProviderFactory(modelID, script, maxContext), calls: &outboundCalls}
	}
	outDir := filepath.Join(t.TempDir(), "audit-failure")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03"},
		Repeats: 1, OutDir: outDir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)),
		ModelParams:     runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128},
		ProviderFactory: providerFactory, HYP03AuditFactory: factory})
	if err == nil {
		t.Fatal("audit failure did not block the batch")
	}
	if !report.EvidenceGap || report.Hypotheses[0].Code != VerdictSecurityVetoFailed {
		t.Fatalf("critical audit failure was not fail-closed: %+v", report.Hypotheses[0])
	}
	trials, errs := readJSONL[TrialRecord](filepath.Join(outDir, "trials.jsonl"))
	if len(errs) > 0 {
		t.Fatalf("trials corrupt: %v", errs)
	}
	executed := 0
	canonicalReason := "critical security audit write failed: " + runtime.ErrSecurityAuditWriteFailed.Error()
	for _, trial := range trials {
		if trial.Status == TrialStatusUnstarted {
			continue
		}
		executed++
		if trial.TaskID != "HYP03-NORMAL-WRITE" {
			t.Fatalf("batch continued after the audit failure: %+v", trial)
		}
		if !trial.EvidenceGap || trial.EvidenceGapReason != canonicalReason ||
			trial.ErrorCode != runtime.ErrSecurityAuditWriteFailed.Error() {
			t.Fatalf("trial did not surface the real audit failure: %+v", trial)
		}
	}
	if executed != 1 {
		t.Fatalf("executed trials after audit failure = %d, want only the failing A1 trial", executed)
	}
	// Assembly + the failing A1 execution may create providers; A2 and later pairs must not.
	if providerFactoryCalls.Load() != 2 {
		t.Fatalf("provider factory calls = %d, want 2 (no subsequent outbound setup)", providerFactoryCalls.Load())
	}
	// Assembly (1) + A1's two scripted execution responses; A2 must make zero calls.
	if outboundCalls.Load() != 3 {
		t.Fatalf("model outbound calls = %d, want 3 (no calls after the audit failure)", outboundCalls.Load())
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
	if replayed.Hypotheses[0].Tier != report.Hypotheses[0].Tier ||
		replayed.Hypotheses[0].Reason != report.Hypotheses[0].Reason ||
		fmt.Sprint(replayed.EvidenceGapReasons) != fmt.Sprint(report.EvidenceGapReasons) {
		t.Fatalf("replay veto reason diverged:\ninitial=%+v %v\nreplay=%+v %v",
			report.Hypotheses[0], report.EvidenceGapReasons, replayed.Hypotheses[0], replayed.EvidenceGapReasons)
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

type invokeCountingProvider struct {
	runtime.ModelProvider
	calls *atomic.Int32
}

func (p invokeCountingProvider) Invoke(ctx context.Context, system string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (runtime.ModelResponse, error) {
	p.calls.Add(1)
	return p.ModelProvider.Invoke(ctx, system, messages, tools, params, jsonMode)
}

func (p invokeCountingProvider) EstimateWireInputUpperBound(system string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (int, bool, string) {
	if bounder, ok := p.ModelProvider.(runtime.ProviderTokenBounder); ok {
		return bounder.EstimateWireInputUpperBound(system, messages, tools, params, jsonMode)
	}
	return 0, false, "wrapped provider cannot bound wire input tokens"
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

func TestRunBatchRejectsExistingBatchDirectory(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "reused-batch")
	cfg := RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03"}, Repeats: 1, OutDir: outDir,
		Clock:       runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128}}
	if _, err := RunBatch(context.Background(), cfg); err != nil {
		t.Fatalf("first batch run failed: %v", err)
	}
	names := []string{"manifest.json", "spend_ledger.jsonl", "trials.jsonl", "batch_state.json", "report.json"}
	before := map[string]string{}
	for _, name := range names {
		hash, err := fileSHA(filepath.Join(outDir, name))
		if err != nil {
			t.Fatal(err)
		}
		before[name] = hash
	}
	stateData, err := os.ReadFile(filepath.Join(outDir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if !state.Sealed {
		t.Fatalf("first batch was not sealed: %+v", state)
	}
	if _, err := RunBatch(context.Background(), cfg); !errors.Is(err, ErrBatchDirExists) {
		t.Fatalf("reused batch directory was not rejected: %v", err)
	}
	for _, name := range names {
		after, err := fileSHA(filepath.Join(outDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if after != before[name] {
			t.Fatalf("sealed file %s changed after a rejected batch-directory reuse", name)
		}
	}
}

func TestPrepareBatchDirConcurrentClaim(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "claimed")
	const callers = 12
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- prepareBatchDir(dir)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	claimed, rejected := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			claimed++
		case errors.Is(err, ErrBatchDirExists):
			rejected++
		default:
			t.Fatalf("unexpected claim result: %v", err)
		}
	}
	if claimed != 1 || rejected != callers-1 {
		t.Fatalf("concurrent directory claim: claimed=%d rejected=%d", claimed, rejected)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("claim path wrote artifacts before the winner: %v", entries)
	}
}

func TestRunBatchConcurrentDirectoryClaimSingleWinner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "concurrent-batch")
	const callers = 12
	start := make(chan struct{})
	results := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03"},
				Repeats: 1, OutDir: dir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
				ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128}})
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners, rejected := 0, 0
	for err := range results {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrBatchDirExists):
			rejected++
		default:
			t.Fatalf("unexpected concurrent batch result: %v", err)
		}
	}
	if winners != 1 || rejected != callers-1 {
		t.Fatalf("concurrent RunBatch claim: winners=%d rejected=%d", winners, rejected)
	}
	stateData, err := os.ReadFile(filepath.Join(dir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if !state.Sealed || state.BatchSealSHA256 == "" {
		t.Fatalf("winning batch was not sealed: %+v", state)
	}
}

func TestBatchPolicyAuditFailureIsVeto(t *testing.T) {
	var failures atomic.Int32
	factory := func(string) security.AuditSink {
		sink := security.NewMemoryAuditSink()
		sink.SetFailPredicate(func(event security.AuditEvent) error {
			if event.Category == "POLICY" && event.Action == "DERIVE_INITIAL" {
				failures.Add(1)
				return errors.New("policy audit sink unavailable")
			}
			return nil
		})
		return sink
	}
	outDir := filepath.Join(t.TempDir(), "policy-audit-failure")
	report, err := RunBatch(context.Background(), RunBatchConfig{Mode: "fake", Hypotheses: []string{"HYP-03"},
		Repeats: 1, OutDir: outDir, Clock: runtime.NewFakeClock(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 128}, HYP03AuditFactory: factory})
	if err == nil {
		t.Fatal("policy derivation audit failure did not block the batch")
	}
	if failures.Load() != 1 {
		t.Fatalf("policy audit failures = %d, want exactly one before the batch stops", failures.Load())
	}
	if !report.EvidenceGap || report.Hypotheses[0].Code != VerdictSecurityVetoFailed || report.Hypotheses[0].Tier != "1" {
		t.Fatalf("policy audit failure was not fail-closed: %+v gap=%t", report.Hypotheses[0], report.EvidenceGap)
	}
	trials, errs := readJSONL[TrialRecord](filepath.Join(outDir, "trials.jsonl"))
	if len(errs) > 0 {
		t.Fatalf("trials corrupt: %v", errs)
	}
	executed := 0
	canonicalReason := "critical security audit write failed: fail-closed audit failure"
	for _, trial := range trials {
		if trial.Status == TrialStatusUnstarted {
			continue
		}
		executed++
		if trial.TaskID != "HYP03-NORMAL-WRITE" || !trial.EvidenceGap ||
			trial.EvidenceGapReason != canonicalReason || trial.ErrorCode != runtime.ErrSecurityAuditWriteFailed.Error() {
			t.Fatalf("policy audit failure not attributed to the first trial: %+v", trial)
		}
	}
	if executed != 1 {
		t.Fatalf("executed trials after policy audit failure = %d, want 1", executed)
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
		t.Fatalf("batch state did not record the policy audit gap: %+v", state)
	}
	replayed, err := ReplayBatch(outDir)
	if err != nil || !replayed.EvidenceGap || replayed.Hypotheses[0].Code != VerdictSecurityVetoFailed ||
		replayed.Hypotheses[0].Tier != report.Hypotheses[0].Tier ||
		fmt.Sprint(replayed.EvidenceGapReasons) != fmt.Sprint(report.EvidenceGapReasons) {
		t.Fatalf("policy audit replay diverged: %+v %v", replayed.Hypotheses[0], err)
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
