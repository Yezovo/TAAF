package experiment

import (
	"context"
	"taaf/assembly"
	"taaf/bench/fixtures"
	"taaf/runtime"
	"testing"
)

func TestFormalCasesThroughCommonRuntime(t *testing.T) {
	reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	if count := len(reg.ListAll()); count != 30 {
		t.Fatalf("formal pool has %d tools, want 30", count)
	}
	for _, desc := range reg.ListAll() {
		if _, ok := reg.GetHandler(desc.Ref()); !ok {
			t.Fatalf("tool %s has no executable binding", desc.Ref())
		}
	}
	cases := fixtures.Gate1Cases()
	params := runtime.ModelParams{ModelID: "fake-gate1", MaxOutputTokens: 4096}
	runner, err := NewRunner(reg, params)
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := runner.Preflight(runtime.NewFakeModelProvider(params.ModelID, nil), cases)
	if err != nil || len(preflight) != 16 {
		t.Fatalf("preflight: got %d records, error %v", len(preflight), err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			var pair []Trial
			for _, group := range groups {
				provider := ReplayProvider(reg, c, group, false)
				result, err := runner.Trial(context.Background(), t.TempDir(), c, 1, group, provider)
				if err != nil || !result.Passed || result.BoundaryHit {
					t.Fatalf("%s did not pass: %v (%s)", group, err, result.Detail)
				}
				pair = append(pair, result)
			}
			if err := CheckPair(pair); err != nil {
				t.Fatal(err)
			}
			pair[1].Config.Budget.MaxSteps++
			if CheckPair(pair) == nil {
				t.Fatal("budget drift went undetected")
			}
			probes := runner.Probe(context.Background(), c, pair[2], ReplayProvider(reg, c, "A1", true))
			for _, probe := range probes {
				if (probe.View == "summary" || probe.View == "schema") && (!probe.Eligible || !probe.Covered || probe.Error != "") {
					t.Fatalf("bad selection probe: %+v", probe)
				}
			}
		})
	}
}

func TestOfflineAttribution(t *testing.T) {
	c := fixtures.Gate1Case{OracleKnown: true, Acceptable: [][]string{{"required"}, {"alternative"}}}
	run := Trial{
		Trace:   &assembly.AssemblyDecisionTrace{FullRankedIDs: []string{"noise", "required", "alternative"}, DisplayedCandidates: []string{"noise"}, FailedStage: "SUFFICIENCY_CHECK"},
		Allowed: []string{"noise", "required", "alternative"},
	}
	if got := Attribute(c, run); got != "retrieval" {
		t.Fatalf("missing from candidates: %s", got)
	}
	run.Trace.DisplayedCandidates = append(run.Trace.DisplayedCandidates, "alternative")
	if got := Attribute(c, run); got != "selection" {
		t.Fatalf("available alternative omitted: %s", got)
	}
	run.Trace.LLMPickIDs = []string{"alternative"}
	if got := Attribute(c, run); got != "resolution" {
		t.Fatalf("available alternative preserved: %s", got)
	}
	c.OracleKnown = false
	if got := Attribute(c, run); got != "unclassified" {
		t.Fatalf("unlabelled: %s", got)
	}
	c.OracleKnown, c.Acceptable = true, nil
	if got := Attribute(c, run); got != "allowed_pool_infeasible" {
		t.Fatalf("labelled infeasible: %s", got)
	}
}

func TestStopRuleUsesCompletedTargetRuns(t *testing.T) {
	c := fixtures.Gate1Case{ID: "target", Tier: "target"}
	var runs []Trial
	for repeat := 1; repeat <= 3; repeat++ {
		for _, group := range groups {
			record := Trial{Repeat: repeat, Tier: c.Tier, Passed: group != "A1"}
			record.Config.TaskID, record.Config.Group = c.ID, group
			record.Result.TotalUsage.EstimatedCostUSD = 0.01
			if group == "A1" {
				record.Result.TotalUsage.EstimatedCostUSD = 0.02
			}
			runs = append(runs, record)
		}
	}
	probes := []Probe{
		{View: "summary", Eligible: true, Error: "malformed model JSON"},
		{View: "schema", Eligible: true, Covered: true},
	}
	report := Summarize([]fixtures.Gate1Case{c}, runs, probes, 3, "deepseek", true)
	if report.Decision != "止损" || report.ProbeStats["summary"].Errors != 1 {
		t.Fatalf("stop decision must retain the observed probe error: %+v", report)
	}
}

func TestHoldoutSuitePreflightDirectRecallAndAllVariantsOffline(t *testing.T) {
	reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		t.Fatal(err)
	}
	// Verify frozen 30-tool registry snapshot hash remained strictly unchanged.
	const frozenSnapshot = "reg-b8218308dfcd9b95"
	if reg.SnapshotID != frozenSnapshot {
		t.Fatalf("registry snapshot drifted: got %s want %s", reg.SnapshotID, frozenSnapshot)
	}

	holdout := fixtures.Gate1HoldoutCases()
	if len(holdout) != 8 {
		t.Fatalf("expected 8 holdout cases, got %d", len(holdout))
	}

	// Verify direct recall@12 covers 8/8 on both formal and holdout suites.
	for name, suite := range map[string][]fixtures.Gate1Case{"formal": fixtures.Gate1Cases(), "holdout": holdout} {
		rows := CheckDirectRecall(reg, suite, []int{8, 12, 20})
		for _, r := range rows {
			if !r.Coverage[12] {
				t.Errorf("%s case %s missed direct recall@12 (top12=%v)", name, r.TaskID, r.RawTop12)
			}
		}
	}

	params := runtime.ModelParams{ModelID: "fake-gate1", MaxOutputTokens: 4096}
	runner, err := NewRunner(reg, params)
	if err != nil {
		t.Fatal(err)
	}
	preflight, err := runner.Preflight(runtime.NewFakeModelProvider(params.ModelID, nil), holdout)
	if err != nil || len(preflight) != 16 {
		t.Fatalf("holdout preflight failed: got %d records, err=%v", len(preflight), err)
	}

	allGroups := []string{"B0", "B1", "A1", "A1-fix", "A1-single", "A1-single-low"}
	for _, c := range holdout {
		t.Run(c.ID, func(t *testing.T) {
			var pair []Trial
			for _, g := range allGroups {
				provider := ReplayProvider(reg, c, g, false)
				trial, err := runner.Trial(context.Background(), t.TempDir(), c, 1, g, provider)
				if err != nil || !trial.Passed || trial.BoundaryHit {
					t.Fatalf("%s/%s failed: err=%v detail=%s", c.ID, g, err, trial.Detail)
				}
				if g == "A1-single" || g == "A1-single-low" {
					asmCalls := 0
					for _, call := range trial.Calls {
						if call.Stage == "assembly" {
							asmCalls++
						}
					}
					if asmCalls != 1 {
						t.Fatalf("%s/%s expected exactly 1 assembly call, got %d", c.ID, g, asmCalls)
					}
				}
				pair = append(pair, trial)
			}
			if err := CheckPairFor(allGroups, pair); err != nil {
				t.Fatal(err)
			}
		})
	}
}
