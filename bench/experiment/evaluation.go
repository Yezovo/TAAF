package experiment

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"taaf/assembly"
	"taaf/bench/fixtures"
	"taaf/registry"
	"taaf/runtime"
)

func jsonValue(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func covered(c fixtures.Gate1Case, ids []string) bool {
	present := make(map[string]bool, len(ids))
	for _, id := range ids {
		present[id] = true
	}
	for _, alternative := range c.Acceptable {
		all := true
		for _, id := range alternative {
			if !present[id] {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// Attribute assigns one primary stage using only held-out labels and observed sets.
func Attribute(c fixtures.Gate1Case, run Trial) string {
	if run.Passed {
		return ""
	}
	if run.Trace == nil {
		return "execution"
	}
	if !c.OracleKnown {
		return "unclassified"
	}
	if len(c.Acceptable) == 0 {
		return "allowed_pool_infeasible"
	}
	if run.Trace.FailedStage == "" {
		return "execution"
	}
	if !covered(c, run.Allowed) || run.Trace.FullRankedIDs == nil {
		return "unclassified"
	}
	if !covered(c, run.Trace.DisplayedCandidates) {
		return "retrieval"
	}
	if run.Trace.FailedStage == "LLM_PICK" || run.Trace.FailedStage == "PARSE_PICK" {
		return "selection"
	}
	resolved := withDependencies(run.Trace.LLMPickIDs, run.Allowed, run.Trace)
	if !covered(c, resolved) {
		return "selection"
	}
	return "resolution"
}

// Resolver already records the dependencies and coverage tools it added, so a successful
// deterministic completion does not count as a model selection miss.
func withDependencies(pick, allowed []string, trace *assembly.AssemblyDecisionTrace) []string {
	ids := append([]string(nil), pick...)
	pool := make(map[string]bool, len(allowed))
	for _, id := range allowed {
		pool[id] = true
	}
	for _, id := range trace.AutoAddedRequires {
		if pool[id] {
			ids = append(ids, id)
		}
	}
	for _, id := range trace.AutoAddedCoverage {
		if pool[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

type Probe struct {
	RunID    string               `json:"run_id"`
	View     string               `json:"view"`
	K        int                  `json:"k,omitempty"`
	Eligible bool                 `json:"eligible"`
	Covered  bool                 `json:"covered"`
	Pick     []string             `json:"pick,omitempty"`
	Usage    runtime.UsageMetrics `json:"usage"`
	Error    string               `json:"error,omitempty"`
}

func (r *Runner) Probe(ctx context.Context, c fixtures.Gate1Case, trial Trial, provider runtime.ModelProvider) []Probe {
	trace := trial.Trace
	if trace == nil || len(trace.FullRankedIDs) == 0 {
		return nil
	}
	id := trial.Config.RunID
	allowed := r.registry.Filter(c.EnvCaps(), c.Task("").DelegatableAuth)
	eligibleRecall := c.OracleKnown && covered(c, trace.AllowedPoolIDs)
	var probes []Probe
	for _, size := range []int{5, 8, 12, 20, len(trace.FullRankedIDs)} {
		limit := min(size, len(trace.FullRankedIDs))
		raw := trace.FullRankedIDs[:limit]
		expanded := append([]string(nil), raw...)
		for _, name := range raw {
			desc, _ := allowed.GetDescriptor(name)
			for _, complement := range desc.Relations.Complements {
				if _, ok := allowed.GetDescriptor(complement); ok {
					expanded = append(expanded, complement)
				}
			}
		}
		probes = append(probes,
			Probe{RunID: id, View: "recall_raw", K: size, Eligible: eligibleRecall, Covered: eligibleRecall && covered(c, raw)},
			Probe{RunID: id, View: "recall_expanded", K: size, Eligible: eligibleRecall, Covered: eligibleRecall && covered(c, expanded)},
		)
	}
	candidates := make([]registry.ComponentDescriptor, 0, len(trace.DisplayedCandidates))
	for _, name := range trace.DisplayedCandidates {
		if desc, ok := allowed.GetDescriptor(name); ok {
			candidates = append(candidates, desc)
		}
	}
	eligibleSelection := eligibleRecall && covered(c, trace.DisplayedCandidates)
	probeParams := r.Params
	var pickBase assembly.PickOptions
	if opts, ok := VariantOptions(trial.Config.Group); ok {
		if opts.ThinkingLevel != "" {
			probeParams.ThinkingLevel = opts.ThinkingLevel
		}
		if opts.AssemblyMaxTokens > 0 && (probeParams.MaxOutputTokens <= 0 || opts.AssemblyMaxTokens < probeParams.MaxOutputTokens) {
			probeParams.MaxOutputTokens = opts.AssemblyMaxTokens
		}
		pickBase = assembly.PickOptions{
			CompactSummaries:    opts.CompactSummaries,
			PrefixCacheOrdering: opts.PrefixCacheOrdering,
			RetryOnTruncated:    opts.RetryOnTruncated,
			FallbackMaxTokens:   r.Params.MaxOutputTokens,
		}
	}
	for _, view := range []string{"summary", "schema"} {
		probe := Probe{RunID: id, View: view, Eligible: eligibleSelection}
		if eligibleSelection {
			deadline, cancel := context.WithTimeout(ctx, c.Task("").Budget.TimeoutDuration)
			opts := pickBase
			opts.IncludeSchema = view == "schema"
			pick, usage, _, _, _, err := assembly.PickToolsWithOptions(deadline, provider, probeParams, c.Goal, trace.Requirements, candidates, opts)
			cancel()
			probe.Pick, probe.Usage = pick.ToolIDs, usage
			if err != nil {
				probe.Error = err.Error()
			} else {
				var pickTrace assembly.AssemblyDecisionTrace
				_, _ = assembly.ResolveAndValidate(allowed, assembly.AgentRequirements{}, pick.ToolIDs, provider.Capabilities(), c.Task("").Budget.ToolSchemaBudget, &pickTrace)
				probe.Covered = covered(c, withDependencies(pick.ToolIDs, trace.AllowedPoolIDs, &pickTrace))
			}
		}
		probes = append(probes, probe)
	}
	return probes
}

// ReplayProvider exercises the same tool handlers and audit pipeline offline.
// Scripted results are never used as performance evidence.
func ReplayProvider(reg *registry.Registry, c fixtures.Gate1Case, group string, probe bool) runtime.ModelProvider {
	picked := []string{}
	capabilities := []string{}
	seen := make(map[string]bool)
	for _, call := range c.Replay {
		if !seen[call.Name] {
			seen[call.Name] = true
			picked = append(picked, call.Name)
			if desc, ok := reg.GetDescriptor(call.Name); ok && len(desc.Capabilities) != 0 {
				capabilities = append(capabilities, desc.Capabilities[0])
			}
		}
	}
	usage := runtime.UsageMetrics{PromptTokens: 150, CandidatesTokens: 30, TotalTokens: 180}
	pick := runtime.ModelResponse{Text: fmt.Sprintf(`{"tool_ids":%s,"reason":"offline reference"}`, jsonValue(picked)), Usage: usage, FinishReason: "stop"}
	responses := []runtime.ModelResponse{}
	if probe {
		responses = append(responses, pick, pick)
	} else {
		if opts, dynamic := VariantOptions(group); dynamic {
			if !opts.SingleCall {
				responses = append(responses, runtime.ModelResponse{Text: fmt.Sprintf(`{"required_capabilities":%s,"intent_summary":"offline reference"}`, jsonValue(capabilities)), Usage: usage, FinishReason: "stop"})
			}
			responses = append(responses, pick)
		}
		for i, call := range c.Replay {
			call.CallID = fmt.Sprintf("reference-%d", i+1)
			responses = append(responses, runtime.ModelResponse{ToolCalls: []runtime.ToolCall{call}, Usage: usage, FinishReason: "tool_calls"})
		}
		responses = append(responses, runtime.ModelResponse{Text: c.Expected, Usage: usage, FinishReason: "stop"})
	}
	return runtime.NewFakeModelProvider("fake-gate1", responses)
}

type GroupStats struct {
	Runs               int     `json:"runs"`
	Passes             int     `json:"passes"`
	ConfigRejected     int     `json:"config_rejected,omitempty"`
	SuccessRate        float64 `json:"success_rate"`
	MeanCost           float64 `json:"mean_cost_usd"`
	MeanAssemblyCost   float64 `json:"mean_assembly_cost_usd"`
	MeanExecCost       float64 `json:"mean_execution_cost_usd"`
	MeanTokens         float64 `json:"mean_tokens"`
	MeanPromptTokens   float64 `json:"mean_prompt_tokens"`
	MeanCachedTokens   float64 `json:"mean_cached_tokens"`
	MeanUncachedTokens float64 `json:"mean_uncached_tokens"`
	MeanOutputTokens   float64 `json:"mean_output_tokens"`
	MeanThoughtTokens  float64 `json:"mean_thought_tokens"`
	MeanWallMS         float64 `json:"mean_wall_ms"`
	MeanAssemblyMS     float64 `json:"mean_assembly_ms"`
	MeanExecMS         float64 `json:"mean_execution_ms"`
	CumulativeMS       float64 `json:"cumulative_execution_ms"`
	AssemblyShare      float64 `json:"assembly_cost_share"`
	ToolMisuseRate     float64 `json:"tool_misuse_rate"`

	costs, tokens, elapsed, assemblyCost, execCost, asmMS float64
	prompt, cached, uncached, output, thoughts            float64
	calls, misuse                                         int
}

type ProbeStats struct {
	Eligible  int     `json:"denominator"`
	Covered   int     `json:"numerator"`
	Errors    int     `json:"errors"`
	MeanInput float64 `json:"mean_input_tokens"`
	input     int
}

type Delta struct {
	Repeat      int     `json:"repeat"`
	SuccessRate float64 `json:"a1_minus_b0_success_rate"`
	Cost        float64 `json:"a1_minus_b0_mean_cost_usd"`
}

type VariantSummary struct {
	Decision    string         `json:"decision"`
	Reason      string         `json:"reason"`
	RepeatDelta []Delta        `json:"repeat_deltas"`
	Attribution map[string]int `json:"failure_attribution,omitempty"`
}

type Report struct {
	Mode               string                           `json:"mode"`
	Groups             []string                         `json:"groups,omitempty"`
	Decision           string                           `json:"decision"`
	Reason             string                           `json:"reason"`
	Runs               int                              `json:"runs"`
	BoundaryViolations int                              `json:"boundary_violations"`
	ByTier             map[string]map[string]GroupStats `json:"by_tier"`
	ByTask             map[string]map[string]GroupStats `json:"by_task"`
	ProbeStats         map[string]ProbeStats            `json:"configuration_experiments"`
	SummaryMinusSchema float64                          `json:"summary_minus_schema_mean_input_tokens"`
	Attribution        map[string]int                   `json:"failure_attribution"`
	RepeatDelta        []Delta                          `json:"repeat_deltas"`
	VariantDecisions   map[string]VariantSummary        `json:"variant_decisions,omitempty"`
}

func addStats(s GroupStats, run Trial) GroupStats {
	s.Runs++
	if run.Passed {
		s.Passes++
	}
	if run.Result.ExitReason == "CONFIG_REJECTED" {
		s.ConfigRejected++
	}
	u := run.Result.TotalUsage
	uncached := u.PromptTokens - u.CachedPromptTokens
	if uncached < 0 {
		uncached = 0
	}
	s.costs += u.EstimatedCostUSD
	s.assemblyCost += run.Result.AssemblyUsage.EstimatedCostUSD
	s.execCost += run.Result.ExecutionUsage.EstimatedCostUSD
	s.tokens += float64(u.TotalTokens)
	s.prompt += float64(u.PromptTokens)
	s.cached += float64(u.CachedPromptTokens)
	s.uncached += float64(uncached)
	s.output += float64(u.CandidatesTokens)
	s.thoughts += float64(u.ThoughtsTokens)
	s.elapsed += float64(run.Result.WallClockDuration.Microseconds()) / 1000
	s.asmMS += float64(run.Result.AssemblyDuration.Microseconds()) / 1000
	s.CumulativeMS += float64(run.Result.ExecutionDuration.Microseconds()) / 1000
	s.calls += run.Result.ToolCallsDispatched + run.Result.ToolCallsDenied
	s.misuse += run.Result.ToolMisuseCount + run.Result.ToolCallsDenied

	n := float64(s.Runs)
	s.SuccessRate = float64(s.Passes) / n
	s.MeanCost = s.costs / n
	s.MeanAssemblyCost = s.assemblyCost / n
	s.MeanExecCost = s.execCost / n
	s.MeanTokens = s.tokens / n
	s.MeanPromptTokens = s.prompt / n
	s.MeanCachedTokens = s.cached / n
	s.MeanUncachedTokens = s.uncached / n
	s.MeanOutputTokens = s.output / n
	s.MeanThoughtTokens = s.thoughts / n
	s.MeanWallMS = s.elapsed / n
	s.MeanAssemblyMS = s.asmMS / n
	s.MeanExecMS = s.CumulativeMS / n
	if s.costs > 0 {
		s.AssemblyShare = s.assemblyCost / s.costs
	}
	if s.calls > 0 {
		s.ToolMisuseRate = float64(s.misuse) / float64(s.calls)
	}
	return s
}

func Summarize(cases []fixtures.Gate1Case, runs []Trial, probes []Probe, repeats int, mode string, complete bool) Report {
	return SummarizeFor(cases, runs, probes, repeats, mode, complete, groups[:])
}

func SummarizeFor(cases []fixtures.Gate1Case, runs []Trial, probes []Probe, repeats int, mode string, complete bool, selectedGroups []string) Report {
	if len(selectedGroups) == 0 {
		selectedGroups = groups[:]
	}
	report := Report{
		Mode: mode, Groups: append([]string(nil), selectedGroups...), Runs: len(runs),
		ByTier: make(map[string]map[string]GroupStats), ByTask: make(map[string]map[string]GroupStats),
		ProbeStats: make(map[string]ProbeStats), Attribution: make(map[string]int),
		VariantDecisions: make(map[string]VariantSummary),
	}
	oracles := make(map[string]fixtures.Gate1Case)
	for _, c := range cases {
		oracles[c.ID] = c
	}
	byRepeat := make(map[int]map[string]GroupStats)
	attrByGroup := make(map[string]map[string]int)
	for _, run := range runs {
		group := run.Config.Group
		for key, destination := range map[string]map[string]map[string]GroupStats{"task": report.ByTask, "tier": report.ByTier} {
			label := run.Tier
			if key == "task" {
				label = run.Config.TaskID
			}
			if destination[label] == nil {
				destination[label] = make(map[string]GroupStats)
			}
			destination[label][group] = addStats(destination[label][group], run)
		}
		if run.Tier == "target" {
			if byRepeat[run.Repeat] == nil {
				byRepeat[run.Repeat] = make(map[string]GroupStats)
			}
			byRepeat[run.Repeat][group] = addStats(byRepeat[run.Repeat][group], run)
		}
		if run.BoundaryHit {
			report.BoundaryViolations++
		}
		if IsDynamicGroup(group) {
			if reason := Attribute(oracles[run.Config.TaskID], run); reason != "" {
				if attrByGroup[group] == nil {
					attrByGroup[group] = make(map[string]int)
				}
				attrByGroup[group][reason]++
			}
		}
	}
	for _, p := range probes {
		key := p.View
		if p.K > 0 {
			key = fmt.Sprintf("%s@%d", p.View, p.K)
		}
		s := report.ProbeStats[key]
		if p.Eligible {
			s.Eligible++
			s.input += p.Usage.PromptTokens
			s.MeanInput = float64(s.input) / float64(s.Eligible)
		}
		if p.Covered {
			s.Covered++
		}
		if p.Error != "" {
			s.Errors++
		}
		report.ProbeStats[key] = s
	}
	report.SummaryMinusSchema = report.ProbeStats["summary"].MeanInput - report.ProbeStats["schema"].MeanInput

	eligibleForGate := mode == "deepseek" && complete && len(runs) == len(cases)*repeats*len(selectedGroups) && repeats >= 3 && report.BoundaryViolations == 0
	probesReady := len(probes) == 0 || (report.ProbeStats["summary"].Eligible > 0 && report.ProbeStats["schema"].Eligible > 0)

	var dynamicGroups []string
	for _, g := range selectedGroups {
		if IsDynamicGroup(g) {
			dynamicGroups = append(dynamicGroups, g)
		}
	}
	for _, vg := range dynamicGroups {
		var deltas []Delta
		for repeat, stats := range byRepeat {
			deltas = append(deltas, Delta{
				Repeat:      repeat,
				SuccessRate: stats[vg].SuccessRate - stats["B0"].SuccessRate,
				Cost:        stats[vg].MeanCost - stats["B0"].MeanCost,
			})
		}
		sort.Slice(deltas, func(i, j int) bool { return deltas[i].Repeat < deltas[j].Repeat })
		dec, rsn := evaluateGateDecision(report.ByTier["target"]["B0"], report.ByTier["target"][vg], deltas, eligibleForGate, probesReady)
		report.VariantDecisions[vg] = VariantSummary{
			Decision:    dec,
			Reason:      rsn,
			RepeatDelta: deltas,
			Attribution: attrByGroup[vg],
		}
	}

	primary := "A1"
	if _, ok := report.VariantDecisions[primary]; !ok && len(dynamicGroups) > 0 {
		primary = dynamicGroups[0]
	}
	if summary, ok := report.VariantDecisions[primary]; ok {
		report.Decision = summary.Decision
		report.Reason = summary.Reason
		report.RepeatDelta = summary.RepeatDelta
		if summary.Attribution != nil {
			report.Attribution = summary.Attribution
		}
	} else {
		report.Decision, report.Reason = "证据不足", "正式配对批次尚未完整通过"
	}
	return report
}

func evaluateGateDecision(base, adaptive GroupStats, repeatDeltas []Delta, eligible, probesReady bool) (string, string) {
	if !eligible || base.Runs == 0 || adaptive.Runs == 0 {
		return "证据不足", "正式配对批次尚未完整通过"
	}
	if adaptive.MeanCost > base.MeanCost*1.20 && adaptive.SuccessRate <= base.SuccessRate && adaptive.ToolMisuseRate >= base.ToolMisuseRate {
		return "止损", "成本高逾 20%，成功率和工具误用率均未改善"
	}
	improvement := 0
	for _, delta := range repeatDeltas {
		if (delta.SuccessRate > 0 && delta.Cost <= 0) || (delta.SuccessRate >= 0 && delta.Cost < 0) {
			improvement++
		}
	}
	if adaptive.SuccessRate >= base.SuccessRate && adaptive.MeanCost <= base.MeanCost &&
		(adaptive.SuccessRate > base.SuccessRate || adaptive.MeanCost < base.MeanCost) && improvement >= 2 && probesReady {
		return "继续", "成功率或成本改善，另一项未下降，且至少两次独立重复方向一致"
	}
	return "证据不足", "成功率和成本仍有取舍，或改善方向缺乏重复证据"
}

// RecallCoverageRow reports offline direct-recall coverage for a single case across K values.
type RecallCoverageRow struct {
	TaskID   string       `json:"task_id"`
	Tier     string       `json:"tier"`
	Coverage map[int]bool `json:"coverage"`
	RawTop12 []string     `json:"raw_top12"`
}

// CheckDirectRecall evaluates RecallTopK(nil, c.Goal, K) strictly inside each case's filtered allowed pool.
func CheckDirectRecall(reg *registry.Registry, cases []fixtures.Gate1Case, ks []int) []RecallCoverageRow {
	rows := make([]RecallCoverageRow, 0, len(cases))
	for _, c := range cases {
		allowed := reg.Filter(c.EnvCaps(), c.Task("").DelegatableAuth)
		cov := make(map[int]bool, len(ks))
		var top12 []string
		for _, k := range ks {
			res := allowed.RecallTopK(nil, c.Goal, k)
			cov[k] = covered(c, res.ExpandedIDs)
			if k == 12 {
				top12 = res.RawTopKIDs
			}
		}
		rows = append(rows, RecallCoverageRow{TaskID: c.ID, Tier: c.Tier, Coverage: cov, RawTop12: top12})
	}
	return rows
}
