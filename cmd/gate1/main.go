package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"taaf/bench/experiment"
	"taaf/bench/fixtures"
	"taaf/bench/manifests"
	"taaf/registry"
	"taaf/runtime"
	"time"
)

var comparisonPrice = runtime.PriceSheet{ModelID: "deepseek-flash", InputPerMTokUSD: 0.15, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 0.60}
var peakPrice = runtime.PriceSheet{ModelID: "deepseek-flash", InputPerMTokUSD: 0.30, CachedInputPerMTok: 0.006, OutputPerMTokUSD: 1.20}

type spendLimiter struct {
	runtime.ModelProvider
	limit, spent  float64
	blocked       bool
	blockReason   string
	responseModel string
}

func (p *spendLimiter) Invoke(ctx context.Context, system string, messages []runtime.Message, tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (runtime.ModelResponse, error) {
	// The runner is serial. Reserve the maximum prompt and requested output at peak
	// prices before each request. Charge the reservation if the usage is unknown.
	reserve := peakPrice.ComputeCost(runtime.UsageMetrics{PromptTokens: p.Capabilities().MaxContextTokens, CandidatesTokens: params.MaxOutputTokens})
	if p.blocked || params.MaxOutputTokens <= 0 || p.spent+reserve > p.limit {
		p.blocked = true
		if p.blockReason == "" {
			p.blockReason = "remaining batch budget cannot cover one worst-case API call"
		}
		return runtime.ModelResponse{}, errors.New(p.blockReason)
	}
	response, err := p.ModelProvider.Invoke(ctx, system, messages, tools, params, jsonMode)
	if err != nil || response.Usage.TotalTokens <= 0 {
		p.spent += reserve
		// A transport failure leaves the bill uncertain. Keep its reservation and
		// stop this batch so subsequent paired groups are not sent during an outage.
		if ctx.Err() == nil && err != nil {
			p.blocked = true
			p.blockReason = err.Error()
		}
	} else {
		p.spent += peakPrice.ComputeCost(response.Usage)
	}
	if response.ActualModel != "" {
		if p.responseModel != "" && response.ActualModel != p.responseModel {
			p.blocked = true
			p.blockReason = "response model changed during batch"
			return response, errors.New(p.blockReason)
		}
		p.responseModel = response.ActualModel
	}
	return response, err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func selectCases(suite string) ([]fixtures.Gate1Case, error) {
	switch suite {
	case "", "formal":
		return fixtures.Gate1Cases(), nil
	case "holdout":
		return fixtures.Gate1HoldoutCases(), nil
	default:
		return nil, fmt.Errorf("suite must be formal or holdout, got %q", suite)
	}
}

func parseGroups(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	var out []string
	seen := make(map[string]bool)
	for _, p := range parts {
		g := strings.TrimSpace(p)
		if g == "" {
			continue
		}
		if g != "B0" && g != "B1" && !experiment.IsDynamicGroup(g) {
			return nil, fmt.Errorf("unknown group %q (supported: B0, B1, A1, A1-fix, A1-fix-low, A1-single, A1-single-low)", g)
		}
		if seen[g] {
			return nil, fmt.Errorf("duplicate group %q", g)
		}
		seen[g] = true
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one group must be specified")
	}
	return out, nil
}

func run() error {
	mode := flag.String("mode", "fake", "fake or deepseek")
	suite := flag.String("suite", "formal", "task suite: formal or holdout")
	groupsFlag := flag.String("groups", "B0,B1,A1", "comma-separated groups to run in paired rotation")
	repeatsFlag := flag.Int("repeats", 3, "number of independent repeats per case")
	skipProbes := flag.Bool("skip-probes", false, "skip HYP-02a/HYP-02b configuration probes")
	recallCheck := flag.Bool("recall-check", false, "run offline direct-recall coverage check (K=8,12,20) and exit")
	config := flag.String("config", "api.yaml", "local API configuration")
	out := flag.String("out", "", "new directory for the batch record")
	capUSD := flag.Float64("max-usd", 0, "approved peak-price API spending ceiling")
	preflightOnly := flag.Bool("preflight", false, "validate all B0/B1 configurations without API calls")
	reportFrom := flag.String("report-from", "", "replay the report from a recorded batch without API calls")
	flag.Parse()
	if *reportFrom != "" {
		return replayReport(*reportFrom)
	}
	if *mode != "fake" && *mode != "deepseek" {
		return fmt.Errorf("mode must be fake or deepseek")
	}
	cases, err := selectCases(*suite)
	if err != nil {
		return err
	}
	selectedGroups, err := parseGroups(*groupsFlag)
	if err != nil {
		return err
	}
	repeats := *repeatsFlag
	if repeats < 1 {
		return fmt.Errorf("repeats must be >= 1")
	}
	reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		return err
	}
	if *recallCheck {
		ks := []int{8, 12, 20}
		rows := experiment.CheckDirectRecall(reg, cases, ks)
		for _, k := range ks {
			hits := 0
			for _, r := range rows {
				if r.Coverage[k] {
					hits++
				}
			}
			fmt.Printf("suite=%s direct recall@%d: %d/%d\n", *suite, k, hits, len(rows))
		}
		for _, r := range rows {
			fmt.Printf("  %-12s (%s) K8=%v K12=%v K20=%v\n", r.TaskID, r.Tier, r.Coverage[8], r.Coverage[12], r.Coverage[20])
		}
		return nil
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	params := runtime.ModelParams{ModelID: "fake-gate1", MaxOutputTokens: 4096}
	var provider runtime.ModelProvider = runtime.NewFakeModelProvider(params.ModelID, nil)
	var limiter *spendLimiter
	if *mode == "deepseek" {
		if !(*capUSD > 0 && *capUSD <= 1) {
			return fmt.Errorf("deepseek runs require --max-usd greater than zero and at most 1")
		}
		cfg, err := runtime.LoadAPIConfig(*config)
		if err != nil {
			return err
		}
		entry, ok := cfg.Providers["deepseek"]
		base := strings.TrimRight(entry.BaseURL, "/")
		if !ok || (base != "https://api.deepseek.com" && base != "https://api.deepseek.com/v1") {
			return fmt.Errorf("formal measurement requires the official DeepSeek endpoint")
		}
		entry.Type, entry.Model, entry.MaxContextTokens = "openai_compat", comparisonPrice.ModelID, 1_000_000
		entry.InputPerMTokUSD, entry.CachedInputPerMTokUSD, entry.OutputPerMTokUSD = comparisonPrice.InputPerMTokUSD, comparisonPrice.CachedInputPerMTok, comparisonPrice.OutputPerMTokUSD
		cfg.Providers["deepseek"] = entry
		live, _, err := cfg.BuildProvider("deepseek", "")
		if err != nil {
			return err
		}
		params.ModelID = live.ModelID()
		limiter = &spendLimiter{ModelProvider: live, limit: *capUSD}
		provider = limiter
	}
	runner, err := experiment.NewRunner(reg, params)
	if err != nil {
		return err
	}
	preflight, err := runner.Preflight(provider, cases)
	if err != nil {
		return err
	}
	fmt.Printf("B0/B1 preflight passed (%s): %d configurations, B1 %s\n", *suite, len(preflight), manifests.B1Hash)
	if *preflightOnly {
		return nil
	}
	if *out == "" {
		*out = filepath.Join("tmp", "gate1-"+*suite+"-"+*mode+"-"+time.Now().UTC().Format("20060102T150405.000000000Z"))
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	ledger, err := experiment.OpenLedger(*out)
	if err != nil {
		return err
	}
	defer ledger.Close()
	if err := writeJSON(filepath.Join(*out, "manifest.json"), map[string]any{
		"mode": *mode, "suite": *suite, "groups": selectedGroups, "created_at": time.Now(),
		"registry_snapshot": reg.SnapshotID, "b1_hash": manifests.B1Hash,
		"b1_frozen_at": manifests.B1FrozenAt, "model_params": params, "comparison_price": provider.PriceSheet(),
		"max_usd": *capUSD, "repeat_count": repeats, "skip_probes": *skipProbes, "preflight": preflight,
	}); err != nil {
		return err
	}
	var trials []experiment.Trial
	var probes []experiment.Probe
	encoder := json.NewEncoder(ledger)
	batchErr := runPairs(rootCtx, runner, reg, provider, limiter, *out, cases, selectedGroups, repeats, encoder, ledger, &trials)
	probeGroup := primaryDynamicGroup(selectedGroups)
	if batchErr == nil && !*skipProbes && probeGroup != "" {
		probes, batchErr = runProbes(rootCtx, runner, reg, provider, limiter, *out, cases, trials, probeGroup)
	}
	report := experiment.SummarizeFor(cases, trials, probes, repeats, *mode, batchErr == nil, selectedGroups)
	peakEstimate := 0.0
	responseModel := ""
	if limiter != nil {
		peakEstimate = limiter.spent
		responseModel = limiter.responseModel
	}
	summary := struct {
		experiment.Report
		Suite           string  `json:"suite"`
		PeakEstimateUSD float64 `json:"peak_estimate_usd"`
		ResponseModel   string  `json:"response_model,omitempty"`
	}{report, *suite, peakEstimate, responseModel}
	if err := writeJSON(filepath.Join(*out, "report.json"), summary); err != nil {
		return errors.Join(batchErr, err)
	}
	fmt.Printf("%s · %d runs · peak estimate $%.6f · %s\n", report.Decision, report.Runs, peakEstimate, *out)
	return batchErr
}

func runPairs(ctx context.Context, runner *experiment.Runner, reg *registry.Registry, provider runtime.ModelProvider, limiter *spendLimiter, dir string,
	cases []fixtures.Gate1Case, selectedGroups []string, repeats int, encoder *json.Encoder, ledger *os.File, trials *[]experiment.Trial) error {
	for i, c := range cases {
		for repeat := 1; repeat <= repeats; repeat++ {
			var pair []experiment.Trial
			for _, group := range experiment.RotatedGroupsFor(selectedGroups, i, repeat) {
				if err := ctx.Err(); err != nil {
					return err
				}
				current := provider
				if limiter == nil {
					current = experiment.ReplayProvider(reg, c, group, false)
				}
				trial, err := runner.Trial(ctx, dir, c, repeat, group, current)
				if err != nil {
					return err
				}
				if err := encoder.Encode(trial); err != nil {
					return err
				}
				if err := ledger.Sync(); err != nil {
					return err
				}
				pair = append(pair, trial)
				*trials = append(*trials, trial)
				if limiter != nil && limiter.blocked {
					return fmt.Errorf("formal batch stopped at %s: %s", trial.Config.RunID, limiter.blockReason)
				}
			}
			if err := experiment.CheckPairFor(selectedGroups, pair); err != nil {
				return err
			}
			fmt.Printf("%s repeat %d: paired records saved (%d groups)\n", c.ID, repeat, len(pair))
		}
	}
	return nil
}

func primaryDynamicGroup(selected []string) string {
	for _, g := range selected {
		if g == "A1" {
			return g
		}
	}
	for _, g := range selected {
		if experiment.IsDynamicGroup(g) {
			return g
		}
	}
	return ""
}

func runProbes(ctx context.Context, runner *experiment.Runner, reg *registry.Registry, provider runtime.ModelProvider, limiter *spendLimiter, dir string,
	cases []fixtures.Gate1Case, trials []experiment.Trial, probeGroup string) ([]experiment.Probe, error) {
	f, err := os.OpenFile(filepath.Join(dir, "configuration.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	oracles := make(map[string]fixtures.Gate1Case)
	for _, c := range cases {
		oracles[c.ID] = c
	}
	encoder := json.NewEncoder(f)
	var probes []experiment.Probe
	for _, trial := range trials {
		if trial.Config.Group != probeGroup {
			continue
		}
		if err := ctx.Err(); err != nil {
			return probes, err
		}
		c := oracles[trial.Config.TaskID]
		current := provider
		if limiter == nil {
			current = experiment.ReplayProvider(reg, c, probeGroup, true)
		}
		for _, p := range runner.Probe(ctx, c, trial, current) {
			probes = append(probes, p)
			if err := encoder.Encode(p); err != nil {
				return probes, err
			}
		}
		if err := f.Sync(); err != nil {
			return probes, err
		}
		if limiter != nil && limiter.blocked {
			return probes, fmt.Errorf("configuration experiment stopped: %s", limiter.blockReason)
		}
	}
	return probes, nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func replayReport(dir string) error {
	var manifest struct {
		Mode       string   `json:"mode"`
		Suite      string   `json:"suite"`
		Groups     []string `json:"groups"`
		Repeats    int      `json:"repeat_count"`
		SkipProbes bool     `json:"skip_probes"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return err
	}
	cases, err := selectCases(manifest.Suite)
	if err != nil {
		return err
	}
	selectedGroups := manifest.Groups
	if len(selectedGroups) == 0 {
		selectedGroups = []string{"B0", "B1", "A1"}
	}
	trials, err := readRecords[experiment.Trial](filepath.Join(dir, "runs.jsonl"))
	if err != nil {
		return err
	}
	var probes []experiment.Probe
	if !manifest.SkipProbes {
		if p, pErr := readRecords[experiment.Probe](filepath.Join(dir, "configuration.jsonl")); pErr == nil {
			probes = p
		} else if !errors.Is(pErr, os.ErrNotExist) {
			return pErr
		}
	}
	pairs := make(map[string][]experiment.Trial)
	selectionCounts := make(map[string]int)
	for _, p := range probes {
		if p.View == "summary" || p.View == "schema" {
			selectionCounts[p.RunID]++
		}
	}
	complete := true
	probeGroup := primaryDynamicGroup(selectedGroups)
	for _, trial := range trials {
		key := fmt.Sprintf("%s-%d", trial.Config.TaskID, trial.Repeat)
		pairs[key] = append(pairs[key], trial)
		if !manifest.SkipProbes && probeGroup != "" && trial.Config.Group == probeGroup && trial.Trace != nil && len(trial.Trace.FullRankedIDs) > 0 && selectionCounts[trial.Config.RunID] != 2 {
			complete = false
		}
	}
	for _, c := range cases {
		for repeat := 1; repeat <= manifest.Repeats; repeat++ {
			key := fmt.Sprintf("%s-%d", c.ID, repeat)
			if err := experiment.CheckPairFor(selectedGroups, pairs[key]); err != nil {
				complete = false
			}
		}
	}
	result := experiment.SummarizeFor(cases, trials, probes, manifest.Repeats, manifest.Mode, complete, selectedGroups)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func readRecords[T any](path string) ([]T, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	var records []T
	for {
		var record T
		if err := decoder.Decode(&record); errors.Is(err, io.EOF) {
			return records, nil
		} else if err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		records = append(records, record)
	}
}
