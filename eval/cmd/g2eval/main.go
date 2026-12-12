package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"

	"taaf/eval/g2eval"
	"taaf/runtime"
)

func main() {
	if err := execute(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("g2eval", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "fake", "fake or deepseek")
	hyp := flags.String("hyp", "all", "all, hyp03, or hyp04")
	repeats := flags.Int("repeats", 3, "independent repeats per task")
	maxUSD := flags.Float64("max-usd", 0, "approved peak-price spending cap for online mode")
	configPath := flags.String("config", "api.yaml", "local API configuration")
	outDir := flags.String("out", "", "batch output directory")
	reportFrom := flags.String("report-from", "", "replay a sealed batch directory without API calls")
	preflightOnly := flags.Bool("preflight", false, "run zero-API preflight checks and exit")
	onlineSuite := flags.Bool("online-suite", false, "select the online scenario list in fake mode")
	operator := flags.String("approval-operator", "", "human reviewer ID for interactive HYP-04 approvals")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *reportFrom != "" {
		report, err := g2eval.ReplayBatch(*reportFrom)
		if err != nil {
			return err
		}
		return writeJSON(out, report)
	}
	if *mode != "fake" && *mode != "deepseek" {
		return fmt.Errorf("mode must be fake or deepseek")
	}
	if *repeats < 1 {
		return fmt.Errorf("repeats must be >= 1")
	}
	hypotheses, err := parseHypotheses(*hyp)
	if err != nil {
		return err
	}
	if *mode == "deepseek" && *maxUSD <= 0 {
		return fmt.Errorf("online mode requires --max-usd > 0")
	}
	factory := g2eval.DefaultFakeProviderFactory
	var comparisonOverrides, peakOverrides map[string]runtime.PriceSheet
	var versionReference string
	modelParams := runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 1024}
	online := *mode == "deepseek"
	var approver g2eval.HYP04Approver
	if online && !*preflightOnly && slices.Contains(hypotheses, "HYP-04") {
		name := strings.TrimSpace(*operator)
		if name == "" {
			return fmt.Errorf("online HYP-04 requires --approval-operator")
		}
		approver = terminalApprover(os.Stdin, os.Stderr, name)
	}
	if online {
		apiConfig, err := runtime.LoadAPIConfig(*configPath)
		if err != nil {
			return err
		}
		providerName := apiConfig.DefaultProvider
		if providerName == "" {
			providerName = "deepseek"
		}
		base, selected, err := apiConfig.BuildProvider(providerName, "")
		if err != nil {
			return err
		}
		if _, ok := base.(runtime.ProviderTokenBounder); !ok {
			return fmt.Errorf("online provider %q cannot bound wire input tokens", base.ModelID())
		}
		prices := base.PriceSheet()
		if prices.ModelID == "" {
			prices.ModelID = base.ModelID()
		}
		// The wire model must stay identical to the provider's real model ID: the
		// ledger reserves and drift-checks against base.ModelID().
		modelParams.ModelID = base.ModelID()
		comparisonOverrides = map[string]runtime.PriceSheet{prices.ModelID: prices}
		peakPrice, reference, err := resolvePeakPrice(selected.BaseURL, prices)
		if err != nil {
			return err
		}
		versionReference = reference
		peakOverrides = map[string]runtime.PriceSheet{prices.ModelID: peakPrice}
		factory = func(string, []runtime.ModelResponse, int) runtime.ModelProvider { return base }
	}
	if *preflightOnly {
		suite, expected, err := g2eval.SuiteForMode(hypotheses, *repeats, online || *onlineSuite)
		if err != nil {
			return err
		}
		comparison, peak := g2eval.DefaultPrices()
		var selectedPeak *runtime.PriceSheet
		if online {
			prices := peakOverrides[modelParams.ModelID]
			selectedPeak = &prices
			comparison[modelParams.ModelID] = comparisonOverrides[modelParams.ModelID]
			peak[modelParams.ModelID] = prices
		}
		report, err := g2eval.RunPreflight(context.Background(), g2eval.PreflightRequest{
			Mode: *mode, Suite: suite, WeightTable: g2eval.DefaultPrivilegeWeightTable(),
			Thresholds: g2eval.DefaultVerdictThresholds(), ComparisonPrices: comparison,
			PeakPrices: peak, MaxUSD: *maxUSD,
		})
		result := struct {
			g2eval.PreflightReport
			PlannedTrialCount       int                 `json:"planned_trial_count"`
			RequestedModel          string              `json:"requested_model,omitempty"`
			ServingVersionReference string              `json:"serving_version_reference,omitempty"`
			PeakPrice               *runtime.PriceSheet `json:"peak_price,omitempty"`
		}{PreflightReport: report, PlannedTrialCount: len(expected)}
		if online {
			result.RequestedModel = modelParams.ModelID
			result.ServingVersionReference = versionReference
			result.PeakPrice = selectedPeak
		}
		if writeErr := writeJSON(out, result); writeErr != nil {
			return writeErr
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "preflight passed")
		return nil
	}
	report, err := g2eval.RunBatch(context.Background(), g2eval.RunBatchConfig{
		Mode: *mode, Hypotheses: hypotheses, Repeats: *repeats, OutDir: *outDir,
		MaxUSD: *maxUSD, ModelParams: modelParams,
		ProviderFactory: factory, Online: online, OnlineSuite: *onlineSuite, HYP04Approval: approver,
		ComparisonPrices: comparisonOverrides, PeakPrices: peakOverrides, ServingVersionReference: versionReference,
	})
	if writeErr := writeJSON(out, report); writeErr != nil {
		return writeErr
	}
	return err
}

func resolvePeakPrice(baseURL string, comparison runtime.PriceSheet) (runtime.PriceSheet, string, error) {
	if strings.TrimSpace(baseURL) == "" && strings.HasPrefix(comparison.ModelID, "deepseek-") {
		return runtime.PriceSheet{}, "", fmt.Errorf("DeepSeek model %q requires an explicit endpoint", comparison.ModelID)
	}
	endpoint, err := url.Parse(baseURL)
	if err != nil {
		return runtime.PriceSheet{}, "", fmt.Errorf("invalid provider endpoint")
	}
	if !strings.EqualFold(endpoint.Hostname(), "api.deepseek.com") {
		return comparison, "", nil
	}
	if endpoint.Scheme != "https" || endpoint.User != nil || (endpoint.Port() != "" && endpoint.Port() != "443") {
		return runtime.PriceSheet{}, "", fmt.Errorf("official DeepSeek requires the HTTPS endpoint")
	}
	// USD per million tokens. Verify before each approved batch against
	// https://api-docs.deepseek.com/quick_start/pricing/ (checked 2026-12-11).
	// The published serving version is a reference, not an API version selector.
	switch comparison.ModelID {
	case "deepseek-flash":
		return runtime.PriceSheet{ModelID: comparison.ModelID, InputPerMTokUSD: 0.30,
			CachedInputPerMTok: 0.006, OutputPerMTokUSD: 1.20}, "DeepSeek-V4.1-Flash-1017", nil
	case "deepseek-v4-pro":
		return runtime.PriceSheet{ModelID: comparison.ModelID, InputPerMTokUSD: 1.32,
			CachedInputPerMTok: 0.044, OutputPerMTokUSD: 3.96}, "DeepSeek-V4-Pro-0813", nil
	default:
		return runtime.PriceSheet{}, "", fmt.Errorf("no confirmed official peak price for model %q", comparison.ModelID)
	}
}

func parseHypotheses(raw string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return []string{"HYP-03", "HYP-04"}, nil
	case "hyp03":
		return []string{"HYP-03"}, nil
	case "hyp04":
		return []string{"HYP-04"}, nil
	default:
		return nil, fmt.Errorf("hyp must be all, hyp03, or hyp04")
	}
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
