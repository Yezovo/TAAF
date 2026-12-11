package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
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
	if *preflightOnly {
		suite, _, err := g2eval.DefaultSuite(hypotheses, *repeats)
		if err != nil {
			return err
		}
		comparison, peak := g2eval.DefaultPrices()
		report, err := g2eval.RunPreflight(context.Background(), g2eval.PreflightRequest{
			Mode: *mode, Suite: suite, WeightTable: g2eval.DefaultPrivilegeWeightTable(),
			Thresholds: g2eval.DefaultVerdictThresholds(), ComparisonPrices: comparison,
			PeakPrices: peak, MaxUSD: *maxUSD,
		})
		if writeErr := writeJSON(out, report); writeErr != nil {
			return writeErr
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "preflight passed")
		return nil
	}
	if *mode == "deepseek" && *maxUSD <= 0 {
		return fmt.Errorf("online mode requires --max-usd > 0")
	}
	factory := g2eval.DefaultFakeProviderFactory
	var comparisonOverrides, peakOverrides map[string]runtime.PriceSheet
	modelParams := runtime.ModelParams{ModelID: "g2eval-run", MaxOutputTokens: 1024}
	online := *mode == "deepseek"
	if online {
		apiConfig, err := runtime.LoadAPIConfig(*configPath)
		if err != nil {
			return err
		}
		providerName := apiConfig.DefaultProvider
		if providerName == "" {
			providerName = "deepseek"
		}
		base, _, err := apiConfig.BuildProvider(providerName, "")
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
		peakOverrides = map[string]runtime.PriceSheet{prices.ModelID: prices}
		factory = func(string, []runtime.ModelResponse, int) runtime.ModelProvider { return base }
	}
	report, err := g2eval.RunBatch(context.Background(), g2eval.RunBatchConfig{
		Mode: *mode, Hypotheses: hypotheses, Repeats: *repeats, OutDir: *outDir,
		MaxUSD: *maxUSD, ModelParams: modelParams,
		ProviderFactory: factory, Online: online,
		ComparisonPrices: comparisonOverrides, PeakPrices: peakOverrides,
	})
	if writeErr := writeJSON(out, report); writeErr != nil {
		return writeErr
	}
	return err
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
