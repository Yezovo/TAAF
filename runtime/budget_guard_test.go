package runtime

import (
	"errors"
	"math"
	"taaf/registry"
	"testing"
)

func TestBudgetGuard_DefaultThinkingUnknownBlocksWithoutHardCap(t *testing.T) {
	fp := NewFakeModelProvider("unknown-thinker", nil)
	fp.SetCapabilities(ModelCapabilities{
		ToolCalling:                true,
		StructuredOutput:           true,
		MaxContextTokens:           128_000,
		DefaultThinking:            DefaultThinkingUnknown,
		SupportsDisableThinking:    false,
		ThinkingBudgetMode:         ThinkingBudgetUnsupported,
		ConservativeByteBoundValid: true,
	})
	avail := BudgetAvailability{
		HasStepLimit:     true,
		RemainingSteps:   5,
		HasTokenLimit:    true,
		RemainingTokens:  50_000,
		HasCostLimit:     true,
		RemainingCostUSD: 1.0,
	}
	_, err := EvaluateModelCallAdmission(avail, fp, ConservativeTokenEstimator{}, "sys", []Message{{Role: "user", Text: "hello"}}, nil, ModelParams{MaxOutputTokens: 256}, false, 1)
	if !errors.Is(err, ErrBudgetVerificationFailed) {
		t.Fatalf("expected ErrBudgetVerificationFailed for DefaultThinkingUnknown without hard cap, got %v", err)
	}
	if fp.CallCount() != 0 {
		t.Fatalf("expected 0 provider invocations, got %d", fp.CallCount())
	}

	// Explicit DISABLED when provider supports disabling thinking should pass cleanly.
	fp.SetCapabilities(ModelCapabilities{
		ToolCalling:             true,
		StructuredOutput:        true,
		MaxContextTokens:        128_000,
		DefaultThinking:         DefaultThinkingUnknown,
		SupportsDisableThinking: true,
		ThinkingBudgetMode:      ThinkingBudgetUnsupported,
	})
	adm, err := EvaluateModelCallAdmission(avail, fp, ConservativeTokenEstimator{}, "sys", []Message{{Role: "user", Text: "hello"}}, nil, ModelParams{MaxOutputTokens: 256, ThinkingLevel: "DISABLED"}, false, 1)
	if err != nil {
		t.Fatalf("expected admission when thinking explicitly disabled on supporting provider, got %v", err)
	}
	if adm.ClampedMaxOutToken != 256 {
		t.Fatalf("expected clamped max output 256, got %d", adm.ClampedMaxOutToken)
	}
}

func TestBudgetGuard_ExplicitThinkingCapIncludedInFormula(t *testing.T) {
	fp := NewFakeModelProvider("explicit-cap-model", nil)
	fp.SetCapabilities(ModelCapabilities{
		ToolCalling:             true,
		StructuredOutput:        true,
		MaxContextTokens:        128_000,
		DefaultThinking:         DefaultThinkingEnabled,
		SupportsDisableThinking: false,
		ThinkingBudgetMode:      ThinkingBudgetExplicitCap,
	})
	fp.SetPriceSheet(PriceSheet{
		ModelID:          "explicit-cap-model",
		InputPerMTokUSD:  1.0,
		OutputPerMTokUSD: 4.0,
	})
	fp.SetWireBoundFunc(func(string, []Message, []registry.ComponentDescriptor, ModelParams, bool) (int, bool, string) {
		return 1000, true, ""
	})

	avail := BudgetAvailability{
		HasStepLimit:     true,
		RemainingSteps:   2,
		HasTokenLimit:    true,
		RemainingTokens:  2500, // T_in(1000) + T_think(1200) = 2200 -> remTok = 300
		HasCostLimit:     true,
		RemainingCostUSD: 1.0,
	}

	// Missing MaxThinkingTokens must fail closed.
	if _, err := EvaluateModelCallAdmission(avail, fp, nil, "sys", nil, nil, ModelParams{MaxOutputTokens: 500}, false, 1); !errors.Is(err, ErrBudgetVerificationFailed) {
		t.Fatalf("expected ErrBudgetVerificationFailed when MaxThinkingTokens missing, got %v", err)
	}

	adm, err := EvaluateModelCallAdmission(avail, fp, nil, "sys", nil, nil, ModelParams{MaxOutputTokens: 500, MaxThinkingTokens: 1200}, false, 1)
	if err != nil {
		t.Fatalf("unexpected admission error: %v", err)
	}
	if adm.ClampedMaxOutToken != 300 {
		t.Fatalf("expected clamped output 300 (2500 - 1000 - 1200), got %d", adm.ClampedMaxOutToken)
	}
	if adm.ReservedTokens != 2500 {
		t.Fatalf("expected reserved tokens 2500, got %d", adm.ReservedTokens)
	}
	wantCost := (1000.0/1e6)*1.0 + (1200.0/1e6)*4.0 + (300.0/1e6)*4.0
	if math.Abs(adm.ReservedCostUSD-wantCost) > 1e-12 {
		t.Fatalf("expected reserved cost %.9f, got %.9f", wantCost, adm.ReservedCostUSD)
	}
}

func TestBudgetGuard_InvalidPriceSheetBlocksFailClosed(t *testing.T) {
	fp := NewFakeModelProvider("bad-price", nil)
	fp.SetPriceSheet(PriceSheet{ModelID: "bad-price", InputPerMTokUSD: 0, OutputPerMTokUSD: math.NaN()})
	avail := BudgetAvailability{
		HasStepLimit:     true,
		RemainingSteps:   2,
		HasCostLimit:     true,
		RemainingCostUSD: 1.0,
	}
	if _, err := EvaluateModelCallAdmission(avail, fp, nil, "sys", []Message{{Role: "user", Text: "hi"}}, nil, ModelParams{MaxOutputTokens: 100}, false, 1); !errors.Is(err, ErrBudgetVerificationFailed) {
		t.Fatalf("expected ErrBudgetVerificationFailed for invalid price sheet, got %v", err)
	}
}

func TestProviderTokenBounder_JSONModeCoversActualWireRequest(t *testing.T) {
	msgs := []Message{{Role: "user", Text: "analyze fixture"}}
	tools := []registry.ComponentDescriptor{{
		ComponentID: "tool.demo",
		Version:     "1.0.0",
		Summary:     "demo tool",
		IOContract:  registry.IOContract{InputSchema: map[string]any{"type": "object"}},
	}}
	params := ModelParams{ModelID: "test-model", Temperature: 0, MaxOutputTokens: 512, ThinkingLevel: "DISABLED"}

	openaiProv := NewOpenAICompatProvider("http://example.invalid/v1", "k", "test-model", 128_000, PriceSheet{InputPerMTokUSD: 1, OutputPerMTokUSD: 2})
	bodyFalse, err := openaiProv.buildChatCompletionRequestBody("sys", msgs, tools, params, false)
	if err != nil {
		t.Fatal(err)
	}
	bodyTrue, err := openaiProv.buildChatCompletionRequestBody("sys", msgs, tools, params, true)
	if err != nil {
		t.Fatal(err)
	}
	estFalse, okFalse, _ := openaiProv.EstimateWireInputUpperBound("sys", msgs, tools, params, false)
	estTrue, okTrue, _ := openaiProv.EstimateWireInputUpperBound("sys", msgs, tools, params, true)
	if !okFalse || !okTrue {
		t.Fatalf("expected reliable openai bounds, got false=%v true=%v", okFalse, okTrue)
	}
	if estTrue < len(bodyTrue) || estFalse < len(bodyFalse) {
		t.Fatalf("wire bound must cover actual payload bytes: estTrue=%d len=%d", estTrue, len(bodyTrue))
	}
	if estTrue <= estFalse {
		t.Fatalf("expected jsonMode=true bound (%d) > jsonMode=false bound (%d)", estTrue, estFalse)
	}

	geminiProv := NewGeminiProvider("k", "gemini-4-hydrogen", PriceSheet{InputPerMTokUSD: 1, OutputPerMTokUSD: 2})
	gBodyFalse, err := geminiProv.buildGenerateContentRequestBody("sys", msgs, tools, params, false)
	if err != nil {
		t.Fatal(err)
	}
	gBodyTrue, err := geminiProv.buildGenerateContentRequestBody("sys", msgs, tools, params, true)
	if err != nil {
		t.Fatal(err)
	}
	gEstFalse, gOkFalse, _ := geminiProv.EstimateWireInputUpperBound("sys", msgs, tools, params, false)
	gEstTrue, gOkTrue, _ := geminiProv.EstimateWireInputUpperBound("sys", msgs, tools, params, true)
	if !gOkFalse || !gOkTrue {
		t.Fatalf("expected reliable gemini bounds, got false=%v true=%v", gOkFalse, gOkTrue)
	}
	if gEstTrue < len(gBodyTrue) || gEstFalse < len(gBodyFalse) {
		t.Fatalf("gemini wire bound must cover actual payload bytes: estTrue=%d len=%d", gEstTrue, len(gBodyTrue))
	}
	if gEstTrue <= gEstFalse {
		t.Fatalf("expected gemini jsonMode=true bound (%d) > jsonMode=false bound (%d)", gEstTrue, gEstFalse)
	}

	// Opaque binary RawModelParts must return reliable=false.
	opaqueMsgs := []Message{{
		Role:          "model",
		RawModelParts: []map[string]any{{"inlineData": map[string]any{"mimeType": "image/png", "data": "AAAA"}}},
	}}
	if _, ok, _ := geminiProv.EstimateWireInputUpperBound("sys", opaqueMsgs, nil, params, true); ok {
		t.Fatalf("expected opaque inlineData RawModelParts to be rejected as unreliable")
	}
	if _, ok, _ := openaiProv.EstimateWireInputUpperBound("sys", opaqueMsgs, nil, params, true); ok {
		t.Fatalf("expected opaque inlineData RawModelParts to be rejected on openai provider")
	}
}

func TestBudgetGuard_ClassifyModelCallUsage_UnknownOnMissingUsageEvenWhenErrNil(t *testing.T) {
	prices := PriceSheet{ModelID: "m", InputPerMTokUSD: 1.0, OutputPerMTokUSD: 2.0}

	// err == nil but zero/missing usage -> CallUsageUnknown (never refunded as zero!)
	status, _ := ClassifyModelCallUsage(nil, ModelResponse{Text: "ok", Usage: UsageMetrics{}}, prices, true)
	if status != CallUsageUnknown {
		t.Fatalf("expected CallUsageUnknown for err==nil with zero usage, got %s", status)
	}

	// err == nil with negative usage -> CallUsageUnknown
	status, _ = ClassifyModelCallUsage(nil, ModelResponse{Usage: UsageMetrics{PromptTokens: -1, TotalTokens: 10}}, prices, true)
	if status != CallUsageUnknown {
		t.Fatalf("expected CallUsageUnknown for negative usage, got %s", status)
	}

	// err == nil with valid tokens but uncomputable cost under cost limit -> CallUsageUnknown
	status, _ = ClassifyModelCallUsage(nil, ModelResponse{Usage: UsageMetrics{PromptTokens: 10, CandidatesTokens: 5, TotalTokens: 15}}, PriceSheet{}, true)
	if status != CallUsageUnknown {
		t.Fatalf("expected CallUsageUnknown when positive cost cannot be computed under cost limit, got %s", status)
	}

	// err == nil with valid usage and computable cost -> CallUsageKnown
	status, normalized := ClassifyModelCallUsage(nil, ModelResponse{Usage: UsageMetrics{PromptTokens: 100, CandidatesTokens: 50, TotalTokens: 150}}, prices, true)
	if status != CallUsageKnown {
		t.Fatalf("expected CallUsageKnown, got %s", status)
	}
	if normalized.EstimatedCostUSD <= 0 {
		t.Fatalf("expected positive computed cost, got %v", normalized.EstimatedCostUSD)
	}
}
