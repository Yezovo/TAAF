package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"taaf/registry"
)

const (
	wireFrameOverheadTokens     = 64
	jsonModeExtraOverheadTokens = 64
)

var (
	// ErrBudgetVerificationFailed indicates a pre-call fail-closed admission rejection
	// because input tokens, thinking tokens, or pricing cannot be conservatively bounded.
	ErrBudgetVerificationFailed = errors.New("budget verification failed")
	// ErrBudgetExhausted indicates remaining step, token, or cost budget cannot cover a call.
	ErrBudgetExhausted = errors.New("budget exhausted")
)

// BudgetAvailability describes the currently unreserved budget remaining for a single model call.
type BudgetAvailability struct {
	HasStepLimit     bool
	RemainingSteps   int
	HasTokenLimit    bool
	RemainingTokens  int
	HasCostLimit     bool
	RemainingCostUSD float64
}

// ConservativeTokenEstimator provides canonical-JSON byte-based conservative input token upper bounds.
type ConservativeTokenEstimator struct{}

// EstimateInputUpperBound computes a conservative token upper bound from canonical JSON bytes.
func (ConservativeTokenEstimator) EstimateInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor) (int, bool, string) {
	if hasOpaqueNonTextRawParts(messages) {
		return 0, false, "opaque non-text raw model parts cannot be conservatively bounded"
	}
	payload := struct {
		SystemInstruction string                         `json:"system_instruction,omitempty"`
		Messages          []Message                      `json:"messages,omitempty"`
		Tools             []registry.ComponentDescriptor `json:"tools,omitempty"`
	}{
		SystemInstruction: systemInstruction,
		Messages:          messages,
		Tools:             tools,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, false, fmt.Sprintf("marshal request payload failed: %v", err)
	}
	return byteLenToConservativeTokens(len(b))
}

func estimateCanonicalRequestUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string) {
	if hasOpaqueNonTextRawParts(messages) {
		return 0, false, "opaque non-text raw model parts cannot be conservatively bounded"
	}
	payload := struct {
		SystemInstruction string                         `json:"system_instruction,omitempty"`
		Messages          []Message                      `json:"messages,omitempty"`
		Tools             []registry.ComponentDescriptor `json:"tools,omitempty"`
		Params            ModelParams                    `json:"params"`
		JSONMode          bool                           `json:"json_mode,omitempty"`
	}{
		SystemInstruction: systemInstruction,
		Messages:          messages,
		Tools:             tools,
		Params:            params,
		JSONMode:          jsonMode,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, false, fmt.Sprintf("marshal canonical request failed: %v", err)
	}
	return byteLenToConservativeTokens(len(b))
}

func byteLenToConservativeTokens(byteLen int) (int, bool, string) {
	if byteLen < 0 || byteLen > math.MaxInt-wireFrameOverheadTokens {
		return 0, false, "payload byte length overflow"
	}
	return byteLen + wireFrameOverheadTokens, true, ""
}

func hasRawModelParts(messages []Message) bool {
	for _, m := range messages {
		if len(m.RawModelParts) > 0 {
			return true
		}
	}
	return false
}

func hasOpaqueNonTextRawParts(messages []Message) bool {
	for _, m := range messages {
		for _, part := range m.RawModelParts {
			if mapHasOpaqueKey(part) {
				return true
			}
		}
	}
	return false
}

func mapHasOpaqueKey(m map[string]any) bool {
	for k, v := range m {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "inlinedata", "inline_data", "filedata", "file_data", "image_url", "input_audio", "video", "audio", "blob", "bytes", "binary":
			return true
		}
		if valueHasOpaqueKey(v) {
			return true
		}
	}
	return false
}

func valueHasOpaqueKey(v any) bool {
	switch tv := v.(type) {
	case map[string]any:
		return mapHasOpaqueKey(tv)
	case []any:
		for _, item := range tv {
			if valueHasOpaqueKey(item) {
				return true
			}
		}
	case []byte:
		return len(tv) > 0
	}
	return false
}

func isValidPositiveRate(v float64) bool {
	return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0)
}

// EvaluateModelCallAdmission performs fail-closed pre-call admission, conservative input & thinking
// token upper-bound computation, output token clamping, and in-flight reservation sizing (Spec F4).
func EvaluateModelCallAdmission(
	avail BudgetAvailability,
	provider ModelProvider,
	estimator TokenEstimator,
	systemInstruction string,
	messages []Message,
	tools []registry.ComponentDescriptor,
	params ModelParams,
	jsonMode bool,
	minOutputTokens int,
) (ModelBudgetAdmission, error) {
	if avail.HasStepLimit && avail.RemainingSteps < 1 {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: remaining steps = %d", ErrBudgetExhausted, avail.RemainingSteps)
	}
	if minOutputTokens <= 0 {
		minOutputTokens = 1
	}

	// If neither token nor cost limits are active, admit 1 step without blocking on pricing/estimation.
	if !avail.HasTokenLimit && !avail.HasCostLimit {
		return ModelBudgetAdmission{
			ClampedMaxOutToken: params.MaxOutputTokens,
			ReservedSteps:      1,
		}, nil
	}

	if provider == nil {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: model provider is nil", ErrBudgetVerificationFailed)
	}
	caps := provider.Capabilities()
	prices := provider.PriceSheet()

	// Step 1: Resolve conservative input token upper bound T_in.
	var tIn int
	if bounder, ok := provider.(ProviderTokenBounder); ok {
		upper, reliable, reason := bounder.EstimateWireInputUpperBound(systemInstruction, messages, tools, params, jsonMode)
		if !reliable || upper < 0 {
			if reason == "" {
				reason = "provider wire input bound unreliable"
			}
			return ModelBudgetAdmission{}, fmt.Errorf("%w: %s", ErrBudgetVerificationFailed, reason)
		}
		tIn = upper
	} else if caps.ConservativeByteBoundValid && !hasRawModelParts(messages) && estimator != nil {
		upper, reliable, reason := estimator.EstimateInputUpperBound(systemInstruction, messages, tools)
		if !reliable || upper < 0 {
			if reason == "" {
				reason = "conservative byte input bound unreliable"
			}
			return ModelBudgetAdmission{}, fmt.Errorf("%w: %s", ErrBudgetVerificationFailed, reason)
		}
		if jsonMode {
			if upper > math.MaxInt-jsonModeExtraOverheadTokens {
				return ModelBudgetAdmission{}, fmt.Errorf("%w: json mode overhead overflow", ErrBudgetVerificationFailed)
			}
			upper += jsonModeExtraOverheadTokens
		}
		tIn = upper
	} else {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: provider %q cannot reliably bound wire input tokens", ErrBudgetVerificationFailed, provider.ModelID())
	}

	if caps.MaxContextTokens > 0 && tIn > caps.MaxContextTokens {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: conservative input upper bound %d exceeds context limit %d", ErrBudgetExhausted, tIn, caps.MaxContextTokens)
	}

	// Step 2: Resolve 3-state default thinking and thinking token upper bound T_think.
	tl := strings.ToUpper(strings.TrimSpace(params.ThinkingLevel))
	isDisableReq := tl == "DISABLED" || tl == "NONE" || tl == "OFF"
	thinkingConfirmedOff := (caps.DefaultThinking == DefaultThinkingDisabled && (tl == "" || isDisableReq)) ||
		(isDisableReq && caps.SupportsDisableThinking)

	var tThink int
	if !thinkingConfirmedOff {
		switch caps.ThinkingBudgetMode {
		case ThinkingBudgetIncludedInMaxOutput:
			tThink = 0
		case ThinkingBudgetExplicitCap:
			if params.MaxThinkingTokens <= 0 {
				return ModelBudgetAdmission{}, fmt.Errorf("%w: provider %q requires positive MaxThinkingTokens under EXPLICIT_CAP", ErrBudgetVerificationFailed, provider.ModelID())
			}
			tThink = params.MaxThinkingTokens
		default:
			return ModelBudgetAdmission{}, fmt.Errorf("%w: provider %q cannot upper-bound thinking tokens (default_thinking=%q, thinking_level=%q, mode=%q)", ErrBudgetVerificationFailed, provider.ModelID(), caps.DefaultThinking, params.ThinkingLevel, caps.ThinkingBudgetMode)
		}
	}

	if tIn > math.MaxInt-tThink {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: input+thinking token overflow", ErrBudgetVerificationFailed)
	}
	fixedTokens := tIn + tThink
	if caps.MaxContextTokens > 0 && fixedTokens+minOutputTokens > caps.MaxContextTokens {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: input(%d)+thinking(%d)+minOut(%d) exceeds context limit %d", ErrBudgetExhausted, tIn, tThink, minOutputTokens, caps.MaxContextTokens)
	}

	// Step 3: Validate positive finite pricing if cost budget is active, and compute C_fixed (0% cache hit).
	var cFixed float64
	if avail.HasCostLimit {
		if !isValidPositiveRate(prices.InputPerMTokUSD) || !isValidPositiveRate(prices.OutputPerMTokUSD) {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: invalid price sheet for model %q (input=%v, output=%v)", ErrBudgetVerificationFailed, provider.ModelID(), prices.InputPerMTokUSD, prices.OutputPerMTokUSD)
		}
		if math.IsNaN(avail.RemainingCostUSD) || math.IsInf(avail.RemainingCostUSD, 0) {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: invalid remaining cost budget %v", ErrBudgetVerificationFailed, avail.RemainingCostUSD)
		}
		cFixed = (float64(tIn)/1_000_000.0)*prices.InputPerMTokUSD + (float64(tThink)/1_000_000.0)*prices.OutputPerMTokUSD
	} else if isValidPositiveRate(prices.InputPerMTokUSD) && isValidPositiveRate(prices.OutputPerMTokUSD) {
		cFixed = (float64(tIn)/1_000_000.0)*prices.InputPerMTokUSD + (float64(tThink)/1_000_000.0)*prices.OutputPerMTokUSD
	}

	// Step 4: Dynamically clamp MaxOutputTokens M <= min(reqMaxOut, remTok, remCostOut, remCtx).
	clampedOut := params.MaxOutputTokens
	if avail.HasTokenLimit {
		remTok := avail.RemainingTokens - fixedTokens
		if remTok < minOutputTokens {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: remaining tokens %d insufficient for input(%d)+thinking(%d)+minOut(%d)", ErrBudgetExhausted, avail.RemainingTokens, tIn, tThink, minOutputTokens)
		}
		if clampedOut <= 0 || clampedOut > remTok {
			clampedOut = remTok
		}
	}
	if avail.HasCostLimit {
		minCost := cFixed + (float64(minOutputTokens)/1_000_000.0)*prices.OutputPerMTokUSD
		if avail.RemainingCostUSD+1e-12 < minCost {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: remaining cost $%.6f insufficient for fixed($%.6f)+minOut", ErrBudgetExhausted, avail.RemainingCostUSD, cFixed)
		}
		remCostFloat := ((avail.RemainingCostUSD - cFixed) / prices.OutputPerMTokUSD) * 1_000_000.0
		if remCostFloat < float64(minOutputTokens) {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: remaining cost covers < %d output tokens", ErrBudgetExhausted, minOutputTokens)
		}
		var remCostOut int
		if remCostFloat >= float64(math.MaxInt/2) {
			remCostOut = math.MaxInt / 2
		} else {
			remCostOut = int(math.Floor(remCostFloat))
		}
		if remCostOut < minOutputTokens {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: remaining cost covers %d output tokens < min %d", ErrBudgetExhausted, remCostOut, minOutputTokens)
		}
		if clampedOut <= 0 || clampedOut > remCostOut {
			clampedOut = remCostOut
		}
	}
	if caps.MaxContextTokens > 0 {
		remCtx := caps.MaxContextTokens - fixedTokens
		if remCtx < minOutputTokens {
			return ModelBudgetAdmission{}, fmt.Errorf("%w: context remaining %d < minOut %d", ErrBudgetExhausted, remCtx, minOutputTokens)
		}
		if clampedOut <= 0 || clampedOut > remCtx {
			clampedOut = remCtx
		}
	}
	if clampedOut < minOutputTokens {
		return ModelBudgetAdmission{}, fmt.Errorf("%w: clamped max output tokens %d < min %d", ErrBudgetExhausted, clampedOut, minOutputTokens)
	}

	reservedTokens := fixedTokens + clampedOut
	var reservedCost float64
	if isValidPositiveRate(prices.InputPerMTokUSD) && isValidPositiveRate(prices.OutputPerMTokUSD) {
		reservedCost = cFixed + (float64(clampedOut)/1_000_000.0)*prices.OutputPerMTokUSD
	}

	return ModelBudgetAdmission{
		ClampedMaxOutToken: clampedOut,
		ReservedSteps:      1,
		ReservedTokens:     reservedTokens,
		ReservedCostUSD:    reservedCost,
	}, nil
}

// ClassifyModelCallUsage classifies an invoked model call's usage as USAGE_KNOWN or USAGE_UNKNOWN.
// Even when err == nil, missing/zero/negative/inconsistent usage or uncomputable positive cost under
// a cost budget is conservatively classified as CallUsageUnknown so it is never refunded as zero usage.
func ClassifyModelCallUsage(err error, resp ModelResponse, prices PriceSheet, hasCostLimit bool) (ModelCallSettlementStatus, UsageMetrics) {
	u := resp.Usage
	if u.PromptTokens < 0 || u.CachedPromptTokens < 0 || u.CandidatesTokens < 0 || u.ThoughtsTokens < 0 || u.TotalTokens <= 0 {
		return CallUsageUnknown, UsageMetrics{}
	}
	if u.CachedPromptTokens > u.PromptTokens {
		return CallUsageUnknown, UsageMetrics{}
	}
	if math.IsNaN(u.EstimatedCostUSD) || math.IsInf(u.EstimatedCostUSD, 0) || u.EstimatedCostUSD < 0 {
		return CallUsageUnknown, UsageMetrics{}
	}
	partSum := u.PromptTokens + u.CandidatesTokens + u.ThoughtsTokens
	if partSum > 0 && u.TotalTokens < partSum {
		return CallUsageUnknown, UsageMetrics{}
	}
	if hasCostLimit {
		if u.EstimatedCostUSD <= 0 {
			if !isValidPositiveRate(prices.InputPerMTokUSD) || !isValidPositiveRate(prices.OutputPerMTokUSD) {
				return CallUsageUnknown, UsageMetrics{}
			}
			computed := prices.ComputeCost(u)
			if computed <= 0 || math.IsNaN(computed) || math.IsInf(computed, 0) {
				return CallUsageUnknown, UsageMetrics{}
			}
			u.EstimatedCostUSD = computed
		}
	} else if u.EstimatedCostUSD == 0 && isValidPositiveRate(prices.InputPerMTokUSD) && isValidPositiveRate(prices.OutputPerMTokUSD) {
		u.EstimatedCostUSD = prices.ComputeCost(u)
	}
	// If err != nil, only accept usage when all fields above are valid and reliable.
	_ = err
	return CallUsageKnown, u
}
