package runtime

import (
	"context"
	"fmt"
	"sync"
	"taaf/registry"
)

// ModelCapabilities declares static capabilities for deterministic compatibility checks.
type ModelCapabilities struct {
	ToolCalling                bool                 `json:"tool_calling"`
	StructuredOutput           bool                 `json:"structured_output"`
	MaxContextTokens           int                  `json:"max_context_tokens"`
	DefaultThinking            DefaultThinkingState `json:"default_thinking,omitempty"`
	SupportsDisableThinking    bool                 `json:"supports_disable_thinking,omitempty"`
	ThinkingBudgetMode         ThinkingBudgetMode   `json:"thinking_budget_mode,omitempty"`
	ConservativeByteBoundValid bool                 `json:"conservative_byte_bound_valid,omitempty"`
}

// ProviderTokenBounder allows a ModelProvider to compute a conservative input token upper bound
// using the exact same wire request builder (including jsonMode) as Invoke.
type ProviderTokenBounder interface {
	EstimateWireInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (upperTokens int, reliable bool, reason string)
}

// ModelResponse is the normalized output from any ModelProvider.
type ModelResponse struct {
	ActualModel   string           `json:"actual_model,omitempty"`
	Text          string           `json:"text"`
	ToolCalls     []ToolCall       `json:"tool_calls,omitempty"`
	RawModelParts []map[string]any `json:"raw_model_parts,omitempty"`
	Usage         UsageMetrics     `json:"usage"`
	FinishReason  string           `json:"finish_reason"`
}

// ModelProvider is the vendor-agnostic LLM inference contract.
type ModelProvider interface {
	ModelID() string
	Capabilities() ModelCapabilities
	PriceSheet() PriceSheet
	Invoke(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error)
}

// FakeModelProvider replays a deterministic sequence of scripted responses for offline testing.
type FakeModelProvider struct {
	mu             sync.Mutex
	modelID        string
	caps           ModelCapabilities
	prices         PriceSheet
	responses      []ModelResponse
	cursor         int
	callCount      int
	recordedParams []ModelParams
	wireBoundFn    func(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string)
	invokeHook     func(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error, bool)
}

// NewFakeModelProvider creates a deterministic replay provider.
func NewFakeModelProvider(modelID string, responses []ModelResponse) *FakeModelProvider {
	return &FakeModelProvider{
		modelID: modelID,
		caps: ModelCapabilities{
			ToolCalling:                true,
			StructuredOutput:           true,
			MaxContextTokens:           1_000_000,
			DefaultThinking:            DefaultThinkingDisabled,
			SupportsDisableThinking:    true,
			ThinkingBudgetMode:         ThinkingBudgetIncludedInMaxOutput,
			ConservativeByteBoundValid: true,
		},
		prices: PriceSheet{
			ModelID:            modelID,
			InputPerMTokUSD:    0.50,
			CachedInputPerMTok: 0.025,
			OutputPerMTokUSD:   3.00,
		},
		responses: responses,
	}
}

func (f *FakeModelProvider) ModelID() string { return f.modelID }

func (f *FakeModelProvider) Capabilities() ModelCapabilities {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.caps
}

func (f *FakeModelProvider) PriceSheet() PriceSheet {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prices
}

// SetCapabilities overrides the provider's declared capabilities for deterministic testing.
func (f *FakeModelProvider) SetCapabilities(caps ModelCapabilities) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caps = caps
}

// SetPriceSheet overrides the provider's price sheet for deterministic testing.
func (f *FakeModelProvider) SetPriceSheet(prices PriceSheet) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prices = prices
}

// SetWireBoundFunc overrides EstimateWireInputUpperBound for deterministic testing.
func (f *FakeModelProvider) SetWireBoundFunc(fn func(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wireBoundFn = fn
}

// SetInvokeHook installs an optional hook called before consuming scripted responses.
// When the hook returns handled=true, its (ModelResponse, error) is returned directly.
func (f *FakeModelProvider) SetInvokeHook(fn func(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error, bool)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invokeHook = fn
}

// CallCount returns the total number of Invoke calls received by this provider.
func (f *FakeModelProvider) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.callCount
}

// RecordedParams returns a copy of all ModelParams observed across Invoke calls.
func (f *FakeModelProvider) RecordedParams() []ModelParams {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ModelParams, len(f.recordedParams))
	copy(out, f.recordedParams)
	return out
}

// EstimateWireInputUpperBound implements ProviderTokenBounder for FakeModelProvider.
func (f *FakeModelProvider) EstimateWireInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string) {
	f.mu.Lock()
	fn := f.wireBoundFn
	f.mu.Unlock()
	if fn != nil {
		return fn(systemInstruction, messages, tools, params, jsonMode)
	}
	return estimateCanonicalRequestUpperBound(systemInstruction, messages, tools, params, jsonMode)
}

func (f *FakeModelProvider) Invoke(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error) {
	f.mu.Lock()
	f.callCount++
	f.recordedParams = append(f.recordedParams, params)
	hook := f.invokeHook
	f.mu.Unlock()

	if hook != nil {
		if resp, err, handled := hook(ctx, systemInstruction, messages, tools, params, jsonMode); handled {
			return resp, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cursor >= len(f.responses) {
		return ModelResponse{}, fmt.Errorf("fake model provider exhausted after %d responses", len(f.responses))
	}
	resp := f.responses[f.cursor]
	f.cursor++
	if resp.Usage.EstimatedCostUSD == 0 && resp.Usage.TotalTokens > 0 {
		resp.Usage.EstimatedCostUSD = f.prices.ComputeCost(resp.Usage)
	}
	return resp, nil
}
