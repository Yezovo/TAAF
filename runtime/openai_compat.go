package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"taaf/registry"
	"time"
)

// OpenAICompatProvider implements ModelProvider for OpenAI Chat Completions compatible APIs
// (including DeepSeek deepseek-chat / deepseek-reasoner, OpenAI, Qwen, OpenRouter, vLLM, Ollama).
type OpenAICompatProvider struct {
	apiKey           string
	modelID          string
	baseURL          string
	maxContextTokens int
	httpClient       *http.Client
	prices           PriceSheet
	capsOverride     *ModelCapabilities
}

// NewOpenAICompatProvider constructs a vendor-agnostic OpenAI-compatible provider.
func NewOpenAICompatProvider(baseURL, apiKey, modelID string, maxContextTokens int, prices PriceSheet) *OpenAICompatProvider {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	if maxContextTokens <= 0 {
		maxContextTokens = 128_000
	}
	if prices.ModelID == "" {
		prices.ModelID = modelID
	}
	return &OpenAICompatProvider{
		apiKey:           apiKey,
		modelID:          modelID,
		baseURL:          base,
		maxContextTokens: maxContextTokens,
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
		},
		prices: prices,
	}
}

func (p *OpenAICompatProvider) ModelID() string        { return p.modelID }
func (p *OpenAICompatProvider) PriceSheet() PriceSheet { return p.prices }

// SetCapabilities overrides the provider's declared capabilities (e.g., for specific model families or tests).
func (p *OpenAICompatProvider) SetCapabilities(caps ModelCapabilities) {
	cp := caps
	p.capsOverride = &cp
}

func (p *OpenAICompatProvider) Capabilities() ModelCapabilities {
	if p.capsOverride != nil {
		return *p.capsOverride
	}
	return ModelCapabilities{
		ToolCalling:             true,
		StructuredOutput:        true,
		MaxContextTokens:        p.maxContextTokens,
		DefaultThinking:         DefaultThinkingUnknown,
		SupportsDisableThinking: true,
		ThinkingBudgetMode:      ThinkingBudgetIncludedInMaxOutput,
	}
}

// buildChatCompletionRequestBody constructs the exact wire JSON payload shared by Invoke and EstimateWireInputUpperBound.
func (p *OpenAICompatProvider) buildChatCompletionRequestBody(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) ([]byte, error) {
	wireMsgs := make([]map[string]any, 0, len(messages)+1)
	if strings.TrimSpace(systemInstruction) != "" {
		wireMsgs = append(wireMsgs, map[string]any{
			"role":    "system",
			"content": systemInstruction,
		})
	}

	for _, m := range messages {
		switch m.Role {
		case "user":
			wireMsgs = append(wireMsgs, map[string]any{
				"role":    "user",
				"content": m.Text,
			})
		case "model":
			am := map[string]any{
				"role":    "assistant",
				"content": m.Text,
			}
			// Preserve reasoning_content across multi-turn tool calls (required by deepseek-reasoner).
			for _, part := range m.RawModelParts {
				if rc, ok := part["reasoning_content"].(string); ok && rc != "" {
					am["reasoning_content"] = rc
					break
				}
			}
			if len(m.ToolCalls) > 0 {
				tcs := make([]map[string]any, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					argBytes, err := json.Marshal(tc.Args)
					if err != nil {
						return nil, fmt.Errorf("marshal tool_call %q args: %w", tc.Name, err)
					}
					if len(argBytes) == 0 || string(argBytes) == "null" {
						argBytes = []byte("{}")
					}
					tcs = append(tcs, map[string]any{
						"id":   tc.CallID,
						"type": "function",
						"function": map[string]any{
							"name":      sanitizeFunctionName(tc.Name),
							"arguments": string(argBytes),
						},
					})
				}
				am["tool_calls"] = tcs
			}
			wireMsgs = append(wireMsgs, am)
		case "tool":
			if m.ToolResult == nil {
				continue
			}
			respPayload := map[string]any{
				"trust_level": string(TrustUntrustedData),
			}
			if m.ToolResult.Error != "" {
				respPayload["error"] = m.ToolResult.Error
				// Only a runtime-verified recovery may attach diagnostics to a failed reply.
				if m.ToolResult.VerifiedSideEffectOutcome == SideEffectConfirmedNotExecutedFenced {
					diagnostics := map[string]any{"outcome": string(m.ToolResult.VerifiedSideEffectOutcome)}
					if op, ok := m.ToolResult.Output["operation_id"].(string); ok && strings.HasPrefix(op, "memop-") {
						diagnostics["operation_id"] = op
					}
					respPayload["result"] = diagnostics
				}
			} else {
				respPayload["result"] = m.ToolResult.Output
			}
			contentBytes, err := json.Marshal(respPayload)
			if err != nil {
				return nil, fmt.Errorf("marshal tool_result %q: %w", m.ToolResult.CallID, err)
			}
			wireMsgs = append(wireMsgs, map[string]any{
				"role":         "tool",
				"tool_call_id": m.ToolResult.CallID,
				"content":      string(contentBytes),
			})
		}
	}

	modelID := p.modelID
	if strings.TrimSpace(params.ModelID) != "" {
		modelID = params.ModelID
	}

	reqBody := map[string]any{
		"model":       modelID,
		"messages":    wireMsgs,
		"temperature": params.Temperature,
	}
	if params.MaxOutputTokens > 0 {
		reqBody["max_tokens"] = params.MaxOutputTokens
	}
	switch strings.ToUpper(strings.TrimSpace(params.ThinkingLevel)) {
	case "DISABLED", "NONE", "OFF":
		// DeepSeek requires omitting reasoning_effort when thinking.type is disabled.
		reqBody["thinking"] = map[string]any{"type": "disabled"}
	case "LOW", "MEDIUM", "HIGH", "MAX":
		reqBody["reasoning_effort"] = strings.ToLower(strings.TrimSpace(params.ThinkingLevel))
	}
	if p.Capabilities().ThinkingBudgetMode == ThinkingBudgetExplicitCap && params.MaxThinkingTokens > 0 {
		reqBody["max_thinking_tokens"] = params.MaxThinkingTokens
	}
	if jsonMode {
		reqBody["response_format"] = map[string]any{"type": "json_object"}
	}

	if len(tools) > 0 {
		wireTools := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			wireTools = append(wireTools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        sanitizeFunctionName(t.ComponentID),
					"description": fmt.Sprintf("[%s] %s", t.ComponentID, t.Summary),
					"parameters":  t.IOContract.InputSchema,
				},
			})
		}
		reqBody["tools"] = wireTools
	}

	return json.Marshal(reqBody)
}

// EstimateWireInputUpperBound implements ProviderTokenBounder using the exact wire request builder.
func (p *OpenAICompatProvider) EstimateWireInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string) {
	if hasOpaqueNonTextRawParts(messages) {
		return 0, false, "opaque non-text raw model parts cannot be conservatively bounded"
	}
	payload, err := p.buildChatCompletionRequestBody(systemInstruction, messages, tools, params, jsonMode)
	if err != nil {
		return 0, false, fmt.Sprintf("build openai-compat request body failed: %v", err)
	}
	return byteLenToConservativeTokens(len(payload))
}

func (p *OpenAICompatProvider) Invoke(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error) {
	if strings.TrimSpace(p.apiKey) == "" {
		return ModelResponse{}, fmt.Errorf("API key is empty for model %q (base_url=%s)", p.modelID, p.baseURL)
	}

	payload, err := p.buildChatCompletionRequestBody(systemInstruction, messages, tools, params, jsonMode)
	if err != nil {
		return ModelResponse{}, err
	}

	endpoint := p.baseURL + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ModelResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

	httpResp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return ModelResponse{}, err
	}
	defer httpResp.Body.Close()

	rawBytes, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return ModelResponse{}, err
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return ModelResponse{}, fmt.Errorf("openai-compat API status %d: %s", httpResp.StatusCode, string(rawBytes))
	}

	var parsed struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
				ToolCalls        []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens         int `json:"prompt_tokens"`
			PromptCacheHitTokens int `json:"prompt_cache_hit_tokens"` // DeepSeek cache hit field
			PromptTokensDetails  struct {
				CachedTokens int `json:"cached_tokens"` // OpenAI standard cache hit field
			} `json:"prompt_tokens_details"`
			CompletionTokens        int `json:"completion_tokens"`
			CompletionTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rawBytes, &parsed); err != nil {
		return ModelResponse{}, fmt.Errorf("decode openai-compat response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return ModelResponse{}, fmt.Errorf("openai-compat API returned 0 choices: %s", string(rawBytes))
	}

	sanitizedToID := make(map[string]string, len(tools))
	for _, t := range tools {
		sanitizedToID[sanitizeFunctionName(t.ComponentID)] = t.ComponentID
	}

	choice := parsed.Choices[0]
	var toolCalls []ToolCall
	for idx, tc := range choice.Message.ToolCalls {
		origID := tc.Function.Name
		if mapped, exists := sanitizedToID[tc.Function.Name]; exists {
			origID = mapped
		}
		args := map[string]any{}
		if strings.TrimSpace(tc.Function.Arguments) != "" {
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &args); err != nil {
				return ModelResponse{}, fmt.Errorf("decode tool_call %q arguments: %w", origID, err)
			}
		}
		callID := tc.ID
		if callID == "" {
			callID = fmt.Sprintf("call-%d", idx+1)
		}
		toolCalls = append(toolCalls, ToolCall{
			CallID: callID,
			Name:   origID,
			Args:   args,
		})
	}

	var rawParts []map[string]any
	if choice.Message.ReasoningContent != "" {
		rawParts = []map[string]any{
			{"reasoning_content": choice.Message.ReasoningContent},
		}
	}

	cachedPrompt := parsed.Usage.PromptCacheHitTokens
	if cachedPrompt == 0 {
		cachedPrompt = parsed.Usage.PromptTokensDetails.CachedTokens
	}
	// In OpenAI/DeepSeek APIs, completion_tokens already includes reasoning_tokens.
	// Split cleanly so CandidatesTokens + ThoughtsTokens == completion_tokens (no double billing).
	reasoningTokens := parsed.Usage.CompletionTokensDetails.ReasoningTokens
	visibleCompletion := parsed.Usage.CompletionTokens - reasoningTokens
	if visibleCompletion < 0 {
		visibleCompletion = 0
	}
	totalTokens := parsed.Usage.TotalTokens
	if totalTokens == 0 {
		totalTokens = parsed.Usage.PromptTokens + parsed.Usage.CompletionTokens
	}

	usage := UsageMetrics{
		PromptTokens:       parsed.Usage.PromptTokens,
		CachedPromptTokens: cachedPrompt,
		CandidatesTokens:   visibleCompletion,
		ThoughtsTokens:     reasoningTokens,
		TotalTokens:        totalTokens,
	}
	usage.EstimatedCostUSD = p.prices.ComputeCost(usage)

	return ModelResponse{
		ActualModel:   parsed.Model,
		Text:          choice.Message.Content,
		ToolCalls:     toolCalls,
		RawModelParts: rawParts,
		Usage:         usage,
		FinishReason:  choice.FinishReason,
	}, nil
}
