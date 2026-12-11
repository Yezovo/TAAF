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

// GeminiProvider implements ModelProvider using the official Gemini REST API (generateContent).
// Designed for Gemini 4 Hydrogen (gemini-4-hydrogen):
// - Never sets thinkingBudget (invalid on Gemini 4); uses thinkingLevel if configured.
// - Preserves raw model parts (including thoughtSignature) across multi-turn function calling.
// - Captures promptTokenCount, cachedContentTokenCount, candidatesTokenCount, and thoughtsTokenCount.
type GeminiProvider struct {
	apiKey       string
	modelID      string
	baseURL      string
	httpClient   *http.Client
	prices       PriceSheet
	capsOverride *ModelCapabilities
}

// NewGeminiProvider constructs a Gemini 4 Hydrogen adapter.
func NewGeminiProvider(apiKey, modelID string, prices PriceSheet) *GeminiProvider {
	if modelID == "" {
		modelID = "gemini-4-hydrogen"
	}
	if prices.ModelID == "" {
		prices.ModelID = modelID
	}
	return &GeminiProvider{
		apiKey:  apiKey,
		modelID: modelID,
		baseURL: "https://generativelanguage.googleapis.com/v1beta",
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
		},
		prices: prices,
	}
}

func (g *GeminiProvider) ModelID() string        { return g.modelID }
func (g *GeminiProvider) PriceSheet() PriceSheet { return g.prices }

// SetBaseURL overrides the default Gemini REST endpoint (useful for gateways or proxies).
func (g *GeminiProvider) SetBaseURL(baseURL string) {
	if trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/"); trimmed != "" {
		g.baseURL = trimmed
	}
}
// SetCapabilities overrides the provider's declared capabilities (e.g., for testing).
func (g *GeminiProvider) SetCapabilities(caps ModelCapabilities) {
	cp := caps
	g.capsOverride = &cp
}

func (g *GeminiProvider) Capabilities() ModelCapabilities {
	if g.capsOverride != nil {
		return *g.capsOverride
	}
	return ModelCapabilities{
		ToolCalling:             true,
		StructuredOutput:        true,
		MaxContextTokens:        1_000_000,
		DefaultThinking:         DefaultThinkingEnabled,
		SupportsDisableThinking: false,
		ThinkingBudgetMode:      ThinkingBudgetUnsupported,
	}
}

// buildGenerateContentRequestBody constructs the exact wire JSON payload shared by Invoke and EstimateWireInputUpperBound.
func (g *GeminiProvider) buildGenerateContentRequestBody(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) ([]byte, error) {
	reqBody := make(map[string]any)
	if strings.TrimSpace(systemInstruction) != "" {
		reqBody["systemInstruction"] = map[string]any{
			"parts": []map[string]any{{"text": systemInstruction}},
		}
	}

	// Build contents, preserving raw model parts verbatim (for thoughtSignature compatibility)
	// and grouping consecutive tool responses into a single user turn per Gemini API rules.
	contents := make([]map[string]any, 0, len(messages))
	for i := 0; i < len(messages); i++ {
		m := messages[i]
		switch m.Role {
		case "user":
			contents = append(contents, map[string]any{
				"role":  "user",
				"parts": []map[string]any{{"text": m.Text}},
			})
		case "model":
			if len(m.RawModelParts) > 0 {
				contents = append(contents, map[string]any{
					"role":  "model",
					"parts": m.RawModelParts,
				})
			} else {
				parts := make([]map[string]any, 0, 1+len(m.ToolCalls))
				if m.Text != "" {
					parts = append(parts, map[string]any{"text": m.Text})
				}
				for _, tc := range m.ToolCalls {
					parts = append(parts, map[string]any{
						"functionCall": map[string]any{
							"name": sanitizeFunctionName(tc.Name),
							"args": tc.Args,
						},
					})
				}
				contents = append(contents, map[string]any{"role": "model", "parts": parts})
			}
		case "tool":
			var fnParts []map[string]any
			for ; i < len(messages) && messages[i].Role == "tool"; i++ {
				tm := messages[i]
				if tm.ToolResult == nil {
					continue
				}
				respPayload := map[string]any{
					"trust_level": string(TrustUntrustedData),
				}
				if tm.ToolResult.Error != "" {
					respPayload["error"] = tm.ToolResult.Error
				} else {
					respPayload["result"] = tm.ToolResult.Output
				}
				fnParts = append(fnParts, map[string]any{
					"functionResponse": map[string]any{
						"name":     sanitizeFunctionName(tm.ToolResult.Name),
						"response": respPayload,
					},
				})
			}
			i-- // outer loop increments i
			if len(fnParts) > 0 {
				contents = append(contents, map[string]any{
					"role":  "user",
					"parts": fnParts,
				})
			}
		}
	}
	reqBody["contents"] = contents

	if len(tools) > 0 {
		decls := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			decls = append(decls, map[string]any{
				"name":        sanitizeFunctionName(t.ComponentID),
				"description": fmt.Sprintf("[%s] %s", t.ComponentID, t.Summary),
				"parameters":  t.IOContract.InputSchema,
			})
		}
		reqBody["tools"] = []map[string]any{
			{"functionDeclarations": decls},
		}
	}

	genCfg := map[string]any{
		"temperature": params.Temperature,
	}
	if params.MaxOutputTokens > 0 {
		genCfg["maxOutputTokens"] = params.MaxOutputTokens
	}
	switch strings.ToUpper(strings.TrimSpace(params.ThinkingLevel)) {
	case "LOW", "MEDIUM", "HIGH":
		genCfg["thinkingConfig"] = map[string]any{
			"thinkingLevel": strings.ToUpper(strings.TrimSpace(params.ThinkingLevel)),
		}
	}
	if jsonMode {
		genCfg["responseMimeType"] = "application/json"
	}
	reqBody["generationConfig"] = genCfg

	return json.Marshal(reqBody)
}

// EstimateWireInputUpperBound implements ProviderTokenBounder using the exact wire request builder.
func (g *GeminiProvider) EstimateWireInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (int, bool, string) {
	if hasOpaqueNonTextRawParts(messages) {
		return 0, false, "opaque non-text raw model parts cannot be conservatively bounded"
	}
	payload, err := g.buildGenerateContentRequestBody(systemInstruction, messages, tools, params, jsonMode)
	if err != nil {
		return 0, false, fmt.Sprintf("build gemini request body failed: %v", err)
	}
	return byteLenToConservativeTokens(len(payload))
}

func (g *GeminiProvider) Invoke(ctx context.Context, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelResponse, error) {
	if strings.TrimSpace(g.apiKey) == "" {
		return ModelResponse{}, fmt.Errorf("GEMINI_API_KEY is empty")
	}

	payload, err := g.buildGenerateContentRequestBody(systemInstruction, messages, tools, params, jsonMode)
	if err != nil {
		return ModelResponse{}, err
	}

	endpoint := fmt.Sprintf("%s/models/%s:generateContent", g.baseURL, g.modelID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ModelResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", g.apiKey)

	httpResp, err := g.httpClient.Do(httpReq)
	if err != nil {
		return ModelResponse{}, err
	}
	defer httpResp.Body.Close()

	rawBytes, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return ModelResponse{}, err
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return ModelResponse{}, fmt.Errorf("gemini API status %d: %s", httpResp.StatusCode, string(rawBytes))
	}

	var parsed struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []map[string]any `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount        int `json:"promptTokenCount"`
			CachedContentTokenCount int `json:"cachedContentTokenCount"`
			CandidatesTokenCount    int `json:"candidatesTokenCount"`
			ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
			TotalTokenCount         int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(rawBytes, &parsed); err != nil {
		return ModelResponse{}, fmt.Errorf("decode gemini response: %w", err)
	}
	if len(parsed.Candidates) == 0 {
		return ModelResponse{}, fmt.Errorf("gemini returned 0 candidates: %s", string(rawBytes))
	}

	cand := parsed.Candidates[0]
	var textParts []string
	var toolCalls []ToolCall

	// Map sanitized function names back to original component IDs.
	sanitizedToID := make(map[string]string, len(tools))
	for _, t := range tools {
		sanitizedToID[sanitizeFunctionName(t.ComponentID)] = t.ComponentID
	}

	for idx, part := range cand.Content.Parts {
		if isThought, _ := part["thought"].(bool); isThought {
			continue
		}
		if txt, ok := part["text"].(string); ok && txt != "" {
			textParts = append(textParts, txt)
		}
		if fc, ok := part["functionCall"].(map[string]any); ok {
			fnName, _ := fc["name"].(string)
			origID := fnName
			if mapped, exists := sanitizedToID[fnName]; exists {
				origID = mapped
			}
			args, _ := fc["args"].(map[string]any)
			if args == nil {
				args = map[string]any{}
			}
			toolCalls = append(toolCalls, ToolCall{
				CallID: fmt.Sprintf("call-%d", idx+1),
				Name:   origID,
				Args:   args,
			})
		}
	}

	usage := UsageMetrics{
		PromptTokens:       parsed.UsageMetadata.PromptTokenCount,
		CachedPromptTokens: parsed.UsageMetadata.CachedContentTokenCount,
		CandidatesTokens:   parsed.UsageMetadata.CandidatesTokenCount,
		ThoughtsTokens:     parsed.UsageMetadata.ThoughtsTokenCount,
		TotalTokens:        parsed.UsageMetadata.TotalTokenCount,
	}
	usage.EstimatedCostUSD = g.prices.ComputeCost(usage)

	return ModelResponse{
		Text:          strings.Join(textParts, "\n"),
		ToolCalls:     toolCalls,
		RawModelParts: cand.Content.Parts,
		Usage:         usage,
		FinishReason:  cand.FinishReason,
	}, nil
}

// sanitizeFunctionName converts dotted component IDs (e.g. "tool.csv.read") into Gemini-valid names ("tool__csv__read").
func sanitizeFunctionName(id string) string {
	return strings.ReplaceAll(id, ".", "__")
}
