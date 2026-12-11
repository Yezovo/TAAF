package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"taaf/registry"
	"testing"
)

func TestOpenAICompatProvider_DeepSeekToolCallingReasoningAndBilling(t *testing.T) {
	var capturedReq map[string]any
	var capturedAuth string
	var capturedURL string

	p := NewOpenAICompatProvider("https://api.deepseek.com/v1/", "sk-test-deepseek", "deepseek-reasoner", 128000, PriceSheet{
		ModelID:            "deepseek-reasoner",
		InputPerMTokUSD:    0.55,
		CachedInputPerMTok: 0.14,
		OutputPerMTokUSD:   2.19,
	})
	p.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedAuth = r.Header.Get("Authorization")
			capturedURL = r.URL.String()
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &capturedReq)

			respBody, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{
					{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role":              "assistant",
							"content":           "",
							"reasoning_content": "step-by-step reasoning",
							"tool_calls": []map[string]any{
								{
									"id":   "call_abc123",
									"type": "function",
									"function": map[string]any{
										"name":      "tool__csv__diff",
										"arguments": `{"left_path":"data/a.csv","right_path":"data/b.csv","key_column":"id"}`,
									},
								},
							},
						},
					},
				},
				"usage": map[string]any{
					"prompt_tokens":           1000,
					"prompt_cache_hit_tokens": 600,
					"completion_tokens":       300,
					"completion_tokens_details": map[string]any{
						"reasoning_tokens": 200,
					},
					"total_tokens": 1300,
				},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(respBody)),
			}, nil
		}),
	}

	tools := []registry.ComponentDescriptor{
		{
			ComponentID: "tool.csv.diff", Version: "1.0.0", Type: registry.ComponentTypeTool,
			Summary:    "Diff two CSVs",
			IOContract: registry.IOContract{InputSchema: map[string]any{"type": "object"}},
		},
	}
	msgs := []Message{
		{Role: "user", TrustLevel: TrustUser, Text: "compare csv"},
		{
			Role:          "model",
			Text:          "",
			RawModelParts: []map[string]any{{"reasoning_content": "previous thought"}},
			ToolCalls: []ToolCall{
				{CallID: "call_prev", Name: "tool.csv.diff", Args: map[string]any{"left_path": "data/a.csv"}},
			},
		},
		{
			Role: "tool",
			ToolResult: &ToolCallReply{
				CallID: "call_prev", Name: "tool.csv.diff",
				Output: map[string]any{"diff_count": 2}, TrustLevel: TrustUntrustedData,
			},
		},
	}

	out, err := p.Invoke(context.Background(), "system prompt", msgs, tools, ModelParams{
		ModelID: "deepseek-reasoner", Temperature: 0.0, MaxOutputTokens: 2048,
	}, false)
	if err != nil {
		t.Fatalf("Invoke failed: %v", err)
	}

	if capturedURL != "https://api.deepseek.com/v1/chat/completions" {
		t.Fatalf("unexpected endpoint URL: %s", capturedURL)
	}
	if capturedAuth != "Bearer sk-test-deepseek" {
		t.Fatalf("unexpected Authorization header: %s", capturedAuth)
	}

	// Verify messages include system, user, assistant (with reasoning_content & sanitized tool_call), and tool reply
	wireMsgs := capturedReq["messages"].([]any)
	if len(wireMsgs) != 4 {
		t.Fatalf("expected 4 wire messages, got %d", len(wireMsgs))
	}
	assistMsg := wireMsgs[2].(map[string]any)
	if assistMsg["reasoning_content"] != "previous thought" {
		t.Fatalf("expected reasoning_content echoed back on assistant message, got %+v", assistMsg)
	}
	tcs := assistMsg["tool_calls"].([]any)
	fnName := tcs[0].(map[string]any)["function"].(map[string]any)["name"]
	if fnName != "tool__csv__diff" {
		t.Fatalf("expected sanitized tool_call name tool__csv__diff, got %v", fnName)
	}
	toolMsg := wireMsgs[3].(map[string]any)
	if toolMsg["tool_call_id"] != "call_prev" {
		t.Fatalf("expected tool_call_id=call_prev, got %v", toolMsg["tool_call_id"])
	}

	// Verify response reverse-mapped tool name and captured reasoning_content
	if len(out.ToolCalls) != 1 || out.ToolCalls[0].Name != "tool.csv.diff" || out.ToolCalls[0].CallID != "call_abc123" {
		t.Fatalf("unexpected parsed tool calls: %+v", out.ToolCalls)
	}
	if len(out.RawModelParts) != 1 || out.RawModelParts[0]["reasoning_content"] != "step-by-step reasoning" {
		t.Fatalf("expected reasoning_content captured in RawModelParts, got %+v", out.RawModelParts)
	}

	// Verify NO double-billing of reasoning_tokens:
	// completion_tokens=300 with reasoning_tokens=200 -> CandidatesTokens=100, ThoughtsTokens=200 -> outTokens=300
	if out.Usage.PromptTokens != 1000 || out.Usage.CachedPromptTokens != 600 || out.Usage.CandidatesTokens != 100 || out.Usage.ThoughtsTokens != 200 || out.Usage.TotalTokens != 1300 {
		t.Fatalf("unexpected usage split: %+v", out.Usage)
	}
	wantCost := (400.0/1e6)*0.55 + (600.0/1e6)*0.14 + (300.0/1e6)*2.19
	if math.Abs(out.Usage.EstimatedCostUSD-wantCost) > 1e-12 {
		t.Fatalf("expected cost %.12f, got %.12f", wantCost, out.Usage.EstimatedCostUSD)
	}
}

func TestOpenAICompatProvider_JSONModeAndOpenAICachedTokens(t *testing.T) {
	var capturedReq map[string]any
	p := NewOpenAICompatProvider("https://api.deepseek.com/v1", "sk-test", "deepseek-chat", 128000, PriceSheet{
		ModelID: "deepseek-chat", InputPerMTokUSD: 0.27, CachedInputPerMTok: 0.07, OutputPerMTokUSD: 1.10,
	})
	p.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &capturedReq)
			respBody, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": `{"ok":true}`},
				}},
				"usage": map[string]any{
					"prompt_tokens": 500,
					"prompt_tokens_details": map[string]any{
						"cached_tokens": 200,
					},
					"completion_tokens": 50,
					"total_tokens":      550,
				},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(respBody)),
			}, nil
		}),
	}

	out, err := p.Invoke(context.Background(), "Return JSON.", []Message{{Role: "user", Text: "go"}}, nil, ModelParams{ModelID: "deepseek-chat"}, true)
	if err != nil {
		t.Fatalf("Invoke JSON mode failed: %v", err)
	}
	rf, ok := capturedReq["response_format"].(map[string]any)
	if !ok || rf["type"] != "json_object" {
		t.Fatalf("expected response_format.type=json_object, got %+v", capturedReq["response_format"])
	}
	if out.Text != `{"ok":true}` || out.Usage.CachedPromptTokens != 200 {
		t.Fatalf("unexpected JSON mode output/usage: %+v", out)
	}
}

func TestAPIConfig_LoadExampleYAMLAndBuildProviders(t *testing.T) {
	cfg, err := LoadAPIConfig("../api.example.yaml")
	if err != nil {
		t.Fatalf("LoadAPIConfig(../api.example.yaml) failed: %v", err)
	}
	if cfg.DefaultProvider != "deepseek" {
		t.Fatalf("expected default_provider=deepseek, got %q", cfg.DefaultProvider)
	}
	if _, ok := cfg.Providers["deepseek"]; !ok {
		t.Fatalf("expected deepseek provider in api.example.yaml")
	}
	if _, ok := cfg.Providers["gemini"]; !ok {
		t.Fatalf("expected gemini provider in api.example.yaml")
	}

	// Env var fallback works when api_key in YAML is empty
	t.Setenv("DEEPSEEK_API_KEY", "sk-from-env")
	prov, pc, err := cfg.BuildProvider("", "")
	if err != nil {
		t.Fatalf("BuildProvider default failed: %v", err)
	}
	if prov.ModelID() != "deepseek-flash" || prov.Capabilities().MaxContextTokens != 1_000_000 || pc.BaseURL != "https://api.deepseek.com" {
		t.Fatalf("unexpected deepseek provider: model=%q caps=%+v cfg=%+v", prov.ModelID(), prov.Capabilities(), pc)
	}

	// Model override works
	prov2, _, err := cfg.BuildProvider("deepseek", "deepseek-reasoner")
	if err != nil {
		t.Fatalf("BuildProvider override failed: %v", err)
	}
	if prov2.ModelID() != "deepseek-reasoner" {
		t.Fatalf("expected model override deepseek-reasoner, got %q", prov2.ModelID())
	}

	// Quoted '#' in api_key and CRLF line endings parse cleanly
	rawYAML := "default_provider: custom\r\nproviders:\r\n  custom:\r\n    type: openai_compat # inline comment\r\n    base_url: \"https://example.com/v1\" # comment\r\n    api_key: \"sk-#not-a-comment#123\"\r\n    model: 'deepseek-chat'\r\n    input_per_mtok_usd: 0.27\r\n    cached_input_per_mtok_usd: 0.07\r\n    output_per_mtok_usd: 1.10\r\n"
	parsed, err := ParseAPIConfigYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("ParseAPIConfigYAML CRLF failed: %v", err)
	}
	if parsed.Providers["custom"].APIKey != "sk-#not-a-comment#123" || parsed.Providers["custom"].Model != "deepseek-chat" {
		t.Fatalf("unexpected custom provider parse: %+v", parsed.Providers["custom"])
	}

	// Unknown provider fails cleanly
	if _, _, err := parsed.BuildProvider("nonexistent", ""); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestOpenAICompatProvider_ThinkingToggleMutualExclusion(t *testing.T) {
	var captured []map[string]any
	p := NewOpenAICompatProvider("https://api.deepseek.com", "sk-test", "deepseek-flash", 1_000_000, PriceSheet{ModelID: "deepseek-flash"})
	p.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			captured = append(captured, req)
			respBody, _ := json.Marshal(map[string]any{
				"model": "deepseek-flash",
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": `{"ok":true}`},
				}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(respBody)),
			}, nil
		}),
	}

	// 1. DISABLED -> thinking={type:disabled}, NO reasoning_effort
	if _, err := p.Invoke(context.Background(), "sys", []Message{{Role: "user", Text: "hi"}}, nil, ModelParams{ThinkingLevel: "DISABLED", MaxOutputTokens: 512}, true); err != nil {
		t.Fatalf("disabled thinking invoke failed: %v", err)
	}
	// 2. LOW -> reasoning_effort="low", NO thinking block
	if _, err := p.Invoke(context.Background(), "sys", []Message{{Role: "user", Text: "hi"}}, nil, ModelParams{ThinkingLevel: "LOW", MaxOutputTokens: 1024}, true); err != nil {
		t.Fatalf("low thinking invoke failed: %v", err)
	}
	// 3. Empty -> neither thinking nor reasoning_effort
	if _, err := p.Invoke(context.Background(), "sys", []Message{{Role: "user", Text: "hi"}}, nil, ModelParams{MaxOutputTokens: 4096}, false); err != nil {
		t.Fatalf("default thinking invoke failed: %v", err)
	}

	if th, ok := captured[0]["thinking"].(map[string]any); !ok || th["type"] != "disabled" {
		t.Fatalf("expected thinking.type=disabled, got %+v", captured[0]["thinking"])
	}
	if _, exists := captured[0]["reasoning_effort"]; exists {
		t.Fatalf("reasoning_effort must be omitted when thinking is disabled: %+v", captured[0])
	}
	if captured[1]["reasoning_effort"] != "low" {
		t.Fatalf("expected reasoning_effort=low, got %+v", captured[1]["reasoning_effort"])
	}
	if _, exists := captured[1]["thinking"]; exists {
		t.Fatalf("thinking must be omitted when reasoning_effort is set: %+v", captured[1])
	}
	if _, exists := captured[2]["thinking"]; exists {
		t.Fatalf("default params must not set thinking: %+v", captured[2])
	}
	if _, exists := captured[2]["reasoning_effort"]; exists {
		t.Fatalf("default params must not set reasoning_effort: %+v", captured[2])
	}
}
