package main

import (
	"context"
	"taaf/runtime"
	"testing"
)

func TestBatchBudgetStopsBeforeDispatch(t *testing.T) {
	model := runtime.NewFakeModelProvider("deepseek-flash", []runtime.ModelResponse{
		{Text: "first", Usage: runtime.UsageMetrics{PromptTokens: 1_000_000, CandidatesTokens: 4096, TotalTokens: 1_004_096}},
		{Text: "still unused"},
	})
	limiter := &spendLimiter{ModelProvider: model, limit: 0.5}
	params := runtime.ModelParams{MaxOutputTokens: 4096}
	if _, err := limiter.Invoke(context.Background(), "", nil, nil, params, false); err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.Invoke(context.Background(), "", nil, nil, params, false); err == nil || !limiter.blocked {
		t.Fatal("second attempt must be blocked before reaching the provider")
	}
	remaining, err := model.Invoke(context.Background(), "", nil, nil, params, false)
	if err != nil || remaining.Text != "still unused" {
		t.Fatalf("provider consumed a blocked request: %+v, %v", remaining, err)
	}
}
