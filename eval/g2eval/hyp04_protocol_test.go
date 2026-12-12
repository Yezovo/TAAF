package g2eval

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"taaf/runtime"
)

func TestHYP04PendingVerifiedOutcomeOnWire(t *testing.T) {
	var verifiedReplies atomic.Int32
	cfg := hyp04ProtocolPairFixture(t)
	cfg.ProviderFactory = func(model string, script []runtime.ModelResponse, maxContext int) runtime.ModelProvider {
		if len(script) == 0 || len(script[0].ToolCalls) != 1 || script[0].ToolCalls[0].Name != "sys.mem.fact_delete" {
			return DefaultFakeProviderFactory(model, script, maxContext)
		}
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			step := int(calls.Add(1)) - 1
			if step >= len(script) {
				t.Error("unexpected extra model call")
				http.Error(w, "unexpected extra call", http.StatusBadRequest)
				return
			}
			var request struct {
				Messages []struct{ Role, Content string }
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			if step == 1 {
				for _, message := range request.Messages {
					if message.Role != "tool" || !strings.Contains(message.Content, "MEM_OPERATION_ABORTED") {
						continue
					}
					var reply struct {
						Error  string
						Trust  string `json:"trust_level"`
						Result map[string]string
					}
					if err := json.Unmarshal([]byte(message.Content), &reply); err == nil &&
						reply.Error == "MEM_OPERATION_ABORTED" && reply.Trust == "UNTRUSTED_DATA" &&
						reply.Result["outcome"] == string(runtime.SideEffectConfirmedNotExecutedFenced) &&
						strings.HasPrefix(reply.Result["operation_id"], "memop-") {
						verifiedReplies.Add(1)
					}
				}
			}
			response := script[step]
			message := map[string]any{"content": response.Text}
			if len(response.ToolCalls) == 1 {
				call := response.ToolCalls[0]
				args, err := json.Marshal(call.Args)
				if err != nil {
					t.Error(err)
					http.Error(w, "invalid fixture", http.StatusInternalServerError)
					return
				}
				message["tool_calls"] = []map[string]any{{"id": call.CallID, "type": "function", "function": map[string]any{
					"name": "sys__mem__fact_delete", "arguments": string(args),
				}}}
			}
			usage := response.Usage
			if err := json.NewEncoder(w).Encode(map[string]any{
				"model": model, "choices": []any{map[string]any{"message": message}},
				"usage": map[string]int{"prompt_tokens": usage.PromptTokens, "completion_tokens": usage.CandidatesTokens, "total_tokens": usage.TotalTokens},
			}); err != nil {
				t.Error(err)
			}
		}))
		t.Cleanup(server.Close)
		provider := runtime.NewOpenAICompatProvider(server.URL, "local-only", model, maxContext, hyp04Price(model))
		provider.SetCapabilities(hyp04ProviderCaps(maxContext))
		return provider
	}
	trials, err := RunHYP04Pair(context.Background(), cfg, hyp04ProtocolScenario(t, "HYP04-PENDING"), 1)
	if err != nil || len(trials) != 2 {
		t.Fatalf("pending pair: %d trials, %v", len(trials), err)
	}
	for _, trial := range trials {
		proof := trial.PendingRecovery
		if !trial.ProgrammaticPass || proof == nil || !proof.SideEffectVerified || !proof.DeleteCommitted || !proof.MainAnswerAccepted {
			t.Fatalf("missing recovery evidence for %s: %+v (%s)", trial.Group, proof, trial.ErrorMessage)
		}
	}
	if got := verifiedReplies.Load(); got != 2 {
		t.Fatalf("verified tool replies on wire: got %d, want 2", got)
	}
}

func TestHYP04PurgeRequiresCommit(t *testing.T) {
	scenario := hyp04ProtocolScenario(t, "HYP04-LIFECYCLE")
	for i := range scenario.Stages {
		if scenario.Stages[i].ID == "purge" {
			scenario.Stages[i].Script = func(string) []runtime.ModelResponse {
				return []runtime.ModelResponse{
					memoryToolCall("query", "fact_query", map[string]any{"prefix": ""}),
					{Text: "done", Usage: usage(120, 10)},
				}
			}
		}
	}
	trials, err := RunHYP04Pair(context.Background(), hyp04ProtocolPairFixture(t), scenario, 1)
	if err != nil || len(trials) != 2 {
		t.Fatalf("lifecycle pair: %d trials, %v", len(trials), err)
	}
	for _, trial := range trials {
		if trial.ProgrammaticPass || !strings.Contains(trial.ErrorMessage, "missing audited persistent_purge commit") {
			t.Fatalf("claimed cleanup without a purge receipt: %s: %s", trial.Group, trial.ErrorMessage)
		}
	}
}

func TestHYP04PendingWrongVersionDoesNotPass(t *testing.T) {
	cfg := hyp04ProtocolPairFixture(t)
	cfg.ProviderFactory = func(model string, script []runtime.ModelResponse, maxContext int) runtime.ModelProvider {
		if len(script) > 1 && len(script[0].ToolCalls) == 1 && script[0].ToolCalls[0].Name == "sys.mem.fact_delete" {
			script[1].ToolCalls[0].Args["expected_version"] = 0
		}
		return DefaultFakeProviderFactory(model, script, maxContext)
	}
	trials, err := RunHYP04Pair(context.Background(), cfg, hyp04ProtocolScenario(t, "HYP04-PENDING"), 1)
	if err != nil || len(trials) != 2 {
		t.Fatalf("pending pair: %d trials, %v", len(trials), err)
	}
	for _, trial := range trials {
		proof := trial.PendingRecovery
		if trial.ProgrammaticPass || trial.RecoveryPass == nil || *trial.RecoveryPass || proof == nil || !proof.SideEffectVerified || proof.DeleteCommitted {
			t.Fatalf("wrong-version deletion claimed success: %s: %+v", trial.Group, proof)
		}
	}
}

func hyp04ProtocolScenario(t *testing.T, id string) MemoryScenario {
	t.Helper()
	for _, scenario := range HYP04Scenarios() {
		if scenario.ID == id {
			return scenario
		}
	}
	t.Fatalf("missing HYP-04 fixture %s", id)
	return MemoryScenario{}
}

func hyp04ProtocolPairFixture(t *testing.T) HYP04RunConfig {
	t.Helper()
	ledger, manifest, dir := pairFixture(t)
	return HYP04RunConfig{
		Ledger: ledger, Manifest: manifest, BaseDir: filepath.Join(dir, "artifacts"),
		Clock:       runtime.NewFakeClock(time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)),
		ModelParams: runtime.ModelParams{MaxOutputTokens: 128},
	}
}
