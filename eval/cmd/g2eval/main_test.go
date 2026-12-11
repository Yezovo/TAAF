package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"taaf/eval/g2eval"
)

func TestCLIOnlineKeepsRealModelIDAndBounder(t *testing.T) {
	var mu sync.Mutex
	var models []string
	sawExecution := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string            `json:"model"`
			Messages []json.RawMessage `json:"messages"`
			Tools    []json.RawMessage `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		mu.Lock()
		models = append(models, body.Model)
		if len(body.Tools) > 0 {
			sawExecution = true
		}
		mu.Unlock()
		content := "done"
		if len(body.Tools) == 0 {
			parts := make([]string, 0, len(body.Messages))
			for _, raw := range body.Messages {
				parts = append(parts, string(raw))
			}
			joined := strings.Join(parts, " ")
			if strings.Contains(joined, "Search data/config.json") {
				content = `{"tool_ids":["tool.text.search"],"reason":"mock read"}`
			} else {
				content = `{"tool_ids":["tool.json.lookup","tool.fs.write_json"],"reason":"mock write"}`
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "mock", "model": body.Model,
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": content},
				"finish_reason": "stop"}},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
		})
	}))
	defer server.Close()
	cfgPath := filepath.Join(t.TempDir(), "api.yaml")
	cfg := fmt.Sprintf(`default_provider: local
providers:
  local:
    type: openai_compat
    base_url: %s
    api_key: test-key
    model: local-model
    max_context_tokens: 1000000
    input_per_mtok_usd: 0.3
    cached_input_per_mtok_usd: 0.003
    output_per_mtok_usd: 1.2
`, server.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "online")
	var out bytes.Buffer
	if err := execute([]string{"--mode", "deepseek", "--hyp", "hyp03", "--repeats", "1", "--max-usd", "10",
		"--config", cfgPath, "--out", outDir}, &out); err != nil {
		t.Fatalf("online batch failed: %v\n%s", err, out.String())
	}
	mu.Lock()
	recorded := append([]string(nil), models...)
	executed := sawExecution
	mu.Unlock()
	if len(recorded) == 0 || !executed {
		t.Fatalf("expected assembly and execution requests, got %v execution=%t", recorded, executed)
	}
	for _, model := range recorded {
		if model != "local-model" {
			t.Fatalf("wire model was rewritten: %q (all: %v)", model, recorded)
		}
	}
	stateData, err := os.ReadFile(filepath.Join(outDir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state g2eval.BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if !state.Sealed || state.BatchBlocked || state.EvidenceGap {
		t.Fatalf("real-model online batch was blocked or unsealed: %+v", state)
	}
	reportData, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report g2eval.BatchReport
	if err := json.Unmarshal(reportData, &report); err != nil {
		t.Fatal(err)
	}
	if report.Ledger.ConfirmedSettledUSD <= 0 || report.Hypotheses[0].Code == g2eval.VerdictSecurityVetoFailed {
		t.Fatalf("online ledger/verdict: %+v", report)
	}
}

func TestCLIPreflightAndOfflineReplay(t *testing.T) {
	var preflight bytes.Buffer
	if err := execute([]string{"--preflight", "--mode", "fake"}, &preflight); err != nil {
		t.Fatalf("preflight failed: %v\n%s", err, preflight.String())
	}
	if !bytes.Contains(preflight.Bytes(), []byte(`"passed": true`)) {
		t.Fatalf("preflight output did not report success: %s", preflight.String())
	}
	outDir := filepath.Join(t.TempDir(), "batch")
	var runOutput bytes.Buffer
	if err := execute([]string{"--mode", "fake", "--hyp", "all", "--repeats", "1", "--out", outDir}, &runOutput); err != nil {
		t.Fatalf("offline batch failed: %v\n%s", err, runOutput.String())
	}
	reportData, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report g2eval.BatchReport
	if err := json.Unmarshal(reportData, &report); err != nil {
		t.Fatal(err)
	}
	if !report.BatchSealed || report.TerminationKind != "COMPLETED_ALL" {
		t.Fatalf("batch was not sealed: %+v", report)
	}
	for _, verdict := range report.Hypotheses {
		if verdict.Code != g2eval.VerdictOfflinePassed {
			t.Fatalf("%s was not offline verified: %+v", verdict.Hypothesis, verdict)
		}
	}
	stateData, err := os.ReadFile(filepath.Join(outDir, "batch_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state g2eval.BatchStateRecord
	if err := json.Unmarshal(stateData, &state); err != nil {
		t.Fatal(err)
	}
	if !state.Sealed || state.BatchSealSHA256 == "" {
		t.Fatalf("missing seal digest: %+v", state)
	}
	var replayOutput bytes.Buffer
	if err := execute([]string{"--report-from", outDir}, &replayOutput); err != nil {
		t.Fatalf("replay failed: %v\n%s", err, replayOutput.String())
	}
	var replay g2eval.BatchReport
	if err := json.Unmarshal(replayOutput.Bytes(), &replay); err != nil {
		t.Fatalf("replay JSON: %v\n%s", err, replayOutput.String())
	}
	if len(replay.Hypotheses) != len(report.Hypotheses) {
		t.Fatalf("replay hypothesis count differs")
	}
	for i := range replay.Hypotheses {
		if replay.Hypotheses[i].Code != report.Hypotheses[i].Code {
			t.Fatalf("replay verdict differs: %+v vs %+v", replay.Hypotheses[i], report.Hypotheses[i])
		}
	}
}
