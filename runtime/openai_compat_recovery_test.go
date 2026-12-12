package runtime

import (
	"encoding/json"
	"testing"
)

func TestOpenAICompatVerifiedRecoveryDiagnostics(t *testing.T) {
	provider := NewOpenAICompatProvider("", "", "test", 16_000, PriceSheet{})
	for _, test := range []struct {
		name       string
		outcome    SideEffectOutcome
		wantResult bool
	}{
		{name: "verified", outcome: SideEffectConfirmedNotExecutedFenced, wantResult: true},
		{name: "ordinary tool error"},
		{name: "other outcome", outcome: SideEffectNotObserved},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, err := provider.buildChatCompletionRequestBody("", []Message{{
				Role: "tool", ToolResult: &ToolCallReply{
					Error: "MEM_OPERATION_ABORTED", VerifiedSideEffectOutcome: test.outcome,
					Output: map[string]any{"operation_id": "memop-test", "outcome": string(SideEffectConfirmedNotExecutedFenced), "other": "discard"},
				},
			}}, nil, ModelParams{}, false)
			if err != nil {
				t.Fatal(err)
			}
			var request struct {
				Messages []struct{ Content string }
			}
			if err := json.Unmarshal(body, &request); err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Error  string
				Trust  string `json:"trust_level"`
				Result map[string]any
			}
			if err := json.Unmarshal([]byte(request.Messages[0].Content), &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Error != "MEM_OPERATION_ABORTED" || reply.Trust != string(TrustUntrustedData) {
				t.Fatalf("error or trust label lost: %+v", reply)
			}
			if test.wantResult {
				if len(reply.Result) != 2 || reply.Result["outcome"] != string(test.outcome) || reply.Result["operation_id"] != "memop-test" {
					t.Fatalf("expected only the verified diagnostics, got %+v", reply.Result)
				}
			} else if reply.Result != nil {
				t.Fatalf("ordinary error emitted result data: %+v", reply.Result)
			}
		})
	}
}
