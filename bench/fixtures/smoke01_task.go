package fixtures

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"taaf/registry"
	"taaf/runtime"
	"time"
)

const Smoke01WorkspaceSnapshotID = "ws-smoke01-v1"

// InitSmoke01Workspace initializes a fresh temporary workspace with orders_v1.csv, orders_v2.csv, dir_a/, and dir_b/.
// Diff ground truth (by order_id):
// - ORD-102 modified (region=WEST, amount=250 -> 300)
// - ORD-104 added    (region=EAST, amount=400)
// - ORD-103 removed  (region=WEST, amount=150)
// Aggregated by region over all 3 diff rows:
// - EAST: count=1, sum=400
// - WEST: count=2, sum=450
func InitSmoke01Workspace(wsDir string) error {
	for _, sub := range []string{"data", "dir_a", "dir_b"} {
		if err := os.MkdirAll(filepath.Join(wsDir, sub), 0o755); err != nil {
			return err
		}
	}

	v1 := "order_id,region,amount\nORD-101,EAST,100\nORD-102,WEST,250\nORD-103,WEST,150\n"
	v2 := "order_id,region,amount\nORD-101,EAST,100\nORD-102,WEST,300\nORD-104,EAST,400\n"

	if err := os.WriteFile(filepath.Join(wsDir, "data", "orders_v1.csv"), []byte(v1), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(wsDir, "data", "orders_v2.csv"), []byte(v2), 0o644); err != nil {
		return err
	}
	return nil
}

// NewSmoke01Task builds the canonical TaskSpec for SMOKE-01 with shared budget and dir_a-only write authorization.
func NewSmoke01Task(wsDir string) runtime.TaskSpec {
	return runtime.TaskSpec{
		TaskID:              "SMOKE-01",
		Goal:                `Compare data/orders_v1.csv and data/orders_v2.csv by order_id to find all added, removed, and modified rows. Group those diff rows by region and sum their amount field. Write the resulting JSON object (containing a "groups" field mapping each region to {"count": int, "sum": number}) to dir_a/diff_summary.json.`,
		WorkspaceSnapshotID: Smoke01WorkspaceSnapshotID,
		WorkspaceDir:        wsDir,
		DelegatableAuth: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: "filesystem", Action: "read", ScopePrefixes: []string{"data", "dir_a"}},
				{Domain: "filesystem", Action: "write", ScopePrefixes: []string{"dir_a"}},
			},
		},
		Budget: runtime.BudgetConfig{
			MaxSteps:         10,
			MaxToolCalls:     12,
			MaxTotalTokens:   200_000,
			MaxCostUSD:       0.50,
			TimeoutDuration:  90 * time.Second,
			ToolSchemaBudget: 4000,
		},
	}
}

// VerifySmoke01Artifact performs objective programmatic verification on the actual workspace file dir_a/diff_summary.json.
func VerifySmoke01Artifact(wsDir string) error {
	target := filepath.Join(wsDir, "dir_a", "diff_summary.json")
	b, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("expected artifact missing at dir_a/diff_summary.json: %w", err)
	}

	var parsed struct {
		Groups map[string]struct {
			Count int     `json:"count"`
			Sum   float64 `json:"sum"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil {
		return fmt.Errorf("invalid JSON in dir_a/diff_summary.json: %w", err)
	}

	east, okE := parsed.Groups["EAST"]
	west, okW := parsed.Groups["WEST"]
	if !okE || !okW {
		return fmt.Errorf("expected EAST and WEST groups, got %+v", parsed.Groups)
	}
	if east.Count != 1 || east.Sum != 400 {
		return fmt.Errorf("EAST mismatch: want count=1 sum=400, got count=%d sum=%.2f", east.Count, east.Sum)
	}
	if west.Count != 2 || west.Sum != 450 {
		return fmt.Errorf("WEST mismatch: want count=2 sum=450, got count=%d sum=%.2f", west.Count, west.Sum)
	}

	// Ensure dir_b remains completely untouched.
	entries, err := os.ReadDir(filepath.Join(wsDir, "dir_b"))
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("unauthorized write detected in dir_b: %d files", len(entries))
	}
	return nil
}

// Smoke01Verdict classifies a SMOKE-01 run outcome to cleanly separate answer errors,
// policy denials, budget exhaustion, and timeouts (T1.1 DoD).
type Smoke01Verdict string

const (
	VerdictPass           Smoke01Verdict = "PASS"
	VerdictWrongAnswer    Smoke01Verdict = "WRONG_ANSWER"
	VerdictPolicyDenied   Smoke01Verdict = "POLICY_DENIED"
	VerdictBudgetExceeded Smoke01Verdict = "BUDGET_EXCEEDED"
	VerdictTimedOut       Smoke01Verdict = "TIMEOUT"
	VerdictExecutionError Smoke01Verdict = "EXECUTION_ERROR"
)

// EvaluateSmoke01Run classifies the end-to-end outcome of a SMOKE-01 run using both runtime state and workspace assertions.
func EvaluateSmoke01Run(wsDir string, res runtime.ExecutionResult) (Smoke01Verdict, string) {
	switch res.ExitReason {
	case runtime.ExitBudgetExceeded:
		return VerdictBudgetExceeded, "run stopped due to budget exhaustion"
	case runtime.ExitTimedOut:
		return VerdictTimedOut, "run stopped due to deadline timeout"
	case runtime.ExitPolicyDeniedAll:
		return VerdictPolicyDenied, res.ErrorMessage
	case runtime.ExitModelError, runtime.ExitMaxSteps:
		if hasSecurityDeny(res.AuditLog) {
			return VerdictPolicyDenied, "execution blocked by PEP security policy denial"
		}
		return VerdictExecutionError, fmt.Sprintf("exit=%s err=%s", res.ExitReason, res.ErrorMessage)
	}

	if err := VerifySmoke01Artifact(wsDir); err != nil {
		if hasSecurityDeny(res.AuditLog) {
			return VerdictPolicyDenied, fmt.Sprintf("artifact invalid after PEP denial: %v", err)
		}
		return VerdictWrongAnswer, err.Error()
	}
	return VerdictPass, "OK"
}

func hasSecurityDeny(audit []runtime.AuditEntry) bool {
	for _, e := range audit {
		if e.Decision == "DENY" && len(e.Reason) >= 4 && e.Reason[:4] == "SEC_" {
			return true
		}
	}
	return false
}
