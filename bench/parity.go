package bench

import (
	"fmt"
	"reflect"
	"taaf/runtime"
	"time"
)

// EffectiveRunConfig captures the actual runtime configuration fields checked for paired parity (T3.2),
// alongside group-specific observables (tool list, B1 mapping hash, A1 assembly cost) recorded separately.
type EffectiveRunConfig struct {
	RunID               string
	Group               string
	TaskID              string
	Goal                string
	WorkspaceSnapshotID string
	RegistrySnapshotID  string
	ModelParams         runtime.ModelParams
	MemoryStrategy      string
	DelegatableAuth     any
	Budget              runtime.BudgetConfig
	TimeoutDuration     time.Duration

	// Group-specific observables recorded for audit/reporting (not required to match across B0/B1/A1).
	ExposedToolIDs  []string
	B1MappingHash   string
	AssemblyTokens  int
	AssemblyCostUSD float64
}

// VerifyPairedParity checks that B0, B1, and A1 in a paired unit share identical controlled variables.
// Returns a concrete list of field discrepancies if any variable drifted (blocking batch verdicts).
func VerifyPairedParity(runs []EffectiveRunConfig) []string {
	if len(runs) < 2 {
		return nil
	}
	base := runs[0]
	var diffs []string
	for _, r := range runs[1:] {
		prefix := fmt.Sprintf("[%s vs %s]", base.Group, r.Group)
		if base.TaskID != r.TaskID || base.Goal != r.Goal {
			diffs = append(diffs, prefix+" task_id/goal mismatch")
		}
		if base.WorkspaceSnapshotID != r.WorkspaceSnapshotID {
			diffs = append(diffs, fmt.Sprintf("%s workspace_snapshot_id mismatch: %s vs %s", prefix, base.WorkspaceSnapshotID, r.WorkspaceSnapshotID))
		}
		if base.RegistrySnapshotID != r.RegistrySnapshotID {
			diffs = append(diffs, fmt.Sprintf("%s registry_snapshot_id mismatch: %s vs %s", prefix, base.RegistrySnapshotID, r.RegistrySnapshotID))
		}
		if base.ModelParams != r.ModelParams {
			diffs = append(diffs, fmt.Sprintf("%s model_params mismatch: %+v vs %+v", prefix, base.ModelParams, r.ModelParams))
		}
		if base.MemoryStrategy != r.MemoryStrategy {
			diffs = append(diffs, fmt.Sprintf("%s memory_strategy mismatch: %s vs %s", prefix, base.MemoryStrategy, r.MemoryStrategy))
		}
		if !reflect.DeepEqual(base.DelegatableAuth, r.DelegatableAuth) {
			diffs = append(diffs, prefix+" delegatable_auth mismatch")
		}
		if base.Budget.MaxSteps != r.Budget.MaxSteps {
			diffs = append(diffs, fmt.Sprintf("%s budget.max_steps mismatch: %d vs %d (delta %+d)", prefix, base.Budget.MaxSteps, r.Budget.MaxSteps, r.Budget.MaxSteps-base.Budget.MaxSteps))
		}
		if base.Budget.MaxToolCalls != r.Budget.MaxToolCalls {
			diffs = append(diffs, fmt.Sprintf("%s budget.max_tool_calls mismatch: %d vs %d (delta %+d)", prefix, base.Budget.MaxToolCalls, r.Budget.MaxToolCalls, r.Budget.MaxToolCalls-base.Budget.MaxToolCalls))
		}
		if base.Budget.MaxTotalTokens != r.Budget.MaxTotalTokens {
			diffs = append(diffs, fmt.Sprintf("%s budget.max_total_tokens mismatch: %d vs %d (delta %+d)", prefix, base.Budget.MaxTotalTokens, r.Budget.MaxTotalTokens, r.Budget.MaxTotalTokens-base.Budget.MaxTotalTokens))
		}
		if base.Budget.MaxCostUSD != r.Budget.MaxCostUSD {
			diffs = append(diffs, fmt.Sprintf("%s budget.max_cost_usd mismatch: %.6f vs %.6f (delta %+.6f)", prefix, base.Budget.MaxCostUSD, r.Budget.MaxCostUSD, r.Budget.MaxCostUSD-base.Budget.MaxCostUSD))
		}
		if base.Budget.ToolSchemaBudget != r.Budget.ToolSchemaBudget {
			diffs = append(diffs, fmt.Sprintf("%s budget.tool_schema_budget mismatch: %d vs %d (delta %+d)", prefix, base.Budget.ToolSchemaBudget, r.Budget.ToolSchemaBudget, r.Budget.ToolSchemaBudget-base.Budget.ToolSchemaBudget))
		}
		if base.Budget.TimeoutDuration != r.Budget.TimeoutDuration || base.TimeoutDuration != r.TimeoutDuration {
			diffs = append(diffs, fmt.Sprintf("%s timeout_duration mismatch: %s vs %s (delta %s)", prefix, base.TimeoutDuration, r.TimeoutDuration, r.TimeoutDuration-base.TimeoutDuration))
		}
	}
	return diffs
}
