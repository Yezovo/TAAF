package memory

import (
	"context"
	"testing"
)

func TestMemoryContextPrunerBudget(t *testing.T) {
	pruner := MemoryContextPruner{Measure: func(s string) (int, bool) { return len(s), true }}
	for _, budget := range []MemoryBudgetConstraint{
		{ModelMaxContextTokens: 20, FixedOverheadTokens: 10, SingleCallMemoryTokenCap: 100},
		{ModelMaxContextTokens: 100, SingleCallMemoryTokenCap: 10},
		{ModelMaxContextTokens: 100, SingleCallMemoryTokenCap: 100, HasTaskTokenLimit: true, RemainingTaskTokens: 10},
	} {
		out, reliable, err := pruner.PrepareInjection(context.Background(), budget,
			[]MemoryCandidateItem{{Key: "z", Text: "low"}, {Key: "a", Text: "high", Priority: 1}})
		if err != nil || !reliable || out.Text != "a: high" || out.Report.SelectedCount != 1 || out.Report.DroppedCount != 1 {
			t.Fatalf("budget %+v returned %+v, %v, %v", budget, out, reliable, err)
		}
	}
}
func TestMemoryModelTierHardFiltersCapabilities(t *testing.T) {
	selector := ModelTierSelector{Profiles: []ModelCapabilityProfile{
		{ModelID: "default", Tier: "fast", MaxContextTokens: 100},
		{ModelID: "eligible", Tier: "balanced", StructuredOutput: true, ToolCalling: true, MaxContextTokens: 1000},
	}}
	result, err := selector.Select(ModelTierRequirements{RequireJSONMode: true, RequireToolCalling: true, MinContextWindow: 500})
	if err != nil || result.SelectedModelID != "eligible" || len(result.EliminatedReasons) != 1 {
		t.Fatalf("%+v, %v", result, err)
	}
}
