package memory

import (
	"slices"
	"sort"
)

type ModelTierSelector struct {
	Profiles []ModelCapabilityProfile
}

func (s ModelTierSelector) Select(req ModelTierRequirements) (result ModelSelectionDecision, err error) {
	var eligible []ModelCapabilityProfile
	for _, profile := range s.Profiles {
		result.Candidates = append(result.Candidates, profile.ModelID)
		var reason string
		switch {
		case profile.ModelID == "":
			reason = "model ID is required"
		case len(req.AllowedTiers) != 0 && !slices.Contains(req.AllowedTiers, profile.Tier):
			reason = "tier is not allowed"
		case req.RequireToolCalling && !profile.ToolCalling:
			reason = "tool calling is required"
		case req.RequireJSONMode && !profile.StructuredOutput:
			reason = "structured output is required"
		case profile.MaxContextTokens < req.MinContextWindow:
			reason = "context window is too small"
		}
		if reason != "" {
			result.EliminatedReasons = append(result.EliminatedReasons, ModelElimination{ModelID: profile.ModelID, Reason: reason})
			continue
		}
		eligible = append(eligible, profile)
	}
	if len(eligible) == 0 {
		result.Reason = "no model satisfies the required capabilities"
		return result, ErrNoEligibleModel
	}
	sort.Slice(eligible, func(i, j int) bool {
		a, b := eligible[i], eligible[j]
		if (a.Tier == req.PreferredTier) != (b.Tier == req.PreferredTier) {
			return a.Tier == req.PreferredTier
		}
		if tierRank(a.Tier) != tierRank(b.Tier) {
			return tierRank(a.Tier) < tierRank(b.Tier)
		}
		if a.CostRank != b.CostRank {
			return a.CostRank < b.CostRank
		}
		return a.ModelID < b.ModelID
	})
	result.SelectedModelID, result.SelectedTier = eligible[0].ModelID, eligible[0].Tier
	result.Reason = "selected an eligible model in deterministic tier and cost order"
	return result, nil
}

func tierRank(tier string) int {
	switch tier {
	case "fast":
		return 0
	case "balanced":
		return 1
	case "reasoning":
		return 2
	default:
		return 3
	}
}
