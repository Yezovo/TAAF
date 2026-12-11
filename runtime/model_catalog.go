package runtime

import (
	"context"
	"fmt"
	"strings"

	"taaf/memory"
	"taaf/registry"
	"taaf/security"
)

type MemoryMutationBinder func(context.Context, string, ToolCall, registry.ComponentDescriptor, []memory.WorkingMemorySourceRef) (*memory.MemoryMutationBinding, error)
type ModelProviderSelector func(context.Context, []registry.ComponentDescriptor, bool, int) (ModelProvider, memory.ModelSelectionDecision, error)

type MemoryContextRequest struct {
	RetainedMemoryTokens int
	Availability         *BudgetAvailability
	RunID                string
	Provider             ModelProvider
	Params               ModelParams
	SystemInstruction    string
	Messages             []Message
	Tools                []registry.ComponentDescriptor
	Budget               BudgetConfig
	Usage                UsageMetrics
}

type MemoryContextInjector func(context.Context, MemoryContextRequest) (memory.Injection, bool, error)

// MemoryContextPlan is the deterministic recall result produced before model tier selection.
// DesiredAdditionalTokens is the raw (unpruned) memory demand clamped to the single-call cap;
// ApplyForProvider performs the final prune/offload against the provider actually selected.
type MemoryContextPlan struct {
	DesiredAdditionalTokens int
	ApplyForProvider        func(context.Context, MemoryContextRequest) (memory.Injection, bool, error)
}

// MemoryContextPlanner performs a single authorized recall (one MEM_READ audit) before the
// final provider is known, so memory demand can drive a real tier upgrade.
type MemoryContextPlanner func(ctx context.Context, runID string, singleCallCap int) (MemoryContextPlan, error)

type MemoryMetrics struct {
	Reads            int
	Writes           int
	PersistentWrites int
	Injections       int
	ExtraModelCalls  int
	StorageIO        int
	WorkingOps       memory.WorkingOpMetrics
	LastInjection    *memory.MemoryInjectionReport
	ModelSelection   *memory.ModelSelectionDecision
}

type ModelCatalogEntry struct {
	Profile  memory.ModelCapabilityProfile
	Provider ModelProvider
}

type ModelProviderCatalog struct {
	selector  memory.ModelTierSelector
	providers map[string]ModelProvider
}

func NewModelProviderCatalog(entries []ModelCatalogEntry) (*ModelProviderCatalog, error) {
	catalog := &ModelProviderCatalog{providers: make(map[string]ModelProvider, len(entries))}
	for _, entry := range entries {
		if entry.Provider == nil || entry.Provider.ModelID() == "" {
			return nil, fmt.Errorf("invalid provider in model catalog")
		}
		id := entry.Provider.ModelID()
		if _, ok := catalog.providers[id]; ok {
			return nil, fmt.Errorf("duplicate model provider %q", id)
		}
		if entry.Profile.ModelID != "" && entry.Profile.ModelID != id {
			return nil, fmt.Errorf("catalog model %q does not match provider %q", entry.Profile.ModelID, id)
		}
		caps := entry.Provider.Capabilities()
		entry.Profile.ModelID = id
		entry.Profile.ToolCalling = caps.ToolCalling
		entry.Profile.StructuredOutput = caps.StructuredOutput
		entry.Profile.MaxContextTokens = caps.MaxContextTokens
		catalog.providers[id] = entry.Provider
		catalog.selector.Profiles = append(catalog.selector.Profiles, entry.Profile)
	}
	return catalog, nil
}

func (c *ModelProviderCatalog) Resolve(req memory.ModelTierRequirements) (ModelProvider, memory.ModelSelectionDecision, error) {
	if c == nil {
		return nil, memory.ModelSelectionDecision{}, memory.ErrNoEligibleModel
	}
	decision, err := c.selector.Select(req)
	return c.providers[decision.SelectedModelID], decision, err
}

func (c *ModelProviderCatalog) Selector(requirements memory.ModelTierRequirements) ModelProviderSelector {
	return func(ctx context.Context, tools []registry.ComponentDescriptor, jsonMode bool, contextTokens int) (ModelProvider, memory.ModelSelectionDecision, error) {
		if err := ctx.Err(); err != nil {
			return nil, memory.ModelSelectionDecision{}, err
		}
		req := requirements
		req.RequireToolCalling = req.RequireToolCalling || len(tools) > 0
		req.RequireJSONMode = req.RequireJSONMode || jsonMode
		for _, tool := range tools {
			for _, capability := range tool.Preconditions.MinModelCapabilities {
				switch strings.ToLower(strings.TrimSpace(capability)) {
				case "structured_output":
					req.RequireJSONMode = true
				case "tool_calling":
					req.RequireToolCalling = true
				}
			}
		}
		req.MinContextWindow = max(req.MinContextWindow, contextTokens)
		return c.Resolve(req)
	}
}

// MergeMemoryTaint propagates both labels and records without clearing existing taint.
func MergeMemoryTaint(target *security.TaintState, source security.TaintState) {
	for _, label := range source.Labels {
		if !target.Has(label) {
			target.Labels = append(target.Labels, label)
		}
	}
	for _, record := range source.Records {
		target.Add(record)
	}
}
