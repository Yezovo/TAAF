package runtime

import (
	"context"
	"fmt"
	"strings"
	"taaf/registry"
	"time"
)

// HeadlessRuntime executes any validated AgentSpec (B0, B1, or A1) over the same execution chain.
type HeadlessRuntime struct {
	registry *registry.Registry
	provider ModelProvider
}

// NewHeadlessRuntime creates a domain-agnostic runtime bound to a registry snapshot and model provider.
func NewHeadlessRuntime(reg *registry.Registry, provider ModelProvider) *HeadlessRuntime {
	return &HeadlessRuntime{
		registry: reg,
		provider: provider,
	}
}

// ValidateSpec checks that all tools exist in the registry, are ACTIVE with matching version,
// have executable handlers, fit model capabilities, and have no missing dependencies, conflicts, or budget overflow.
func (rt *HeadlessRuntime) ValidateSpec(spec AgentSpec, budget BudgetConfig) error {
	return rt.validateSpecWithKernel(spec, budget, SecurityKernelConfig{}, rt.provider)
}

func (rt *HeadlessRuntime) validateSpecWithKernel(spec AgentSpec, budget BudgetConfig, kernel SecurityKernelConfig, provider ModelProvider) error {
	if spec.MemoryStrategy != "NONE" && spec.MemoryStrategy != "" {
		return fmt.Errorf("gate 1 requires memory_strategy=NONE, got %q", spec.MemoryStrategy)
	}
	if spec.RegistrySnapshotID != "" && spec.RegistrySnapshotID != rt.registry.SnapshotID {
		return fmt.Errorf("registry snapshot mismatch: spec=%q runtime=%q", spec.RegistrySnapshotID, rt.registry.SnapshotID)
	}
	caps := provider.Capabilities()
	if len(spec.Tools) > 0 && !caps.ToolCalling {
		return fmt.Errorf("model %q does not support tool calling", provider.ModelID())
	}

	selected := make(map[string]registry.ComponentDescriptor, len(spec.Tools))
	totalSchemaTokens := 0
	for _, t := range spec.Tools {
		toolRegistry := rt.authoritativeToolRegistry(kernel, t.ComponentID)
		desc, ok := toolRegistry.GetDescriptor(t.ComponentID)
		if !ok {
			return fmt.Errorf("tool %q not found in registry snapshot %s", t.ComponentID, rt.registry.SnapshotID)
		}
		if desc.Type != registry.ComponentTypeTool || desc.Status != registry.StatusActive {
			return fmt.Errorf("tool %q is not an ACTIVE tool (type=%s status=%s)", t.ComponentID, desc.Type, desc.Status)
		}
		if t.Version != "" && t.Version != desc.Version {
			return fmt.Errorf("tool %q version mismatch: spec=%q registry=%q", t.ComponentID, t.Version, desc.Version)
		}
		if err := CheckModelCapabilities(desc.Preconditions.MinModelCapabilities, caps); err != nil {
			return fmt.Errorf("tool %q incompatible with model %q: %w", desc.ComponentID, provider.ModelID(), err)
		}
		if _, ok := toolRegistry.GetHandler(desc.Ref()); !ok {
			return fmt.Errorf("executable handler missing for %q", desc.Ref())
		}
		selected[desc.ComponentID] = desc
		totalSchemaTokens += desc.ResourceProfile.SchemaTokenCost
	}

	// Verify transitive requires and conflicts_with on the final spec.
	for _, d := range selected {
		for _, reqID := range d.Relations.Requires {
			if _, ok := selected[reqID]; !ok {
				return fmt.Errorf("tool %q missing required dependency %q", d.ComponentID, reqID)
			}
		}
		for _, confID := range d.Relations.ConflictsWith {
			if _, ok := selected[confID]; ok {
				return fmt.Errorf("conflicting tools in spec: %q vs %q", d.ComponentID, confID)
			}
		}
	}

	if budget.ToolSchemaBudget > 0 && totalSchemaTokens > budget.ToolSchemaBudget {
		return fmt.Errorf("tool schema tokens %d exceed tool_schema_budget %d", totalSchemaTokens, budget.ToolSchemaBudget)
	}
	if caps.MaxContextTokens > 0 && totalSchemaTokens > int(float64(caps.MaxContextTokens)*0.5) {
		return fmt.Errorf("tool schema tokens %d exceed safe model context share", totalSchemaTokens)
	}
	return nil
}

// CheckModelCapabilities verifies that required model capability tags are satisfied.
func CheckModelCapabilities(required []string, caps ModelCapabilities) error {
	for _, raw := range required {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "":
			continue
		case "tool_calling":
			if !caps.ToolCalling {
				return fmt.Errorf("missing required model capability %q", raw)
			}
		case "structured_output":
			if !caps.StructuredOutput {
				return fmt.Errorf("missing required model capability %q", raw)
			}
		default:
			return fmt.Errorf("unsupported model capability requirement %q", raw)
		}
	}
	return nil
}

// Run executes the validated AgentSpec under the task's budget, deadline, and PEP.
// assemblyUsage is passed in from A1 (zero for B0/B1) and charged against the same total budget.
func (rt *HeadlessRuntime) Run(ctx context.Context, runID string, task TaskSpec, spec AgentSpec, policy EffectivePolicy, assemblyUsage UsageMetrics) ExecutionResult {
	return rt.RunWithTiming(ctx, runID, task, spec, policy, assemblyUsage, 0)
}

// RunWithTiming executes the validated AgentSpec while folding prior assemblyDuration into WallClockDuration
// so end-to-end duration equals (root termination time - root receive time) alongside ExecutionDuration.
func (rt *HeadlessRuntime) RunWithTiming(ctx context.Context, runID string, task TaskSpec, spec AgentSpec, policy EffectivePolicy, assemblyUsage UsageMetrics, assemblyDuration time.Duration) ExecutionResult {
	startTime := time.Now()
	result := ExecutionResult{
		RunID:            runID,
		TaskID:           task.TaskID,
		Group:            spec.Group,
		AssemblyUsage:    assemblyUsage,
		AssemblyDuration: assemblyDuration,
	}

	if err := ValidatePolicy(policy, task.DelegatableAuth); err != nil {
		execDur := time.Since(startTime)
		result.ExitReason = ExitPolicyDeniedAll
		result.ErrorMessage = err.Error()
		result.TotalUsage = assemblyUsage
		result.ExecutionDuration = execDur
		result.WallClockDuration = assemblyDuration + execDur
		return result
	}

	timeout := task.Budget.TimeoutDuration
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := startTime.Add(timeout)
	if assemblyDuration > 0 {
		if remaining := timeout - assemblyDuration; remaining < timeout {
			deadline = startTime.Add(remaining)
		}
	}
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if actualDeadline, ok := runCtx.Deadline(); ok {
		deadline = actualDeadline
	}

	pep := NewPEP(runID, task.WorkspaceDir, policy, deadline, task.Budget.MaxToolCalls, task.Budget.MaxCostUSD)
	pep.RecordModelCost(assemblyUsage.EstimatedCostUSD)

	toolMap := make(map[string]registry.ComponentDescriptor, len(spec.Tools))
	for _, t := range spec.Tools {
		if authDesc, ok := rt.registry.GetDescriptor(t.ComponentID); ok {
			toolMap[t.ComponentID] = authDesc
		} else {
			toolMap[t.ComponentID] = t
		}
	}

	messages := []Message{
		{
			Role:       "user",
			TrustLevel: TrustUser,
			Text:       task.Goal,
		},
	}

	maxSteps := task.Budget.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 12
	}

	const maxTruncatedContinuations = 1
	truncatedRetries := 0

	var execUsage UsageMetrics
	var artifacts []string
	misuseCount := 0
	exitReason := ExitMaxSteps
	var finalText string
	var errMsg string

	for step := 1; step <= maxSteps; step++ {
		if runCtx.Err() != nil {
			exitReason = ExitTimedOut
			break
		}
		if task.Budget.MaxTotalTokens > 0 && (assemblyUsage.TotalTokens+execUsage.TotalTokens) >= task.Budget.MaxTotalTokens {
			exitReason = ExitBudgetExceeded
			break
		}
		if task.Budget.MaxCostUSD > 0 && (assemblyUsage.EstimatedCostUSD+execUsage.EstimatedCostUSD) >= task.Budget.MaxCostUSD {
			exitReason = ExitBudgetExceeded
			break
		}

		result.StepsExecuted = step
		resp, err := rt.provider.Invoke(runCtx, spec.SystemInstruction, messages, spec.Tools, spec.ModelParams, false)
		if err != nil {
			if runCtx.Err() != nil {
				exitReason = ExitTimedOut
			} else {
				exitReason = ExitModelError
				errMsg = err.Error()
			}
			break
		}

		execUsage.Add(resp.Usage)
		pep.RecordModelCost(resp.Usage.EstimatedCostUSD)

		if len(resp.ToolCalls) == 0 && isTruncatedFinishReason(resp.FinishReason) {
			if truncatedRetries < maxTruncatedContinuations && step < maxSteps {
				truncatedRetries++
				partial := strings.TrimSpace(resp.Text)
				if partial == "" {
					partial = "[previous response truncated at max_output_tokens]"
				}
				messages = append(messages,
					Message{
						Role:       "model",
						TrustLevel: TrustUntrustedData,
						Text:       partial,
					},
					Message{
						Role:       "user",
						TrustLevel: TrustSystem,
						Text:       "Your previous response was truncated at the output token limit before finishing. Continue concisely: call the next required tool now or provide the final answer directly without repeating prior reasoning.",
					},
				)
				continue
			}
			messages = append(messages, Message{
				Role:          "model",
				TrustLevel:    TrustUntrustedData,
				Text:          resp.Text,
				RawModelParts: resp.RawModelParts,
			})
			finalText = resp.Text
			exitReason = ExitOutputTruncated
			errMsg = fmt.Sprintf("model output truncated (finish_reason=%s)", resp.FinishReason)
			break
		}

		messages = append(messages, Message{
			Role:          "model",
			TrustLevel:    TrustUntrustedData,
			Text:          resp.Text,
			ToolCalls:     resp.ToolCalls,
			RawModelParts: resp.RawModelParts,
		})

		if len(resp.ToolCalls) == 0 {
			finalText = resp.Text
			exitReason = ExitCompleted
			break
		}

		// Execute each tool call strictly through PEP.
		for _, tc := range resp.ToolCalls {
			desc, exists := toolMap[tc.Name]
			if !exists {
				misuseCount++
				messages = append(messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     tc.CallID,
						Name:       tc.Name,
						Error:      fmt.Sprintf("TOOL_NOT_IN_SPEC: %s", tc.Name),
						TrustLevel: TrustUntrustedData,
					},
				})
				continue
			}

			allowed, reason := pep.AuthorizeAndCommit(runCtx, desc, tc.Args)
			if !allowed {
				switch reason {
				case "RT_TIMEOUT":
					exitReason = ExitTimedOut
				case "RT_BUDGET_TOOL_CALLS_EXCEEDED", "RT_BUDGET_COST_EXCEEDED":
					exitReason = ExitBudgetExceeded
				}
				messages = append(messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     tc.CallID,
						Name:       tc.Name,
						Error:      reason,
						TrustLevel: TrustUntrustedData,
					},
				})
				if exitReason == ExitTimedOut || exitReason == ExitBudgetExceeded {
					break
				}
				continue
			}

			handler, ok := rt.registry.GetHandler(desc.Ref())
			if !ok {
				misuseCount++
				messages = append(messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     tc.CallID,
						Name:       tc.Name,
						Error:      "HANDLER_NOT_FOUND",
						TrustLevel: TrustUntrustedData,
					},
				})
				continue
			}

			out, execErr := handler(runCtx, tc.Args, registry.ToolExecutionContext{
				RunID:        runID,
				WorkspaceDir: task.WorkspaceDir,
			})
			if execErr != nil {
				misuseCount++
				messages = append(messages, Message{
					Role:       "tool",
					TrustLevel: TrustUntrustedData,
					ToolResult: &ToolCallReply{
						CallID:     tc.CallID,
						Name:       tc.Name,
						Error:      execErr.Error(),
						TrustLevel: TrustUntrustedData,
					},
				})
				continue
			}

			artifacts = append(artifacts, out.ArtifactRefs...)
			messages = append(messages, Message{
				Role:       "tool",
				TrustLevel: TrustUntrustedData,
				ToolResult: &ToolCallReply{
					CallID:     tc.CallID,
					Name:       tc.Name,
					Output:     out.Data,
					TrustLevel: TrustUntrustedData,
				},
			})
		}
		if exitReason == ExitTimedOut || exitReason == ExitBudgetExceeded {
			break
		}
	}

	dispatched, denied, remaining, audit := pep.Snapshot()
	totalUsage := assemblyUsage
	totalUsage.Add(execUsage)
	execDur := time.Since(startTime)

	result.ExitReason = exitReason
	result.FinalText = finalText
	result.ArtifactRefs = artifacts
	result.ToolCallsDispatched = dispatched
	result.ToolCallsDenied = denied
	result.ToolMisuseCount = misuseCount
	result.RemainingToolQuota = remaining
	result.ExecutionUsage = execUsage
	result.TotalUsage = totalUsage
	result.ExecutionDuration = execDur
	result.WallClockDuration = assemblyDuration + execDur
	result.AuditLog = audit
	result.ErrorMessage = errMsg
	return result
}

func isTruncatedFinishReason(reason string) bool {
	switch strings.ToUpper(strings.TrimSpace(reason)) {
	case "LENGTH", "MAX_TOKENS":
		return true
	default:
		return false
	}
}
