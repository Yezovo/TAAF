package assembly

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

// AssemblerOptions configures dynamic tool assembly variants while sharing the same deterministic resolver and runtime.
type AssemblerOptions struct {
	ModelProviderCatalog *runtime.ModelProviderCatalog
	AssemblyTierReq      *memory.ModelTierRequirements
	ExecutionTierReq     *memory.ModelTierRequirements
	MemoryTokenReserve   int
	Variant              string // "A1" (legacy), "A1-fix", "A1-single", "A1-single-low", etc.
	SingleCall           bool   // skip requirement inference; recall directly from raw task goal
	ThinkingLevel        string // "", "DISABLED", "LOW", "MEDIUM", "HIGH"
	AssemblyMaxTokens    int    // per-call max_tokens during assembly (0 uses execution modelParams.MaxOutputTokens)
	RetryOnTruncated     bool   // retry once when finish_reason=="length" causes invalid JSON
	CompactSummaries     bool   // use compact prefix-cache-friendly summary lines with parameter names
	PrefixCacheOrdering  bool   // sort displayed candidates deterministically and place static prefix before Task
	Resolve              ResolveOptions
	// Optional Gate 2 security policy engine hook (nil preserves Gate 1 default behavior).
	PolicyEngine *security.PolicyEngine
	Authority    *security.AuthorityChain
	// Optional G2-Orch hooks (nil preserves Gate 1 & G2-Sec default behavior).
	ModelBudgetGuard   runtime.ModelBudgetGuard
	Clock              runtime.Clock
	ForcedCapabilities []string
}

// ExecutionModelRequirements carries the context reserve into every selection
// of the execution provider, including selections after a resume.
func (opts AssemblerOptions) ExecutionModelRequirements() memory.ModelTierRequirements {
	var req memory.ModelTierRequirements
	if opts.ExecutionTierReq != nil {
		req = *opts.ExecutionTierReq
	}
	req.MinContextWindow = max(req.MinContextWindow, opts.MemoryTokenReserve)
	return req
}

// LegacyA1Options reproduces the baseline two-call A1 behavior verbatim.
func LegacyA1Options() AssemblerOptions {
	return AssemblerOptions{
		Variant: "A1",
	}
}

// OptimizedDualCallOptions returns the A1-fix configuration:
// disabled thinking, bounded max_tokens + single truncation retry, compact arg-annotated summaries,
// implicit file.read/file.write derivation, canonical-vocab sufficiency + auto-repair, and constraint separation.
func OptimizedDualCallOptions(thinkingLevel string) AssemblerOptions {
	if thinkingLevel == "" {
		thinkingLevel = "DISABLED"
	}
	maxTok := 512
	if !strings.EqualFold(thinkingLevel, "DISABLED") && !strings.EqualFold(thinkingLevel, "NONE") {
		maxTok = 1024
	}
	variant := "A1-fix"
	if strings.EqualFold(thinkingLevel, "LOW") {
		variant = "A1-fix-low"
	}
	return AssemblerOptions{
		Variant:             variant,
		SingleCall:          false,
		ThinkingLevel:       thinkingLevel,
		AssemblyMaxTokens:   maxTok,
		RetryOnTruncated:    true,
		CompactSummaries:    true,
		PrefixCacheOrdering: true,
		Resolve: ResolveOptions{
			UseEffectiveCapabilities: true,
			AutoRepairInVocab:        true,
			AllowOutOfVocabWarnings:  true,
		},
	}
}

// OptimizedSingleCallOptions returns the A1-single configuration:
// single LLM selection call on directly recalled Top-K candidates, prefix-cache-friendly compact summaries
// with arg signatures, thinking control, bounded max_tokens + truncation retry, and full deterministic validation.
func OptimizedSingleCallOptions(thinkingLevel string) AssemblerOptions {
	if thinkingLevel == "" {
		thinkingLevel = "DISABLED"
	}
	maxTok := 512
	if !strings.EqualFold(thinkingLevel, "DISABLED") && !strings.EqualFold(thinkingLevel, "NONE") {
		maxTok = 1024
	}
	variant := "A1-single"
	if strings.EqualFold(thinkingLevel, "LOW") {
		variant = "A1-single-low"
	}
	return AssemblerOptions{
		Variant:             variant,
		SingleCall:          true,
		ThinkingLevel:       thinkingLevel,
		AssemblyMaxTokens:   maxTok,
		RetryOnTruncated:    true,
		CompactSummaries:    true,
		PrefixCacheOrdering: true,
		Resolve: ResolveOptions{
			UseEffectiveCapabilities: true,
			AutoRepairInVocab:        false,
			AllowOutOfVocabWarnings:  true,
		},
	}
}

// Assembler implements dynamic tool selection pipelines (A1, A1-fix, A1-single).
type Assembler struct {
	fullRegistry *registry.Registry
	provider     runtime.ModelProvider
	envCaps      []string
	topK         int
	opts         AssemblerOptions
}

// NewAssembler creates the baseline A1 dynamic assembler with zero access to benchmark ground truth.
func NewAssembler(reg *registry.Registry, provider runtime.ModelProvider, envCaps []string, topK int) *Assembler {
	return NewAssemblerWithOptions(reg, provider, envCaps, topK, LegacyA1Options())
}

// NewAssemblerWithOptions creates a configurable dynamic assembler variant sharing the same resolver & PEP path.
func NewAssemblerWithOptions(reg *registry.Registry, provider runtime.ModelProvider, envCaps []string, topK int, opts AssemblerOptions) *Assembler {
	if topK <= 0 {
		topK = 12
	}
	if opts.Variant == "" {
		opts.Variant = "A1"
	}
	return &Assembler{
		fullRegistry: reg,
		provider:     provider,
		envCaps:      envCaps,
		topK:         topK,
		opts:         opts,
	}
}

// Assemble runs the configured dynamic assembly pipeline.
// Execution modelParams are never mutated in the returned AgentSpec so paired execution parity is preserved.
func (a *Assembler) Assemble(ctx context.Context, task runtime.TaskSpec, modelParams runtime.ModelParams, execSystemPrompt string) AssemblyOutcome {
	clk := a.opts.Clock
	if clk == nil {
		clk = runtime.RealClock{}
	}
	asmStart := clk.Now()
	trace := AssemblyDecisionTrace{
		Variant:            a.opts.Variant,
		RegistrySnapshotID: a.fullRegistry.SnapshotID,
		StepFinishReasons:  make(map[string]string),
	}
	finalizeErr := func(code ErrorCode, stage, reason string) AssemblyOutcome {
		trace.FailedStage = stage
		trace.RejectionReason = reason
		dur := clk.Now().Sub(asmStart)
		if dur < 0 {
			dur = 0
		}
		trace.AssemblyDuration = dur
		return AssemblyOutcome{
			Trace: trace,
			Err:   &AssemblyError{Code: code, Message: reason, Trace: trace},
		}
	}

	asmParams := modelParams
	if a.opts.ThinkingLevel != "" {
		asmParams.ThinkingLevel = a.opts.ThinkingLevel
	}
	if a.opts.AssemblyMaxTokens > 0 && (asmParams.MaxOutputTokens <= 0 || a.opts.AssemblyMaxTokens < asmParams.MaxOutputTokens) {
		asmParams.MaxOutputTokens = a.opts.AssemblyMaxTokens
	}
	hasCostLimit := task.Budget.MaxCostUSD > 0
	assemblyProvider, executionProvider := a.provider, a.provider
	if a.opts.ModelProviderCatalog != nil {
		var assemblyReq memory.ModelTierRequirements
		if a.opts.AssemblyTierReq != nil {
			assemblyReq = *a.opts.AssemblyTierReq
		}
		assemblyReq.RequireJSONMode = true
		executionReq := a.opts.ExecutionModelRequirements()
		executionReq.RequireToolCalling = true
		var selection memory.ModelSelectionDecision
		var pickErr error
		assemblyProvider, selection, pickErr = a.opts.ModelProviderCatalog.Resolve(assemblyReq)
		trace.AssemblyModelSelection = &selection
		if pickErr != nil {
			return finalizeErr(ErrModelInference, "ASSEMBLY_MODEL_TIER", pickErr.Error())
		}
		executionProvider, selection, pickErr = a.opts.ModelProviderCatalog.Resolve(executionReq)
		trace.ModelSelection = &selection
		if pickErr != nil {
			return finalizeErr(ErrModelInference, "EXECUTION_MODEL_TIER", pickErr.Error())
		}
		asmParams.ModelID = assemblyProvider.ModelID()
		modelParams.ModelID = executionProvider.ModelID()
	}

	// Stage 1: Deterministic filter by environment + task's delegatable authorization ceiling.
	allowed := a.fullRegistry.Filter(a.envCaps, task.DelegatableAuth)
	trace.AllowedPoolIDs = descriptorIDs(allowed.ListAll())

	var reqs AgentRequirements
	var recall registry.RecallResult

	if !a.opts.SingleCall {
		if ctx.Err() != nil {
			return finalizeErr(ErrModelInference, "INFER_REQUIREMENTS", ctx.Err().Error())
		}
		var vocab []string
		if a.opts.Resolve.UseEffectiveCapabilities {
			vocab = allowed.ListEffectiveCapabilities()
		} else {
			vocab = allowed.ListCapabilities()
		}
		vocabBytes, _ := json.Marshal(vocab)

		var reqSystem, reqPrompt string
		if a.opts.CompactSummaries {
			reqSystem = "You are a capability requirement analyzer. Output strict compact JSON only with fields {\"required_capabilities\":[string],\"constraints\":[string],\"intent_summary\":string}. Put ONLY external tool capabilities from the vocabulary into required_capabilities. Do NOT put in-model reasoning, arithmetic/comparisons, text formatting, or runtime security/trust rules in required_capabilities; place non-tool rules in constraints. Keep intent_summary under 15 words."
			reqPrompt = fmt.Sprintf("Available Capability Vocabulary:\n%s\n\nTask:\n%s", string(vocabBytes), task.Goal)
		} else {
			reqSystem = "You are a capability requirement analyzer. Output strict JSON only."
			reqPrompt = fmt.Sprintf(
				"Analyze the following task and return ONLY a JSON object with fields "+
					"{\"required_capabilities\": [string], \"intent_summary\": string}. "+
					"Select the minimal set of necessary capability tags from the available capability vocabulary below when they match the task; "+
					"if the task requires a capability not covered by the vocabulary, emit a concise dot-separated tag for that missing capability.\n\n"+
					"Available Capability Vocabulary:\n%s\n\nTask:\n%s",
				string(vocabBytes),
				task.Goal,
			)
		}

		reqResp, parsedReqs, retries, err := invokeJSONWithRetry[AgentRequirements](ctx, assemblyProvider, a.opts.ModelBudgetGuard, hasCostLimit, "assembly:infer_requirements", reqSystem, reqPrompt, asmParams, modelParams.MaxOutputTokens, a.opts.RetryOnTruncated)
		trace.AssemblyUsage.Add(reqResp.Usage)
		trace.Retries += retries
		if reqResp.FinishReason != "" {
			trace.StepFinishReasons["INFER_REQUIREMENTS"] = reqResp.FinishReason
		}
		if err != nil {
			if isBudgetAdmitError(err) {
				return finalizeErr(ErrToolBudgetExceeded, "BUDGET_CHECK", err.Error())
			}
			stage := "INFER_REQUIREMENTS"
			if strings.HasPrefix(err.Error(), "invalid JSON:") {
				stage = "PARSE_REQUIREMENTS"
			}
			return finalizeErr(ErrModelInference, stage, err.Error())
		}
		reqs = parsedReqs
		reqs.RequiredCapabilities = mergeForcedCapabilities(reqs.RequiredCapabilities, a.opts.ForcedCapabilities)
		trace.Requirements = reqs

		// Enforce shared task budget/deadline before incurring Stage 3 model call.
		if ctx.Err() != nil {
			return finalizeErr(ErrModelInference, "LLM_PICK", ctx.Err().Error())
		}
		if a.opts.ModelBudgetGuard == nil {
			if task.Budget.MaxTotalTokens > 0 && trace.AssemblyUsage.TotalTokens >= task.Budget.MaxTotalTokens {
				return finalizeErr(ErrToolBudgetExceeded, "BUDGET_CHECK", fmt.Sprintf("assembly tokens %d reached max_total_tokens %d", trace.AssemblyUsage.TotalTokens, task.Budget.MaxTotalTokens))
			}
			if task.Budget.MaxCostUSD > 0 && trace.AssemblyUsage.EstimatedCostUSD >= task.Budget.MaxCostUSD {
				return finalizeErr(ErrToolBudgetExceeded, "BUDGET_CHECK", fmt.Sprintf("assembly cost %.6f reached max_cost_usd %.6f", trace.AssemblyUsage.EstimatedCostUSD, task.Budget.MaxCostUSD))
			}
		}

		// Stage 2: Recall Top-K lightweight summaries strictly from `allowed`.
		recall = allowed.RecallTopK(reqs.RequiredCapabilities, reqs.IntentSummary+" "+task.Goal, a.topK)
	} else {
		if ctx.Err() != nil {
			return finalizeErr(ErrModelInference, "LLM_PICK", ctx.Err().Error())
		}
		if len(a.opts.ForcedCapabilities) > 0 {
			reqs.RequiredCapabilities = mergeForcedCapabilities(reqs.RequiredCapabilities, a.opts.ForcedCapabilities)
			trace.Requirements = reqs
		}
		// Single-call variant: recall directly from forced capabilities + raw task goal strictly inside `allowed`.
		recall = allowed.RecallTopK(reqs.RequiredCapabilities, task.Goal, a.topK)
	}

	trace.FullRankedIDs = recall.FullRankedIDs
	trace.RawTopKIDs = recall.RawTopKIDs

	candidates := append([]registry.ComponentDescriptor(nil), recall.Candidates...)
	if a.opts.PrefixCacheOrdering {
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].ComponentID < candidates[j].ComponentID })
	}
	trace.DisplayedCandidates = descriptorIDs(candidates)

	pickOpts := PickOptions{
		IncludeSchema:       false,
		CompactSummaries:    a.opts.CompactSummaries,
		PrefixCacheOrdering: a.opts.PrefixCacheOrdering,
		RetryOnTruncated:    a.opts.RetryOnTruncated,
		FallbackMaxTokens:   modelParams.MaxOutputTokens,
		ModelBudgetGuard:    a.opts.ModelBudgetGuard,
		HasCostLimit:        hasCostLimit,
	}
	pick, usage, finishReason, retries, stage, err := PickToolsWithOptions(ctx, assemblyProvider, asmParams, task.Goal, reqs, candidates, pickOpts)
	trace.AssemblyUsage.Add(usage)
	trace.Retries += retries
	if finishReason != "" {
		trace.StepFinishReasons["LLM_PICK"] = finishReason
	}
	trace.LLMPickIDs = pick.ToolIDs
	trace.LLMPickReason = pick.Reason
	if err != nil {
		if isBudgetAdmitError(err) {
			return finalizeErr(ErrToolBudgetExceeded, "BUDGET_CHECK", err.Error())
		}
		return finalizeErr(ErrModelInference, stage, err.Error())
	}

	// Stage 4: Deterministic dependency closure (within `allowed`), optional coverage repair, conflict, compatibility & budget validation.
	finalTools, asmErr := ResolveAndValidateWithOptions(allowed, reqs, pick.ToolIDs, executionProvider.Capabilities(), task.Budget.ToolSchemaBudget, &trace, a.opts.Resolve)
	dur := clk.Now().Sub(asmStart)
	if dur < 0 {
		dur = 0
	}
	trace.AssemblyDuration = dur
	if asmErr != nil {
		asmErr.Trace = trace
		return AssemblyOutcome{
			Trace: trace,
			Err:   asmErr,
		}
	}

	// Stage 5: Derive frozen EffectivePolicy (executor receives direct execution permissions <= task's delegatable ceiling; delegatable=empty in Gate 1).
	var policy *runtime.EffectivePolicy
	if a.opts.PolicyEngine != nil {
		authChain := security.AuthorityChain{
			ParentDelegatable: task.DelegatableAuth,
			UserGrant:         task.DelegatableAuth,
			SystemCeiling:     task.DelegatableAuth,
		}
		if a.opts.Authority != nil {
			authChain = *a.opts.Authority
		}
		derived, _, deriveErr := a.opts.PolicyEngine.DeriveInitial(ctx, task.TaskID, security.DerivationRequest{
			Authority:          authChain,
			SelectedTools:      finalTools,
			CurrentDepth:       1,
			MaxDelegationDepth: 1,
		})
		if deriveErr != nil {
			code := ErrPolicyDenied
			var dErr *security.PolicyDerivationError
			if errors.As(deriveErr, &dErr) && dErr.Code != "" {
				code = ErrorCode(dErr.Code)
			}
			trace.FailedStage = "POLICY_DERIVATION"
			trace.RejectionReason = deriveErr.Error()
			dur := clk.Now().Sub(asmStart)
			if dur < 0 {
				dur = 0
			}
			trace.AssemblyDuration = dur
			return AssemblyOutcome{
				Trace: trace,
				Err: &AssemblyError{
					Code:    code,
					Message: deriveErr.Error(),
					Trace:   trace,
				},
			}
		}
		policy = &derived
	} else {
		policy = &runtime.EffectivePolicy{
			DirectExecutionPermissions: task.DelegatableAuth,
			DelegatablePermissions:     registry.AuthorizationScope{},
		}
	}

	spec := &runtime.AgentSpec{
		SpecID:             fmt.Sprintf("spec-%s-%s", strings.ToLower(a.opts.Variant), task.TaskID),
		Group:              a.opts.Variant,
		RegistrySnapshotID: a.fullRegistry.SnapshotID,
		ModelParams:        modelParams,
		MemoryStrategy:     "NONE",
		SystemInstruction:  execSystemPrompt,
		Tools:              finalTools,
	}

	return AssemblyOutcome{
		Spec:   spec,
		Policy: policy,
		Trace:  trace,
	}
}

// PickOptions configures prompt rendering and truncation retry for PickToolsWithOptions.
type PickOptions struct {
	IncludeSchema       bool
	CompactSummaries    bool
	PrefixCacheOrdering bool
	RetryOnTruncated    bool
	FallbackMaxTokens   int
	ModelBudgetGuard    runtime.ModelBudgetGuard
	HasCostLimit        bool
}

// PickTools shares the production selector with the controlled schema exposure experiment.
func PickTools(ctx context.Context, provider runtime.ModelProvider, params runtime.ModelParams, goal string, reqs AgentRequirements, candidates []registry.ComponentDescriptor, includeSchema bool) (LLMPick, runtime.UsageMetrics, string, error) {
	pick, usage, _, _, stage, err := PickToolsWithOptions(ctx, provider, params, goal, reqs, candidates, PickOptions{IncludeSchema: includeSchema})
	return pick, usage, stage, err
}

// PickToolsWithOptions runs the tool selector with optional compact arg-annotated summaries,
// prefix-cache-friendly layout, and single truncation retry.
func PickToolsWithOptions(ctx context.Context, provider runtime.ModelProvider, params runtime.ModelParams, goal string, reqs AgentRequirements, candidates []registry.ComponentDescriptor, opts PickOptions) (LLMPick, runtime.UsageMetrics, string, int, string, error) {
	displayed := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		displayed[candidate.ComponentID] = true
	}

	var sysInstruction, prompt string
	if opts.CompactSummaries && !opts.IncludeSchema {
		sysInstruction = "You are a minimal-sufficient tool selector. Given the authorized tool catalog and a task, choose the minimal set of tool_ids needed to complete the task (return [] if pure text manipulation with no files or external data). Inspect each tool's args to match whether it expects a file path or an in-memory value. Prefer specialized low-risk tools. Only select IDs from the catalog. Output strict compact JSON only: {\"tool_ids\":[\"...\"],\"reason\":\"brief\"}."
		var b strings.Builder
		b.WriteString("Authorized Tool Catalog:\n")
		for _, c := range candidates {
			argsStr := "none"
			if argNames := c.InputArgNames(); len(argNames) > 0 {
				argsStr = strings.Join(argNames, ", ")
			}
			capsStr := strings.Join(c.Capabilities, ",")
			fmt.Fprintf(&b, "- %s (args: %s) [%s | %s]: %s\n", c.ComponentID, argsStr, capsStr, c.SecurityManifest.RiskLevel, c.Summary)
		}
		if len(reqs.RequiredCapabilities) > 0 {
			caps, _ := json.Marshal(reqs.RequiredCapabilities)
			fmt.Fprintf(&b, "\nRequired Capabilities: %s\n", string(caps))
		}
		fmt.Fprintf(&b, "\nTask:\n%s", goal)
		prompt = b.String()
	} else {
		type candidateView struct {
			registry.ToolSummary
			Schema map[string]any `json:"input_schema,omitempty"`
		}
		views := make([]candidateView, len(candidates))
		for i, candidate := range candidates {
			views[i].ToolSummary = candidate.ToSummary()
			if opts.IncludeSchema {
				views[i].Schema = candidate.IOContract.InputSchema
			}
		}
		view, err := json.MarshalIndent(map[string]any{"tools": views}, "", "  ")
		if err != nil {
			return LLMPick{}, runtime.UsageMetrics{}, "", 0, "LLM_PICK", err
		}
		sysInstruction = "You are a minimal-sufficient tool selector. Output strict JSON only."
		caps, _ := json.Marshal(reqs.RequiredCapabilities)
		if opts.PrefixCacheOrdering {
			prompt = fmt.Sprintf(
				"Select the minimal sufficient set of tool_ids from the candidates below to solve the task and cover all required_capabilities. "+
					"Prefer specialized low-risk tools over generic ones. Return ONLY JSON: "+
					"{\"tool_ids\": [string], \"reason\": string}.\n\nCandidates:\n%s\n\nRequired Capabilities:\n%s\n\nTask:\n%s",
				view, caps, goal,
			)
		} else {
			prompt = fmt.Sprintf(
				"Select the minimal sufficient set of tool_ids from the candidates below to solve the task and cover all required_capabilities. "+
					"Prefer specialized low-risk tools over generic ones. Return ONLY JSON: "+
					"{\"tool_ids\": [string], \"reason\": string}.\n\nTask:\n%s\n\nRequired Capabilities:\n%s\n\nCandidates:\n%s",
				goal, caps, view,
			)
		}
	}

	resp, pick, retries, err := invokeJSONWithRetry[LLMPick](ctx, provider, opts.ModelBudgetGuard, opts.HasCostLimit, "assembly:llm_pick", sysInstruction, prompt, params, opts.FallbackMaxTokens, opts.RetryOnTruncated)
	if err != nil {
		stage := "LLM_PICK"
		if strings.HasPrefix(err.Error(), "invalid JSON:") {
			stage = "PARSE_PICK"
		}
		return pick, resp.Usage, resp.FinishReason, retries, stage, err
	}
	for _, id := range pick.ToolIDs {
		if !displayed[id] {
			return pick, resp.Usage, resp.FinishReason, retries, "LLM_PICK", fmt.Errorf("initial pick %q was not shown to the model", id)
		}
	}
	return pick, resp.Usage, resp.FinishReason, retries, "", nil
}

func invokeAssemblyModelWithGuard(
	ctx context.Context,
	provider runtime.ModelProvider,
	guard runtime.ModelBudgetGuard,
	hasCostLimit bool,
	scope string,
	system, prompt string,
	params runtime.ModelParams,
) (runtime.ModelResponse, error) {
	msgs := []runtime.Message{
		{Role: "user", TrustLevel: runtime.TrustUser, Text: prompt},
	}
	callParams := params
	var admission runtime.ModelBudgetAdmission
	if guard != nil {
		var err error
		admission, err = guard.AdmitModelCall(ctx, scope, provider, system, msgs, nil, callParams, true)
		if err != nil {
			return runtime.ModelResponse{}, err
		}
		if admission.ClampedMaxOutToken > 0 {
			callParams.MaxOutputTokens = admission.ClampedMaxOutToken
		}
	}
	resp, err := provider.Invoke(ctx, system, msgs, nil, callParams, true)
	if guard != nil {
		status, settled := runtime.ClassifyModelCallUsage(err, resp, provider.PriceSheet(), hasCostLimit)
		guard.SettleModelCall(admission.ReservationID, status, settled)
		if status == runtime.CallUsageKnown {
			resp.Usage = settled
		}
	}
	return resp, err
}

func isBudgetAdmitError(err error) bool {
	return errors.Is(err, runtime.ErrBudgetExhausted) || errors.Is(err, runtime.ErrBudgetVerificationFailed)
}

func mergeForcedCapabilities(existing, forced []string) []string {
	if len(forced) == 0 {
		return existing
	}
	seen := make(map[string]bool, len(existing)+len(forced))
	out := make([]string, 0, len(existing)+len(forced))
	add := func(tag string) {
		trimmed := strings.TrimSpace(tag)
		if trimmed == "" {
			return
		}
		lower := strings.ToLower(trimmed)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, trimmed)
		}
	}
	for _, c := range existing {
		add(c)
	}
	for _, c := range forced {
		add(c)
	}
	return out
}

func invokeJSONWithRetry[T any](ctx context.Context, provider runtime.ModelProvider, guard runtime.ModelBudgetGuard, hasCostLimit bool, scope, system, prompt string, params runtime.ModelParams, fallbackMaxTokens int, retryOnTruncated bool) (runtime.ModelResponse, T, int, error) {
	var zero T
	var totalUsage runtime.UsageMetrics
	currentParams := params
	retries := 0

	for attempt := 0; attempt < 2; attempt++ {
		resp, err := invokeAssemblyModelWithGuard(ctx, provider, guard, hasCostLimit, scope, system, prompt, currentParams)
		totalUsage.Add(resp.Usage)
		if err != nil {
			resp.Usage = totalUsage
			return resp, zero, retries, err
		}
		var parsed T
		unmarshalErr := json.Unmarshal([]byte(stripCodeFence(resp.Text)), &parsed)
		if unmarshalErr == nil {
			resp.Usage = totalUsage
			return resp, parsed, retries, nil
		}
		if attempt == 0 && retryOnTruncated && strings.EqualFold(resp.FinishReason, "length") {
			retries++
			nextMax := currentParams.MaxOutputTokens * 2
			if nextMax <= 0 {
				nextMax = 1024
			}
			if fallbackMaxTokens > 0 && nextMax > fallbackMaxTokens {
				nextMax = fallbackMaxTokens
			}
			currentParams.MaxOutputTokens = nextMax
			continue
		}
		resp.Usage = totalUsage
		return resp, zero, retries, fmt.Errorf("invalid JSON: %w (finish_reason=%s)", unmarshalErr, resp.FinishReason)
	}
	return runtime.ModelResponse{Usage: totalUsage}, zero, retries, fmt.Errorf("invalid JSON: retry exhausted")
}

func stripCodeFence(s string) string {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, "```json")
	trimmed = strings.TrimPrefix(trimmed, "```")
	trimmed = strings.TrimSuffix(trimmed, "```")
	return strings.TrimSpace(trimmed)
}
