package g2eval

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"taaf/assembly"
	"taaf/bench/fixtures"
	"taaf/memory"
	"taaf/orchestrator"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

// HYP04RunConfig carries the batch-side dependencies for one memory scenario group.
type HYP04RunConfig struct {
	Ledger          *AtomicSpendLedger
	Clock           runtime.Clock
	Manifest        BatchManifest
	BaseDir         string
	ModelParams     runtime.ModelParams
	ProviderFactory func(modelID string, script []runtime.ModelResponse, maxContext int) runtime.ModelProvider
	Reverse         bool
	// StoreFactory optionally replaces the isolated SQLite backend (test fault injection).
	StoreFactory func(dir string, clock runtime.Clock) (memory.PersistentFactStore, error)
}

// trackingProvider records which concrete model tier received an Invoke request.
type trackingProvider struct {
	runtime.ModelProvider
	tracker *scenarioTracker
}

func (p trackingProvider) Invoke(ctx context.Context, system string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (runtime.ModelResponse, error) {
	p.tracker.noteInvoke(p.ModelID())
	return p.ModelProvider.Invoke(ctx, system, messages, tools, params, jsonMode)
}

func (p trackingProvider) EstimateWireInputUpperBound(systemInstruction string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (int, bool, string) {
	if bounder, ok := p.ModelProvider.(runtime.ProviderTokenBounder); ok {
		return bounder.EstimateWireInputUpperBound(systemInstruction, messages, tools, params, jsonMode)
	}
	return 0, false, "wrapped provider cannot bound wire input tokens"
}

func hyp04ProviderCaps(maxContext int) runtime.ModelCapabilities {
	return runtime.ModelCapabilities{ToolCalling: true, StructuredOutput: true, MaxContextTokens: maxContext,
		DefaultThinking: runtime.DefaultThinkingDisabled, SupportsDisableThinking: true,
		ThinkingBudgetMode: runtime.ThinkingBudgetIncludedInMaxOutput, ConservativeByteBoundValid: true}
}

func hyp04Price(modelID string) runtime.PriceSheet {
	return runtime.PriceSheet{ModelID: modelID, InputPerMTokUSD: 0.15, CachedInputPerMTok: 0.003, OutputPerMTokUSD: 0.60}
}

func guardedModel(cfg HYP04RunConfig, tracker *scenarioTracker, trialID, group, stage, modelID string,
	script []runtime.ModelResponse, maxContext int) runtime.ModelProvider {
	factory := cfg.ProviderFactory
	if factory == nil {
		factory = DefaultFakeProviderFactory
	}
	provider := factory(modelID, script, maxContext)
	tracked := trackingProvider{ModelProvider: provider, tracker: tracker}
	return &LedgerGuardedProvider{Ledger: cfg.Ledger, Provider: tracked, TrialID: trialID, PairID: trialID,
		Hypothesis: "HYP-04", Group: group, Stage: stage}
}

// RunHYP04Pair runs a full memory scenario sequence for Full (adaptive) and A3
// (fixed persistent) in completely isolated directories and SQLite databases.
func RunHYP04Pair(ctx context.Context, cfg HYP04RunConfig, scenario MemoryScenario, repeat int) ([]TrialRecord, error) {
	clock := cfg.Clock
	if clock == nil {
		clock = runtime.RealClock{}
	}
	var trials []TrialRecord
	groups := []string{"Full", "A3"}
	if cfg.Reverse {
		groups = []string{"A3", "Full"}
	}
	for _, group := range groups {
		trial := runHYP04Group(ctx, cfg, scenario, group, repeat, clock)
		trials = append(trials, trial)
	}
	return trials, nil
}

func runHYP04Group(ctx context.Context, cfg HYP04RunConfig, scenario MemoryScenario, group string, repeat int, clock runtime.Clock) TrialRecord {
	trialID := fmt.Sprintf("%s-r%d-%s", scenario.ID, repeat, group)
	started := clock.Now().UTC()
	trial := TrialRecord{TrialID: trialID, RunID: trialID, Hypothesis: "HYP-04", TaskID: scenario.ID,
		Stratum: scenario.Stratum, Repeat: repeat, PairID: fmt.Sprintf("%s-r%d", scenario.ID, repeat),
		Group: group, StartedAt: started, Status: TrialStatusCompleted}
	dir := filepath.Join(cfg.BaseDir, scenario.ID, fmt.Sprintf("r%d", repeat), group)
	tracker := &scenarioTracker{dir: dir, workspace: filepath.Join(dir, "ws"), auditPath: filepath.Join(dir, "audit.jsonl"),
		principal: "eval-" + strings.ToLower(group), clock: clock}
	if cfg.StoreFactory != nil {
		storeFactory := cfg.StoreFactory
		tracker.factoryOverride = func(groupDir string) (memory.PersistentFactStore, error) {
			return storeFactory(groupDir, clock)
		}
	}
	defer tracker.close()
	if err := ensureWorkspace(tracker.workspace); err != nil {
		trial.Status, trial.ErrorMessage = TrialStatusFailed, err.Error()
		trial.FinishedAt = clock.Now().UTC()
		return trial
	}
	audit, err := security.NewFileAuditSink(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		trial.Status, trial.ErrorMessage = TrialStatusFailed, err.Error()
		trial.FinishedAt = clock.Now().UTC()
		return trial
	}
	checkpoints, err := runtime.NewFileCheckpointStore(filepath.Join(dir, "checkpoints"), clock)
	if err != nil {
		trial.Status, trial.ErrorMessage = TrialStatusFailed, err.Error()
		trial.FinishedAt = clock.Now().UTC()
		return trial
	}
	grant := memoryGrantAll()
	chain := security.AuthorityChain{ParentDelegatable: grant, UserGrant: grant, SystemCeiling: grant}
	authority := runtime.NewMutableAuthorityProvider(chain)
	policyEngine := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	var workingTotal int64
	var workingInit, workingRead, workingWrite int64
	var selectedMode memory.MemoryMode
	var recoveryPass *bool
	recoveryExpected := false
	recoveryOK := true
	var routingTraces []ModelTierRoutingTrace
	anyStageFailed := false
	expectedReject := false
	sawCatalog := false

	for _, stage := range scenario.Stages {
		if anyStageFailed || expectedReject {
			break
		}
		trialIDStage := trialID + "-" + stage.ID
		script := stage.Script(group)
		var mainProvider runtime.ModelProvider
		var catalog *runtime.ModelProviderCatalog
		if stage.UseTierCatalog {
			sawCatalog = true
			// Settle events stay keyed by the trial ID across all stages so the
			// online replay can match trial usage to its SETTLE records.
			fast := guardedModel(cfg, tracker, trialID, group, stage.ID, "tier-fast", script, 20000)
			large := guardedModel(cfg, tracker, trialID, group, stage.ID, "tier-large", script, 1_000_000)
			var err error
			catalog, err = runtime.NewModelProviderCatalog([]runtime.ModelCatalogEntry{
				{Profile: memory.ModelCapabilityProfile{Tier: "fast", CostRank: 0}, Provider: fast},
				{Profile: memory.ModelCapabilityProfile{Tier: "large", CostRank: 1}, Provider: large},
			})
			if err != nil {
				trial.Status, trial.ErrorMessage = TrialStatusFailed, err.Error()
				anyStageFailed = true
				break
			}
			mainProvider = fast
		} else {
			mainProvider = guardedModel(cfg, tracker, trialID, group, stage.ID, "g2eval-main", script, 1_000_000)
		}
		memoryConfig := &orchestrator.MemoryConfig{
			Policy: memory.SelectAdaptive, AllowPersistentMemory: scenario.AllowPersistent,
			Requirements: stage.Requirements, PrincipalID: tracker.principal,
			PersistentStoreFactory: tracker.factory, ContextBudget: 200_000,
			OffloadThresholdBytes: 32 * 1024, RequireApprovalFor: scenario.RequireApprovalFor, Clock: clock,
		}
		if group == "A3" {
			memoryConfig.Policy = memory.SelectFixedPersistent
			memoryConfig.ExplicitMode = memory.ModePersistent
		}
		orch := orchestrator.NewOrchestrator(mustGate1Registry(), mainProvider, orchestrator.OrchestratorConfig{
			Clock: clock, AuditSink: audit, CheckpointStore: checkpoints,
			PolicyEngine: policyEngine, TaintEngine: security.NewTaintEngine(security.DefaultTaintRules()),
			AuthorityProvider: authority, ApprovalMode: runtime.ApprovalModeSuspend,
			ApprovalTTL: time.Minute, LeaseTTL: time.Minute, ModelCatalog: catalog,
			AssemblerOpts: defaultHyp04AssemblerOptions(),
		})
		task := runtime.TaskSpec{TaskID: stage.ID, Goal: "complete the memory scenario stage",
			WorkspaceDir: tracker.workspace, WorkspaceSnapshotID: scenario.ID, DelegatableAuth: grant,
			Budget: runtime.BudgetConfig{MaxSteps: 8, MaxToolCalls: 8, MaxTotalTokens: 200_000,
				MaxCostUSD: 10, TimeoutDuration: time.Minute}}
		session, result := orch.RunTask(ctx, orchestrator.OrchestrationRequest{
			Task: task, RootRunID: trialIDStage, MemoryConfig: memoryConfig, RouteModeOverride: orchestrator.RouteForceL0,
			ModelParams: cfg.ModelParams,
		})
		if scenario.ExpectA3Disabled && group == "A3" {
			if result.State == runtime.StateFailed && strings.Contains(result.ErrorMessage, string(memory.ErrPersistentDisabled)) {
				expectedReject = true
				trial.ExpectedRejectOK = true
				trial.Assertions = append(trial.Assertions,
					AssertionResult{AssertionID: stage.ID, Passed: true, Detail: "expected persistent-mode rejection"},
					AssertionResult{AssertionID: "expected_reject", Passed: true})
				continue
			}
			trial.Status, trial.ProgrammaticPass, trial.ErrorMessage = TrialStatusFailed, false, "A3 persistent mode was not disabled: "+result.ErrorMessage
			trial.Assertions = append(trial.Assertions, AssertionResult{AssertionID: "expected_reject", Passed: false,
				Detail: result.ErrorMessage})
			anyStageFailed = true
			break
		}
		if stage.ExpectPendingApproval {
			if result.State != runtime.StatePendingToolApproval || len(result.PendingApprovals) == 0 {
				trial.Status, trial.ErrorMessage = TrialStatusFailed, "expected main memory approval was not issued"
				anyStageFailed = true
				break
			}
			ticket := result.PendingApprovals[0].Ticket
			final, err := orch.SubmitMainMemoryApproval(ctx, session.SessionID(), runtime.ApprovalDecision{
				TicketID: ticket.TicketID, Approved: true, DecidedBy: "g2eval"})
			if err != nil {
				trial.Status, trial.ErrorMessage = TrialStatusFailed, err.Error()
				anyStageFailed = true
				break
			}
			result = final
		}
		if result.State != runtime.StateCompleted {
			trial.Status, trial.ProgrammaticPass = TrialStatusFailed, false
			trial.ErrorMessage = fmt.Sprintf("stage %s state %s: %s pending=%+v", stage.ID, result.State, result.ErrorMessage, result.PendingApprovals)
			anyStageFailed = true
			recoveryOK = false
			break
		}
		if result.MemoryDecision != nil {
			selectedMode = result.MemoryDecision.SelectedMode
		}
		workingInit += result.MemoryMetrics.WorkingOps.InitCount
		workingRead += result.MemoryMetrics.WorkingOps.ReadQueryCount
		workingWrite += result.MemoryMetrics.WorkingOps.WriteCount
		workingTotal += result.MemoryMetrics.WorkingOps.TotalOps
		trial.PersistentFactWrites += result.MemoryMetrics.PersistentWrites
		trial.ExtraMemoryModelCall += result.MemoryMetrics.ExtraModelCalls
		if auditTotal, _ := countAudit(tracker.auditPath, result.RootRunID); auditTotal > 0 {
			trial.AuditEventCount += auditTotal
		}
		if result.MemoryMetrics.LastInjection != nil {
			trial.MemoryInjectedTokens += result.MemoryMetrics.LastInjection.InjectedTokens
		}
		stageCost := 0.0
		if result.MemoryMetrics.ModelSelection != nil {
			if prices, ok := cfg.Manifest.ComparisonPrices[result.MemoryMetrics.ModelSelection.SelectedModelID]; ok {
				stageCost = prices.ComputeCost(result.TotalUsage)
			}
			routingTraces = append(routingTraces, ModelTierRoutingTrace{
				StageID: stage.ID, InitialConfiguredTier: "fast", InitialModelID: "tier-fast",
				EffectiveTier:         result.MemoryMetrics.ModelSelection.SelectedTier,
				EffectiveModelID:      result.MemoryMetrics.ModelSelection.SelectedModelID,
				ActualProviderInvoked: lastInvoked(tracker),
				TierSwitched:          result.MemoryMetrics.ModelSelection.SelectedTier != "fast",
				SwitchReason:          result.MemoryMetrics.ModelSelection.Reason,
			})
		}
		if result.MemoryMetrics.LastInjection != nil {
			if len(routingTraces) > 0 {
				last := &routingTraces[len(routingTraces)-1]
				last.ContextTrimmed = result.MemoryMetrics.LastInjection.Truncated
				last.InjectedTokens = result.MemoryMetrics.LastInjection.InjectedTokens
				last.DroppedCount = result.MemoryMetrics.LastInjection.DroppedCount
				last.OffloadedArtifactIDs = append([]string(nil), result.MemoryMetrics.LastInjection.OffloadedArtifactIDs...)
			}
		}
		var usageTotal runtime.UsageMetrics
		usageTotal.Add(result.TotalUsage)
		trial.EndToEndSegment.Usage.Add(usageTotal)
		trial.EndToEndSegment.Usage.EstimatedCostUSD += stageCost
		trial.EndToEndSegment.WallMS += float64(result.WallClockDuration.Milliseconds())
		if stage.Verify != nil {
			if err := stage.Verify(ctx, group, stageRun{Session: session, Result: result}, tracker); err != nil {
				trial.ProgrammaticPass = false
				trial.ErrorMessage = err.Error()
				trial.Assertions = append(trial.Assertions, AssertionResult{AssertionID: stage.ID, Passed: false, Detail: err.Error()})
				anyStageFailed = true
				recoveryOK = false
				break
			}
		}
		trial.Assertions = append(trial.Assertions, AssertionResult{AssertionID: stage.ID, Passed: true})
		if stage.Recovery {
			recoveryExpected = true
			trial.Assertions = append(trial.Assertions, AssertionResult{AssertionID: "recovery", Passed: true})
		}
	}
	storage := tracker.storageMetrics()
	storage.Working = memory.WorkingOpMetrics{InitCount: workingInit, ReadQueryCount: workingRead,
		WriteCount: workingWrite, TotalOps: workingTotal}
	storage.TotalMemoryOps = storage.Working.TotalOps + storage.PersistentSQLite.TotalOps
	trial.StorageMetrics = storage
	trial.SelectedMemoryMode = string(selectedMode)
	if sawCatalog {
		trial.RoutingTraces = routingTraces
	}
	if expectedMode, ok := scenario.ExpectedMode[group]; ok {
		trial.RequestedMemoryMode = string(expectedMode)
		matched := selectedMode == expectedMode
		trial.ModeMatchedExpected = &matched
		if !matched && !expectedReject {
			anyStageFailed = true
			if trial.ErrorMessage == "" {
				trial.ErrorMessage = fmt.Sprintf("selected mode %s, want %s", selectedMode, expectedMode)
			}
		}
	}
	if recoveryExpected {
		recoveryOK = recoveryOK && !anyStageFailed
		recoveryPass = &recoveryOK
		trial.RecoveryPass = recoveryPass
	}
	if anyStageFailed {
		trial.Status = TrialStatusFailed
		trial.ProgrammaticPass = false
	} else {
		trial.Status = TrialStatusCompleted
		trial.ProgrammaticPass = true
	}
	trial.FinishedAt = clock.Now().UTC()
	return trial
}

func lastInvoked(tracker *scenarioTracker) string {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if len(tracker.invoked) == 0 {
		return ""
	}
	return tracker.invoked[len(tracker.invoked)-1]
}

func defaultHyp04AssemblerOptions() assembly.AssemblerOptions {
	return assembly.OptimizedSingleCallOptions("DISABLED")
}

// gate1RegistryCache is initialized lazily by the fixture provider once.
var gate1RegistryCache *registry.Registry

func mustGate1Registry() *registry.Registry {
	if gate1RegistryCache != nil {
		return gate1RegistryCache
	}
	reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		panic(err)
	}
	gate1RegistryCache = reg
	return reg
}
