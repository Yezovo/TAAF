package orchestrator

import (
	"context"
	"fmt"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"time"
)

const (
	// PrimitiveDispatchSubagent is the Main Agent's built-in orchestration primitive for L2 subagent dispatch.
	PrimitiveDispatchSubagent = "sys.orch.dispatch_subagent"
	// PrimitiveReadArtifact is the Main Agent's built-in read-only artifact inspection primitive.
	PrimitiveReadArtifact = "sys.orch.read_artifact"

	// DomainOrchestration is the dedicated privilege domain for Main Agent orchestration primitives.
	DomainOrchestration = "orchestration"
	// DomainArtifact is the dedicated privilege domain for controlled read-only artifact inspection.
	DomainArtifact = "artifact"
)

func mainAgentPrimitiveDescriptors() []registry.ComponentDescriptor {
	return []registry.ComponentDescriptor{
		{
			SchemaVersion: "0.2",
			ComponentID:   PrimitiveDispatchSubagent,
			Version:       "1.0.0",
			Type:          registry.ComponentTypeTool,
			Status:        registry.StatusActive,
			Summary:       "Dispatch one or more isolated logical subtasks via dynamic assembly (L2) with optional dependencies, write targets, and budgets.",
			Capabilities:  []string{"orchestration.dispatch_subagent"},
			IOContract: registry.IOContract{
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"subtasks"},
					"properties": map[string]any{
						"subtasks": map[string]any{
							"type":  "array",
							"items": map[string]any{"type": "object"},
						},
					},
				},
			},
			Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 140, Idempotent: true},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{
					{Domain: DomainOrchestration, Action: "dispatch_subagent"},
				},
				ExternalSideEffects: "NONE",
				RiskLevel:           "LOW",
			},
		},
		{
			SchemaVersion: "0.2",
			ComponentID:   PrimitiveReadArtifact,
			Version:       "1.0.0",
			Type:          registry.ComponentTypeTool,
			Status:        registry.StatusActive,
			Summary:       "Read a verified task-scoped artifact by artifact_id (returns UNTRUSTED_DATA and propagates source taint).",
			Capabilities:  []string{"artifact.read"},
			IOContract: registry.IOContract{
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"artifact_id"},
					"properties": map[string]any{
						"artifact_id": map[string]any{"type": "string"},
					},
				},
			},
			Preconditions:   registry.Preconditions{MinModelCapabilities: []string{"tool_calling"}},
			ResourceProfile: registry.ResourceProfile{SchemaTokenCost: 100, Idempotent: true},
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{
					{Domain: DomainArtifact, Action: "read"},
				},
				ExternalSideEffects: "NONE",
				RiskLevel:           "LOW",
				DataClassification:  "UNTRUSTED",
			},
		},
	}
}

// buildMainAgentRegistry creates a physically isolated read-only Registry containing ONLY
// Main Agent orchestration primitives, never touching the frozen 30-tool business registry.
func buildMainAgentRegistry(
	dispatchHandler registry.ToolHandler,
	readArtifactHandler registry.ToolHandler,
) (*registry.Registry, []registry.ComponentDescriptor, error) {
	descs := mainAgentPrimitiveDescriptors()
	handlers := map[string]registry.ToolHandler{
		descs[0].Ref(): dispatchHandler,
		descs[1].Ref(): readArtifactHandler,
	}
	reg, err := registry.NewRegistry(descs, handlers)
	if err != nil {
		return nil, nil, err
	}
	return reg, descs, nil
}

// buildMainAgentEffectivePolicy strictly separates Main Agent DirectExecutionPermissions
// (ONLY orchestration:dispatch_subagent and artifact:read; NEVER business writes/egress/exec)
// from DelegatablePermissions (user business grants intersected with system ceiling).
func buildMainAgentEffectivePolicy(delegatableCeiling registry.AuthorizationScope, routeMode RouteMode) runtime.EffectivePolicy {
	directGrants := []registry.PermissionGrant{
		{Domain: DomainArtifact, Action: "read"},
	}
	if routeMode != RouteForceL0 {
		directGrants = append(directGrants, registry.PermissionGrant{
			Domain: DomainOrchestration,
			Action: "dispatch_subagent",
		})
	}
	pol := runtime.EffectivePolicy{
		PolicyVersion:              1,
		ConvergenceMode:            "main_agent_strict_separation",
		DirectExecutionPermissions: security.NormalizeScope(registry.AuthorizationScope{Grants: directGrants}),
		DelegatablePermissions:     security.NormalizeScope(delegatableCeiling),
	}
	pol.ContentDigest = security.ComputePolicyContentDigest(pol)
	return pol
}

// makeReadArtifactHandler builds the sys.orch.read_artifact handler that validates integrity via ArtifactStore,
// propagates SourceTaint monotonically into Main Agent, and marks output as untrusted data.
func makeReadArtifactHandler(store *ArtifactStore, getMainInst func() *runtime.ManagedInstance) registry.ToolHandler {
	return func(_ context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
		artifactID, _ := args["artifact_id"].(string)
		if artifactID == "" {
			return registry.ToolOutput{}, fmt.Errorf("artifact_id is required")
		}
		data, rec, sourceTaint, err := store.ReadArtifact(artifactID)
		if err != nil {
			return registry.ToolOutput{}, err
		}
		if mainInst := getMainInst(); mainInst != nil {
			mainInst.MergeExternalTaint(sourceTaint)
		}
		taintLabels := make([]string, 0, len(sourceTaint.Labels))
		for _, lbl := range sourceTaint.Labels {
			taintLabels = append(taintLabels, string(lbl))
		}
		return registry.ToolOutput{
			Data: map[string]any{
				"artifact_id":        rec.ArtifactID,
				"logical_subtask_id": rec.LogicalSubtaskID,
				"name":               rec.Name,
				"sha256":             rec.SHA256,
				"content":            string(data),
				"trust_level":        string(runtime.TrustUntrustedData),
			},
			TaintLabels: taintLabels,
		}, nil
	}
}

// buildMainAgentRunRequest constructs the ManagedRunRequest for Main Agent on its isolated runtime,
// injecting BudgetLedger.MainModelGuard() and BudgetLedger.MainToolQuotaCommitter().
func buildMainAgentRunRequest(
	req OrchestrationRequest,
	mainReg *registry.Registry,
	mainTools []registry.ComponentDescriptor,
	mainPolicy runtime.EffectivePolicy,
	ledger *BudgetLedger,
	deadline time.Time,
	cfg OrchestratorConfig,
) runtime.ManagedRunRequest {
	sysPrompt := req.MainSystemPrompt
	if sysPrompt == "" {
		sysPrompt = "You are the Main Agent orchestrator. Answer simple reasoning tasks directly (L0), or dispatch isolated subtasks via sys.orch.dispatch_subagent when tools or decomposition are needed (L2). Never assume you have direct business write permissions."
	}
	// Main Agent's Task.DelegatableAuth is aligned with its DirectExecution + Delegatable ceiling so ValidatePolicy succeeds cleanly.
	mainCeiling := security.NormalizeScope(registry.AuthorizationScope{
		Grants: append(
			append([]registry.PermissionGrant(nil), mainPolicy.DirectExecutionPermissions.Grants...),
			mainPolicy.DelegatablePermissions.Grants...,
		),
	})
	mainTask := req.Task
	mainTask.DelegatableAuth = mainCeiling

	maxToolCalls := mainTask.Budget.MaxToolCalls
	if maxToolCalls <= 0 {
		maxToolCalls = 64
		mainTask.Budget.MaxToolCalls = maxToolCalls
	}

	dl := deadline
	return runtime.ManagedRunRequest{
		RunID:            req.RootRunID,
		TraceID:          req.TraceID,
		DelegationDepth:  0,
		ModelBudgetGuard: ledger.MainModelGuard(),
		DeadlineOverride: &dl,
		Task:             mainTask,
		Spec: runtime.AgentSpec{
			SpecID:             "spec-main-" + req.RootRunID,
			Group:              "G2-Orch-Main",
			RegistrySnapshotID: mainReg.SnapshotID,
			ModelParams:        req.ModelParams,
			MemoryStrategy:     "NONE",
			SystemInstruction:  sysPrompt,
			Tools:              mainTools,
		},
		Policy: mainPolicy,
		Kernel: runtime.SecurityKernelConfig{
			PolicyEngine:       cfg.PolicyEngine,
			TaintEngine:        cfg.TaintEngine,
			AuditSink:          cfg.AuditSink,
			AuthorityProvider:  cfg.AuthorityProvider,
			Clock:              cfg.Clock,
			ToolQuotaCommitter: ledger.MainToolQuotaCommitter(),
			CaseInsensitiveFS:  cfg.CaseInsensitiveFS,
		},
	}
}
