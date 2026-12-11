package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"taaf/assembly"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"time"
)

var globalOrchSeq uint64

// Orchestrator defines the public G2-Orch main-agent orchestration and async suspension coordination contract.
type Orchestrator interface {
	RunTask(ctx context.Context, req OrchestrationRequest) (*OrchestrationSession, OrchestrationResult)
	ContinueSession(ctx context.Context, sessionID string) OrchestrationResult
	SubmitSubtaskApproval(ctx context.Context, sessionID, logicalSubtaskID string, decision runtime.ApprovalDecision) (SubtaskStructuredResult, error)
	DriveExpiredApprovals(ctx context.Context, sessionID string) ([]SubtaskStructuredResult, error)
	ResumeSuspendedSubtask(ctx context.Context, sessionID, logicalSubtaskID string) (SubtaskStructuredResult, error)
	ResumeSubtaskAfterSideEffectVerification(ctx context.Context, sessionID, logicalSubtaskID string, res runtime.SideEffectResolution) (SubtaskStructuredResult, error)
	RecordSubtaskSideEffectVerificationOnly(ctx context.Context, sessionID, logicalSubtaskID string, res runtime.SideEffectResolution) (SubtaskStructuredResult, error)
	CancelSession(ctx context.Context, sessionID, reason string) OrchestrationResult
	ResolvePendingMemoryMutation(ctx context.Context, req ResolvePendingMemoryMutationRequest) (memory.MutationOutcome, error)
}

// DefaultOrchestrator is the concrete G2-Orch implementation wiring Main Agent, Assembler, G2-Sec,
// BudgetLedger, WriteReservationTable, SlotPool, and ArtifactStore.
type DefaultOrchestrator struct {
	businessReg  *registry.Registry
	mainProvider runtime.ModelProvider
	cfg          OrchestratorConfig

	mu       sync.Mutex
	sessions map[string]*OrchestrationSession
}

// NewOrchestrator constructs a G2-Orch orchestrator over a frozen business registry and model provider.
func NewOrchestrator(businessReg *registry.Registry, mainProvider runtime.ModelProvider, cfg OrchestratorConfig) *DefaultOrchestrator {
	if cfg.MaxConcurrentSubagents <= 0 {
		cfg.MaxConcurrentSubagents = 2
	}
	if cfg.MaxAutoReassemblies <= 0 {
		cfg.MaxAutoReassemblies = 1
	}
	if cfg.WriteConflictPolicy == "" {
		cfg.WriteConflictPolicy = WriteConflictQueue
	}
	if cfg.CancelGracePeriod <= 0 {
		cfg.CancelGracePeriod = 2 * time.Second
	}
	if cfg.RouteMode == "" {
		cfg.RouteMode = RouteAuto
	}
	if cfg.ApprovalMode == "" {
		if cfg.ApprovalHandler != nil {
			cfg.ApprovalMode = runtime.ApprovalModeCallback
		} else if cfg.CheckpointStore != nil {
			cfg.ApprovalMode = runtime.ApprovalModeSuspend
		} else {
			cfg.ApprovalMode = runtime.ApprovalModeGate1Deny
		}
	}
	if cfg.IsolatedCopyMerger == nil {
		cfg.IsolatedCopyMerger = DefaultIsolatedCopyMerger{}
	}
	if cfg.TopK <= 0 {
		cfg.TopK = 12
	}
	return &DefaultOrchestrator{
		businessReg:  businessReg,
		mainProvider: mainProvider,
		cfg:          cfg,
		sessions:     make(map[string]*OrchestrationSession),
	}
}

func (o *DefaultOrchestrator) getSession(sessionID string) (*OrchestrationSession, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s, ok := o.sessions[sessionID]
	return s, ok
}

type dispatchBatch struct {
	batchID         string
	callID          string
	subtaskIDs      []string
	mainResumedOnce sync.Once
	resumed         bool
}

type subtaskBranch struct {
	memoryKernel         runtime.SecurityKernelConfig
	spec                 SubtaskDispatchSpec
	batchID              string
	state                SubtaskState
	runID                string
	runAttempt           int
	reassemblyCount      int
	allocatedBudget      runtime.BudgetConfig
	resolvedTargets      []CanonicalWriteTarget
	isolatedCopySpec     *WriteTargetSpec
	isolatedTarget       *CanonicalWriteTarget
	validatedIsolatedDir string
	managedIsolatedDir   string
	baselineDigests      map[string]string
	pendingMergeResult   *runtime.ExecutionResult
	dispatchClaimed      bool
	mergeInFlight        bool
	scopedAuthProvider   runtime.AuthorityProvider
	taint                security.TaintState
	executedTools        []runtime.ExecutedToolRecord
	assemblyTraces       []assembly.AssemblyDecisionTrace
	pendingApproval      *PendingApprovalView
	pendingSideEffect    *PendingSideEffectView
	lastCheckpointSeq    int64
	lastHolderID         string
	lastFencingToken     int64
	execDuration         time.Duration
	lingering            bool
	result               SubtaskStructuredResult

	terminalReleaseOnce sync.Once
}

func (br *subtaskBranch) clonePendingApprovalLocked() *PendingApprovalView {
	if br.pendingApproval == nil {
		return nil
	}
	cp := *br.pendingApproval
	return &cp
}

func (br *subtaskBranch) clonePendingSideEffectLocked() *PendingSideEffectView {
	if br.pendingSideEffect == nil {
		return nil
	}
	cp := *br.pendingSideEffect
	cp.BlockedDownstream = append([]string(nil), br.pendingSideEffect.BlockedDownstream...)
	return &cp
}

// OrchestrationSession holds live state for a single root user task (including suspended Main Agent handle).
// Lock Level 1: NEVER hold s.mu across blocking waits, disk I/O, or model/tool invocations.
type OrchestrationSession struct {
	mem              *memorySessionState
	rootDeadlineStop func()
	workingClosing   bool
	workingPurged    bool
	mainActive       bool
	rootExpired      bool
	mainRuntime      *runtime.HeadlessRuntime
	mainKernel       runtime.SecurityKernelConfig
	mu               sync.Mutex

	orch      *DefaultOrchestrator
	cfg       OrchestratorConfig
	req       OrchestrationRequest
	sessionID string
	traceID   string
	rootRunID string
	routeMode RouteMode
	startTime time.Time
	deadline  time.Time

	rootCtx    context.Context
	rootCancel context.CancelFunc

	mainInst  *runtime.ManagedInstance
	ledger    *BudgetLedger
	slots     *SlotPool
	writeRes  *WriteReservationTable
	artifacts *ArtifactStore
	expiryMgr *approvalExpiryManager

	cancelling   bool
	cancelled    bool
	cancelReason string

	batches             map[string]*dispatchBatch
	activeBatchID       string
	branches            map[string]*subtaskBranch
	activeRuns          map[string]*activeRunHandle
	writeWaitCancels    map[string]context.CancelFunc
	activeIsolatedDirs  map[string]string
	trustedIsolatedDirs map[string]bool
	subagentsDispatched int
	assemblyModelCalls  int
	assemblyFailed      bool
	lastAssemblyErr     *assembly.AssemblyError
	allAssemblyTraces   []assembly.AssemblyDecisionTrace
	cumulativeSubExec   time.Duration
	mainExecDuration    time.Duration
	mainRes             runtime.ExecutionResult
	mainTerminated      bool

	// Internal hooks implemented by T11b (suspend.go / reassembly.go) so T11a compiles standalone cleanly.
	onPendingIntentFault func(ctx context.Context, br *subtaskBranch, runRes runtime.ExecutionResult)
	onArmApprovalExpiry  func(br *subtaskBranch, ticket runtime.ApprovalTicket)
	onUnderProvisioned   func(ctx context.Context, br *subtaskBranch, runRes runtime.ExecutionResult) bool
}

// SessionID returns the unique identifier of this orchestration session.
func (s *OrchestrationSession) SessionID() string { return s.sessionID }

// MainMessages returns a snapshot of the Main Agent's conversation messages (for AC6 isolation verification).
func (s *OrchestrationSession) MainMessages() []runtime.Message {
	s.mu.Lock()
	mi := s.mainInst
	s.mu.Unlock()
	if mi == nil {
		return nil
	}
	return mi.Messages()
}

// SlotPool returns the session's bounded concurrency pool (for peak/active assertions).
func (s *OrchestrationSession) SlotPool() *SlotPool { return s.slots }

// WriteReservations returns the session's shared write reservation table.
func (s *OrchestrationSession) WriteReservations() *WriteReservationTable { return s.writeRes }

// Artifacts returns the session's task-scoped ArtifactStore.
func (s *OrchestrationSession) Artifacts() *ArtifactStore { return s.artifacts }

// BudgetLedger returns the session's four-bucket atomic budget ledger.
func (s *OrchestrationSession) BudgetLedger() *BudgetLedger { return s.ledger }

func (s *OrchestrationSession) clock() runtime.Clock {
	if s.cfg.Clock != nil {
		return s.cfg.Clock
	}
	return runtime.RealClock{}
}

func (s *OrchestrationSession) recordAudit(ctx context.Context, ev security.AuditEvent) error {
	if s.cfg.AuditSink == nil {
		return nil
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = s.clock().Now().UTC()
	}
	if ev.RunID == "" {
		ev.RunID = s.rootRunID
	}
	if ev.Details == nil {
		ev.Details = map[string]any{"trace_id": s.traceID}
	} else if _, ok := ev.Details["trace_id"]; !ok {
		ev.Details["trace_id"] = s.traceID
	}
	return s.cfg.AuditSink.Append(ctx, ev)
}

func (s *OrchestrationSession) rootAuthorityProvider() runtime.AuthorityProvider {
	if s.cfg.AuthorityProvider != nil {
		return s.cfg.AuthorityProvider
	}
	return runtime.StaticAuthorityProvider{
		Chain: security.AuthorityChain{
			ParentDelegatable: s.req.Task.DelegatableAuth,
			UserGrant:         s.req.Task.DelegatableAuth,
			SystemCeiling:     s.req.Task.DelegatableAuth,
		},
	}
}

func (s *OrchestrationSession) releaseBranchTerminalResources(br *subtaskBranch) {
	br.terminalReleaseOnce.Do(func() {
		s.expiryMgr.Cancel(br.spec.LogicalSubtaskID)
		s.writeRes.Release(br.spec.LogicalSubtaskID)
		s.ledger.SettleSubtask(br.spec.LogicalSubtaskID)
		s.mu.Lock()
		delete(s.activeIsolatedDirs, br.spec.LogicalSubtaskID)
		managedDir := br.managedIsolatedDir
		s.mu.Unlock()
		if managedDir != "" {
			_ = os.RemoveAll(managedDir)
		}
	})
}

func (s *OrchestrationSession) caseInsensitiveFS() bool {
	if s.cfg.CaseInsensitiveFS != nil {
		return *s.cfg.CaseInsensitiveFS
	}
	return runtime.DefaultCaseInsensitiveFS()
}

func (s *OrchestrationSession) isTrustedIsolatedCopyDir(realIso string) bool {
	key := strings.TrimRight(filepath.ToSlash(filepath.Clean(realIso)), "/")
	if s.caseInsensitiveFS() {
		key = strings.ToLower(key)
	}
	return s.trustedIsolatedDirs[key]
}

func (s *OrchestrationSession) claimIsolatedCopyDir(logicalID, realIso string) error {
	ci := s.caseInsensitiveFS()
	s.mu.Lock()
	defer s.mu.Unlock()
	for otherID, otherDir := range s.activeIsolatedDirs {
		if otherID == logicalID {
			continue
		}
		if realDirsOverlap(realIso, otherDir, ci) {
			return &OrchestrationError{
				Code:    ErrCodeIsolatedCopyInvalid,
				Message: fmt.Sprintf("isolated copy dir %q overlaps active isolated copy owned by %q", realIso, otherID),
				Err:     ErrIsolatedCopyInvalid,
			}
		}
	}
	s.activeIsolatedDirs[logicalID] = realIso
	return nil
}

// RunTask launches a root task on Main Agent's isolated runtime (L0 direct answer or L2 dynamic subagent dispatch).
func (o *DefaultOrchestrator) RunTask(ctx context.Context, req OrchestrationRequest) (*OrchestrationSession, OrchestrationResult) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := o.cfg.Clock
	if clk == nil {
		clk = runtime.RealClock{}
	}
	now := clk.Now().UTC()
	seq := atomic.AddUint64(&globalOrchSeq, 1)

	if req.TraceID == "" {
		req.TraceID = fmt.Sprintf("trace-%06d", seq)
	}
	if req.RootRunID == "" {
		req.RootRunID = fmt.Sprintf("root-%06d", seq)
	}
	sessionID := fmt.Sprintf("sess-%06d", seq)

	routeMode := o.cfg.RouteMode
	if req.RouteModeOverride != "" {
		routeMode = req.RouteModeOverride
	}
	if routeMode == "" {
		routeMode = RouteAuto
	}

	timeout := req.Task.Budget.TimeoutDuration
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	deadline := now.Add(timeout)

	rootCtx, rootCancel := context.WithCancel(ctx)
	s := &OrchestrationSession{
		orch:                o,
		cfg:                 o.cfg,
		req:                 req,
		sessionID:           sessionID,
		traceID:             req.TraceID,
		rootRunID:           req.RootRunID,
		routeMode:           routeMode,
		startTime:           now,
		deadline:            deadline,
		rootCtx:             rootCtx,
		rootCancel:          rootCancel,
		ledger:              NewBudgetLedger(req.Task.Budget, deadline, o.cfg.TokenEstimator),
		slots:               NewSlotPool(o.cfg.MaxConcurrentSubagents),
		writeRes:            NewWriteReservationTable(o.cfg.CaseInsensitiveFS),
		artifacts:           NewArtifactStore(),
		expiryMgr:           newApprovalExpiryManager(clk),
		batches:             make(map[string]*dispatchBatch),
		branches:            make(map[string]*subtaskBranch),
		activeRuns:          make(map[string]*activeRunHandle),
		writeWaitCancels:    make(map[string]context.CancelFunc),
		activeIsolatedDirs:  make(map[string]string),
		trustedIsolatedDirs: make(map[string]bool),
	}
	// Pre-validate and register only host-trusted isolated copy directories (never model-controlled).
	ciInit := s.caseInsensitiveFS()
	for _, rawDir := range append(append([]string(nil), o.cfg.TrustedIsolatedCopyDirs...), req.TrustedIsolatedCopyDirs...) {
		if realDir, vErr := ValidateIsolatedCopyDir(req.Task.WorkspaceDir, rawDir, ciInit); vErr == nil {
			key := strings.TrimRight(filepath.ToSlash(filepath.Clean(realDir)), "/")
			if ciInit {
				key = strings.ToLower(key)
			}
			s.trustedIsolatedDirs[key] = true
		}
	}
	s.wireSuspensionAndReassemblyHooks()
	memCfg := req.MemoryConfig
	if memCfg == nil {
		memCfg = o.cfg.MemoryConfig
	}
	if memCfg != nil {
		mem, err := newMemorySessionState(rootCtx, *memCfg, req, clk, s.rootAuthorityProvider())
		if err != nil {
			_ = s.recordAudit(rootCtx, security.AuditEvent{Category: "MEMORY", Action: "MEM_MODE_SELECTION", Decision: "DENY", Reason: err.Error()})
			rootCancel()
			return s, OrchestrationResult{TraceID: req.TraceID, RootRunID: req.RootRunID, State: runtime.StateFailed, ExitReason: runtime.ExitFailed, ErrorMessage: err.Error()}
		}
		s.mem = mem
		if mem.guard != nil {
			s.cfg.AuditSink = runtime.NewWorkingMemoryRedactingAuditSink(s.cfg.AuditSink, mem.guard)
		}
		if err := s.recordAudit(rootCtx, security.AuditEvent{Category: "MEMORY", Action: "MEM_MODE_SELECTION", Decision: "ALLOW", Reason: mem.decision.Reason, Details: map[string]any{"mode": mem.decision.SelectedMode}}); err != nil {
			s.closeWorkingMemory()
			rootCancel()
			return s, OrchestrationResult{TraceID: req.TraceID, RootRunID: req.RootRunID, State: runtime.StateFailed, ExitReason: runtime.ExitFailed, ErrorMessage: err.Error()}
		}
	}

	o.mu.Lock()
	o.sessions[sessionID] = s
	o.mu.Unlock()

	// Derive Main Agent delegatable ceiling from latest three-party authority or task auth.
	delegatableCeiling := req.Task.DelegatableAuth
	if o.cfg.AuthorityProvider != nil {
		if chain, err := o.cfg.AuthorityProvider.CurrentAuthority(rootCtx, req.RootRunID); err == nil {
			delegatableCeiling = security.IntersectScopes(
				security.IntersectScopes(chain.ParentDelegatable, chain.UserGrant),
				chain.SystemCeiling,
			)
		}
	}

	mainPolicy := buildMainAgentEffectivePolicy(delegatableCeiling, routeMode)
	mainMemory := s.memoryRun(mainMemoryAuthority{s.rootAuthorityProvider()}, "", deadline)
	if s.mem != nil && s.mem.work != nil {
		mainPolicy.DirectExecutionPermissions.Grants = append(mainPolicy.DirectExecutionPermissions.Grants, security.FilterMemoryScope(delegatableCeiling).Grants...)
		mainPolicy.DirectExecutionPermissions = security.NormalizeScope(mainPolicy.DirectExecutionPermissions)
		mainPolicy.ContentDigest = security.ComputePolicyContentDigest(mainPolicy)
	}
	mainReg, mainTools, err := buildMainAgentRegistry(
		s.dispatchSubagentToolHandler,
		mainMemory.readArtifact(makeReadArtifactHandler(s.artifacts, func() *runtime.ManagedInstance {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.mainInst
		})),
	)
	if err != nil {
		s.closeWorkingMemory()
		s.expiryMgr.StopAll()
		rootCancel()
		return s, OrchestrationResult{
			TraceID:      req.TraceID,
			RootRunID:    req.RootRunID,
			RouteTaken:   "REJECTED",
			State:        runtime.StateFailed,
			ExitReason:   runtime.ExitFailed,
			ErrorMessage: fmt.Sprintf("build main agent registry failed: %v", err),
		}
	}

	mainRT := runtime.NewHeadlessRuntime(mainReg, o.mainProvider)
	mainRunReq := buildMainAgentRunRequest(req, mainReg, mainTools, mainPolicy, s.ledger, deadline, s.cfg)
	descriptors, kernelErr := mainMemory.configure(&mainRunReq.Kernel, s.cfg.ModelCatalog, s.cfg.AssemblerOpts.ExecutionModelRequirements())
	if kernelErr != nil {
		s.closeWorkingMemory()
		rootCancel()
		return s, OrchestrationResult{TraceID: req.TraceID, RootRunID: req.RootRunID, State: runtime.StateFailed, ExitReason: runtime.ExitFailed, ErrorMessage: kernelErr.Error()}
	}
	mainRunReq.Spec.Tools = append(mainRunReq.Spec.Tools, descriptors...)
	if s.mem != nil && s.mem.facts != nil {
		mainRunReq.ParentRunID = req.RootRunID
		mainRunReq.Kernel.CheckpointStore = s.cfg.CheckpointStore
		mainRunReq.Kernel.ApprovalMode = s.cfg.ApprovalMode
		mainRunReq.Kernel.ApprovalHandler = s.cfg.ApprovalHandler
		mainRunReq.Kernel.ApprovalTTL = s.cfg.ApprovalTTL
		mainRunReq.Kernel.LeaseTTL = s.cfg.LeaseTTL
	}
	s.mainRuntime, s.mainKernel = mainRT, mainRunReq.Kernel
	mainInst, err := mainRT.NewManagedInstance(rootCtx, mainRunReq)
	if err != nil {
		s.closeWorkingMemory()
		s.expiryMgr.StopAll()
		rootCancel()
		return s, OrchestrationResult{
			TraceID:      req.TraceID,
			RootRunID:    req.RootRunID,
			RouteTaken:   "REJECTED",
			State:        runtime.StateFailed,
			ExitReason:   runtime.ExitFailed,
			ErrorMessage: fmt.Sprintf("init main agent failed: %v", err),
		}
	}
	s.mu.Lock()
	s.mainInst = mainInst
	s.mainActive = true
	s.mu.Unlock()
	if s.mem != nil && s.mem.work != nil {
		s.armMemoryDeadline()
	}

	mainStart := clk.Now().UTC()
	mainRes := mainInst.Run(rootCtx)
	mainDur := clk.Now().UTC().Sub(mainStart)
	if mainDur < 0 {
		mainDur = 0
	}

	s.finishMainSegment(mainRes, mainDur)

	return s, s.finalizeResult(mainRes)
}

func (s *OrchestrationSession) finalizeResult(mainRes runtime.ExecutionResult) OrchestrationResult {
	if mainRes.State.IsTerminal() {
		s.closeWorkingMemory()
	}
	res := s.buildResultSnapshot()
	s.mu.Lock()
	routeMode := s.routeMode
	subCount := s.subagentsDispatched
	asmCalls := s.assemblyModelCalls
	asmFailed := s.assemblyFailed
	lastAsmErr := s.lastAssemblyErr
	cancelled := s.cancelled
	expired := s.rootExpired
	cancelReason := s.cancelReason
	s.mu.Unlock()

	if expired {
		s.closeWorkingMemory()
		res.State, res.ExitReason = runtime.StateTimedOut, runtime.ExitTimedOut
		return res
	}
	if cancelled {
		s.closeWorkingMemory()
		res.State = runtime.StateCancelled
		res.ExitReason = runtime.ExitCancelled
		res.ErrorCode = ErrCodeParentCancelled
		res.ErrorMessage = cancelReason
		return res
	}

	// RouteForceL2 guard (Spec F2 / AC2.3):
	// 1. If assembly failed and zero subagents ran, NEVER allow Main Agent to swallow error into L0 direct answer.
	if routeMode == RouteForceL2 && asmFailed && subCount == 0 && mainRes.State != runtime.StateWaitingSubagent {
		res.RouteTaken = "L2"
		res.State = runtime.StateFailed
		res.ExitReason = runtime.ExitFailed
		if lastAsmErr != nil {
			res.ErrorCode = string(lastAsmErr.Code)
			res.ErrorMessage = lastAsmErr.Message
		} else {
			res.ErrorCode = ErrCodeRouteForceL2Violation
			res.ErrorMessage = "dynamic assembly failed under FORCE_L2"
		}
		_ = s.recordAudit(context.Background(), security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "ORCH_FORCE_L2_ASSEMBLY_FAILED",
			Decision: "DENY",
			Reason:   res.ErrorMessage,
		})
		return res
	}

	// 2. If Main Agent answered directly under FORCE_L2 without dispatching any subagent -> ORCH_ROUTE_FORCE_L2_VIOLATION.
	if routeMode == RouteForceL2 && subCount == 0 && asmCalls == 0 && mainRes.State == runtime.StateCompleted {
		res.RouteTaken = "REJECTED"
		res.State = runtime.StateFailed
		res.ExitReason = runtime.ExitFailed
		res.ErrorCode = ErrCodeRouteForceL2Violation
		res.ErrorMessage = "FORCE_L2 requires at least one dynamic assembly and subagent dispatch; direct L0 answer rejected"
		_ = s.recordAudit(context.Background(), security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   ErrCodeRouteForceL2Violation,
			Decision: "DENY",
			Reason:   res.ErrorMessage,
		})
		return res
	}

	res.State = mainRes.State
	res.ExitReason = mainRes.ExitReason
	res.FinalText = mainRes.FinalText
	if mainRes.ErrorMessage != "" && res.ErrorMessage == "" {
		res.ErrorMessage = mainRes.ErrorMessage
	}
	if subCount == 0 && asmCalls == 0 {
		res.RouteTaken = "L0"
	} else {
		res.RouteTaken = "L2"
	}
	return res
}

func (s *OrchestrationSession) buildResultSnapshot() OrchestrationResult {
	clk := s.clock()
	now := clk.Now().UTC()

	s.mu.Lock()
	wall := now.Sub(s.startTime)
	if wall < 0 {
		wall = 0
	}
	cumExec := s.mainExecDuration + s.cumulativeSubExec
	subtasks := make(map[string]SubtaskStructuredResult, len(s.branches))
	var pendingApprs []PendingApprovalView
	var pendingEffects []PendingSideEffectView
	for id, br := range s.branches {
		cp := br.result
		cp.State = br.state
		cp.ReassemblyCount = br.reassemblyCount
		cp.PendingApproval = br.clonePendingApprovalLocked()
		cp.PendingSideEffect = br.clonePendingSideEffectLocked()
		cp.SourceTaint = br.taint.Clone()
		cp.ExecutedTools = append([]runtime.ExecutedToolRecord(nil), br.executedTools...)
		cp.AssemblyTraces = append([]assembly.AssemblyDecisionTrace(nil), br.assemblyTraces...)
		subtasks[id] = cp
		if br.state == SubtaskPendingApproval && cp.PendingApproval != nil {
			pendingApprs = append(pendingApprs, *cp.PendingApproval)
		}
		if cp.PendingSideEffect != nil && (br.state == SubtaskUncertainSideEffect || cp.PendingSideEffect.ParentCancelled) {
			pendingEffects = append(pendingEffects, *cp.PendingSideEffect)
		}
	}
	sort.Slice(pendingApprs, func(i, j int) bool { return pendingApprs[i].LogicalSubtaskID < pendingApprs[j].LogicalSubtaskID })
	sort.Slice(pendingEffects, func(i, j int) bool { return pendingEffects[i].LogicalSubtaskID < pendingEffects[j].LogicalSubtaskID })

	var mainTaint security.TaintState
	if s.mainInst != nil {
		mainTaint = s.mainInst.Taint()
	}
	asmTraces := append([]assembly.AssemblyDecisionTrace(nil), s.allAssemblyTraces...)
	asmCalls := s.assemblyModelCalls
	subDispatched := s.subagentsDispatched
	mainRes := s.mainRes
	if mainRes.PendingApproval != nil {
		pendingApprs = append(pendingApprs, PendingApprovalView{RunID: s.rootRunID, CheckpointSeq: mainRes.CheckpointSeq, Ticket: *mainRes.PendingApproval})
	}
	if mainRes.PendingIntent != nil {
		pendingEffects = append(pendingEffects, PendingSideEffectView{RunID: s.rootRunID, CheckpointSeq: mainRes.CheckpointSeq, Intent: *mainRes.PendingIntent, TaskExpired: s.rootExpired, ParentCancelled: s.cancelled})
	}
	s.mu.Unlock()

	mainU, asmU, execU, totalU := s.ledger.UsageBreakdown()
	routeTaken := "L0"
	if subDispatched > 0 || asmCalls > 0 {
		routeTaken = "L2"
	}

	metrics := s.mem.metrics()
	metrics.LastInjection = mainRes.MemoryMetrics.LastInjection
	metrics.ModelSelection = mainRes.MemoryMetrics.ModelSelection
	var memoryDecision *memory.MemoryMatchDecision
	if s.mem != nil {
		memoryDecision = &s.mem.decision
	}
	return OrchestrationResult{
		MemoryDecision: memoryDecision, MemoryMetrics: metrics,
		TraceID:             s.traceID,
		RootRunID:           s.rootRunID,
		RouteTaken:          routeTaken,
		State:               mainRes.State,
		ExitReason:          mainRes.ExitReason,
		FinalText:           mainRes.FinalText,
		ErrorMessage:        mainRes.ErrorMessage,
		Subtasks:            subtasks,
		PendingApprovals:    pendingApprs,
		PendingSideEffects:  pendingEffects,
		LingeringBranches:   s.writeRes.LingeringBranches(),
		MainUsage:           mainU,
		AssemblyUsage:       asmU,
		SubagentExecUsage:   execU,
		TotalUsage:          totalU,
		AssemblyModelCalls:  asmCalls,
		SubagentsDispatched: subDispatched,
		WallClockDuration:   wall,
		CumulativeExecTime:  cumExec,
		MainTaint:           mainTaint,
		BudgetSnapshot:      s.ledger.Snapshot(),
		AssemblyTraces:      asmTraces,
	}
}

func (s *OrchestrationSession) dispatchSubagentToolHandler(ctx context.Context, args map[string]any, _ registry.ToolExecutionContext) (registry.ToolOutput, error) {
	if s.routeMode == RouteForceL0 {
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   ErrCodeRouteForceL0Violation,
			Decision: "DENY",
			Reason:   "subagent dispatch forbidden under FORCE_L0",
		})
		return registry.ToolOutput{}, &OrchestrationError{
			Code:    ErrCodeRouteForceL0Violation,
			Message: "subagent dispatch forbidden under FORCE_L0",
		}
	}

	specs, err := parseDispatchSpecs(args)
	if err != nil {
		return registry.ToolOutput{}, &OrchestrationError{Code: ErrCodeDAGInvalid, Message: err.Error()}
	}
	for i := range specs {
		if strings.TrimSpace(specs[i].LogicalSubtaskID) == "" {
			specs[i].LogicalSubtaskID = fmt.Sprintf("sub-%03d", atomic.AddUint64(&globalOrchSeq, 1))
		}
	}

	s.mu.Lock()
	if s.cancelling || s.cancelled {
		s.mu.Unlock()
		return registry.ToolOutput{}, &OrchestrationError{Code: ErrCodeParentCancelled, Message: "session cancelled"}
	}
	existingStates := make(map[string]SubtaskState, len(s.branches))
	for id, br := range s.branches {
		existingStates[id] = br.state
	}
	s.mu.Unlock()

	if err := ValidateDispatchDAG(existingStates, specs); err != nil {
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   ErrCodeDAGInvalid,
			Decision: "DENY",
			Reason:   err.Error(),
		})
		return registry.ToolOutput{}, err
	}

	batchID := fmt.Sprintf("batch-%04d", atomic.AddUint64(&globalOrchSeq, 1))
	batch := &dispatchBatch{
		batchID:    batchID,
		subtaskIDs: make([]string, 0, len(specs)),
	}

	s.mu.Lock()
	for _, spec := range specs {
		initState := SubtaskQueued
		if len(spec.DependsOn) > 0 {
			initState = SubtaskBlockedByDeps
		}
		br := &subtaskBranch{
			spec:    spec,
			batchID: batchID,
			state:   initState,
			result: SubtaskStructuredResult{
				LogicalSubtaskID: spec.LogicalSubtaskID,
				State:            initState,
			},
		}
		s.branches[spec.LogicalSubtaskID] = br
		batch.subtaskIDs = append(batch.subtaskIDs, spec.LogicalSubtaskID)
	}
	s.batches[batchID] = batch
	s.activeBatchID = batchID
	s.mu.Unlock()

	// Drive ready waves until all subtasks in batch are either terminal or awaiting external approval/verification/resume.
	s.runReadyWaves(ctx, batchID)

	// Check if any branch in batch remains non-terminal -> pause Main Agent in StateWaitingSubagent.
	s.mu.Lock()
	var pendingIDs []string
	for _, id := range batch.subtaskIDs {
		if br := s.branches[id]; br != nil && !br.state.IsTerminal() {
			pendingIDs = append(pendingIDs, id)
		}
	}
	s.mu.Unlock()

	if len(pendingIDs) > 0 {
		return registry.ToolOutput{}, &runtime.WaitingSubagentError{
			BatchID:         batchID,
			PendingSubtasks: pendingIDs,
			Message:         fmt.Sprintf("subtask batch %s awaiting external coordination for %v", batchID, pendingIDs),
		}
	}

	out, mergedTaint := s.buildBatchToolOutput(batch)
	if s.mainInst != nil {
		s.mainInst.MergeExternalTaint(mergedTaint)
	}
	return out, nil
}

func (s *OrchestrationSession) isBranchSuspendedLocked(id string) bool {
	br := s.branches[id]
	if br == nil {
		return false
	}
	return br.state == SubtaskPendingApproval || br.state == SubtaskSuspended || br.state == SubtaskUncertainSideEffect
}

func (s *OrchestrationSession) notifySuspendedWriteHolderLocked() {
	for id, cancel := range s.writeWaitCancels {
		if cancel != nil {
			cancel()
		}
		delete(s.writeWaitCancels, id)
	}
}

func (s *OrchestrationSession) runReadyWaves(ctx context.Context, batchID string) {
	parked := make(map[string]bool)
	var parkedMu sync.Mutex
	for {
		// First cascade permanent upstream non-successes to DEPENDENCY_FAILED (0 executions).
		s.cascadeDependencyFailures(ctx, batchID)

		parkedMu.Lock()
		ready := s.collectReadyBranches(batchID, parked)
		parkedMu.Unlock()
		if len(ready) == 0 {
			return
		}

		var wg sync.WaitGroup
		var anyProgressed atomic.Bool
		for _, br := range ready {
			wg.Add(1)
			go func(b *subtaskBranch) {
				defer wg.Done()
				if s.executeSubtaskBranch(ctx, b) {
					anyProgressed.Store(true)
				} else {
					parkedMu.Lock()
					parked[b.spec.LogicalSubtaskID] = true
					parkedMu.Unlock()
				}
			}(br)
		}
		wg.Wait()

		// Update blocked-downstream lists on any UNCERTAIN_SIDE_EFFECT branches.
		s.refreshBlockedDownstreamViews()

		s.mu.Lock()
		stopped := s.cancelling || s.cancelled
		s.mu.Unlock()
		if stopped || !anyProgressed.Load() {
			return
		}
	}
}

func (s *OrchestrationSession) collectReadyBranches(batchID string, parked map[string]bool) []*subtaskBranch {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelling || s.cancelled {
		return nil
	}
	batch := s.batches[batchID]
	if batch == nil {
		return nil
	}
	var ready []*subtaskBranch
	for _, id := range batch.subtaskIDs {
		if parked[id] {
			continue
		}
		br := s.branches[id]
		if br == nil || br.dispatchClaimed || br.mergeInFlight || s.activeRuns[id] != nil {
			continue
		}
		if br.state != SubtaskQueued && br.state != SubtaskBlockedByDeps && br.state != SubtaskWaitingWriteLease {
			continue
		}
		allDone := true
		for _, dep := range br.spec.DependsOn {
			depBr := s.branches[dep]
			if depBr == nil || depBr.state != SubtaskCompleted {
				allDone = false
				break
			}
		}
		if allDone {
			br.dispatchClaimed = true
			br.state = SubtaskWaitingWriteLease
			ready = append(ready, br)
		}
	}
	return ready
}

func (s *OrchestrationSession) cascadeDependencyFailures(ctx context.Context, batchID string) {
	s.mu.Lock()
	states := make(map[string]SubtaskState, len(s.branches))
	deps := make(map[string][]string, len(s.branches))
	for id, br := range s.branches {
		states[id] = br.state
		deps[id] = br.spec.DependsOn
	}
	cascaded := CollectCascadeDependencyFailures(states, deps)
	var newlyCascaded []*subtaskBranch
	for _, id := range cascaded {
		br := s.branches[id]
		if br != nil && !br.state.IsTerminal() {
			br.state = SubtaskDependencyFailed
			br.result = SubtaskStructuredResult{
				LogicalSubtaskID: id,
				State:            SubtaskDependencyFailed,
				ExitReason:       runtime.ExitFailed,
				ErrorCode:        "ORCH_DEPENDENCY_FAILED",
				ErrorMessage:     "upstream logical subtask terminated permanently without succeeding",
			}
			newlyCascaded = append(newlyCascaded, br)
		}
	}
	s.mu.Unlock()

	for _, br := range newlyCascaded {
		s.releaseBranchTerminalResources(br)
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   "SUBTASK_DEPENDENCY_FAILED",
			Decision: "DENY",
			Reason:   "UPSTREAM_PERMANENT_NON_SUCCESS",
			Details: map[string]any{
				"logical_subtask_id": br.spec.LogicalSubtaskID,
				"depends_on":         br.spec.DependsOn,
			},
		})
	}
}

func (s *OrchestrationSession) refreshBlockedDownstreamViews() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, br := range s.branches {
		if br.pendingSideEffect == nil {
			continue
		}
		var blocked []string
		for otherID, other := range s.branches {
			if otherID == id || other.state != SubtaskBlockedByDeps {
				continue
			}
			for _, dep := range other.spec.DependsOn {
				if dep == id {
					blocked = append(blocked, otherID)
					break
				}
			}
		}
		sort.Strings(blocked)
		br.pendingSideEffect.BlockedDownstream = blocked
	}
}

func (s *OrchestrationSession) executeSubtaskBranch(ctx context.Context, br *subtaskBranch) bool {
	logicalID := br.spec.LogicalSubtaskID
	wsDir := s.req.Task.WorkspaceDir

	// Release dispatchClaimed strictly after any inner execution/merge segment cleanup completes (LIFO defer order).
	defer func() {
		s.mu.Lock()
		br.dispatchClaimed = false
		s.mu.Unlock()
	}()

	// Fast path: branch already completed isolated-copy execution and was parked waiting to acquire merge target reservation.
	// Atomically claim mergeInFlight under s.mu and enroll into SlotPool, cancel linearization, activeRuns, and exclusive exit cleanup!
	s.mu.Lock()
	hasPendingMerge := br.pendingMergeResult != nil
	mergeRunID := br.runID
	s.mu.Unlock()
	if hasPendingMerge {
		if err := s.slots.Acquire(s.rootCtx); err != nil {
			s.failBranchTerminal(br, SubtaskCancelled, runtime.ExitCancelled, ErrCodeParentCancelled, err.Error())
			return true
		}
		handle := newActiveRunHandle(logicalID, mergeRunID)
		s.mu.Lock()
		if s.cancelling || s.cancelled || s.rootCtx.Err() != nil {
			s.mu.Unlock()
			s.slots.Release()
			s.failBranchTerminal(br, SubtaskCancelled, runtime.ExitCancelled, ErrCodeParentCancelled, "cancelled before resumed merge")
			return true
		}
		if br.pendingMergeResult == nil || br.mergeInFlight || s.activeRuns[logicalID] != nil {
			s.mu.Unlock()
			s.slots.Release()
			return true
		}
		br.mergeInFlight = true
		br.state = SubtaskResuming
		s.activeRuns[logicalID] = handle
		s.mu.Unlock()

		defer func() {
			s.mu.Lock()
			wasLingering := br.lingering
			br.mergeInFlight = false
			if s.activeRuns[logicalID] == handle {
				delete(s.activeRuns, logicalID)
			}
			s.mu.Unlock()
			handle.finishSegment(func() { s.slots.Release() })
			s.purgeWorkingIfIdle()
			if wasLingering {
				s.releaseBranchTerminalResources(br)
				_ = s.recordAudit(context.Background(), security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   "ORCH_LINGERING_EXITED",
					Decision: "INFO",
					Reason:   "LINGERING_MERGE_EXECUTOR_CONFIRMED_EXITED",
					RunID:    mergeRunID,
					Details:  map[string]any{"logical_subtask_id": logicalID},
				})
			}
		}()

		return s.tryCompletePendingMerge(ctx, br)
	}

	// 1. Resolve canonical write targets (shared write targets vs isolated copy merge target).
	resolvedTargets, err := s.writeRes.ResolveTargets(wsDir, br.spec.WriteTargets)
	if err != nil {
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   ErrCodeWriteTargetInvalid,
			Decision: "DENY",
			Reason:   err.Error(),
			Details:  map[string]any{"logical_subtask_id": logicalID},
		})
		s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeWriteTargetInvalid, err.Error())
		return true
	}

	var isoSpec *WriteTargetSpec
	var isoTarget *CanonicalWriteTarget
	var validatedIsoDir string
	var managedIsoDir string
	var baselineDigests map[string]string
	ci := s.caseInsensitiveFS()
	for i := range br.spec.WriteTargets {
		wt := br.spec.WriteTargets[i]
		if wt.IsolatedCopy || strings.TrimSpace(wt.IsolatedCopyDir) != "" {
			cp := wt
			ct, rErr := s.writeRes.ResolveSingleTarget(wsDir, cp)
			if rErr != nil {
				_ = s.recordAudit(ctx, security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   ErrCodeWriteTargetInvalid,
					Decision: "DENY",
					Reason:   rErr.Error(),
					Details:  map[string]any{"logical_subtask_id": logicalID},
				})
				s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeWriteTargetInvalid, rErr.Error())
				return true
			}
			var realIso string
			if strings.TrimSpace(cp.IsolatedCopyDir) != "" {
				var vErr error
				realIso, vErr = ValidateIsolatedCopyDir(wsDir, cp.IsolatedCopyDir, ci)
				if vErr != nil {
					_ = s.recordAudit(ctx, security.AuditEvent{
						Category: "ORCHESTRATION",
						Action:   ErrCodeIsolatedCopyInvalid,
						Decision: "DENY",
						Reason:   vErr.Error(),
						Details:  map[string]any{"logical_subtask_id": logicalID, "isolated_copy_dir": cp.IsolatedCopyDir},
					})
					s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeIsolatedCopyInvalid, vErr.Error())
					return true
				}
				if !s.isTrustedIsolatedCopyDir(realIso) {
					msg := fmt.Sprintf("external isolated copy dir %q is not orchestrator-created or pre-registered by trusted caller", cp.IsolatedCopyDir)
					_ = s.recordAudit(ctx, security.AuditEvent{
						Category: "ORCHESTRATION",
						Action:   ErrCodeIsolatedCopyInvalid,
						Decision: "DENY",
						Reason:   msg,
						Details:  map[string]any{"logical_subtask_id": logicalID, "isolated_copy_dir": cp.IsolatedCopyDir},
					})
					s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeIsolatedCopyInvalid, msg)
					return true
				}
			} else {
				var cErr error
				realIso, cErr = CreateManagedIsolatedCopyDir(wsDir, ct.CanonicalPath, ci)
				if cErr != nil {
					_ = s.recordAudit(ctx, security.AuditEvent{
						Category: "ORCHESTRATION",
						Action:   ErrCodeIsolatedCopyInvalid,
						Decision: "DENY",
						Reason:   cErr.Error(),
						Details:  map[string]any{"logical_subtask_id": logicalID},
					})
					s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeIsolatedCopyInvalid, cErr.Error())
					return true
				}
				managedIsoDir = realIso
			}
			if claimErr := s.claimIsolatedCopyDir(logicalID, realIso); claimErr != nil {
				if managedIsoDir != "" {
					_ = os.RemoveAll(managedIsoDir)
				}
				_ = s.recordAudit(ctx, security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   ErrCodeIsolatedCopyInvalid,
					Decision: "DENY",
					Reason:   claimErr.Error(),
					Details:  map[string]any{"logical_subtask_id": logicalID, "isolated_copy_dir": realIso},
				})
				s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeIsolatedCopyInvalid, claimErr.Error())
				return true
			}
			targetAbs := filepath.Join(wsDir, filepath.FromSlash(ct.CanonicalPath))
			digests, snapErr := SnapshotDirectoryDigests(targetAbs)
			if snapErr != nil {
				s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeWriteTargetInvalid, snapErr.Error())
				return true
			}
			cp.IsolatedCopyDir = realIso
			isoSpec = &cp
			isoTarget = &ct
			validatedIsoDir = realIso
			baselineDigests = digests
			break
		}
	}

	// 2. Acquire shared write reservations BEFORE budget reservation or assembly.
	//    In WriteConflictQueue mode, if the overlapping holder has asynchronously suspended
	//    (PENDING_TOOL_APPROVAL / SUSPENDED / UNCERTAIN_SIDE_EFFECT), park cleanly in
	//    SubtaskWaitingWriteLease so RunTask can return WAITING_SUBAGENT without deadlocking.
	if len(resolvedTargets) > 0 {
		for {
			if s.cfg.WriteConflictPolicy != WriteConflictReject {
				if conflictOwner, hasConflict := s.writeRes.ConflictOwner(logicalID, resolvedTargets); hasConflict {
					s.mu.Lock()
					holderSuspended := s.isBranchSuspendedLocked(conflictOwner)
					if holderSuspended {
						br.state = SubtaskWaitingWriteLease
						br.result.State = SubtaskWaitingWriteLease
					}
					s.mu.Unlock()
					if holderSuspended {
						return false
					}
				}
			}

			waitCtx, waitCancel := context.WithCancel(s.rootCtx)
			s.mu.Lock()
			s.writeWaitCancels[logicalID] = waitCancel
			s.mu.Unlock()

			acqErr := s.writeRes.Acquire(waitCtx, logicalID, resolvedTargets, s.cfg.WriteConflictPolicy)

			s.mu.Lock()
			delete(s.writeWaitCancels, logicalID)
			s.mu.Unlock()
			waitCancel()

			if acqErr == nil {
				break
			}
			if errors.Is(acqErr, context.Canceled) && s.rootCtx.Err() == nil && s.cfg.WriteConflictPolicy != WriteConflictReject {
				// Woken because a holder suspended; loop to re-check ConflictOwner.
				continue
			}
			if errors.Is(acqErr, ErrWriteConflict) {
				_ = s.recordAudit(ctx, security.AuditEvent{
					Category: "ORCHESTRATION",
					Action:   ErrCodeWriteConflict,
					Decision: "DENY",
					Reason:   acqErr.Error(),
					Details:  map[string]any{"logical_subtask_id": logicalID},
				})
				s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, ErrCodeWriteConflict, acqErr.Error())
				return true
			}
			s.failBranchTerminal(br, SubtaskCancelled, runtime.ExitCancelled, ErrCodeParentCancelled, acqErr.Error())
			return true
		}
	}

	// 3. Atomically reserve budget BEFORE any assembly model call (Spec F4 / AC5.1).
	allocatedBudget, err := s.ledger.ReserveSubtask(logicalID, br.spec.Budget)
	if err != nil {
		s.writeRes.Release(logicalID)
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   ErrCodeBudgetInsufficient,
			Decision: "DENY",
			Reason:   err.Error(),
			Details:  map[string]any{"logical_subtask_id": logicalID},
		})
		s.failBranchTerminal(br, SubtaskFailed, runtime.ExitBudgetExceeded, ErrCodeBudgetInsufficient, err.Error())
		return true
	}

	s.mu.Lock()
	br.resolvedTargets = resolvedTargets
	br.allocatedBudget = allocatedBudget
	br.isolatedCopySpec = isoSpec
	br.isolatedTarget = isoTarget
	br.validatedIsolatedDir = validatedIsoDir
	br.managedIsolatedDir = managedIsoDir
	br.baselineDigests = baselineDigests
	br.state = SubtaskWaitingSlot
	s.mu.Unlock()

	// 4. Acquire bounded concurrency slot (FIFO, cancel-aware).
	if err := s.slots.Acquire(s.rootCtx); err != nil {
		s.failBranchTerminal(br, SubtaskCancelled, runtime.ExitCancelled, ErrCodeParentCancelled, err.Error())
		return true
	}

	// 5. Unified cancel/resume linearization boundary: register activeRunHandle under s.mu before launching work.
	runID := fmt.Sprintf("%s-%s-r1", s.rootRunID, logicalID)
	handle := newActiveRunHandle(logicalID, runID)

	s.mu.Lock()
	if s.cancelling || s.cancelled || s.rootCtx.Err() != nil {
		s.mu.Unlock()
		s.slots.Release()
		s.failBranchTerminal(br, SubtaskCancelled, runtime.ExitCancelled, ErrCodeParentCancelled, "cancelled before start")
		return true
	}
	br.runID = runID
	br.runAttempt = 1
	br.state = SubtaskAssembling
	s.activeRuns[logicalID] = handle
	s.mu.Unlock()

	defer func() {
		// Release ONLY SlotPool slot via segmentOnce, then remove from activeRuns if still our handle, then handle lingering exit cleanup if needed.
		s.mu.Lock()
		wasLingering := br.lingering
		if s.activeRuns[logicalID] == handle {
			delete(s.activeRuns, logicalID)
		}
		s.mu.Unlock()
		handle.finishSegment(func() { s.slots.Release() })
		s.purgeWorkingIfIdle()
		if wasLingering {
			s.releaseBranchTerminalResources(br)
			_ = s.recordAudit(context.Background(), security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   "ORCH_LINGERING_EXITED",
				Decision: "INFO",
				Reason:   "LINGERING_EXECUTOR_CONFIRMED_EXITED",
				RunID:    runID,
				Details:  map[string]any{"logical_subtask_id": logicalID},
			})
		}
	}()

	// 6. Execute assembly + SubAgent run (may loop once on UNDER_PROVISIONED auto-reassembly).
	s.assembleAndRunSubtask(s.rootCtx, br, nil, "")

	s.mu.Lock()
	parkedForMerge := br.state == SubtaskWaitingWriteLease && br.pendingMergeResult != nil
	s.mu.Unlock()
	return !parkedForMerge
}

func (s *OrchestrationSession) assembleAndRunSubtask(ctx context.Context, br *subtaskBranch, forcedCaps []string, handoffPrompt string) {
	logicalID := br.spec.LogicalSubtaskID
	clk := s.clock()
	segStart := clk.Now().UTC()

	// Build scoped AuthorityProvider clamped to narrowed scope and held write reservations
	// (or strictly to "." inside the orchestrator-validated physically disjoint isolated copy workspace).
	isIsolatedCopy := br.isolatedCopySpec != nil && br.isolatedTarget != nil && br.validatedIsolatedDir != ""
	var scopedAuth runtime.AuthorityProvider
	if isIsolatedCopy {
		scopedAuth = NewIsolatedCopyAuthorityProvider(s.subtaskMemoryAuthority(br), br.spec.NarrowedScope, *br.isolatedTarget)
	} else {
		scopedAuth = NewScopedSubtaskAuthorityProvider(s.subtaskMemoryAuthority(br), br.spec.NarrowedScope, br.resolvedTargets, true)
	}
	authChain, authErr := scopedAuth.CurrentAuthority(ctx, br.runID)
	if authErr != nil {
		s.failBranchTerminal(br, SubtaskFailed, runtime.ExitPolicyDeniedAll, "SEC_AUTHORITY_ERROR", authErr.Error())
		return
	}
	clampedAuth := security.IntersectScopes(
		security.IntersectScopes(authChain.ParentDelegatable, authChain.UserGrant),
		authChain.SystemCeiling,
	)

	// Subtask deadline is strictly <= root deadline.
	subtaskDeadline := s.deadline
	if br.allocatedBudget.TimeoutDuration > 0 {
		cand := clk.Now().UTC().Add(br.allocatedBudget.TimeoutDuration)
		if cand.Before(subtaskDeadline) {
			subtaskDeadline = cand
		}
	}
	if !clk.Now().UTC().Before(subtaskDeadline) {
		s.failBranchTerminal(br, SubtaskTimedOut, runtime.ExitTimedOut, "RT_TIMEOUT", "subtask deadline already reached")
		return
	}

	subWorkspace := s.req.Task.WorkspaceDir
	if isIsolatedCopy {
		subWorkspace = br.validatedIsolatedDir
	}

	goal := br.spec.Goal
	if handoffPrompt != "" {
		goal = handoffPrompt
	}

	subTask := runtime.TaskSpec{
		TaskID:              fmt.Sprintf("%s:%s", s.req.Task.TaskID, logicalID),
		Goal:                goal,
		WorkspaceSnapshotID: s.req.Task.WorkspaceSnapshotID,
		WorkspaceDir:        subWorkspace,
		DelegatableAuth:     clampedAuth,
		Budget:              br.allocatedBudget,
	}

	// Dynamic Assembly (L2) under SubtaskModelGuard (jsonMode=true).
	asmOpts := s.cfg.AssemblerOpts
	if s.cfg.ModelCatalog != nil {
		asmOpts.ModelProviderCatalog = s.cfg.ModelCatalog
	}
	asmOpts.ModelBudgetGuard = s.ledger.SubtaskModelGuard(logicalID)
	asmOpts.Clock = clk
	asmOpts.PolicyEngine = s.cfg.PolicyEngine
	asmOpts.Authority = &authChain
	if len(forcedCaps) > 0 {
		asmOpts.ForcedCapabilities = append([]string(nil), forcedCaps...)
	}

	asmProvider := s.orch.mainProvider
	if s.cfg.AssemblyProvider != nil {
		if p := s.cfg.AssemblyProvider(logicalID, br.runAttempt); p != nil {
			asmProvider = p
		}
	}
	asmCallCountBefore := providerCallCount(asmProvider)

	asm := assembly.NewAssemblerWithOptions(s.orch.businessReg, asmProvider, s.cfg.EnvCapabilities, s.cfg.TopK, asmOpts)
	outcome := asm.Assemble(ctx, subTask, s.req.ModelParams, s.req.SubSystemPrompt)
	asmCallsDelta := providerCallCount(asmProvider) - asmCallCountBefore
	if asmCallsDelta < 0 {
		asmCallsDelta = 0
	}

	s.mu.Lock()
	s.assemblyModelCalls += asmCallsDelta
	br.assemblyTraces = append(br.assemblyTraces, outcome.Trace)
	s.allAssemblyTraces = append(s.allAssemblyTraces, outcome.Trace)
	s.mu.Unlock()

	if outcome.Err != nil {
		if outcome.Trace.FailedStage == "ASSEMBLY_MODEL_TIER" || outcome.Trace.FailedStage == "EXECUTION_MODEL_TIER" {
			_ = s.recordAudit(ctx, security.AuditEvent{
				RunID: br.runID, Category: "MODEL", Action: "MODEL_TIER_SELECTION", Decision: "DENY",
				Reason: outcome.Err.Message, Details: map[string]any{
					"stage": outcome.Trace.FailedStage, "assembly_selection": outcome.Trace.AssemblyModelSelection,
					"execution_selection": outcome.Trace.ModelSelection,
				},
			})
		}
		s.mu.Lock()
		s.assemblyFailed = true
		s.lastAssemblyErr = outcome.Err
		s.mu.Unlock()
		// Immediate refund of unused subtask reservation on assembly failure (AC5.3)!
		s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, string(outcome.Err.Code), outcome.Err.Message)
		return
	}

	// Pre-dispatch admission gate: reject ANY selected filesystem write tool whose handler is NOT ScopedWriteAdapted (AC4 / N1)!
	for _, desc := range outcome.Spec.Tools {
		if descriptorHasFSWrite(desc) && !s.orch.businessReg.IsScopedWriteAdapted(desc.Ref()) {
			msg := fmt.Sprintf("shared write tool %q is not adapted to ScopedFileWriter", desc.Ref())
			_ = s.recordAudit(ctx, security.AuditEvent{
				Category: "ORCHESTRATION",
				Action:   ErrCodeUnadaptedWriteHandler,
				Decision: "DENY",
				Reason:   msg,
				ToolID:   desc.ComponentID,
				RunID:    br.runID,
				Details:  map[string]any{"logical_subtask_id": logicalID, "tool_ref": desc.Ref()},
			})
			s.failBranchTerminal(br, SubtaskFailed, runtime.ExitPolicyDeniedAll, ErrCodeUnadaptedWriteHandler, msg)
			return
		}
	}

	// Compute inherited monotonic taint: MainAgent.Taint ∪ upstream DependsOn taint ∪ InputArtifactRefs taint ∪ prior branch taint.
	inheritedTaint := s.collectInheritedTaint(br)

	// Build trusted task capability constraints for UNDER_PROVISIONED verification.
	expectedCaps := make([]string, 0, len(br.spec.RequiredCapabilities)+len(outcome.Trace.Requirements.RequiredCapabilities)+len(forcedCaps))
	expectedCaps = append(expectedCaps, br.spec.RequiredCapabilities...)
	expectedCaps = append(expectedCaps, outcome.Trace.Requirements.RequiredCapabilities...)
	expectedCaps = append(expectedCaps, forcedCaps...)
	vocabMap := make(map[string]bool)
	for _, c := range s.orch.businessReg.ListEffectiveCapabilities() {
		vocabMap[strings.ToLower(strings.TrimSpace(c))] = true
	}

	subProvider := s.orch.mainProvider
	if s.cfg.SubagentProvider != nil {
		if p := s.cfg.SubagentProvider(logicalID, br.runAttempt); p != nil {
			subProvider = p
		}
	}
	var hooks *runtime.RuntimeFaultHooks
	if s.cfg.SubagentFaultHooks != nil {
		hooks = s.cfg.SubagentFaultHooks(logicalID, br.runAttempt)
	} else {
		hooks = s.cfg.FaultHooks
	}

	// Enforce remaining subtask budget from ledger for this run segment.
	remBudget, _ := s.ledger.SubtaskRemaining(logicalID)
	subTask.Budget = remBudget

	s.mu.Lock()
	br.scopedAuthProvider = scopedAuth
	br.state = SubtaskRunning
	br.taint = inheritedTaint.Clone()
	s.subagentsDispatched++
	s.mu.Unlock()

	if s.cfg.OnSubagentEnter != nil {
		s.cfg.OnSubagentEnter(logicalID, br.runAttempt)
	}
	defer func() {
		if s.cfg.OnSubagentExit != nil {
			s.cfg.OnSubagentExit(logicalID, br.runAttempt)
		}
	}()

	holderID := fmt.Sprintf("sub-holder-%s-%d", br.runID, clk.Now().UnixNano())
	subRT := runtime.NewHeadlessRuntime(s.orch.businessReg, subProvider)
	subReq := runtime.ManagedRunRequest{
		RunID:            br.runID,
		HolderID:         holderID,
		TraceID:          s.traceID,
		ParentRunID:      s.rootRunID,
		LogicalSubtaskID: logicalID,
		DelegationDepth:  1,
		InitialTaint:     inheritedTaint,
		ModelBudgetGuard: s.ledger.SubtaskModelGuard(logicalID),
		UnderProvisioned: &runtime.UnderProvisionedConfig{
			Enabled:                   true,
			LogicalSubtaskID:          logicalID,
			TaskExpectedCapabilities:  expectedCaps,
			AllowedCapabilityPrefixes: append([]string(nil), br.spec.AllowedCapabilityPrefixes...),
			RegistryCapabilityVocab:   vocabMap,
			ArtifactVerifier:          s.artifacts,
		},
		DeadlineOverride: &subtaskDeadline,
		Task:             subTask,
		Spec:             *outcome.Spec,
		Policy:           *outcome.Policy,
		AssemblyUsage:    outcome.Trace.AssemblyUsage,
		AssemblyDuration: outcome.Trace.AssemblyDuration,
		SuspendAfterStep: br.spec.SuspendAfterStep,
		Kernel: runtime.SecurityKernelConfig{
			PolicyEngine:              s.cfg.PolicyEngine,
			TaintEngine:               s.cfg.TaintEngine,
			AuditSink:                 s.cfg.AuditSink,
			CheckpointStore:           s.cfg.CheckpointStore,
			AuthorityProvider:         scopedAuth,
			ApprovalHandler:           s.cfg.ApprovalHandler,
			ApprovalMode:              s.cfg.ApprovalMode,
			ApprovalTTL:               s.cfg.ApprovalTTL,
			LeaseTTL:                  s.cfg.LeaseTTL,
			Clock:                     clk,
			FaultHooks:                hooks,
			ToolQuotaCommitter:        s.ledger.SubtaskToolQuotaCommitter(logicalID),
			CaseInsensitiveFS:         s.cfg.CaseInsensitiveFS,
			RequireScopedWriteHandler: true,
			ArtifactRegistrar:         s.makeSubtaskArtifactRegistrar(br),
		},
	}

	memoryRun := s.memoryRun(scopedAuth, logicalID, subtaskDeadline)
	descriptors, kernelErr := memoryRun.configure(&subReq.Kernel, s.cfg.ModelCatalog, asmOpts.ExecutionModelRequirements())
	if kernelErr != nil {
		s.failBranchTerminal(br, SubtaskFailed, runtime.ExitFailed, "MEM_KERNEL_UNAVAILABLE", kernelErr.Error())
		return
	}
	if len(descriptors) > 0 {
		memoryScope := security.FilterMemoryScope(clampedAuth)
		subReq.Policy.DirectExecutionPermissions.Grants = append(subReq.Policy.DirectExecutionPermissions.Grants, memoryScope.Grants...)
		subReq.Policy.DirectExecutionPermissions = security.NormalizeScope(subReq.Policy.DirectExecutionPermissions)
		subReq.Policy.ContentDigest = security.ComputePolicyContentDigest(subReq.Policy)
		for _, desc := range descriptors {
			if desc.ComponentID == PrimitiveReadArtifact && len(memoryScope.Grants) > 0 {
				subReq.Spec.Tools = append(subReq.Spec.Tools, desc)
				continue
			}
			for _, permission := range desc.SecurityManifest.PermissionsRequired {
				if _, ok := security.ScopeHasGrant(memoryScope, permission.Domain, permission.Action); ok {
					subReq.Spec.Tools = append(subReq.Spec.Tools, desc)
					break
				}
			}
		}
	}

	s.mu.Lock()
	br.memoryKernel = subReq.Kernel
	s.mu.Unlock()
	runRes := subRT.RunManaged(ctx, subReq)
	segDur := clk.Now().UTC().Sub(segStart)
	if segDur < 0 {
		segDur = 0
	}

	// Reconcile dispatched tool calls for both checkpointed and non-checkpointed runs.
	s.ledger.SubtaskToolQuotaCommitter(logicalID).ReconcileRunToolCalls(br.runID, runRes.ToolCallsDispatched)

	s.mu.Lock()
	br.execDuration += segDur
	s.cumulativeSubExec += segDur
	br.lastCheckpointSeq = runRes.CheckpointSeq
	br.lastHolderID = holderID
	br.lastFencingToken = runRes.FencingToken
	br.taint = mergeTaintStates(br.taint, runRes.Taint)
	if len(runRes.ExecutedTools) > 0 {
		br.executedTools = append(br.executedTools, runRes.ExecutedTools...)
	}
	s.mu.Unlock()

	s.handleSubtaskExecutionReturn(ctx, br, runRes)
}

// handleSubtaskExecutionReturn routes the result of a SubAgent segment:
// CRITICAL PRE-SETTLEMENT CHECK: any return carrying PendingIntent != nil (Crash Window 2/3)
// MUST NOT be settled as FAILED; it is intercepted and routed to handlePendingIntentFaultReturn!
func (s *OrchestrationSession) handleSubtaskExecutionReturn(ctx context.Context, br *subtaskBranch, runRes runtime.ExecutionResult) {
	logicalID := br.spec.LogicalSubtaskID

	// 1. PRE-SETTLEMENT INTERCEPT: Fault return carrying unresolved PendingIntent (Crash Window 2 or Window 3).
	if runRes.PendingIntent != nil {
		if s.onPendingIntentFault != nil {
			s.onPendingIntentFault(ctx, br, runRes)
			return
		}
		// Fallback if hook unset: retain write reservation & budget, mark SubtaskUncertainSideEffect.
		s.mu.Lock()
		br.state = SubtaskUncertainSideEffect
		br.pendingSideEffect = &PendingSideEffectView{
			LogicalSubtaskID: logicalID,
			RunID:            br.runID,
			CheckpointSeq:    runRes.CheckpointSeq,
			Intent:           *runRes.PendingIntent,
			TaskExpired:      runRes.TaskExpired,
		}
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
		s.notifySuspendedWriteHolderLocked()
		s.mu.Unlock()
		return
	}

	// 2. Pending Human Approval: retain write reservation & budget; release ONLY SlotPool (done by caller defer); arm expiry timer.
	if runRes.State == runtime.StatePendingToolApproval && runRes.PendingApproval != nil {
		s.mu.Lock()
		br.state = SubtaskPendingApproval
		br.pendingApproval = &PendingApprovalView{
			LogicalSubtaskID: logicalID,
			RunID:            br.runID,
			CheckpointSeq:    runRes.CheckpointSeq,
			Ticket:           *runRes.PendingApproval,
		}
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
		s.notifySuspendedWriteHolderLocked()
		s.mu.Unlock()
		if s.onArmApprovalExpiry != nil {
			s.onArmApprovalExpiry(br, *runRes.PendingApproval)
		}
		return
	}

	// 3. Voluntary Suspension: retain write reservation & budget; release ONLY SlotPool.
	if runRes.State == runtime.StateSuspended {
		s.mu.Lock()
		br.state = SubtaskSuspended
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
		s.notifySuspendedWriteHolderLocked()
		s.mu.Unlock()
		return
	}

	// 4. UNDER_PROVISIONED: attempt single auto-reassembly per logical subtask (T11b).
	if runRes.State == runtime.StateUnderProvisioned && runRes.UnderProvisioned != nil {
		if s.onUnderProvisioned != nil && s.onUnderProvisioned(ctx, br, runRes) {
			return
		}
		// Reassembly exhausted or unsatisfied: retain verified artifacts & traces, settle terminal.
		s.mu.Lock()
		br.state = SubtaskUnderProvisioned
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
		br.result.UnderProvisioned = runRes.UnderProvisioned
		if br.reassemblyCount >= s.cfg.MaxAutoReassemblies {
			br.result.ErrorCode = ErrCodeReassemblyExhausted
		}
		s.mu.Unlock()
		s.releaseBranchTerminalResources(br)
		return
	}

	// 5. Completed + Isolated Copy Merge: park cleanly if target holder is suspended, or acquire merge target reservation,
	//    merge serially, and ALWAYS preserve pending-merge artifact refs on conflict/rejection (AC4.4).
	if runRes.State == runtime.StateCompleted && br.isolatedCopySpec != nil && br.isolatedTarget != nil {
		cp := runRes
		s.mu.Lock()
		br.pendingMergeResult = &cp
		s.mu.Unlock()
		s.tryCompletePendingMerge(ctx, br)
		return
	}

	// 6. Confirmed terminal state: settle write reservation & budget ONCE!
	finalState := mapRuntimeTerminalState(runRes.State)
	s.mu.Lock()
	br.state = finalState
	br.pendingApproval = nil
	br.pendingSideEffect = nil
	br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
	s.mu.Unlock()

	s.releaseBranchTerminalResources(br)
}

// tryCompletePendingMerge attempts to acquire the merge target reservation and execute serial single-file merge.
// Returns false if parked in SubtaskWaitingWriteLease because the overlapping target holder is currently suspended
// (allowing RunTask to return WAITING_SUBAGENT with the holder's approval ticket immediately without deadlocking).
func (s *OrchestrationSession) tryCompletePendingMerge(ctx context.Context, br *subtaskBranch) bool {
	logicalID := br.spec.LogicalSubtaskID
	s.mu.Lock()
	if br.pendingMergeResult == nil || br.isolatedTarget == nil || br.validatedIsolatedDir == "" {
		s.mu.Unlock()
		return true
	}
	runRes := *br.pendingMergeResult
	isoTarget := *br.isolatedTarget
	isoDir := br.validatedIsolatedDir
	baseline := br.baselineDigests
	branchTaint := br.taint.Clone()
	runID := br.runID
	s.mu.Unlock()

	mergeOwner := logicalID + ":merge"
	targets := []CanonicalWriteTarget{isoTarget}

	for {
		if s.cfg.WriteConflictPolicy != WriteConflictReject {
			if conflictOwner, hasConflict := s.writeRes.ConflictOwner(mergeOwner, targets); hasConflict {
				s.mu.Lock()
				holderSuspended := s.isBranchSuspendedLocked(conflictOwner)
				if holderSuspended {
					br.state = SubtaskWaitingWriteLease
					br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
					br.result.State = SubtaskWaitingWriteLease
				}
				s.mu.Unlock()
				if holderSuspended {
					return false
				}
			}
		}

		waitCtx, waitCancel := context.WithCancel(s.rootCtx)
		s.mu.Lock()
		s.writeWaitCancels[mergeOwner] = waitCancel
		s.mu.Unlock()

		acqErr := s.writeRes.AcquireForMerge(waitCtx, mergeOwner, isoTarget, s.cfg.WriteConflictPolicy)

		s.mu.Lock()
		delete(s.writeWaitCancels, mergeOwner)
		s.mu.Unlock()
		waitCancel()

		if acqErr == nil {
			break
		}
		if errors.Is(acqErr, context.Canceled) && s.rootCtx.Err() == nil && s.cfg.WriteConflictPolicy != WriteConflictReject {
			// Woken because a write holder transitioned to suspended; re-check ConflictOwner.
			continue
		}
		code := ErrCodeWriteConflict
		if !errors.Is(acqErr, ErrWriteConflict) {
			code = ErrCodeParentCancelled
		}
		// Preserve pending-merge artifact refs BEFORE failing under WriteConflictReject (AC4.4)!
		pendingRefs, _ := RegisterPendingMergeArtifacts(s.artifacts, logicalID, runID, isoDir, baseline, branchTaint)
		_ = s.recordAudit(ctx, security.AuditEvent{
			Category: "ORCHESTRATION",
			Action:   code,
			Decision: "DENY",
			Reason:   acqErr.Error(),
			RunID:    runID,
			Details:  map[string]any{"logical_subtask_id": logicalID, "pending_artifacts": pendingRefs},
		})
		s.mu.Lock()
		br.pendingMergeResult = nil
		br.state = SubtaskFailed
		if code == ErrCodeParentCancelled {
			br.state = SubtaskCancelled
		}
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
		br.result.State = br.state
		br.result.ExitReason = runtime.ExitFailed
		if br.state == SubtaskCancelled {
			br.result.ExitReason = runtime.ExitCancelled
		}
		br.result.ErrorCode = code
		br.result.ErrorMessage = acqErr.Error()
		br.result.ArtifactRefs = append(br.result.ArtifactRefs, pendingRefs...)
		s.mu.Unlock()
		s.releaseBranchTerminalResources(br)
		return true
	}

	mergedRefs, mergeErr := s.cfg.IsolatedCopyMerger.MergeSerial(s.rootCtx, MergeSerialRequest{
		WorkspaceDir:      s.req.Task.WorkspaceDir,
		IsolatedCopyDir:   isoDir,
		TargetRelDir:      isoTarget.CanonicalPath,
		LogicalSubtaskID:  logicalID,
		RunID:             runID,
		TraceID:           s.traceID,
		Deadline:          s.deadline,
		Clock:             s.clock(),
		AuthorityProvider: s.rootAuthorityProvider(),
		PolicyEngine:      s.cfg.PolicyEngine,
		AuditSink:         s.cfg.AuditSink,
		ArtifactStore:     s.artifacts,
		BaselineDigests:   baseline,
		SourceTaint:       branchTaint,
		CaseInsensitiveFS: s.caseInsensitiveFS(),
	})
	s.writeRes.Release(mergeOwner)
	if mergeErr != nil {
		code := ErrCodeMergeConflict
		var oe *OrchestrationError
		if errors.As(mergeErr, &oe) && oe.Code != "" {
			code = oe.Code
		}
		s.mu.Lock()
		wasLingering := br.lingering
		br.pendingMergeResult = nil
		if !wasLingering {
			br.state = SubtaskFailed
			br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
			br.result.State = SubtaskFailed
			br.result.ExitReason = runtime.ExitFailed
			br.result.ErrorCode = code
			br.result.ErrorMessage = mergeErr.Error()
			br.result.ArtifactRefs = append(br.result.ArtifactRefs, mergedRefs...)
		}
		s.mu.Unlock()
		if !wasLingering {
			s.releaseBranchTerminalResources(br)
		}
		return true
	}

	// Replace raw relative refs from isolated copy with authoritative registered merged artifact refs.
	if len(mergedRefs) > 0 {
		runRes.ArtifactRefs = mergedRefs
	}
	s.mu.Lock()
	wasLingering := br.lingering
	br.pendingMergeResult = nil
	if !wasLingering {
		br.state = SubtaskCompleted
		br.pendingApproval = nil
		br.pendingSideEffect = nil
		br.result = s.buildSubtaskStructuredResultLocked(br, runRes)
	}
	s.mu.Unlock()
	if !wasLingering {
		s.releaseBranchTerminalResources(br)
	}
	return true
}

// makeSubtaskArtifactRegistrar returns a controlled artifact registrar that safely reads tool-produced
// workspace files through handle-pinned ScopedFileWriter.OpenValidatedReadOnly and registers them into
// s.artifacts with logicalSubtaskID ownership, SHA-256 digest, and current instance taint (AC6.3 / AC8.4).
func (s *OrchestrationSession) makeSubtaskArtifactRegistrar(br *subtaskBranch) func(ctx context.Context, runID, workspaceDir, rawRef string, currentTaint security.TaintState) (string, error) {
	logicalID := br.spec.LogicalSubtaskID
	ci := s.caseInsensitiveFS()
	return func(_ context.Context, runID, workspaceDir, rawRef string, currentTaint security.TaintState) (string, error) {
		trimmed := strings.TrimSpace(rawRef)
		if trimmed == "" {
			return "", fmt.Errorf("empty artifact ref")
		}
		// Existing artifact ID fast path: MUST verify BOTH ownership AND SHA-256 content integrity (never existence alone!).
		if _, exists := s.artifacts.GetRecord(trimmed); exists {
			if err := s.artifacts.VerifyOwnedArtifact(logicalID, trimmed); err != nil {
				return "", err
			}
			return trimmed, nil
		}
		canonRel, canonKey, absReal, err := runtime.ResolveRealPathUnderRoot(workspaceDir, trimmed, ci)
		if err != nil {
			return "", err
		}
		writer := runtime.NewScopedFileWriter(
			workspaceDir,
			[]string{"."},
			map[string]registry.ValidatedWriteTarget{
				"path": {ParamName: "path", CanonicalRel: canonRel, CanonicalKey: canonKey, AbsRealPath: absReal},
			},
			ci,
			nil,
		)
		f, err := writer.OpenValidatedReadOnly("path")
		if err != nil {
			return "", err
		}
		data, readErr := io.ReadAll(f)
		_ = f.Close()
		if readErr != nil {
			return "", readErr
		}
		rec, err := s.artifacts.Register(logicalID, runID, canonRel, data, currentTaint)
		if err != nil {
			return "", err
		}
		return rec.ArtifactID, nil
	}
}

func (s *OrchestrationSession) failBranchTerminal(br *subtaskBranch, st SubtaskState, exit runtime.ExitReason, code, msg string) {
	s.mu.Lock()
	br.state = st
	br.pendingApproval = nil
	br.result = SubtaskStructuredResult{
		LogicalSubtaskID:  br.spec.LogicalSubtaskID,
		RunID:             br.runID,
		State:             st,
		ExitReason:        exit,
		Summary:           msg,
		SourceTaint:       br.taint.Clone(),
		ExecutionDuration: br.execDuration,
		ReassemblyCount:   br.reassemblyCount,
		ErrorCode:         code,
		ErrorMessage:      msg,
		AssemblyTraces:    append([]assembly.AssemblyDecisionTrace(nil), br.assemblyTraces...),
		ExecutedTools:     append([]runtime.ExecutedToolRecord(nil), br.executedTools...),
	}
	s.mu.Unlock()
	s.releaseBranchTerminalResources(br)
}

func (s *OrchestrationSession) buildSubtaskStructuredResultLocked(br *subtaskBranch, runRes runtime.ExecutionResult) SubtaskStructuredResult {
	summary := strings.TrimSpace(runRes.FinalText)
	if summary == "" {
		summary = fmt.Sprintf("subtask %s in state %s", br.spec.LogicalSubtaskID, br.state)
	}
	metrics := br.result.MemoryMetrics
	if runRes.MemoryMetrics != (runtime.MemoryMetrics{}) {
		metrics = &runRes.MemoryMetrics
	}
	return SubtaskStructuredResult{
		MemoryMetrics:     metrics,
		LogicalSubtaskID:  br.spec.LogicalSubtaskID,
		RunID:             br.runID,
		State:             br.state,
		ExitReason:        runRes.ExitReason,
		Summary:           summary,
		StructuredOutput:  map[string]any{"final_text": runRes.FinalText, "state": string(br.state)},
		ArtifactRefs:      append([]string(nil), runRes.ArtifactRefs...),
		ArtifactErrors:    append([]string(nil), runRes.ArtifactErrors...),
		SourceTaint:       br.taint.Clone(),
		Usage:             runRes.ExecutionUsage,
		AssemblyUsage:     runRes.AssemblyUsage,
		ExecutionDuration: br.execDuration,
		ReassemblyCount:   br.reassemblyCount,
		ErrorMessage:      runRes.ErrorMessage,
		PendingApproval:   br.clonePendingApprovalLocked(),
		PendingSideEffect: br.clonePendingSideEffectLocked(),
		AssemblyTraces:    append([]assembly.AssemblyDecisionTrace(nil), br.assemblyTraces...),
		UnderProvisioned:  runRes.UnderProvisioned,
		ExecutedTools:     append([]runtime.ExecutedToolRecord(nil), br.executedTools...),
	}
}

func (s *OrchestrationSession) collectInheritedTaint(br *subtaskBranch) security.TaintState {
	var merged security.TaintState
	if s.mainInst != nil {
		merged = mergeTaintStates(merged, s.mainInst.Taint())
	}
	s.mu.Lock()
	merged = mergeTaintStates(merged, br.taint)
	for _, depID := range br.spec.DependsOn {
		if depBr := s.branches[depID]; depBr != nil {
			merged = mergeTaintStates(merged, depBr.taint)
		}
	}
	artRefs := append([]string(nil), br.spec.InputArtifactRefs...)
	s.mu.Unlock()

	for _, ref := range artRefs {
		if rec, ok := s.artifacts.GetRecord(ref); ok {
			merged = mergeTaintStates(merged, rec.SourceTaint)
		}
	}
	return merged
}

func (s *OrchestrationSession) buildBatchToolOutput(batch *dispatchBatch) (registry.ToolOutput, security.TaintState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	results := make([]map[string]any, 0, len(batch.subtaskIDs))
	var mergedTaint security.TaintState
	var allArts []string
	for _, id := range batch.subtaskIDs {
		br := s.branches[id]
		if br == nil {
			continue
		}
		mergedTaint = mergeTaintStates(mergedTaint, br.taint)
		allArts = append(allArts, br.result.ArtifactRefs...)
		// Strictly isolated structured summary only (NO raw subagent conversation history or verbose raw tool bodies!).
		results = append(results, map[string]any{
			"logical_subtask_id": br.spec.LogicalSubtaskID,
			"run_id":             br.runID,
			"state":              string(br.state),
			"summary":            br.result.Summary,
			"artifact_refs":      br.result.ArtifactRefs,
			"artifact_errors":    br.result.ArtifactErrors,
			"error_code":         br.result.ErrorCode,
			"error_message":      br.result.ErrorMessage,
		})
	}
	taintLabels := make([]string, 0, len(mergedTaint.Labels))
	for _, lbl := range mergedTaint.Labels {
		taintLabels = append(taintLabels, string(lbl))
	}
	return registry.ToolOutput{
		Data: map[string]any{
			"batch_id": batch.batchID,
			"results":  results,
		},
		ArtifactRefs: allArts,
		TaintLabels:  taintLabels,
	}, mergedTaint
}

// ContinueSession advances a paused session in StateWaitingSubagent:
// drives expired approvals, runs newly unblocked downstream subtasks, cascades permanent upstream failures
// to SubtaskDependencyFailed, and resumes Main Agent STRICTLY ONCE via batch.mainResumedOnce when all batch subtasks are terminal.
func (o *DefaultOrchestrator) ContinueSession(ctx context.Context, sessionID string) OrchestrationResult {
	s, ok := o.getSession(sessionID)
	if !ok {
		return OrchestrationResult{
			State:        runtime.StateFailed,
			ExitReason:   runtime.ExitFailed,
			ErrorMessage: fmt.Sprintf("session %q not found", sessionID),
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// 1. Drive any unattended expired approvals synchronously first.
	_, _ = o.DriveExpiredApprovals(ctx, sessionID)

	s.mu.Lock()
	if s.rootExpired || s.cancelled || s.mainTerminated {
		mainRes := s.mainRes
		s.mu.Unlock()
		return s.finalizeResult(mainRes)
	}
	batchID := s.activeBatchID
	batch := s.batches[batchID]
	s.mu.Unlock()

	if batch == nil {
		return s.buildResultSnapshot()
	}

	// 2. Advance ready downstream waves and cascade any permanent upstream failures.
	s.runReadyWaves(ctx, batchID)

	// 3. Check whether all batch subtasks have reached terminal states (including SubtaskDependencyFailed).
	s.mu.Lock()
	allTerminal := true
	for _, id := range batch.subtaskIDs {
		if br := s.branches[id]; br != nil && !br.state.IsTerminal() {
			allTerminal = false
			break
		}
	}
	waitingCallID := s.mainRes.WaitingCallID
	mainInst := s.mainInst
	s.mu.Unlock()

	if !allTerminal {
		return s.buildResultSnapshot()
	}

	// 4. Resume Main Agent STRICTLY ONCE for this batch!
	var resumedMainRes runtime.ExecutionResult
	var didResume bool
	batch.mainResumedOnce.Do(func() {
		s.mu.Lock()
		if s.cancelling || s.cancelled || s.rootExpired || s.workingClosing || s.mainTerminated {
			s.mu.Unlock()
			return
		}
		s.mainActive = true
		s.mu.Unlock()
		didResume = true
		batchOut, mergedTaint := s.buildBatchToolOutput(batch)
		clk := s.clock()
		start := clk.Now().UTC()
		resumedMainRes = mainInst.CompleteWaitingSubagent(s.rootCtx, waitingCallID, batchOut, mergedTaint)
		dur := clk.Now().UTC().Sub(start)
		if dur < 0 {
			dur = 0
		}
		s.mu.Lock()
		batch.resumed = true
		s.mu.Unlock()
		s.finishMainSegment(resumedMainRes, dur)
	})

	if !didResume {
		s.mu.Lock()
		mr := s.mainRes
		s.mu.Unlock()
		return s.finalizeResult(mr)
	}

	return s.finalizeResult(resumedMainRes)
}

func mapRuntimeTerminalState(st runtime.InstanceState) SubtaskState {
	switch st {
	case runtime.StateCompleted:
		return SubtaskCompleted
	case runtime.StateUnderProvisioned:
		return SubtaskUnderProvisioned
	case runtime.StateCancelled:
		return SubtaskCancelled
	case runtime.StateTimedOut:
		return SubtaskTimedOut
	default:
		return SubtaskFailed
	}
}

func mergeTaintStates(a, b security.TaintState) security.TaintState {
	out := a.Clone()
	for _, rec := range b.Records {
		out.Add(rec)
	}
	for _, lbl := range b.Labels {
		if !out.Has(lbl) {
			out.Add(security.TaintRecord{Label: lbl, Reason: "propagated_taint"})
		}
	}
	return out
}

func descriptorHasFSWrite(desc registry.ComponentDescriptor) bool {
	for _, req := range desc.SecurityManifest.PermissionsRequired {
		if strings.EqualFold(strings.TrimSpace(req.Domain), security.DomainFilesystem) {
			act := strings.ToLower(strings.TrimSpace(req.Action))
			if act != "" && act != "read" && act != "stat" && act != "list" {
				return true
			}
		}
	}
	return false
}

func providerCallCount(p runtime.ModelProvider) int {
	if fp, ok := p.(*runtime.FakeModelProvider); ok {
		return fp.CallCount()
	}
	return 0
}

func parseDispatchSpecs(args map[string]any) ([]SubtaskDispatchSpec, error) {
	raw, ok := args["subtasks"]
	if !ok || raw == nil {
		return nil, fmt.Errorf("missing required argument \"subtasks\"")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encode subtasks argument: %w", err)
	}
	var specs []SubtaskDispatchSpec
	if err := json.Unmarshal(b, &specs); err != nil {
		return nil, fmt.Errorf("decode subtasks argument: %w", err)
	}
	return specs, nil
}
