package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"taaf/registry"
	"taaf/runtime"
	"time"
)

type inFlightReservation struct {
	scope   string
	metrics BudgetBucketMetrics
}

type subtaskBudgetSlot struct {
	logicalID       string
	reserved        runtime.BudgetConfig
	consumed        BudgetBucketMetrics
	inFlight        map[string]inFlightReservation
	dispatchedByRun map[string]int
	pendingToolRes  map[string]bool
	assemblyUsage   runtime.UsageMetrics
	execUsage       runtime.UsageMetrics
}

func (s *subtaskBudgetSlot) inFlightSum() BudgetBucketMetrics {
	var sum BudgetBucketMetrics
	for _, r := range s.inFlight {
		sum.Steps += r.metrics.Steps
		sum.ToolCalls += r.metrics.ToolCalls
		sum.Tokens += r.metrics.Tokens
		sum.CostUSD += r.metrics.CostUSD
	}
	return sum
}

func (s *subtaskBudgetSlot) usedTools() int {
	return s.consumed.ToolCalls + len(s.pendingToolRes)
}

// BudgetLedger maintains the four non-overlapping root budget buckets with single accounting (Spec F4).
// Pure leaf lock (Lock Level 5): NEVER acquires any external lock while holding mu.
type BudgetLedger struct {
	mu                  sync.Mutex
	rootTotal           runtime.BudgetConfig
	rootDeadline        time.Time
	estimator           runtime.TokenEstimator
	seq                 uint64
	unknownUsageCharged int

	mainSettled        BudgetBucketMetrics
	mainUsage          runtime.UsageMetrics
	mainInFlight       map[string]inFlightReservation
	mainPendingToolRes map[string]bool
	mainDispatchedRuns map[string]int

	settledSubtasks      BudgetBucketMetrics
	settledAssemblyUsage runtime.UsageMetrics
	settledExecUsage     runtime.UsageMetrics

	activeSubtasks map[string]*subtaskBudgetSlot
}

// NewBudgetLedger constructs an atomic root budget ledger.
func NewBudgetLedger(total runtime.BudgetConfig, deadline time.Time, estimator runtime.TokenEstimator) *BudgetLedger {
	if estimator == nil {
		estimator = runtime.ConservativeTokenEstimator{}
	}
	return &BudgetLedger{
		rootTotal:          total,
		rootDeadline:       deadline,
		estimator:          estimator,
		mainInFlight:       make(map[string]inFlightReservation),
		mainPendingToolRes: make(map[string]bool),
		mainDispatchedRuns: make(map[string]int),
		activeSubtasks:     make(map[string]*subtaskBudgetSlot),
	}
}

// RootDeadline returns the root task deadline enforced monotonically on all subtasks.
func (l *BudgetLedger) RootDeadline() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rootDeadline
}

func (l *BudgetLedger) mainInFlightSumLocked() BudgetBucketMetrics {
	var sum BudgetBucketMetrics
	for _, r := range l.mainInFlight {
		sum.Steps += r.metrics.Steps
		sum.ToolCalls += r.metrics.ToolCalls
		sum.Tokens += r.metrics.Tokens
		sum.CostUSD += r.metrics.CostUSD
	}
	sum.ToolCalls += len(l.mainPendingToolRes)
	return sum
}

func (l *BudgetLedger) activeReservedSumLocked() BudgetBucketMetrics {
	var sum BudgetBucketMetrics
	for _, slot := range l.activeSubtasks {
		sum.Steps += slot.reserved.MaxSteps
		sum.ToolCalls += slot.reserved.MaxToolCalls
		sum.Tokens += slot.reserved.MaxTotalTokens
		sum.CostUSD += slot.reserved.MaxCostUSD
	}
	return sum
}

func (l *BudgetLedger) remainingAllocatableLocked() BudgetBucketMetrics {
	inFlight := l.mainInFlightSumLocked()
	activeRes := l.activeReservedSumLocked()
	rem := BudgetBucketMetrics{}
	if l.rootTotal.MaxSteps > 0 {
		rem.Steps = l.rootTotal.MaxSteps - l.mainSettled.Steps - inFlight.Steps - l.settledSubtasks.Steps - activeRes.Steps
		if rem.Steps < 0 {
			rem.Steps = 0
		}
	}
	if l.rootTotal.MaxToolCalls > 0 {
		rem.ToolCalls = l.rootTotal.MaxToolCalls - l.mainSettled.ToolCalls - inFlight.ToolCalls - l.settledSubtasks.ToolCalls - activeRes.ToolCalls
		if rem.ToolCalls < 0 {
			rem.ToolCalls = 0
		}
	}
	if l.rootTotal.MaxTotalTokens > 0 {
		rem.Tokens = l.rootTotal.MaxTotalTokens - l.mainSettled.Tokens - inFlight.Tokens - l.settledSubtasks.Tokens - activeRes.Tokens
		if rem.Tokens < 0 {
			rem.Tokens = 0
		}
	}
	if l.rootTotal.MaxCostUSD > 0 {
		rem.CostUSD = l.rootTotal.MaxCostUSD - l.mainSettled.CostUSD - inFlight.CostUSD - l.settledSubtasks.CostUSD - activeRes.CostUSD
		if rem.CostUSD < 0 {
			rem.CostUSD = 0
		}
	}
	return rem
}

// ReserveSubtask atomically checks and reserves budget for logicalSubtaskID BEFORE any assembly model call.
// Strictly prevents over-allocation or stealing Main Agent in-flight reservations (Spec F4 / AC5).
func (l *BudgetLedger) ReserveSubtask(logicalSubtaskID string, requested *runtime.BudgetConfig) (runtime.BudgetConfig, error) {
	if logicalSubtaskID == "" {
		return runtime.BudgetConfig{}, &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: "logical_subtask_id is required"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if existing, ok := l.activeSubtasks[logicalSubtaskID]; ok {
		return existing.reserved, nil
	}

	rem := l.remainingAllocatableLocked()
	var req runtime.BudgetConfig
	if requested != nil {
		req = *requested
	}
	allocated := runtime.BudgetConfig{
		ToolSchemaBudget: req.ToolSchemaBudget,
		TimeoutDuration:  req.TimeoutDuration,
	}
	if allocated.ToolSchemaBudget <= 0 {
		allocated.ToolSchemaBudget = l.rootTotal.ToolSchemaBudget
	}
	if allocated.TimeoutDuration <= 0 || (l.rootTotal.TimeoutDuration > 0 && allocated.TimeoutDuration > l.rootTotal.TimeoutDuration) {
		allocated.TimeoutDuration = l.rootTotal.TimeoutDuration
	}

	if l.rootTotal.MaxSteps > 0 {
		want := req.MaxSteps
		if want <= 0 {
			want = rem.Steps
		}
		if want <= 0 || want > rem.Steps {
			return runtime.BudgetConfig{}, &OrchestrationError{
				Code:    ErrCodeBudgetInsufficient,
				Message: fmt.Sprintf("insufficient remaining steps: want=%d available=%d", want, rem.Steps),
			}
		}
		allocated.MaxSteps = want
	} else {
		allocated.MaxSteps = req.MaxSteps
	}

	if l.rootTotal.MaxToolCalls > 0 {
		want := req.MaxToolCalls
		if want <= 0 {
			want = rem.ToolCalls
		}
		if want > rem.ToolCalls {
			return runtime.BudgetConfig{}, &OrchestrationError{
				Code:    ErrCodeBudgetInsufficient,
				Message: fmt.Sprintf("insufficient remaining tool calls: want=%d available=%d", want, rem.ToolCalls),
			}
		}
		allocated.MaxToolCalls = want
	} else {
		allocated.MaxToolCalls = req.MaxToolCalls
	}

	if l.rootTotal.MaxTotalTokens > 0 {
		want := req.MaxTotalTokens
		if want <= 0 {
			want = rem.Tokens
		}
		if want <= 0 || want > rem.Tokens {
			return runtime.BudgetConfig{}, &OrchestrationError{
				Code:    ErrCodeBudgetInsufficient,
				Message: fmt.Sprintf("insufficient remaining tokens: want=%d available=%d", want, rem.Tokens),
			}
		}
		allocated.MaxTotalTokens = want
	} else {
		allocated.MaxTotalTokens = req.MaxTotalTokens
	}

	if l.rootTotal.MaxCostUSD > 0 {
		want := req.MaxCostUSD
		if want <= 0 {
			want = rem.CostUSD
		}
		if want <= 0 || want > rem.CostUSD+1e-12 {
			return runtime.BudgetConfig{}, &OrchestrationError{
				Code:    ErrCodeBudgetInsufficient,
				Message: fmt.Sprintf("insufficient remaining cost: want=$%.6f available=$%.6f", want, rem.CostUSD),
			}
		}
		allocated.MaxCostUSD = want
	} else {
		allocated.MaxCostUSD = req.MaxCostUSD
	}

	l.activeSubtasks[logicalSubtaskID] = &subtaskBudgetSlot{
		logicalID:       logicalSubtaskID,
		reserved:        allocated,
		inFlight:        make(map[string]inFlightReservation),
		dispatchedByRun: make(map[string]int),
		pendingToolRes:  make(map[string]bool),
	}
	return allocated, nil
}

// ExpandSubtaskReservation atomically adds delta reservation from remaining root pool for reassembly.
func (l *BudgetLedger) ExpandSubtaskReservation(logicalSubtaskID string, delta runtime.BudgetConfig) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, ok := l.activeSubtasks[logicalSubtaskID]
	if !ok {
		return &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: fmt.Sprintf("subtask %q has no active reservation", logicalSubtaskID)}
	}
	rem := l.remainingAllocatableLocked()
	if l.rootTotal.MaxSteps > 0 && delta.MaxSteps > rem.Steps {
		return &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: fmt.Sprintf("cannot expand steps by %d (avail=%d)", delta.MaxSteps, rem.Steps)}
	}
	if l.rootTotal.MaxToolCalls > 0 && delta.MaxToolCalls > rem.ToolCalls {
		return &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: fmt.Sprintf("cannot expand tool calls by %d (avail=%d)", delta.MaxToolCalls, rem.ToolCalls)}
	}
	if l.rootTotal.MaxTotalTokens > 0 && delta.MaxTotalTokens > rem.Tokens {
		return &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: fmt.Sprintf("cannot expand tokens by %d (avail=%d)", delta.MaxTotalTokens, rem.Tokens)}
	}
	if l.rootTotal.MaxCostUSD > 0 && delta.MaxCostUSD > rem.CostUSD+1e-12 {
		return &OrchestrationError{Code: ErrCodeBudgetInsufficient, Message: fmt.Sprintf("cannot expand cost by $%.6f (avail=$%.6f)", delta.MaxCostUSD, rem.CostUSD)}
	}
	slot.reserved.MaxSteps += delta.MaxSteps
	slot.reserved.MaxToolCalls += delta.MaxToolCalls
	slot.reserved.MaxTotalTokens += delta.MaxTotalTokens
	slot.reserved.MaxCostUSD += delta.MaxCostUSD
	return nil
}

// SubtaskRemaining returns the unconsumed, unreserved-in-flight budget inside an active subtask reservation.
func (l *BudgetLedger) SubtaskRemaining(logicalSubtaskID string) (runtime.BudgetConfig, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, ok := l.activeSubtasks[logicalSubtaskID]
	if !ok {
		return runtime.BudgetConfig{}, false
	}
	inf := slot.inFlightSum()
	out := runtime.BudgetConfig{
		ToolSchemaBudget: slot.reserved.ToolSchemaBudget,
		TimeoutDuration:  slot.reserved.TimeoutDuration,
	}
	if slot.reserved.MaxSteps > 0 {
		out.MaxSteps = maxInt(0, slot.reserved.MaxSteps-slot.consumed.Steps-inf.Steps)
	}
	if slot.reserved.MaxToolCalls > 0 {
		out.MaxToolCalls = maxInt(0, slot.reserved.MaxToolCalls-slot.usedTools())
	}
	if slot.reserved.MaxTotalTokens > 0 {
		out.MaxTotalTokens = maxInt(0, slot.reserved.MaxTotalTokens-slot.consumed.Tokens-inf.Tokens)
	}
	if slot.reserved.MaxCostUSD > 0 {
		out.MaxCostUSD = maxFloat(0, slot.reserved.MaxCostUSD-slot.consumed.CostUSD-inf.CostUSD)
	}
	return out, true
}

// SettleSubtask moves an active subtask's actual consumption once into settledSubtasks and refunds
// any unused reservation back to the root allocatable pool. Idempotent if already settled.
func (l *BudgetLedger) SettleSubtask(logicalSubtaskID string) (assemblyUsage, execUsage runtime.UsageMetrics, refunded runtime.BudgetConfig) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slot, ok := l.activeSubtasks[logicalSubtaskID]
	if !ok {
		return runtime.UsageMetrics{}, runtime.UsageMetrics{}, runtime.BudgetConfig{}
	}
	// Charge any lingering unknown in-flight calls fail-closed if unexpectedly still open.
	for id, inf := range slot.inFlight {
		l.unknownUsageCharged++
		slot.consumed.Steps += inf.metrics.Steps
		slot.consumed.Tokens += inf.metrics.Tokens
		slot.consumed.CostUSD += inf.metrics.CostUSD
		delete(slot.inFlight, id)
	}
	slot.pendingToolRes = make(map[string]bool)

	l.settledSubtasks.Steps += slot.consumed.Steps
	l.settledSubtasks.ToolCalls += slot.consumed.ToolCalls
	l.settledSubtasks.Tokens += slot.consumed.Tokens
	l.settledSubtasks.CostUSD += slot.consumed.CostUSD
	l.settledAssemblyUsage.Add(slot.assemblyUsage)
	l.settledExecUsage.Add(slot.execUsage)

	refunded = runtime.BudgetConfig{
		MaxSteps:       maxInt(0, slot.reserved.MaxSteps-slot.consumed.Steps),
		MaxToolCalls:   maxInt(0, slot.reserved.MaxToolCalls-slot.consumed.ToolCalls),
		MaxTotalTokens: maxInt(0, slot.reserved.MaxTotalTokens-slot.consumed.Tokens),
		MaxCostUSD:     maxFloat(0, slot.reserved.MaxCostUSD-slot.consumed.CostUSD),
	}
	assemblyUsage = slot.assemblyUsage
	execUsage = slot.execUsage
	delete(l.activeSubtasks, logicalSubtaskID)
	return assemblyUsage, execUsage, refunded
}

// MainModelGuard returns the ModelBudgetGuard protecting Main Agent model calls.
func (l *BudgetLedger) MainModelGuard() runtime.ModelBudgetGuard {
	return &ledgerModelGuard{ledger: l, logicalID: ""}
}

// SubtaskModelGuard returns the ModelBudgetGuard protecting assembly & execution model calls of logicalSubtaskID.
func (l *BudgetLedger) SubtaskModelGuard(logicalSubtaskID string) runtime.ModelBudgetGuard {
	return &ledgerModelGuard{ledger: l, logicalID: logicalSubtaskID}
}

type ledgerModelGuard struct {
	ledger    *BudgetLedger
	logicalID string // empty for Main Agent
}

func (g *ledgerModelGuard) AdmitModelCall(
	ctx context.Context,
	scope string,
	provider runtime.ModelProvider,
	systemInstruction string,
	messages []runtime.Message,
	tools []registry.ComponentDescriptor,
	params runtime.ModelParams,
	jsonMode bool,
) (runtime.ModelBudgetAdmission, error) {
	if ctx != nil && ctx.Err() != nil {
		return runtime.ModelBudgetAdmission{}, ctx.Err()
	}
	l := g.ledger
	l.mu.Lock()
	defer l.mu.Unlock()

	avail, err := g.budgetAvailabilityLocked()
	if err != nil {
		return runtime.ModelBudgetAdmission{}, err
	}

	adm, err := runtime.EvaluateModelCallAdmission(avail, provider, l.estimator, systemInstruction, messages, tools, params, jsonMode, 1)
	if err != nil {
		return runtime.ModelBudgetAdmission{}, err
	}

	l.seq++
	resID := fmt.Sprintf("mres-%d", l.seq)
	adm.ReservationID = resID
	rec := inFlightReservation{
		scope: scope,
		metrics: BudgetBucketMetrics{
			Steps:   adm.ReservedSteps,
			Tokens:  adm.ReservedTokens,
			CostUSD: adm.ReservedCostUSD,
		},
	}
	if g.logicalID == "" {
		l.mainInFlight[resID] = rec
	} else {
		l.activeSubtasks[g.logicalID].inFlight[resID] = rec
	}
	return adm, nil
}

func (g *ledgerModelGuard) BudgetAvailability() (runtime.BudgetAvailability, error) {
	g.ledger.mu.Lock()
	defer g.ledger.mu.Unlock()
	return g.budgetAvailabilityLocked()
}

func (g *ledgerModelGuard) budgetAvailabilityLocked() (runtime.BudgetAvailability, error) {
	l := g.ledger
	var avail runtime.BudgetAvailability
	if g.logicalID == "" {
		rem := l.remainingAllocatableLocked()
		avail = runtime.BudgetAvailability{
			HasStepLimit:     l.rootTotal.MaxSteps > 0,
			RemainingSteps:   rem.Steps,
			HasTokenLimit:    l.rootTotal.MaxTotalTokens > 0,
			RemainingTokens:  rem.Tokens,
			HasCostLimit:     l.rootTotal.MaxCostUSD > 0,
			RemainingCostUSD: rem.CostUSD,
		}
	} else {
		slot, ok := l.activeSubtasks[g.logicalID]
		if !ok {
			return runtime.BudgetAvailability{}, fmt.Errorf("%w: subtask %q has no active budget reservation", runtime.ErrBudgetExhausted, g.logicalID)
		}
		inf := slot.inFlightSum()
		avail = runtime.BudgetAvailability{
			HasStepLimit:     slot.reserved.MaxSteps > 0,
			RemainingSteps:   maxInt(0, slot.reserved.MaxSteps-slot.consumed.Steps-inf.Steps),
			HasTokenLimit:    slot.reserved.MaxTotalTokens > 0,
			RemainingTokens:  maxInt(0, slot.reserved.MaxTotalTokens-slot.consumed.Tokens-inf.Tokens),
			HasCostLimit:     slot.reserved.MaxCostUSD > 0,
			RemainingCostUSD: maxFloat(0, slot.reserved.MaxCostUSD-slot.consumed.CostUSD-inf.CostUSD),
		}
	}

	return avail, nil
}

func (g *ledgerModelGuard) SettleModelCall(reservationID string, status runtime.ModelCallSettlementStatus, actual runtime.UsageMetrics) {
	if reservationID == "" {
		return
	}
	l := g.ledger
	l.mu.Lock()
	defer l.mu.Unlock()

	if g.logicalID == "" {
		res, ok := l.mainInFlight[reservationID]
		if !ok {
			return
		}
		delete(l.mainInFlight, reservationID)
		switch status {
		case runtime.CallNotInvoked:
			return
		case runtime.CallUsageKnown:
			l.mainSettled.Steps += res.metrics.Steps
			l.mainSettled.Tokens += actual.TotalTokens
			l.mainSettled.CostUSD += actual.EstimatedCostUSD
			l.mainUsage.Add(actual)
		default: // CallUsageUnknown
			l.unknownUsageCharged++
			tok := maxInt(actual.TotalTokens, res.metrics.Tokens)
			cost := maxFloat(actual.EstimatedCostUSD, res.metrics.CostUSD)
			l.mainSettled.Steps += res.metrics.Steps
			l.mainSettled.Tokens += tok
			l.mainSettled.CostUSD += cost
			charged := actual
			if tok > charged.TotalTokens {
				charged.TotalTokens = tok
			}
			if cost > charged.EstimatedCostUSD {
				charged.EstimatedCostUSD = cost
			}
			l.mainUsage.Add(charged)
		}
		return
	}

	slot, ok := l.activeSubtasks[g.logicalID]
	if !ok {
		return
	}
	res, ok := slot.inFlight[reservationID]
	if !ok {
		return
	}
	delete(slot.inFlight, reservationID)

	isAssembly := strings.HasPrefix(res.scope, "assembly")
	switch status {
	case runtime.CallNotInvoked:
		return
	case runtime.CallUsageKnown:
		slot.consumed.Steps += res.metrics.Steps
		slot.consumed.Tokens += actual.TotalTokens
		slot.consumed.CostUSD += actual.EstimatedCostUSD
		if isAssembly {
			slot.assemblyUsage.Add(actual)
		} else {
			slot.execUsage.Add(actual)
		}
	default: // CallUsageUnknown
		l.unknownUsageCharged++
		tok := maxInt(actual.TotalTokens, res.metrics.Tokens)
		cost := maxFloat(actual.EstimatedCostUSD, res.metrics.CostUSD)
		slot.consumed.Steps += res.metrics.Steps
		slot.consumed.Tokens += tok
		slot.consumed.CostUSD += cost
		charged := actual
		if tok > charged.TotalTokens {
			charged.TotalTokens = tok
		}
		if cost > charged.EstimatedCostUSD {
			charged.EstimatedCostUSD = cost
		}
		if isAssembly {
			slot.assemblyUsage.Add(charged)
		} else {
			slot.execUsage.Add(charged)
		}
	}
}

// MainToolQuotaCommitter returns the 2-phase ToolQuotaCommitter bound to Main Agent's PEP commit points.
func (l *BudgetLedger) MainToolQuotaCommitter() runtime.ToolQuotaCommitter {
	return &ledgerToolQuotaCommitter{ledger: l, logicalID: ""}
}

// SubtaskToolQuotaCommitter returns the 2-phase ToolQuotaCommitter bound to a SubAgent's PEP commit points.
func (l *BudgetLedger) SubtaskToolQuotaCommitter(logicalSubtaskID string) runtime.ToolQuotaCommitter {
	return &ledgerToolQuotaCommitter{ledger: l, logicalID: logicalSubtaskID}
}

type ledgerToolQuotaCommitter struct {
	ledger    *BudgetLedger
	logicalID string
}

func (c *ledgerToolQuotaCommitter) CanCommitToolCall() bool {
	l := c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.logicalID == "" {
		if l.rootTotal.MaxToolCalls <= 0 {
			return true
		}
		return l.remainingAllocatableLocked().ToolCalls > 0
	}
	slot, ok := l.activeSubtasks[c.logicalID]
	if !ok {
		return false
	}
	if slot.reserved.MaxToolCalls <= 0 {
		return true
	}
	return slot.usedTools() < slot.reserved.MaxToolCalls
}

func (c *ledgerToolQuotaCommitter) ReserveToolCall() (string, error) {
	l := c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.logicalID == "" {
		if l.rootTotal.MaxToolCalls > 0 && l.remainingAllocatableLocked().ToolCalls <= 0 {
			return "", fmt.Errorf("%w: main agent tool quota exhausted", runtime.ErrBudgetExhausted)
		}
		l.seq++
		tok := fmt.Sprintf("tres-main-%d", l.seq)
		l.mainPendingToolRes[tok] = true
		return tok, nil
	}
	slot, ok := l.activeSubtasks[c.logicalID]
	if !ok {
		return "", fmt.Errorf("%w: subtask %q has no active budget reservation", runtime.ErrBudgetExhausted, c.logicalID)
	}
	if slot.reserved.MaxToolCalls > 0 && slot.usedTools() >= slot.reserved.MaxToolCalls {
		return "", fmt.Errorf("%w: subtask %q tool quota exhausted", runtime.ErrBudgetExhausted, c.logicalID)
	}
	l.seq++
	tok := fmt.Sprintf("tres-%s-%d", c.logicalID, l.seq)
	slot.pendingToolRes[tok] = true
	return tok, nil
}

func (c *ledgerToolQuotaCommitter) ConfirmToolCall(tokenID string) {
	l := c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.logicalID == "" {
		if l.mainPendingToolRes[tokenID] {
			delete(l.mainPendingToolRes, tokenID)
			l.mainSettled.ToolCalls++
		}
		return
	}
	slot, ok := l.activeSubtasks[c.logicalID]
	if !ok {
		return
	}
	if slot.pendingToolRes[tokenID] {
		delete(slot.pendingToolRes, tokenID)
		slot.consumed.ToolCalls++
	}
}

func (c *ledgerToolQuotaCommitter) RollbackToolCall(tokenID string) {
	l := c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.logicalID == "" {
		delete(l.mainPendingToolRes, tokenID)
		return
	}
	if slot, ok := l.activeSubtasks[c.logicalID]; ok {
		delete(slot.pendingToolRes, tokenID)
	}
}

func (c *ledgerToolQuotaCommitter) ReconcileRunToolCalls(runID string, authoritativeDispatched int) {
	if authoritativeDispatched < 0 {
		authoritativeDispatched = 0
	}
	l := c.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.logicalID == "" {
		l.mainPendingToolRes = make(map[string]bool)
		if runID != "" {
			if authoritativeDispatched > l.mainDispatchedRuns[runID] {
				l.mainDispatchedRuns[runID] = authoritativeDispatched
			}
			sum := 0
			for _, v := range l.mainDispatchedRuns {
				sum += v
			}
			if sum > l.mainSettled.ToolCalls {
				l.mainSettled.ToolCalls = sum
			}
		}
		return
	}
	slot, ok := l.activeSubtasks[c.logicalID]
	if !ok {
		return
	}
	slot.pendingToolRes = make(map[string]bool)
	if runID != "" {
		if authoritativeDispatched > slot.dispatchedByRun[runID] {
			slot.dispatchedByRun[runID] = authoritativeDispatched
		}
		sum := 0
		for _, v := range slot.dispatchedByRun {
			sum += v
		}
		if sum > slot.consumed.ToolCalls {
			slot.consumed.ToolCalls = sum
		}
	}
}

// UsageBreakdown returns the exact single-accounted Main, Assembly, SubagentExec, and Total usage.
func (l *BudgetLedger) UsageBreakdown() (mainU, asmU, execU, totalU runtime.UsageMetrics) {
	l.mu.Lock()
	defer l.mu.Unlock()
	mainU = l.mainUsage
	asmU = l.settledAssemblyUsage
	execU = l.settledExecUsage
	for _, slot := range l.activeSubtasks {
		asmU.Add(slot.assemblyUsage)
		execU.Add(slot.execUsage)
	}
	totalU = mainU
	totalU.Add(asmU)
	totalU.Add(execU)
	return mainU, asmU, execU, totalU
}

// Snapshot returns a consistent point-in-time snapshot of all four non-overlapping budget buckets.
func (l *BudgetLedger) Snapshot() BudgetLedgerSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	return BudgetLedgerSnapshot{
		RootTotal:              l.rootTotal,
		MainSettled:            l.mainSettled,
		MainInFlight:           l.mainInFlightSumLocked(),
		SettledSubtasks:        l.settledSubtasks,
		ActiveSubtasksReserved: l.activeReservedSumLocked(),
		RemainingAllocatable:   l.remainingAllocatableLocked(),
		ActiveSubtaskCount:     len(l.activeSubtasks),
		UnknownUsageCharged:    l.unknownUsageCharged,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
