package g2eval

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"taaf/eval/internal/filelock"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
)

var (
	ErrBatchSealed              = errors.New("G2EVAL_BATCH_SEALED")
	ErrBatchBlocked             = errors.New("G2EVAL_BATCH_BLOCKED")
	ErrBatchBudgetCapExceeded   = errors.New("G2EVAL_BATCH_BUDGET_CAP_EXCEEDED")
	ErrBatchEvidenceGap         = errors.New("G2EVAL_BATCH_EVIDENCE_GAP")
	ErrInvalidReservationState  = errors.New("G2EVAL_INVALID_RESERVATION_STATE")
	ErrAlreadyDispatchPermitted = errors.New("G2EVAL_ALREADY_DISPATCH_PERMITTED")
	ErrLedgerCorrupt            = errors.New("G2EVAL_LEDGER_CORRUPT")
	ErrBudgetVerificationFailed = errors.New("G2EVAL_BUDGET_VERIFICATION_FAILED")
	ErrUnknownReservation       = errors.New("G2EVAL_UNKNOWN_RESERVATION")
	ErrDuplicateReservation     = errors.New("G2EVAL_DUPLICATE_RESERVATION")
	ErrBatchDirExists           = errors.New("G2EVAL_BATCH_DIR_EXISTS")
)

// Reservation is the in-memory projection of one outbound call's permit state.
type Reservation struct {
	ID                string
	State             ReservationState
	TrialID           string
	PairID            string
	Hypothesis        string
	Group             string
	SharedAssemblyID  string
	Stage             string
	ModelID           string
	ResponseModel     string
	WireInputUpperTok int
	ThinkingUpperTok  int
	MaxOutputTokens   int
	ReservedTokens    int
	PeakReserveUSD    float64
	ActualPeakUSD     float64
	ComparisonUSD     float64
	NotSentProof      *NotSentProof
	ReserveSeq        uint64
}

// ReserveRequest carries one call's conservative admission inputs.
type ReserveRequest struct {
	ReservationID     string
	TrialID           string
	PairID            string
	Hypothesis        string
	Group             string
	SharedAssemblyID  string
	Stage             string
	Provider          runtime.ModelProvider
	SystemInstruction string
	Messages          []runtime.Message
	Tools             []registry.ComponentDescriptor
	Params            runtime.ModelParams
	JSONMode          bool
}

// AtomicSpendLedger is the cross-process two-phase batch spend state machine.
type AtomicSpendLedger struct {
	manifest BatchManifest
	dir      string
	clock    runtime.Clock

	mu         sync.Mutex
	lockPath   string
	spendPath  string
	statePath  string
	trialsPath string

	initialized  bool
	events       []SpendEvent
	reservations map[string]*Reservation
	state        BatchStateRecord
	trialCount   int
	corrupt      error

	// failSpendAppend is a package-test hook that simulates a spend-ledger write failure.
	failSpendAppend func() error
	// failStateWrite is a package-test hook that simulates a batch-state write failure.
	failStateWrite func() error
}

// NewAtomicSpendLedger creates (or reopens) the ledger files for one batch directory.
func NewAtomicSpendLedger(dir string, manifest BatchManifest, clock runtime.Clock) (*AtomicSpendLedger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ledger := &AtomicSpendLedger{
		manifest: manifest, dir: dir, clock: clock,
		lockPath:   filepath.Join(dir, "ledger.lock"),
		spendPath:  filepath.Join(dir, "spend_ledger.jsonl"),
		statePath:  filepath.Join(dir, "batch_state.json"),
		trialsPath: filepath.Join(dir, "trials.jsonl"),
	}
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	unlock, err := filelock.Acquire(context.Background(), ledger.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Stat(ledger.spendPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(ledger.spendPath, nil, 0o600); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(ledger.trialsPath); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(ledger.trialsPath, nil, 0o600); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(ledger.statePath); errors.Is(err, os.ErrNotExist) {
		state := BatchStateRecord{BatchID: manifest.BatchID, UpdatedAt: ledger.now()}
		if err := writeFileAtomic(ledger.statePath, state); err != nil {
			return nil, err
		}
	}
	ledger.initialized = true
	if err := ledger.syncFromDiskLocked(); err != nil {
		return nil, err
	}
	return ledger, nil
}

func (l *AtomicSpendLedger) now() time.Time {
	if l.clock != nil {
		return l.clock.Now().UTC()
	}
	return time.Now().UTC()
}

func (l *AtomicSpendLedger) withBatchLock(ctx context.Context, fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := filelock.Acquire(ctx, l.lockPath)
	if err != nil {
		return err
	}
	defer unlock()
	if err := l.syncFromDiskLocked(); err != nil {
		return err
	}
	return fn()
}

func (l *AtomicSpendLedger) syncFromDiskLocked() error {
	l.events = nil
	l.reservations = map[string]*Reservation{}
	l.corrupt = nil
	trialCount, err := countLines(l.trialsPath)
	if err != nil {
		l.corrupt = fmt.Errorf("%w: read trials: %v", ErrLedgerCorrupt, err)
		return l.corrupt
	}
	l.trialCount = trialCount
	file, err := os.Open(l.spendPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrLedgerCorrupt
		}
		return err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var expectedSeq uint64 = 1
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event SpendEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			_ = file.Close()
			l.corrupt = fmt.Errorf("%w: decode spend ledger: %v", ErrLedgerCorrupt, err)
			return l.corrupt
		}
		if event.Seq != expectedSeq {
			_ = file.Close()
			l.corrupt = fmt.Errorf("%w: non-monotonic spend seq %d (want %d)", ErrLedgerCorrupt, event.Seq, expectedSeq)
			return l.corrupt
		}
		expectedSeq++
		l.events = append(l.events, event)
		l.applyEventLocked(event)
	}
	if err := scanner.Err(); err != nil {
		_ = file.Close()
		l.corrupt = fmt.Errorf("%w: read spend ledger: %v", ErrLedgerCorrupt, err)
		return l.corrupt
	}
	_ = file.Close()

	var state BatchStateRecord
	data, err := os.ReadFile(l.statePath)
	if err != nil {
		l.corrupt = fmt.Errorf("%w: read batch state: %v", ErrLedgerCorrupt, err)
		return l.corrupt
	}
	if err := json.Unmarshal(data, &state); err != nil {
		l.corrupt = fmt.Errorf("%w: decode batch state: %v", ErrLedgerCorrupt, err)
		return l.corrupt
	}
	l.state = state
	if state.LastSyncedSpendSeq != uint64(len(l.events)) {
		l.corrupt = fmt.Errorf("%w: spend/state seq mismatch (%d vs %d)", ErrLedgerCorrupt, len(l.events), state.LastSyncedSpendSeq)
		return l.corrupt
	}
	if state.LastSyncedTrialCount != l.trialCount {
		l.corrupt = fmt.Errorf("%w: trial/state count mismatch (%d vs %d)", ErrLedgerCorrupt, l.trialCount, state.LastSyncedTrialCount)
		return l.corrupt
	}
	return nil
}

func countLines(path string) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	count := 0
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			count++
		}
	}
	return count, scanner.Err()
}

func (l *AtomicSpendLedger) applyEventLocked(event SpendEvent) {
	switch event.EventType {
	case SpendEventReserve:
		l.reservations[event.ReservationID] = &Reservation{
			ID: event.ReservationID, State: ResStateReserved, TrialID: event.TrialID, PairID: event.PairID,
			Hypothesis: event.Hypothesis, Group: event.Group, SharedAssemblyID: event.SharedAssemblyID,
			Stage: event.Stage, ModelID: event.ModelID, WireInputUpperTok: event.WireInputUpperTok,
			ThinkingUpperTok: event.ThinkingUpperTok, MaxOutputTokens: event.MaxOutputTokens,
			ReservedTokens: event.ReservedTokens, PeakReserveUSD: event.PeakReserveUSD, ReserveSeq: event.Seq,
		}
	case SpendEventDispatchPermitted:
		if reservation := l.reservations[event.ReservationID]; reservation != nil {
			reservation.State = ResStateDispatchPermitted
		}
	case SpendEventSettle:
		if reservation := l.reservations[event.ReservationID]; reservation != nil {
			if event.Status == SpendStatusUnknown {
				reservation.State = ResStateSettledUnknown
			} else {
				reservation.State = ResStateSettledKnown
			}
			reservation.ActualPeakUSD = event.ActualPeakUSD
			reservation.ComparisonUSD = event.ComparisonUSD
			reservation.ResponseModel = event.ResponseModel
		}
	case SpendEventReleaseNotSent:
		if reservation := l.reservations[event.ReservationID]; reservation != nil {
			reservation.State = ResStateReleasedNotSent
			reservation.NotSentProof = event.NotSentProof
		}
	case SpendEventBatchStop:
		l.state.BatchBlocked = true
		if event.BlockReason != "" {
			l.state.BatchBlockReason = event.BlockReason
		}
	case SpendEventEvidenceGap:
		l.state.EvidenceGap = true
		l.state.EvidenceGapReasons = append(l.state.EvidenceGapReasons, event.BlockReason)
	}
}

func (l *AtomicSpendLedger) appendEventLocked(event SpendEvent) error {
	if l.failSpendAppend != nil {
		if err := l.failSpendAppend(); err != nil {
			l.markEvidenceGapLocked("spend ledger write failed: " + err.Error())
			return err
		}
	}
	event.Seq = uint64(len(l.events) + 1)
	if event.Timestamp.IsZero() {
		event.Timestamp = l.now()
	}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.spendPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		l.markEvidenceGapLocked(fmt.Sprintf("spend ledger open failed: %v", err))
		return err
	}
	_, writeErr := f.Write(append(data, '\n'))
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		l.markEvidenceGapLocked(fmt.Sprintf("spend ledger write failed: %v", err))
		return err
	}
	l.events = append(l.events, event)
	l.applyEventLocked(event)
	return nil
}

func (l *AtomicSpendLedger) markEvidenceGapLocked(reason string) {
	l.state.EvidenceGap = true
	l.state.EvidenceGapReasons = append(l.state.EvidenceGapReasons, reason)
	l.state.UpdatedAt = l.now()
	_ = l.writeStateLocked()
}

func (l *AtomicSpendLedger) persistStateLocked() error {
	l.state.LastSyncedSpendSeq = uint64(len(l.events))
	l.state.LastSyncedTrialCount = l.trialCount
	l.state.UpdatedAt = l.now()
	return l.writeStateLocked()
}

func (l *AtomicSpendLedger) writeStateLocked() error {
	if l.failStateWrite != nil {
		if err := l.failStateWrite(); err != nil {
			return err
		}
	}
	return writeFileAtomic(l.statePath, l.state)
}

func (l *AtomicSpendLedger) blockedLocked() bool {
	return l.state.Sealed || l.state.BatchBlocked || l.state.EvidenceGap || l.corrupt != nil
}

// AdmitAndReserve performs fail-closed admission, budget-cap checking and RESERVE persistence.
func (l *AtomicSpendLedger) AdmitAndReserve(ctx context.Context, req ReserveRequest) (Reservation, error) {
	var reservation Reservation
	err := l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		if l.state.EvidenceGap {
			return ErrBatchEvidenceGap
		}
		if l.state.BatchBlocked {
			return ErrBatchBlocked
		}
		if req.ReservationID == "" {
			return fmt.Errorf("%w: empty reservation id", ErrBudgetVerificationFailed)
		}
		if _, exists := l.reservations[req.ReservationID]; exists {
			return fmt.Errorf("%w: %s", ErrDuplicateReservation, req.ReservationID)
		}
		if req.Provider == nil || req.Params.MaxOutputTokens <= 0 {
			return fmt.Errorf("%w: provider or max output tokens missing", ErrBudgetVerificationFailed)
		}
		peakPrices, ok := l.manifest.PeakPrices[req.Provider.ModelID()]
		if !ok || !validPrice(peakPrices) || !validPrice(runtime.PriceSheet{InputPerMTokUSD: peakPrices.CachedInputPerMTok, OutputPerMTokUSD: peakPrices.OutputPerMTokUSD}) {
			return fmt.Errorf("%w: missing or invalid peak price sheet for %s", ErrBudgetVerificationFailed, req.Provider.ModelID())
		}
		priced := peakPricedProvider{ModelProvider: req.Provider, prices: peakPrices}
		admission, err := runtime.EvaluateModelCallAdmission(
			runtime.BudgetAvailability{HasCostLimit: true, RemainingCostUSD: math.MaxFloat64},
			priced, runtime.ConservativeTokenEstimator{}, req.SystemInstruction, req.Messages, req.Tools,
			req.Params, req.JSONMode, 1)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBudgetVerificationFailed, err)
		}
		if admission.ClampedMaxOutToken != req.Params.MaxOutputTokens {
			return fmt.Errorf("%w: output clamp %d != requested %d", runtime.ErrBudgetExhausted, admission.ClampedMaxOutToken, req.Params.MaxOutputTokens)
		}
		wireInput := 0
		if bounder, ok := req.Provider.(runtime.ProviderTokenBounder); ok {
			upper, reliable, _ := bounder.EstimateWireInputUpperBound(req.SystemInstruction, req.Messages, req.Tools, req.Params, req.JSONMode)
			if !reliable || upper < 0 {
				return fmt.Errorf("%w: unreliable wire input bound", ErrBudgetVerificationFailed)
			}
			wireInput = upper
		} else if estimator := (runtime.ConservativeTokenEstimator{}); true {
			upper, reliable, _ := estimator.EstimateInputUpperBound(req.SystemInstruction, req.Messages, req.Tools)
			if !reliable {
				return fmt.Errorf("%w: unreliable conservative input bound", ErrBudgetVerificationFailed)
			}
			wireInput = upper
			if req.JSONMode {
				wireInput += 64
			}
		}
		thinking := admission.ReservedTokens - admission.ClampedMaxOutToken - wireInput
		if thinking < 0 {
			return fmt.Errorf("%w: thinking upper bound negative", ErrBudgetVerificationFailed)
		}
		settled, permitted, reserved := l.bucketTotalsLocked()
		if settled+permitted+reserved+admission.ReservedCostUSD > l.manifest.MaxUSD+1e-12 {
			event := SpendEvent{EventType: SpendEventBatchStop, ReservationID: req.ReservationID,
				BlockReason: fmt.Sprintf("batch budget cap %.6f exceeded by reserve %.6f", l.manifest.MaxUSD, admission.ReservedCostUSD)}
			if appendErr := l.appendEventLocked(event); appendErr != nil {
				return appendErr
			}
			l.state.BatchBlocked = true
			l.state.BatchBlockReason = event.BlockReason
			_ = l.persistStateLocked()
			return ErrBatchBudgetCapExceeded
		}
		event := SpendEvent{
			EventType: SpendEventReserve, ReservationID: req.ReservationID, TrialID: req.TrialID,
			PairID: req.PairID, Hypothesis: req.Hypothesis, Group: req.Group,
			SharedAssemblyID: req.SharedAssemblyID, Stage: req.Stage, ModelID: req.Provider.ModelID(),
			WireInputUpperTok: wireInput, ThinkingUpperTok: thinking, MaxOutputTokens: admission.ClampedMaxOutToken,
			ReservedTokens: admission.ReservedTokens, JSONMode: req.JSONMode, PeakReserveUSD: admission.ReservedCostUSD,
		}
		if err := l.appendEventLocked(event); err != nil {
			return err
		}
		if err := l.persistStateLocked(); err != nil {
			return err
		}
		reservation = *l.reservations[req.ReservationID]
		return nil
	})
	return reservation, err
}

func (l *AtomicSpendLedger) bucketTotalsLocked() (settled, permitted, reserved float64) {
	for _, reservation := range sortedReservations(l.reservations) {
		switch reservation.State {
		case ResStateSettledKnown:
			settled += reservation.ActualPeakUSD
		case ResStateSettledUnknown:
			settled += reservation.PeakReserveUSD
		case ResStateDispatchPermitted:
			permitted += reservation.PeakReserveUSD
		case ResStateReserved:
			reserved += reservation.PeakReserveUSD
		}
	}
	return settled, permitted, reserved
}

// sortedReservations gives deterministic float summation order across processes.
func sortedReservations(reservations map[string]*Reservation) []*Reservation {
	ids := make([]string, 0, len(reservations))
	for id := range reservations {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*Reservation, 0, len(ids))
	for _, id := range ids {
		out = append(out, reservations[id])
	}
	return out
}

// sharedAssemblySummary deduplicates shared-assembly segment costs only, never
// execution reservations that merely reference the same assembly.
func sharedAssemblySummary(reservations map[string]*Reservation) (int, float64) {
	totals := map[string]float64{}
	for _, reservation := range reservations {
		if reservation.SharedAssemblyID == "" ||
			(reservation.Stage != "assembly" && reservation.Group != "SHARED_ASSEMBLY") {
			continue
		}
		switch reservation.State {
		case ResStateSettledKnown:
			// Accumulate every call within the same assembly (e.g. truncation retries).
			totals[reservation.SharedAssemblyID] += reservation.ActualPeakUSD
		case ResStateSettledUnknown:
			totals[reservation.SharedAssemblyID] += reservation.PeakReserveUSD
		}
	}
	ids := make([]string, 0, len(totals))
	for id := range totals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var sum float64
	for _, id := range ids {
		sum += totals[id]
	}
	return len(ids), sum
}

// AcquireDispatchPermit persists DISPATCH_PERMITTED exactly once for a RESERVED call.
func (l *AtomicSpendLedger) AcquireDispatchPermit(ctx context.Context, reservationID string) error {
	return l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		reservation, ok := l.reservations[reservationID]
		if !ok {
			return ErrUnknownReservation
		}
		if reservation.State == ResStateDispatchPermitted {
			return ErrAlreadyDispatchPermitted
		}
		if l.blockedLocked() {
			if reservation.State == ResStateReserved {
				proof := l.notSentProofLocked(reservation, "LEDGER_STOPPED_BEFORE_PERMIT", "operator", reasonForBlocked(l))
				if err := l.appendEventLocked(SpendEvent{EventType: SpendEventReleaseNotSent,
					ReservationID: reservationID, NotSentProof: proof, BlockReason: proof.Reason}); err != nil {
					return err
				}
				if err := l.persistStateLocked(); err != nil {
					return err
				}
			}
			return ErrBatchBlocked
		}
		if reservation.State != ResStateReserved {
			return ErrInvalidReservationState
		}
		token := memory.SHA256([]byte(reservationID + "|" + fmt.Sprint(len(l.events)) + "|" + l.now().String()))
		event := SpendEvent{EventType: SpendEventDispatchPermitted, ReservationID: reservationID, PermitTokenSHA: token}
		if err := l.appendEventLocked(event); err != nil {
			return err
		}
		return l.persistStateLocked()
	})
}

// Settle finalizes one dispatched call with known or conservatively-unknown usage.
func (l *AtomicSpendLedger) Settle(ctx context.Context, reservationID string, resp runtime.ModelResponse, callErr error) error {
	return l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		reservation, ok := l.reservations[reservationID]
		if !ok {
			return ErrUnknownReservation
		}
		if reservation.State != ResStateDispatchPermitted {
			return ErrInvalidReservationState
		}
		peakPrices := l.manifest.PeakPrices[reservation.ModelID]
		comparisonPrices, ok := l.manifest.ComparisonPrices[reservation.ModelID]
		if !ok {
			comparisonPrices = peakPrices
		}
		status, usage := runtime.ClassifyModelCallUsage(callErr, resp, peakPrices, true)
		event := SpendEvent{EventType: SpendEventSettle, ReservationID: reservationID,
			TrialID: reservation.TrialID, PairID: reservation.PairID, Hypothesis: reservation.Hypothesis,
			Group: reservation.Group, SharedAssemblyID: reservation.SharedAssemblyID, Stage: reservation.Stage,
			ModelID: reservation.ModelID, Status: SpendStatusKnown,
			ActualUsage: &usage, ResponseModel: resp.ActualModel}
		if status == runtime.CallUsageUnknown {
			event.Status = SpendStatusUnknown
			event.ActualPeakUSD = reservation.PeakReserveUSD
		} else {
			event.ActualPeakUSD = peakPrices.ComputeCost(usage)
			event.ComparisonUSD = comparisonPrices.ComputeCost(usage)
		}
		if err := l.appendEventLocked(event); err != nil {
			return err
		}
		if resp.ActualModel != "" && resp.ActualModel != reservation.ModelID {
			if err := l.appendEventLocked(SpendEvent{EventType: SpendEventBatchStop, ReservationID: reservationID,
				BlockReason: fmt.Sprintf("response model drifted: %s -> %s", reservation.ModelID, resp.ActualModel)}); err != nil {
				return err
			}
			l.state.BatchBlocked = true
			l.state.BatchBlockReason = "response model drifted"
		}
		if callErr != nil && status == runtime.CallUsageUnknown {
			l.state.BatchBlocked = true
			l.state.BatchBlockReason = "transport failure with unknown usage"
			if err := l.appendEventLocked(SpendEvent{EventType: SpendEventBatchStop, ReservationID: reservationID,
				BlockReason: callErr.Error()}); err != nil {
				return err
			}
		}
		return l.persistStateLocked()
	})
}

// ReleaseUnstartedReservation releases only a RESERVED (never permitted) call with proof.
func (l *AtomicSpendLedger) ReleaseUnstartedReservation(ctx context.Context, reservationID, verifiedBy, reason string) (NotSentProof, error) {
	var proof NotSentProof
	err := l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		reservation, ok := l.reservations[reservationID]
		if !ok {
			return ErrUnknownReservation
		}
		if reservation.State == ResStateDispatchPermitted || reservation.State == ResStateSettledKnown || reservation.State == ResStateSettledUnknown {
			return ErrAlreadyDispatchPermitted
		}
		if reservation.State != ResStateReserved {
			return ErrInvalidReservationState
		}
		proofPtr := l.notSentProofLocked(reservation, "CRASH_RECOVERY_NO_DISPATCH_PERMIT", verifiedBy, reason)
		proof = *proofPtr
		if err := l.appendEventLocked(SpendEvent{EventType: SpendEventReleaseNotSent,
			ReservationID: reservationID, NotSentProof: proofPtr, BlockReason: reason}); err != nil {
			return err
		}
		return l.persistStateLocked()
	})
	return proof, err
}

func (l *AtomicSpendLedger) notSentProofLocked(reservation *Reservation, kind, verifiedBy, reason string) *NotSentProof {
	observed := uint64(len(l.events))
	proof := &NotSentProof{Kind: kind, Reason: reason, VerifiedBy: verifiedBy,
		ObservedLedgerSeq: observed, ReserveSeq: reservation.ReserveSeq, CreatedAt: l.now()}
	proof.ProofSHA = memory.SHA256([]byte(fmt.Sprintf("%s|%d|%d|%s|%s|%s",
		reservation.ID, reservation.ReserveSeq, observed, kind, verifiedBy, reason)))
	return proof
}

func reasonForBlocked(l *AtomicSpendLedger) string {
	if l.corrupt != nil {
		return l.corrupt.Error()
	}
	if l.state.EvidenceGap {
		return strings.Join(l.state.EvidenceGapReasons, "; ")
	}
	if l.state.BatchBlockReason != "" {
		return l.state.BatchBlockReason
	}
	return "batch blocked"
}

// MarkEvidenceGap freezes the batch after a critical audit/ledger failure and
// records the reason in the companion state so replay reaches the same veto.
func (l *AtomicSpendLedger) MarkEvidenceGap(ctx context.Context, reason string) error {
	return l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		if err := l.appendEventLocked(SpendEvent{EventType: SpendEventEvidenceGap, BlockReason: reason}); err != nil {
			return err
		}
		// applyEventLocked already marks the gap and records the reason exactly once.
		return l.persistStateLocked()
	})
}

// AppendTrial appends one trial record and updates the companion trial count.
func (l *AtomicSpendLedger) AppendTrial(ctx context.Context, trial TrialRecord) error {
	return l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		data, err := json.Marshal(trial)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(l.trialsPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			l.markEvidenceGapLocked(fmt.Sprintf("trials open failed: %v", err))
			return err
		}
		_, writeErr := f.Write(append(data, '\n'))
		var syncErr error
		if writeErr == nil {
			syncErr = f.Sync()
		}
		closeErr := f.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			l.markEvidenceGapLocked(fmt.Sprintf("trials write failed: %v", err))
			return err
		}
		l.trialCount++
		l.state.LastSyncedTrialCount = l.trialCount
		l.state.UpdatedAt = l.now()
		return l.writeStateLocked()
	})
}

// SealBatch freezes the batch into a read-only terminal state with an integrity seal.
func (l *AtomicSpendLedger) SealBatch(ctx context.Context, terminationKind string) error {
	return l.withBatchLock(ctx, func() error {
		if l.state.Sealed {
			return ErrBatchSealed
		}
		for id, reservation := range l.reservations {
			if reservation.State == ResStateReserved {
				proof := l.notSentProofLocked(reservation, "LEDGER_STOPPED_BEFORE_PERMIT", "seal", terminationKind)
				if err := l.appendEventLocked(SpendEvent{EventType: SpendEventReleaseNotSent,
					ReservationID: id, NotSentProof: proof, BlockReason: terminationKind}); err != nil {
					return err
				}
			}
		}
		manifestSHA, err := fileSHA(filepath.Join(l.dir, "manifest.json"))
		if err != nil {
			l.markEvidenceGapLocked(fmt.Sprintf("manifest hash failed: %v", err))
			return err
		}
		spendSHA, err := fileSHA(l.spendPath)
		if err != nil {
			l.markEvidenceGapLocked(fmt.Sprintf("spend hash failed: %v", err))
			return err
		}
		trialsSHA, err := fileSHA(l.trialsPath)
		if err != nil {
			l.markEvidenceGapLocked(fmt.Sprintf("trials hash failed: %v", err))
			return err
		}
		sealPayload := fmt.Sprintf("%s|%s|%s|%d|%d|%s", manifestSHA, spendSHA, trialsSHA, len(l.events), l.trialCount, terminationKind)
		sum := sha256.Sum256([]byte(sealPayload))
		l.state.Sealed = true
		l.state.TerminationKind = terminationKind
		l.state.BatchSealSHA256 = hex.EncodeToString(sum[:])
		l.state.LastSyncedSpendSeq = uint64(len(l.events))
		l.state.LastSyncedTrialCount = l.trialCount
		l.state.UpdatedAt = l.now()
		return l.writeStateLocked()
	})
}

// Summary returns the two-channel conservative ledger summary.
func (l *AtomicSpendLedger) Summary() (LedgerCostSummary, error) {
	var summary LedgerCostSummary
	err := l.withBatchLock(context.Background(), func() error {
		summary.BatchBlocked = l.state.BatchBlocked
		summary.BatchBlockReason = l.state.BatchBlockReason
		summary.EvidenceGap = l.state.EvidenceGap || l.corrupt != nil
		summary.EvidenceGapReasons = append([]string(nil), l.state.EvidenceGapReasons...)
		if l.corrupt != nil {
			summary.EvidenceGapReasons = append(summary.EvidenceGapReasons, l.corrupt.Error())
		}
		for _, reservation := range sortedReservations(l.reservations) {
			switch reservation.State {
			case ResStateSettledKnown:
				summary.ConfirmedSettledUSD += reservation.ActualPeakUSD
				summary.ComparisonSettledUSD += reservation.ComparisonUSD
			case ResStateSettledUnknown:
				summary.UnsettledConservativeUpperBoundUSD += reservation.PeakReserveUSD
				summary.UnsettledReservationIDs = append(summary.UnsettledReservationIDs, reservation.ID)
			case ResStateDispatchPermitted, ResStateReserved:
				summary.UnsettledConservativeUpperBoundUSD += reservation.PeakReserveUSD
				summary.UnsettledReservationIDs = append(summary.UnsettledReservationIDs, reservation.ID)
			}
		}
		summary.TotalConservativeLedgerUSD = summary.ConfirmedSettledUSD + summary.UnsettledConservativeUpperBoundUSD
		summary.DeduplicatedSharedAssemblyCount, summary.SharedAssemblySettledUSD = sharedAssemblySummary(l.reservations)
		return nil
	})
	return summary, err
}

// State returns a snapshot of the companion batch state.
func (l *AtomicSpendLedger) State() (BatchStateRecord, error) {
	var state BatchStateRecord
	err := l.withBatchLock(context.Background(), func() error {
		state = l.state
		return nil
	})
	return state, err
}

// Events returns a defensive copy of the ledger events.
func (l *AtomicSpendLedger) Events() ([]SpendEvent, error) {
	var events []SpendEvent
	err := l.withBatchLock(context.Background(), func() error {
		events = append(events, l.events...)
		return nil
	})
	return events, err
}

func fileSHA(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return memory.SHA256(nil), nil
		}
		return "", err
	}
	return memory.SHA256(data), nil
}

func writeFileAtomic(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// peakPricedProvider overrides the price sheet used by EvaluateModelCallAdmission.
type peakPricedProvider struct {
	runtime.ModelProvider
	prices runtime.PriceSheet
}

func (p peakPricedProvider) PriceSheet() runtime.PriceSheet { return p.prices }

func (p peakPricedProvider) EstimateWireInputUpperBound(systemInstruction string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (int, bool, string) {
	if bounder, ok := p.ModelProvider.(runtime.ProviderTokenBounder); ok {
		return bounder.EstimateWireInputUpperBound(systemInstruction, messages, tools, params, jsonMode)
	}
	return 0, false, "wrapped provider cannot bound wire input tokens"
}

// LedgerGuardedProvider wraps every model tier with the atomic ledger state machine.
type LedgerGuardedProvider struct {
	Ledger           *AtomicSpendLedger
	Provider         runtime.ModelProvider
	TrialID          string
	PairID           string
	Hypothesis       string
	Group            string
	SharedAssemblyID string
	Stage            string

	// Deterministic test synchronization hooks (nil in production).
	BeforePermit            func()
	AfterPermitBeforeInvoke func()
	AfterInvokeBeforeSettle func()

	sequence atomic.Int64
}

func (p *LedgerGuardedProvider) ModelID() string { return p.Provider.ModelID() }

func (p *LedgerGuardedProvider) Capabilities() runtime.ModelCapabilities {
	return p.Provider.Capabilities()
}

func (p *LedgerGuardedProvider) PriceSheet() runtime.PriceSheet { return p.Provider.PriceSheet() }

func (p *LedgerGuardedProvider) EstimateWireInputUpperBound(systemInstruction string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (int, bool, string) {
	if bounder, ok := p.Provider.(runtime.ProviderTokenBounder); ok {
		return bounder.EstimateWireInputUpperBound(systemInstruction, messages, tools, params, jsonMode)
	}
	return 0, false, "wrapped provider cannot bound wire input tokens"
}

func (p *LedgerGuardedProvider) Invoke(ctx context.Context, systemInstruction string, messages []runtime.Message,
	tools []registry.ComponentDescriptor, params runtime.ModelParams, jsonMode bool) (runtime.ModelResponse, error) {
	if p.Ledger == nil {
		return runtime.ModelResponse{}, fmt.Errorf("%w: ledger unavailable", ErrBudgetVerificationFailed)
	}
	// Stage is part of the key: multi-stage trials reuse the trial-level TrialID,
	// while each stage owns an independent guarded provider sequence.
	reservationID := fmt.Sprintf("%s|%s|%s|%s|%d", p.TrialID, p.Stage, p.Group, p.Provider.ModelID(), p.sequence.Add(1))
	_, err := p.Ledger.AdmitAndReserve(ctx, ReserveRequest{
		ReservationID: reservationID, TrialID: p.TrialID, PairID: p.PairID, Hypothesis: p.Hypothesis,
		Group: p.Group, SharedAssemblyID: p.SharedAssemblyID, Stage: p.Stage, Provider: p.Provider,
		SystemInstruction: systemInstruction, Messages: messages, Tools: tools, Params: params, JSONMode: jsonMode,
	})
	if err != nil {
		return runtime.ModelResponse{}, err
	}
	if p.BeforePermit != nil {
		p.BeforePermit()
	}
	if err := p.Ledger.AcquireDispatchPermit(ctx, reservationID); err != nil {
		return runtime.ModelResponse{}, err
	}
	if p.AfterPermitBeforeInvoke != nil {
		p.AfterPermitBeforeInvoke()
	}
	response, callErr := p.Provider.Invoke(ctx, systemInstruction, messages, tools, params, jsonMode)
	if p.AfterInvokeBeforeSettle != nil {
		p.AfterInvokeBeforeSettle()
	}
	if settleErr := p.Ledger.Settle(ctx, reservationID, response, callErr); settleErr != nil {
		if callErr != nil {
			return response, errors.Join(callErr, settleErr)
		}
		return response, settleErr
	}
	return response, callErr
}

// LedgerCostSummaryFromEvents is a pure helper used by replay to rebuild the summary.
func LedgerCostSummaryFromEvents(events []SpendEvent, state BatchStateRecord) LedgerCostSummary {
	l := &AtomicSpendLedger{events: nil, reservations: map[string]*Reservation{}, state: state}
	for _, event := range events {
		l.events = append(l.events, event)
		l.applyEventLocked(event)
	}
	summary := LedgerCostSummary{BatchBlocked: state.BatchBlocked, BatchBlockReason: state.BatchBlockReason,
		EvidenceGap: state.EvidenceGap, EvidenceGapReasons: append([]string(nil), state.EvidenceGapReasons...)}
	for _, reservation := range sortedReservations(l.reservations) {
		switch reservation.State {
		case ResStateSettledKnown:
			summary.ConfirmedSettledUSD += reservation.ActualPeakUSD
			summary.ComparisonSettledUSD += reservation.ComparisonUSD
		case ResStateSettledUnknown, ResStateDispatchPermitted, ResStateReserved:
			summary.UnsettledConservativeUpperBoundUSD += reservation.PeakReserveUSD
			summary.UnsettledReservationIDs = append(summary.UnsettledReservationIDs, reservation.ID)
		}
	}
	summary.TotalConservativeLedgerUSD = summary.ConfirmedSettledUSD + summary.UnsettledConservativeUpperBoundUSD
	summary.DeduplicatedSharedAssemblyCount, summary.SharedAssemblySettledUSD = sharedAssemblySummary(l.reservations)
	return summary
}
