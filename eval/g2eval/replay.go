package g2eval

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReplayBatch rebuilds the report from a sealed batch directory without any model API call.
func ReplayBatch(batchDir string) (BatchReport, error) {
	manifest, state, events, trials, integrityErrs, err := loadBatchArtifacts(batchDir)
	if err != nil {
		return BatchReport{}, err
	}
	return EvaluateBatch(manifest, state, integrityErrs, events, trials), nil
}

// VerifyBatchSeal validates the companion state and seal hashes.
func VerifyBatchSeal(batchDir string) (BatchStateRecord, []string, error) {
	_, state, _, _, integrityErrs, err := loadBatchArtifacts(batchDir)
	if err != nil {
		return BatchStateRecord{}, nil, err
	}
	if state == nil {
		return BatchStateRecord{}, integrityErrs, fmt.Errorf("%w: batch state missing", ErrLedgerCorrupt)
	}
	return *state, integrityErrs, nil
}

func loadBatchArtifacts(batchDir string) (BatchManifest, *BatchStateRecord, []SpendEvent, []TrialRecord, []string, error) {
	var manifest BatchManifest
	manifestData, err := os.ReadFile(filepath.Join(batchDir, "manifest.json"))
	if err != nil {
		return manifest, nil, nil, nil, nil, fmt.Errorf("read manifest: %w", err)
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return manifest, nil, nil, nil, nil, fmt.Errorf("decode manifest: %w", err)
	}
	var integrityErrs []string
	stateData, stateErr := os.ReadFile(filepath.Join(batchDir, "batch_state.json"))
	var state *BatchStateRecord
	if stateErr != nil {
		integrityErrs = append(integrityErrs, fmt.Sprintf("batch state missing: %v", stateErr))
	} else {
		var parsed BatchStateRecord
		if err := json.Unmarshal(stateData, &parsed); err != nil {
			integrityErrs = append(integrityErrs, fmt.Sprintf("batch state corrupt: %v", err))
		} else {
			state = &parsed
		}
	}
	spendPath := filepath.Join(batchDir, "spend_ledger.jsonl")
	events, eventErrs := readJSONL[SpendEvent](spendPath)
	integrityErrs = append(integrityErrs, eventErrs...)
	for i, event := range events {
		if event.Seq != uint64(i+1) {
			integrityErrs = append(integrityErrs, fmt.Sprintf("spend ledger non-monotonic seq at line %d: %d", i+1, event.Seq))
			break
		}
	}
	integrityErrs = append(integrityErrs, spendLedgerIntegrityErrors(events)...)
	trials, trialErrs := readJSONL[TrialRecord](filepath.Join(batchDir, "trials.jsonl"))
	integrityErrs = append(integrityErrs, trialErrs...)
	if state != nil {
		if !state.Sealed {
			integrityErrs = append(integrityErrs, "batch is not sealed")
		} else {
			manifestSHA, err := fileSHA(filepath.Join(batchDir, "manifest.json"))
			if err != nil {
				integrityErrs = append(integrityErrs, fmt.Sprintf("manifest hash failed: %v", err))
			}
			spendSHA, err := fileSHA(spendPath)
			if err != nil {
				integrityErrs = append(integrityErrs, fmt.Sprintf("spend hash failed: %v", err))
			}
			trialsSHA, err := fileSHA(filepath.Join(batchDir, "trials.jsonl"))
			if err != nil {
				integrityErrs = append(integrityErrs, fmt.Sprintf("trials hash failed: %v", err))
			}
			sealPayload := fmt.Sprintf("%s|%s|%s|%d|%d|%s", manifestSHA, spendSHA, trialsSHA,
				len(events), len(trials), state.TerminationKind)
			sum := sha256.Sum256([]byte(sealPayload))
			if state.BatchSealSHA256 != hex.EncodeToString(sum[:]) {
				integrityErrs = append(integrityErrs, "batch seal hash mismatch")
			}
			if state.LastSyncedSpendSeq != uint64(len(events)) {
				integrityErrs = append(integrityErrs, fmt.Sprintf("spend seq mismatch: state %d, ledger %d", state.LastSyncedSpendSeq, len(events)))
			}
			if state.LastSyncedTrialCount != len(trials) {
				integrityErrs = append(integrityErrs, fmt.Sprintf("trial count mismatch: state %d, ledger %d", state.LastSyncedTrialCount, len(trials)))
			}
			// EvidenceGapReasons are added by EvaluateBatch from the state record;
			// duplicating them here would make replay reasons diverge from the
			// initial report.
		}
	}
	if manifest.Mode != "fake" && state != nil && state.Sealed {
		settled := map[string]bool{}
		for _, event := range events {
			if event.EventType == SpendEventSettle {
				settled[event.TrialID] = true
				if event.SharedAssemblyID != "" {
					settled[event.SharedAssemblyID] = true
				}
			}
		}
		for _, trial := range trials {
			if trial.EndToEndSegment.Usage.TotalTokens > 0 || (trial.SharedAssemblySegment != nil && trial.SharedAssemblySegment.Usage.TotalTokens > 0) {
				if !settled[trial.TrialID] && (trial.SharedAssemblyID == "" || !settled[trial.SharedAssemblyID]) {
					integrityErrs = append(integrityErrs, fmt.Sprintf("trial %s has usage without a SETTLE record", trial.TrialID))
				}
			}
		}
	}
	if state == nil {
		return manifest, nil, events, trials, integrityErrs, nil
	}
	return manifest, state, events, trials, integrityErrs, nil
}

// spendLedgerIntegrityErrors rejects duplicate RESERVE events and illegal
// reservation state transitions so a tampered/replayed ledger cannot mask
// double settlement during zero-API recomputation.
func spendLedgerIntegrityErrors(events []SpendEvent) []string {
	var errs []string
	state := map[string]SpendEventType{}
	for i, event := range events {
		id := event.ReservationID
		switch event.EventType {
		case SpendEventReserve:
			if _, exists := state[id]; exists {
				errs = append(errs, fmt.Sprintf("spend ledger line %d duplicates RESERVE %q", i+1, id))
				continue
			}
			state[id] = SpendEventReserve
		case SpendEventDispatchPermitted:
			if state[id] != SpendEventReserve {
				errs = append(errs, fmt.Sprintf("spend ledger line %d permits reservation %q from invalid state", i+1, id))
			}
			state[id] = SpendEventDispatchPermitted
		case SpendEventSettle:
			if state[id] != SpendEventDispatchPermitted {
				errs = append(errs, fmt.Sprintf("spend ledger line %d settles reservation %q from invalid state", i+1, id))
			}
			state[id] = SpendEventSettle
		case SpendEventReleaseNotSent:
			if state[id] != SpendEventReserve {
				errs = append(errs, fmt.Sprintf("spend ledger line %d releases reservation %q from invalid state", i+1, id))
			}
			state[id] = SpendEventReleaseNotSent
		}
	}
	return errs
}

func readJSONL[T any](path string) ([]T, []string) {
	var out []T
	var errs []string
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, []string{fmt.Sprintf("%s is missing", filepath.Base(path))}
		}
		return out, []string{fmt.Sprintf("open %s: %v", filepath.Base(path), err)}
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var value T
		if err := json.Unmarshal([]byte(text), &value); err != nil {
			errs = append(errs, fmt.Sprintf("%s line %d is corrupt: %v", filepath.Base(path), line, err))
			continue
		}
		out = append(out, value)
	}
	if err := scanner.Err(); err != nil {
		errs = append(errs, fmt.Sprintf("read %s: %v", filepath.Base(path), err))
	}
	return out, errs
}
