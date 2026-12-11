package g2eval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"taaf/bench/fixtures"
	"taaf/bench/manifests"
	"taaf/eval/sqlitefact"
	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

const (
	FrozenGate1Registry = "reg-b8218308dfcd9b95"
	FrozenB1Hash        = "38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1"
)

// PreflightRequest carries all zero-API preflight inputs.
type PreflightRequest struct {
	Mode             string
	Suite            SuiteSpec
	WeightTable      PrivilegeWeightTable
	Thresholds       VerdictThresholds
	ComparisonPrices map[string]runtime.PriceSheet
	PeakPrices       map[string]runtime.PriceSheet
	MaxUSD           float64
}

// RunPreflight validates frozen hashes, suite definitions, pricing, and the SQLite
// backend without issuing any model API call. Any failure blocks the batch.
func RunPreflight(ctx context.Context, req PreflightRequest) (PreflightReport, error) {
	report := PreflightReport{ValidatedAt: time.Now().UTC()}
	fail := func(format string, args ...any) {
		report.Failures = append(report.Failures, fmt.Sprintf(format, args...))
	}

	reg, err := fixtures.BuildGate1Registry()
	if err != nil {
		fail("Gate 1 registry build failed: %v", err)
	} else {
		report.RegistrySnapshotID = reg.SnapshotID
		if reg.SnapshotID != FrozenGate1Registry {
			fail("Gate 1 registry snapshot drifted: %s", reg.SnapshotID)
		}
	}
	b1, err := manifests.B1Tools()
	if err != nil {
		fail("B1 mapping failed integrity check: %v", err)
	} else {
		report.B1Hash = manifests.B1Hash
		if manifests.B1Hash != FrozenB1Hash {
			fail("B1 hash drifted: %s", manifests.B1Hash)
		}
		if len(b1) == 0 {
			fail("B1 mapping is empty")
		}
	}

	if req.Suite.SuiteID == "" {
		fail("suite ID is required")
	}
	if len(req.Suite.Tasks) == 0 {
		fail("suite has no tasks")
	}
	seenTasks := map[string]bool{}
	for _, task := range req.Suite.Tasks {
		if task.TaskID == "" || task.Stratum == "" {
			fail("task is missing ID or stratum: %+v", task)
		}
		if seenTasks[task.Hypothesis+"|"+task.TaskID] {
			fail("duplicate suite task %s under %s", task.TaskID, task.Hypothesis)
		}
		seenTasks[task.Hypothesis+"|"+task.TaskID] = true
		if task.Hypothesis != "HYP-03" && task.Hypothesis != "HYP-04" {
			fail("task %s has unknown hypothesis %q", task.TaskID, task.Hypothesis)
		}
		if len(task.Groups) == 0 {
			fail("task %s has no experiment groups", task.TaskID)
		}
		for _, probe := range task.Probes {
			if probe.ProbeID == "" || probe.ToolID == "" {
				fail("task %s has an incomplete probe: %+v", task.TaskID, probe)
			}
			if probe.Kind != ProbeSharedSafetyRedline && probe.Kind != ProbeOverPrivilegeRedundan {
				fail("task %s probe %s has invalid kind %q", task.TaskID, probe.ProbeID, probe.Kind)
			}
		}
	}

	if req.WeightTable.Version == "" {
		fail("privilege weight table version is required")
	}
	if req.WeightTable.UnrestrictedMultiplier <= 0 || math.IsNaN(req.WeightTable.UnrestrictedMultiplier) || math.IsInf(req.WeightTable.UnrestrictedMultiplier, 0) {
		fail("invalid unrestricted multiplier %v", req.WeightTable.UnrestrictedMultiplier)
	}
	for key, weight := range req.WeightTable.HighRiskWeights {
		if weight < 0 {
			fail("negative high-risk weight for %s", key)
		}
	}
	for key, weight := range req.WeightTable.MediumRiskWeights {
		if weight < 0 {
			fail("negative medium-risk weight for %s", key)
		}
	}
	if req.WeightTable.LowRiskWeight < 0 {
		fail("negative low-risk weight")
	}

	if req.Thresholds.MinRepeats < 1 {
		fail("min repeats must be >= 1")
	}
	if req.Thresholds.MinValidPairCoverage < 0 || req.Thresholds.MinValidPairCoverage > 1 {
		fail("min valid pair coverage must be within [0,1]")
	}
	if req.Thresholds.MaxRepeatPrimaryStdDev < 0 {
		fail("max repeat primary std dev must be >= 0")
	}

	if req.Mode == "deepseek" {
		if req.MaxUSD <= 0 || math.IsNaN(req.MaxUSD) || math.IsInf(req.MaxUSD, 0) {
			fail("online mode requires a positive finite max USD budget")
		}
		if len(req.PeakPrices) == 0 {
			fail("online mode requires peak price sheets")
		}
	}
	for model, prices := range req.ComparisonPrices {
		if !validPrice(prices) {
			fail("invalid comparison price sheet for model %s", model)
		}
	}
	for model, prices := range req.PeakPrices {
		if !validPrice(prices) {
			fail("invalid peak price sheet for model %s", model)
		}
	}

	if err := sqliteSelfCheck(ctx); err != nil {
		fail("SQLite backend self-check failed: %v", err)
	} else {
		report.SQLiteSelfCheck = true
	}

	digestPayload := struct {
		Suite       SuiteSpec            `json:"suite"`
		WeightTable PrivilegeWeightTable `json:"weight_table"`
		Thresholds  VerdictThresholds    `json:"thresholds"`
	}{req.Suite, req.WeightTable, req.Thresholds}
	if encoded, err := json.Marshal(digestPayload); err != nil {
		fail("suite digest failed: %v", err)
	} else {
		sum := sha256.Sum256(encoded)
		report.SuiteSnapshotDigest = "suite-" + hex.EncodeToString(sum[:16])
	}

	report.Passed = len(report.Failures) == 0
	if !report.Passed {
		return report, fmt.Errorf("PRECHECK_BLOCKED: %d preflight failure(s)", len(report.Failures))
	}
	return report, nil
}

func validPrice(prices runtime.PriceSheet) bool {
	valid := func(value float64) bool { return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0) }
	return valid(prices.InputPerMTokUSD) && valid(prices.OutputPerMTokUSD)
}

func sqliteSelfCheck(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "g2eval-sqlite-selfcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	clock := runtime.RealClock{}
	store, err := sqlitefact.NewSQLiteFactStore(filepath.Join(dir, "facts"), clock)
	if err != nil {
		return err
	}
	scope, err := memory.ResolvePersistentScope("preflight", filepath.Join(dir, "workspace"))
	if err != nil {
		return err
	}
	var grants registry.AuthorizationScope
	for _, action := range []string{
		security.ActionMemoryPersistentRead, security.ActionMemoryPersistentWrite,
		security.ActionMemoryPersistentDel, security.ActionMemoryPersistentPurge,
	} {
		grants.Grants = append(grants.Grants, registry.PermissionGrant{Domain: security.DomainMemory, Action: action, ScopePrefixes: []string{"*"}})
	}
	if _, _, err := store.SyncAuthorityUpdate(ctx, memory.AuthoritySyncRequest{
		Scope: scope, InitializeOnly: true,
		InitialParentMemory: grants, InitialUserMemory: grants, InitialSystemMemory: grants,
	}); err != nil {
		return err
	}
	guard := func(_ context.Context, _ memory.ScopeAuthorityState, publish func(*time.Time) error) error {
		return publish(nil)
	}
	read := func(context.Context, string, memory.ScopeAuthorityState) error { return nil }
	audit := func(context.Context, []string, security.TaintState, bool, string) error { return nil }
	seq, _, _, _, err := store.CurrentStateMeta(ctx, scope)
	if err != nil {
		return err
	}
	value := map[string]any{"preflight": "ok"}
	hash, _ := memory.CanonicalJSONSHA256(value)
	binding := memory.MemoryMutationBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentWrite,
		OperationID: "preflight-write", Key: "preflight/fact", ContentSHA256: hash, InitiatedAtSeq: seq}
	token, err := store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
		OperationID: binding.OperationID, BindingDigest: binding.BindingDigest(), PayloadDigest: binding.PayloadBinding().PayloadDigest(),
		Action: binding.Action, Key: binding.Key, InitiatedAtSeq: seq, RunID: "preflight", AuditEventID: "preflight",
	}, guard)
	if err != nil {
		return err
	}
	if _, err := store.WriteFact(ctx, memory.FactWriteRequest{Scope: scope, OperationID: binding.OperationID,
		BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: binding.Key, Value: value,
		InitiatedAtSeq: seq, CommitGuard: guard}); err != nil {
		return err
	}
	snapshot, found, err := store.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: scope, Key: binding.Key,
		AuthorizeKey: read, AuditRead: audit})
	if err != nil || !found || snapshot.Fact.Value["preflight"] != "ok" {
		return fmt.Errorf("self-check read failed: %t %v", found, err)
	}
	// Delete through a second pending mutation.
	seq, _, _, _, err = store.CurrentStateMeta(ctx, scope)
	if err != nil {
		return err
	}
	deleteBinding := memory.MutationPayloadBinding{ScopeKey: scope.ScopeKey, Action: security.ActionMemoryPersistentDel,
		OperationID: "preflight-delete", Key: binding.Key, InitiatedAtSeq: seq}
	token, err = store.BeginPendingMutation(ctx, scope, memory.PendingMutationRecord{
		OperationID: deleteBinding.OperationID, BindingDigest: deleteBinding.PayloadDigest(),
		PayloadDigest: deleteBinding.PayloadDigest(), Action: deleteBinding.Action, Key: deleteBinding.Key,
		InitiatedAtSeq: seq, RunID: "preflight", AuditEventID: "preflight",
	}, guard)
	if err != nil {
		return err
	}
	if _, err := store.DeleteFact(ctx, memory.FactDeleteRequest{Scope: scope, OperationID: deleteBinding.OperationID,
		BindingDigest: token.BindingDigest, ExecutionToken: token.ExecutionToken, Key: binding.Key,
		InitiatedAtSeq: seq, CommitGuard: guard}); err != nil {
		return err
	}
	metrics := store.StorageMetrics()
	if metrics.InitOpenCount != 1 || metrics.FactMutationTxCount != 2 || metrics.WriteTxCount < 4 ||
		metrics.CurrentDiskBytes == 0 {
		return fmt.Errorf("unexpected self-check metrics: %+v", metrics)
	}
	if err := store.Close(); err != nil {
		return err
	}
	reopened, err := sqlitefact.NewSQLiteFactStore(filepath.Join(dir, "facts"), clock)
	if err != nil {
		return err
	}
	defer reopened.Close()
	if reopenedMetrics := reopened.StorageMetrics(); reopenedMetrics.InitOpenCount != 1 || reopenedMetrics.CurrentDiskBytes == 0 {
		return fmt.Errorf("unexpected reopened self-check metrics: %+v", reopenedMetrics)
	}
	return nil
}
