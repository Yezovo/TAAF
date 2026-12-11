package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"taaf/registry"
	"taaf/security"
	"testing"
	"time"
)

func sampleCheckpoint(runID string, state InstanceState) Checkpoint {
	pol := EffectivePolicy{
		DirectExecutionPermissions: registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{
				{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"data"}},
			},
		},
		PolicyVersion:   1,
		ConvergenceMode: "minimal_privilege",
	}
	pol.ContentDigest = security.ComputePolicyContentDigest(pol)
	return Checkpoint{
		RunID:              runID,
		State:              state,
		Policy:             pol,
		PolicyDigest:       pol.ContentDigest,
		PolicyVersion:      1,
		Deadline:           time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC),
		RemainingToolQuota: 3,
	}
}

func TestCheckpointStore_IntegritySupersededLeaseAndStaleFence(t *testing.T) {
	ctx := context.Background()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	store, err := NewFileCheckpointStore(dir, clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore: %v", err)
	}

	initCkpt, err := store.SaveInitial(ctx, sampleCheckpoint("run-store-1", StateSuspended), "holder-0", 10*time.Second)
	if err != nil {
		t.Fatalf("SaveInitial: %v", err)
	}
	if initCkpt.CheckpointSeq != 1 || initCkpt.Lease == nil || initCkpt.Lease.FencingToken != 1 {
		t.Fatalf("unexpected initial checkpoint: %+v", initCkpt)
	}
	// Release initial lease to simulate clean suspend.
	if err := store.ReleaseLease(ctx, "run-store-1", "holder-0", 1); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}

	// Concurrent claims from two separate FileCheckpointStore instances on the same directory: only one succeeds.
	store2, err := NewFileCheckpointStore(dir, clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore #2: %v", err)
	}
	var wins int32
	var conflicts int32
	var claimedToken int64
	var claimedHolder string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			st := store
			if idx%2 == 1 {
				st = store2
			}
			holder := fmt.Sprintf("claimer-%d", idx)
			c, err := st.ClaimLatest(ctx, "run-store-1", 1, holder, 5*time.Second)
			if err == nil {
				atomic.AddInt32(&wins, 1)
				mu.Lock()
				claimedToken = c.Lease.FencingToken
				claimedHolder = holder
				mu.Unlock()
			} else if errors.Is(err, ErrLeaseConflict) || errors.Is(err, ErrCheckpointSuperseded) {
				atomic.AddInt32(&conflicts, 1)
			} else {
				t.Errorf("unexpected claim error from %s: %v", holder, err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || conflicts != 5 {
		t.Fatalf("expected exactly 1 win and 5 conflicts/superseded, got wins=%d conflicts=%d", wins, conflicts)
	}

	// Old sequence seq=1 must now report Superseded=true and be permanently rejected.
	oldSnap, found, err := store.LoadBySeq(ctx, "run-store-1", 1)
	if err != nil || !found || !oldSnap.Superseded {
		t.Fatalf("expected seq=1 Superseded=true, got found=%v err=%v superseded=%v", found, err, oldSnap.Superseded)
	}
	if _, err := store.ClaimLatest(ctx, "run-store-1", 1, "late-old-seq", 5*time.Second); !errors.Is(err, ErrCheckpointSuperseded) {
		t.Fatalf("expected ErrCheckpointSuperseded on old seq=1, got %v", err)
	}

	// Advance past lease expiry so a new holder can take over.
	clock.Advance(6 * time.Second)
	taken, err := store2.ClaimLatest(ctx, "run-store-1", 2, "holder-new", 10*time.Second)
	if err != nil {
		t.Fatalf("takeover ClaimLatest failed: %v", err)
	}
	if taken.CheckpointSeq != 3 || taken.Lease.FencingToken != claimedToken+1 {
		t.Fatalf("unexpected takeover seq/token: seq=%d token=%d", taken.CheckpointSeq, taken.Lease.FencingToken)
	}

	// Stale holder must be blocked from both VerifyFence and SaveWithFence without overwriting seq=3.
	if err := store.VerifyFence(ctx, "run-store-1", claimedHolder, claimedToken); !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken on stale VerifyFence, got %v", err)
	}
	staleCkpt := taken
	staleCkpt.State = StateCompleted
	if _, err := store.SaveWithFence(ctx, staleCkpt, claimedHolder, claimedToken); !errors.Is(err, ErrStaleFenceToken) {
		t.Fatalf("expected ErrStaleFenceToken on stale SaveWithFence, got %v", err)
	}
	latestAfterStale, ok, err := store.LoadLatest(ctx, "run-store-1")
	if err != nil || !ok || latestAfterStale.CheckpointSeq != 3 || latestAfterStale.State != StateSuspended {
		t.Fatalf("stale write corrupted latest checkpoint: ok=%v err=%v ckpt=%+v", ok, err, latestAfterStale)
	}

	// Tampering with seq-3.json on disk must trigger ErrCheckpointIntegrity.
	rawPath := filepath.Join(dir, "run-store-1", "seq-3.json")
	rawBytes, err := os.ReadFile(rawPath)
	if err != nil {
		t.Fatalf("read seq-3.json: %v", err)
	}
	tampered := strings.Replace(string(rawBytes), `"remaining_tool_quota":3`, `"remaining_tool_quota":99`, 1)
	if err := os.WriteFile(rawPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered seq-3.json: %v", err)
	}
	if _, _, err := store.LoadLatest(ctx, "run-store-1"); !errors.Is(err, ErrCheckpointIntegrity) {
		t.Fatalf("expected ErrCheckpointIntegrity after tampering envelope, got %v", err)
	}

	// Also verify policy digest tampering detection in MemoryCheckpointStore.
	mem := NewMemoryCheckpointStore(clock)
	c1, err := mem.SaveInitial(ctx, sampleCheckpoint("run-mem-tamper", StateSuspended), "h1", time.Minute)
	if err != nil {
		t.Fatalf("mem SaveInitial: %v", err)
	}
	_ = mem.ReleaseLease(ctx, "run-mem-tamper", "h1", c1.Lease.FencingToken)
	_ = mem.CorruptSnapshotForTest("run-mem-tamper", 1, func(c *Checkpoint) {
		c.PolicyDigest = "pol-forged"
		c.EnvelopeDigest, _ = ComputeCheckpointEnvelopeDigest(*c) // even if envelope re-signed, policy digest check fails
	})
	if _, err := mem.ClaimLatest(ctx, "run-mem-tamper", 1, "h2", time.Minute); !errors.Is(err, ErrCheckpointIntegrity) {
		t.Fatalf("expected ErrCheckpointIntegrity on tampered policy digest, got %v", err)
	}
}

func TestCheckpointStore_OrphanSnapshotBeforeHeadPublishPreservesOldSnapshot(t *testing.T) {
	ctx := context.Background()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	store, err := NewFileCheckpointStore(dir, clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore: %v", err)
	}

	initCkpt, err := store.SaveInitial(ctx, sampleCheckpoint("run-orphan", StateSuspended), "h0", 10*time.Second)
	if err != nil {
		t.Fatalf("SaveInitial: %v", err)
	}
	if err := store.ReleaseLease(ctx, "run-orphan", "h0", initCkpt.Lease.FencingToken); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}

	// Inject crash after seq-2.json is written & synced, before head.json is replaced.
	store.SetAfterSnapshotBeforeHeadHook(func(runID string, seq int64) error {
		return errors.New("simulated crash before head.json rename")
	})
	if _, err := store.ClaimLatest(ctx, "run-orphan", 1, "h-crash", 10*time.Second); err == nil {
		t.Fatalf("expected simulated crash error")
	}

	// Verify orphan seq-2.json exists on disk, yet head.json still points to intact seq-1.
	if _, err := os.Stat(filepath.Join(dir, "run-orphan", "seq-2.json")); err != nil {
		t.Fatalf("expected orphan seq-2.json on disk: %v", err)
	}
	latest, ok, err := store.LoadLatest(ctx, "run-orphan")
	if err != nil || !ok || latest.CheckpointSeq != 1 || latest.Superseded {
		t.Fatalf("head must still point to intact seq=1, got ok=%v err=%v seq=%d sup=%v", ok, err, latest.CheckpointSeq, latest.Superseded)
	}

	// Clear crash hook: a fresh claimer must cleanly claim seq=1 and promote head to seq=2.
	store.SetAfterSnapshotBeforeHeadHook(nil)
	claimed, err := store.ClaimLatest(ctx, "run-orphan", 1, "h-recover", 10*time.Second)
	if err != nil {
		t.Fatalf("recovery ClaimLatest after orphan crash failed: %v", err)
	}
	if claimed.CheckpointSeq != 2 || claimed.Lease.HolderID != "h-recover" {
		t.Fatalf("unexpected recovered checkpoint: %+v", claimed)
	}
}

// TestCheckpointStore_FileLockHelperProcess is invoked as an independent child OS process
// to hold the OS file lock until forcefully killed by the parent test.
func TestCheckpointStore_FileLockHelperProcess(t *testing.T) {
	lockPath := os.Getenv("TAAF_TEST_HOLD_LOCK_PATH")
	if lockPath == "" {
		return
	}
	unlock, err := acquireOSFileLock(context.Background(), lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper lock failed: %v\n", err)
		os.Exit(2)
	}
	defer unlock()
	fmt.Println("LOCKED")
	_ = os.Stdout.Sync()
	// Sleep until killed by parent process to verify kernel-level automatic lock release.
	time.Sleep(30 * time.Second)
}

func TestCheckpointStore_DualProcessFileLockCrashTakeover(t *testing.T) {
	ctx := context.Background()
	clock := NewFakeClock(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	store, err := NewFileCheckpointStore(dir, clock)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore: %v", err)
	}

	initCkpt, err := store.SaveInitial(ctx, sampleCheckpoint("run-dual-proc", StateSuspended), "proc-init", 5*time.Second)
	if err != nil {
		t.Fatalf("SaveInitial: %v", err)
	}
	if err := store.ReleaseLease(ctx, "run-dual-proc", "proc-init", initCkpt.Lease.FencingToken); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}

	lockPath := filepath.Join(dir, "run-dual-proc", ".lock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckpointStore_FileLockHelperProcess$")
	cmd.Env = append(os.Environ(), "TAAF_TEST_HOLD_LOCK_PATH="+lockPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	// Wait until child process A confirms it holds the OS file lock.
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "LOCKED" {
				ready <- line
				return
			}
		}
		ready <- ""
	}()
	select {
	case msg := <-ready:
		if msg != "LOCKED" {
			t.Fatalf("helper process failed to acquire lock")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for helper process to hold OS file lock")
	}

	// While child process A holds the OS lock, process B must be blocked from claiming.
	blockedCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	if _, err := store.ClaimLatest(blockedCtx, "run-dual-proc", 1, "proc-B", 10*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected process B to be blocked by OS lock while process A holds it, got %v", err)
	}

	// Force-kill child process A without cleaning up .lock manually.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("Kill helper process A: %v", err)
	}
	_ = cmd.Wait()

	// Confirm .lock file still exists on disk (no manual removal) yet process B immediately takes over!
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected persistent .lock file to remain on disk: %v", err)
	}
	takeoverCtx, cancelTakeover := context.WithTimeout(ctx, 3*time.Second)
	defer cancelTakeover()
	claimed, err := store.ClaimLatest(takeoverCtx, "run-dual-proc", 1, "proc-B", 10*time.Second)
	if err != nil {
		t.Fatalf("process B failed to take over after process A was force-killed: %v", err)
	}
	if claimed.CheckpointSeq != 2 || claimed.Lease.HolderID != "proc-B" || claimed.Lease.FencingToken != 2 {
		t.Fatalf("unexpected takeover checkpoint: %+v", claimed)
	}
}

func TestCheckpointStore_ParentCancelAndDualSaveContract(t *testing.T) {
	ctx := context.Background()
	clk := NewFakeClock(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	store, err := NewFileCheckpointStore(dir, clk)
	if err != nil {
		t.Fatal(err)
	}

	baseCkpt := Checkpoint{
		RunID:       "sub-run-1",
		ParentRunID: "root-run-1",
		State:       StateUncertainSideEffect,
		Policy:      EffectivePolicy{PolicyVersion: 1},
		PendingIntent: &PendingSideEffectIntent{
			IntentID:   "intent-1",
			CallID:     "call-1",
			ToolID:     "tool.external.send_email",
			ArgsDigest: "abc",
		},
		ToolCallsDispatched: 1,
	}

	initCkpt, err := store.SaveInitial(ctx, baseCkpt, "holder-1", 30*time.Second)
	if err != nil {
		t.Fatalf("SaveInitial failed: %v", err)
	}

	// Publish authoritative parent cancel marker while holder-1 still holds lease.
	if err := store.MarkParentCancelled(ctx, "root-run-1", "USER_CANCEL", clk.Now()); err != nil {
		t.Fatalf("MarkParentCancelled failed: %v", err)
	}

	// Existing holder-1's VerifyFence and SaveWithFence must BOTH be rejected immediately.
	if err := store.VerifyFence(ctx, "sub-run-1", "holder-1", initCkpt.Lease.FencingToken); !errors.Is(err, ErrParentCancelled) {
		t.Fatalf("expected ErrParentCancelled on VerifyFence, got %v", err)
	}
	if _, err := store.SaveWithFence(ctx, initCkpt, "holder-1", initCkpt.Lease.FencingToken); !errors.Is(err, ErrParentCancelled) {
		t.Fatalf("expected ErrParentCancelled on SaveWithFence, got %v", err)
	}

	// Release holder-1 lease; normal ClaimLatest must be rejected.
	if err := store.ReleaseLease(ctx, "sub-run-1", "holder-1", initCkpt.Lease.FencingToken); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimLatest(ctx, "sub-run-1", 0, "holder-2", 30*time.Second); !errors.Is(err, ErrParentCancelled) {
		t.Fatalf("expected ErrParentCancelled on ClaimLatest, got %v", err)
	}

	// Audit-only claim succeeds and enforces restricted SaveAuditOnlyWithFence invariants.
	auditCkpt, err := store.ClaimLatestForAuditOnly(ctx, "sub-run-1", 0, "auditor-1", 30*time.Second)
	if err != nil {
		t.Fatalf("ClaimLatestForAuditOnly failed: %v", err)
	}

	// Reject executable state write via SaveAuditOnlyWithFence.
	badExec := auditCkpt
	badExec.State = StateRunning
	badExec.ResumeForbidden = true
	if _, err := store.SaveAuditOnlyWithFence(ctx, badExec, "auditor-1", auditCkpt.Lease.FencingToken); !errors.Is(err, ErrAuditOnlyWriteViolation) {
		t.Fatalf("expected ErrAuditOnlyWriteViolation for executable state, got %v", err)
	}

	// Reject ToolCallsDispatched increment via SaveAuditOnlyWithFence.
	badQuota := auditCkpt
	badQuota.State = StateCancelled
	badQuota.ResumeForbidden = true
	badQuota.ToolCallsDispatched = auditCkpt.ToolCallsDispatched + 1
	if _, err := store.SaveAuditOnlyWithFence(ctx, badQuota, "auditor-1", auditCkpt.Lease.FencingToken); !errors.Is(err, ErrAuditOnlyWriteViolation) {
		t.Fatalf("expected ErrAuditOnlyWriteViolation for incremented ToolCallsDispatched, got %v", err)
	}

	// Valid audit-only save preserving PendingIntent (e.g., NOT_OBSERVED after parent cancel) succeeds.
	notObs := auditCkpt
	notObs.State = StateCancelled
	notObs.ResumeForbidden = true
	notObs.ResumeForbiddenReason = "PARENT_CANCELLED"
	saved1, err := store.SaveAuditOnlyWithFence(ctx, notObs, "auditor-1", auditCkpt.Lease.FencingToken)
	if err != nil {
		t.Fatalf("valid SaveAuditOnlyWithFence (preserving PendingIntent) failed: %v", err)
	}
	if saved1.PendingIntent == nil || !saved1.ResumeForbidden {
		t.Fatalf("expected PendingIntent preserved and ResumeForbidden=true, got %+v", saved1)
	}
	if err := store.ReleaseLease(ctx, "sub-run-1", "auditor-1", auditCkpt.Lease.FencingToken); err != nil {
		t.Fatal(err)
	}

	// Reopen FileCheckpointStore from disk: normal ClaimLatest still rejected, second audit-only verification clears PendingIntent.
	reopened, err := NewFileCheckpointStore(dir, clk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ClaimLatest(ctx, "sub-run-1", 0, "resumer-after-restart", 30*time.Second); !errors.Is(err, ErrResumeForbidden) && !errors.Is(err, ErrParentCancelled) {
		t.Fatalf("expected ClaimLatest rejected after reopen, got %v", err)
	}
	audit2, err := reopened.ClaimLatestForAuditOnly(ctx, "sub-run-1", 0, "auditor-2", 30*time.Second)
	if err != nil {
		t.Fatalf("second ClaimLatestForAuditOnly failed: %v", err)
	}
	finalAudit := audit2
	finalAudit.State = StateCancelled
	finalAudit.ResumeForbidden = true
	finalAudit.PendingIntent = nil
	saved2, err := reopened.SaveAuditOnlyWithFence(ctx, finalAudit, "auditor-2", audit2.Lease.FencingToken)
	if err != nil {
		t.Fatalf("final SaveAuditOnlyWithFence failed: %v", err)
	}
	if saved2.PendingIntent != nil || !saved2.ResumeForbidden {
		t.Fatalf("expected PendingIntent cleared and ResumeForbidden=true, got %+v", saved2)
	}
	_ = reopened.ReleaseLease(ctx, "sub-run-1", "auditor-2", audit2.Lease.FencingToken)
}

func TestCheckpointStore_AtomicCommitOrderWithParentCancel(t *testing.T) {
	ctx := context.Background()
	clk := NewFakeClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	// Case 1: SaveWithFence — MarkParentCancelled fires right after seq-N.json write and BEFORE head.json publish.
	// Single-lock atomic commit MUST detect parent cancellation and abort WITHOUT advancing head.json!
	{
		store, err := NewFileCheckpointStore(t.TempDir(), clk)
		if err != nil {
			t.Fatal(err)
		}
		init := sampleCheckpoint("sub-commit-save", StateRunning)
		init.ParentRunID = "parent-commit-1"
		savedInit, err := store.SaveInitial(ctx, init, "holder-1", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		store.SetAfterSnapshotBeforeHeadHook(func(_ string, _ int64) error {
			return store.MarkParentCancelled(ctx, "parent-commit-1", "CANCEL_BEFORE_HEAD", clk.Now())
		})
		next := savedInit
		next.RemainingToolQuota = 2
		if _, err := store.SaveWithFence(ctx, next, "holder-1", savedInit.Lease.FencingToken); !errors.Is(err, ErrParentCancelled) {
			t.Fatalf("SaveWithFence must abort with ErrParentCancelled when parent cancels before head.json publish, got %v", err)
		}
		latest, ok, err := store.LoadLatest(ctx, "sub-commit-save")
		if err != nil || !ok || latest.CheckpointSeq != savedInit.CheckpointSeq {
			t.Fatalf("head.json must remain at seq %d after aborted SaveWithFence, got seq=%d ok=%v err=%v", savedInit.CheckpointSeq, latest.CheckpointSeq, ok, err)
		}
	}

	// Case 2: ClaimLatest — MarkParentCancelled fires right after seq-N.json write and BEFORE head.json lease publish.
	// Single-lock atomic commit MUST detect parent cancellation and abort WITHOUT granting a new execution lease!
	{
		store, err := NewFileCheckpointStore(t.TempDir(), clk)
		if err != nil {
			t.Fatal(err)
		}
		init := sampleCheckpoint("sub-commit-claim", StateSuspended)
		init.ParentRunID = "parent-commit-2"
		savedInit, err := store.SaveInitial(ctx, init, "holder-1", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.ReleaseLease(ctx, "sub-commit-claim", "holder-1", savedInit.Lease.FencingToken); err != nil {
			t.Fatal(err)
		}
		store.SetAfterSnapshotBeforeHeadHook(func(_ string, _ int64) error {
			return store.MarkParentCancelled(ctx, "parent-commit-2", "CANCEL_BEFORE_LEASE_HEAD", clk.Now())
		})
		if _, err := store.ClaimLatest(ctx, "sub-commit-claim", 0, "holder-2", time.Minute); !errors.Is(err, ErrParentCancelled) {
			t.Fatalf("ClaimLatest must abort with ErrParentCancelled when parent cancels before lease head.json publish, got %v", err)
		}
		latest, ok, err := store.LoadLatest(ctx, "sub-commit-claim")
		if err != nil || !ok || latest.CheckpointSeq != savedInit.CheckpointSeq || latest.Lease != nil {
			t.Fatalf("head.json must remain unleased at seq %d after aborted ClaimLatest, got seq=%d lease=%+v", savedInit.CheckpointSeq, latest.CheckpointSeq, latest.Lease)
		}
	}
}
