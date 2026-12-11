package orchestrator

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"taaf/security"
	"testing"
	"time"
)

func TestDAGValidationAndCascadeFailure(t *testing.T) {
	// Valid DAG
	valid := []SubtaskDispatchSpec{
		{LogicalSubtaskID: "A", Goal: "step A"},
		{LogicalSubtaskID: "B", Goal: "step B", DependsOn: []string{"A"}},
		{LogicalSubtaskID: "C", Goal: "step C", DependsOn: []string{"A", "B"}},
	}
	if err := ValidateDispatchDAG(nil, valid); err != nil {
		t.Fatalf("expected valid DAG, got %v", err)
	}

	// Cycle detection
	cyclic := []SubtaskDispatchSpec{
		{LogicalSubtaskID: "A", Goal: "a", DependsOn: []string{"B"}},
		{LogicalSubtaskID: "B", Goal: "b", DependsOn: []string{"A"}},
	}
	err := ValidateDispatchDAG(nil, cyclic)
	var oe *OrchestrationError
	if !errors.As(err, &oe) || oe.Code != ErrCodeDAGCycle {
		t.Fatalf("expected %s, got %v", ErrCodeDAGCycle, err)
	}

	// Unknown dependency
	unknownDep := []SubtaskDispatchSpec{
		{LogicalSubtaskID: "A", Goal: "a", DependsOn: []string{"MISSING"}},
	}
	err = ValidateDispatchDAG(nil, unknownDep)
	if !errors.As(err, &oe) || oe.Code != ErrCodeDAGInvalid {
		t.Fatalf("expected %s for unknown dep, got %v", ErrCodeDAGInvalid, err)
	}

	// Cascade failure: permanent upstream failure cascades B -> C; temporary suspension keeps D blocked.
	states := map[string]SubtaskState{
		"A": SubtaskFailed,
		"B": SubtaskBlockedByDeps,
		"C": SubtaskBlockedByDeps,
		"S": SubtaskPendingApproval,
		"D": SubtaskBlockedByDeps,
	}
	deps := map[string][]string{
		"B": {"A"},
		"C": {"B"},
		"D": {"S"},
	}
	cascaded := CollectCascadeDependencyFailures(states, deps)
	if len(cascaded) != 2 || cascaded[0] != "B" || cascaded[1] != "C" {
		t.Fatalf("expected cascaded [B C], got %v", cascaded)
	}
}

func TestSlotPool_BoundedPeakAndQueueCancellation(t *testing.T) {
	pool := NewSlotPool(2)
	var active atomic.Int32
	var maxObserved atomic.Int32
	var wg sync.WaitGroup
	barrier := make(chan struct{})
	twoEntered := make(chan struct{})
	var entered atomic.Int32

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := pool.Acquire(context.Background()); err != nil {
				t.Errorf("Acquire failed: %v", err)
				return
			}
			defer pool.Release()
			cur := active.Add(1)
			for {
				old := maxObserved.Load()
				if cur <= old || maxObserved.CompareAndSwap(old, cur) {
					break
				}
			}
			if entered.Add(1) == 2 {
				close(twoEntered)
			}
			<-barrier
			active.Add(-1)
		}()
	}

	<-twoEntered
	// Cancel a 5th queued waiter while pool is full.
	cancelCtx, cancel := context.WithCancel(context.Background())
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- pool.Acquire(cancelCtx)
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()
	if err := <-waitDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for queued waiter, got %v", err)
	}

	close(barrier)
	wg.Wait()

	if maxObserved.Load() != 2 || pool.PeakActiveCount() != 2 {
		t.Fatalf("expected peak concurrency strictly 2, got observed=%d poolPeak=%d", maxObserved.Load(), pool.PeakActiveCount())
	}
	if pool.ActiveCount() != 0 {
		t.Fatalf("expected 0 active slots after release, got %d", pool.ActiveCount())
	}
}

func TestArtifactStore_OwnershipIntegrityAndTaint(t *testing.T) {
	store := NewArtifactStore()
	var taint security.TaintState
	taint.Add(security.TaintRecord{Label: security.TaintSensitiveData, SourceToolID: "tool.csv.read", CallID: "c1"})

	rec, err := store.Register("sub-1", "run-1", "report.json", []byte(`{"ok":true}`), taint)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyOwnedArtifact("sub-1", rec.ArtifactID); err != nil {
		t.Fatalf("expected owned artifact valid, got %v", err)
	}
	if err := store.VerifyOwnedArtifact("sub-2", rec.ArtifactID); !errors.Is(err, ErrArtifactOwnership) {
		t.Fatalf("expected ErrArtifactOwnership, got %v", err)
	}
	data, _, readTaint, err := store.ReadArtifact(rec.ArtifactID)
	if err != nil || string(data) != `{"ok":true}` || !readTaint.Has(security.TaintSensitiveData) {
		t.Fatalf("unexpected read result: data=%q taint=%+v err=%v", string(data), readTaint, err)
	}

	// Tamper content -> integrity check fails.
	if err := store.CorruptContentForTest(rec.ArtifactID, []byte(`{"ok":false}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyOwnedArtifact("sub-1", rec.ArtifactID); !errors.Is(err, ErrArtifactIntegrity) {
		t.Fatalf("expected ErrArtifactIntegrity after tamper, got %v", err)
	}
	if _, _, _, err := store.ReadArtifact(rec.ArtifactID); !errors.Is(err, ErrArtifactIntegrity) {
		t.Fatalf("expected ReadArtifact ErrArtifactIntegrity after tamper, got %v", err)
	}
}
