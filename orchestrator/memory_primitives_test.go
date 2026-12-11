package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"taaf/memory"
	"taaf/runtime"
)

func TestMemorySessionNoneDoesNotTouchDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "never-created")
	s, err := newMemorySessionState(context.Background(), MemoryConfig{ExplicitMode: memory.ModeNone, PersistentDir: path}, OrchestrationRequest{RootRunID: "no-memory"}, runtime.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.work != nil || s.facts != nil || s.metrics().StorageIO != 0 {
		t.Fatalf("unexpected store in none mode: %+v", s.metrics())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected absent directory, got %v", err)
	}
}

func TestMemoryPrimitivesRegistrySeparate(t *testing.T) {
	s, err := newMemorySessionState(context.Background(), MemoryConfig{ExplicitMode: memory.ModeWorking}, OrchestrationRequest{RootRunID: "working"}, runtime.RealClock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg, descs, err := (memoryRun{session: s}).registry()
	if err != nil {
		t.Fatal(err)
	}
	if len(descs) != 2 || len(reg.ListAll()) != 2 {
		t.Fatalf("expected only working primitives, got %v", reg.ListAll())
	}
}
