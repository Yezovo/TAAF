package memory

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"taaf/security"
)

func TestMemoryModeMatching(t *testing.T) {
	for _, test := range []struct {
		req  MemoryMatchRequest
		want MemoryMode
	}{
		{MemoryMatchRequest{}, ModeNone},
		{MemoryMatchRequest{Requirements: MemoryRequirements{NeedsSubtaskSharing: true}}, ModeWorking},
		{MemoryMatchRequest{Requirements: MemoryRequirements{NeedsCrossTaskFacts: true}}, ModeWorking},
		{MemoryMatchRequest{AllowPersistentMemory: true, Requirements: MemoryRequirements{NeedsCrossTaskFacts: true}}, ModePersistent},
	} {
		got, err := MatchMemoryMode(test.req)
		if err != nil || got.SelectedMode != test.want || got.Reason == "" {
			t.Fatalf("MatchMemoryMode(%+v) = %+v, %v", test.req, got, err)
		}
	}
	_, err := MatchMemoryMode(MemoryMatchRequest{Policy: SelectExplicit, ExplicitMode: ModePersistent})
	if !errors.Is(err, ErrPersistentDisabled) {
		t.Fatalf("unauthorized persistence: %v", err)
	}
}

func TestWorkingMemoryStopsBeforePurge(t *testing.T) {
	s := NewWorkingMemoryStore("root", nil)
	value, err := s.Write("root", "task/key", map[string]any{"fact": "private-marker"}, nil, security.TaintState{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.PutWorkingArtifact("root", value, []byte("private-marker"))
	if err != nil {
		t.Fatal(err)
	}
	_, ingress, _, err := s.ReadWorkingArtifact("root", id, func(key string) bool { return key == value.Key })
	if err != nil || ingress.ProcessNonce != s.ProcessSessionNonce() {
		t.Fatalf("artifact ingress %+v: %v", ingress, err)
	}
	if _, _, err := s.Read("other", value.Key); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("cross-root read: %v", err)
	}
	s.StopAccess("root")
	if _, _, err := s.Read("root", value.Key); !errors.Is(err, ErrWorkingAccessStopped) {
		t.Fatalf("post-stop read: %v", err)
	}
	if keys, artifacts := s.Stats(); keys != 1 || artifacts != 1 {
		t.Fatalf("purged before exit: %d, %d", keys, artifacts)
	}
	s.Purge("root")
	if keys, artifacts := s.Stats(); keys != 0 || artifacts != 0 {
		t.Fatalf("leftover: %d, %d", keys, artifacts)
	}
	if NewWorkingMemoryStore("root", nil).ProcessSessionNonce() == s.ProcessSessionNonce() {
		t.Fatal("reopened store reused nonce")
	}
}

func TestPersistentScopeSeparatesPrincipalAndWorkspace(t *testing.T) {
	workspace, anotherWorkspace := t.TempDir(), t.TempDir()
	first, err := ResolvePersistentScope("a", workspace)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range [][2]string{{"b", workspace}, {"a", anotherWorkspace}} {
		scope, err := ResolvePersistentScope(test[0], test[1])
		if err != nil || scope.ScopeKey == first.ScopeKey {
			t.Fatalf("unexpected scope: %+v, %v", scope, err)
		}
	}
}

func TestPersistentScopeCanonicalizesWorkspaceAliases(t *testing.T) {
	parent := t.TempDir()
	workspace := filepath.Join(parent, "Workspace")
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	original, err := ResolvePersistentScope("principal", workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("case alias only when it reaches the same directory", func(t *testing.T) {
		alias := filepath.Join(parent, strings.ToLower(filepath.Base(workspace)))
		first, err := os.Stat(workspace)
		if err != nil {
			t.Fatal(err)
		}
		second, err := os.Stat(alias)
		if os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResolvePersistentScope("principal", alias)
		if err != nil {
			t.Fatal(err)
		}
		if (got.ScopeKey == original.ScopeKey) != os.SameFile(first, second) {
			t.Fatalf("incorrect workspace identity: %+v vs %+v", got, original)
		}
	})
	t.Run("symbolic link alias", func(t *testing.T) {
		link := filepath.Join(parent, "symlink")
		if err := os.Symlink(workspace, link); err != nil {
			if runtime.GOOS != "windows" {
				t.Fatal(err)
			}
			command := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "New-Item -ErrorAction Stop -ItemType Junction -Path $env:TAAF_MEM_ALIAS_LINK -Target $env:TAAF_MEM_ALIAS_TARGET | Out-Null")
			command.Env = append(os.Environ(), "TAAF_MEM_ALIAS_LINK="+link, "TAAF_MEM_ALIAS_TARGET="+workspace)
			if out, jerr := command.CombinedOutput(); jerr != nil {
				t.Skipf("workspace aliases unavailable: symlink: %v, junction: %v (%s)", err, jerr, out)
			}
		}
		got, err := ResolvePersistentScope("principal", link)
		if err != nil || got.ScopeKey != original.ScopeKey {
			t.Fatalf("alias %+v vs %+v: %v", got, original, err)
		}
	})
}
