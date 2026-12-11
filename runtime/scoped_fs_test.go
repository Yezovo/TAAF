package runtime

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"taaf/registry"
	"testing"
)

func TestResolveRealPath_NormalizationAndCaseEquivalence(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	rel1, key1, _, err := ResolveRealPathUnderRoot(ws, "./dir_a//sub/../out.json", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rel2, key2, _, err := ResolveRealPathUnderRoot(ws, "DIR_A\\out.json", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key1 != "dir_a/out.json" || key2 != "dir_a/out.json" {
		t.Fatalf("expected matching case-folded keys dir_a/out.json, got %q and %q (rels: %q, %q)", key1, key2, rel1, rel2)
	}

	// Reject traversal, absolute path, volume prefix, null byte.
	for _, bad := range []string{"", "../escape.json", "/etc/passwd", `C:\temp\a.json`, "dir_a/\x00bad.json"} {
		if _, _, _, err := ResolveRealPathUnderRoot(ws, bad, true); err == nil {
			t.Fatalf("expected invalid path %q to be rejected", bad)
		}
	}
}

func TestScopedFS_AtomicCreateOverwriteReadAndFence(t *testing.T) {
	ws := t.TempDir()
	rel, key, abs, err := ResolveRealPathUnderRoot(ws, "dir_a/nested/result.json", DefaultCaseInsensitiveFS())
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]registry.ValidatedWriteTarget{
		"path": {ParamName: "path", CanonicalRel: rel, CanonicalKey: key, AbsRealPath: abs},
	}

	fenced := false
	fenceErr := errors.New("stale fencing token")
	w := NewScopedFileWriter(ws, []string{"dir_a"}, targets, DefaultCaseInsensitiveFS(), func() error {
		if fenced {
			return fenceErr
		}
		return nil
	})

	// 1. Atomic create in nested directory.
	if err := w.WriteFileAtomic("path", []byte(`{"v":1}`), 0o644); err != nil {
		t.Fatalf("atomic create failed: %v", err)
	}
	f, err := w.OpenValidatedReadOnly("path")
	if err != nil {
		t.Fatalf("open read-only failed: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("read-only content mismatch: %q (%v)", string(got), err)
	}

	// 2. Atomic overwrite of existing file.
	if err := w.WriteFileAtomic("path", []byte(`{"v":2}`), 0o644); err != nil {
		t.Fatalf("atomic overwrite failed: %v", err)
	}
	got2, err := os.ReadFile(filepath.Join(ws, "dir_a", "nested", "result.json"))
	if err != nil || string(got2) != `{"v":2}` {
		t.Fatalf("overwrite content mismatch: %q (%v)", string(got2), err)
	}

	// 3. Unvalidated param rejected.
	if err := w.WriteFileAtomic("other_param", []byte("x"), 0o644); !errors.Is(err, ErrScopedTargetNotValidated) {
		t.Fatalf("expected ErrScopedTargetNotValidated, got %v", err)
	}

	// 4. Fence failure blocks write and leaves file untouched.
	fenced = true
	if err := w.WriteFileAtomic("path", []byte(`{"v":3}`), 0o644); !errors.Is(err, fenceErr) {
		t.Fatalf("expected fenceErr, got %v", err)
	}
	got3, err := os.ReadFile(filepath.Join(ws, "dir_a", "nested", "result.json"))
	if err != nil || string(got3) != `{"v":2}` {
		t.Fatalf("fenced write must not modify target: %q (%v)", string(got3), err)
	}

	// 5. Verify no leftover temp files in dir_a/nested.
	entries, err := os.ReadDir(filepath.Join(ws, "dir_a", "nested"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "result.json" {
		t.Fatalf("unexpected directory entries after atomic writes: %+v", entries)
	}
}

func TestScopedFS_RejectsSymlinkParentAndLeaf(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(outsideFile, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "dir_a"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Try creating a symlink; skip symlink-specific subtest only if host OS lacks symlink privileges.
	linkDir := filepath.Join(ws, "dir_a", "link_out")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Skipf("host lacks symlink creation privilege (%v); skipping symlink escape subtest", err)
	}

	// ResolveRealPathUnderRoot must reject symlink escaping workspace root.
	if _, _, _, err := ResolveRealPathUnderRoot(ws, "dir_a/link_out/victim.txt", DefaultCaseInsensitiveFS()); err == nil {
		t.Fatalf("expected ResolveRealPathUnderRoot to reject escaping symlink dir")
	}

	// Even if validated target was forged before a directory/leaf swap, ScopedFileWriter must reject reparse point/symlink.
	forgedTargets := map[string]registry.ValidatedWriteTarget{
		"path": {ParamName: "path", CanonicalRel: "dir_a/link_out/victim.txt", CanonicalKey: "dir_a/link_out/victim.txt"},
	}
	w := NewScopedFileWriter(ws, []string{"dir_a"}, forgedTargets, DefaultCaseInsensitiveFS(), nil)
	if err := w.WriteFileAtomic("path", []byte("pwned"), 0o644); !errors.Is(err, ErrSymlinkEscaped) {
		t.Fatalf("expected ErrSymlinkEscaped for swapped symlink parent, got %v", err)
	}

	// Leaf symlink test.
	leafLink := filepath.Join(ws, "dir_a", "leaf_link.txt")
	if err := os.Symlink(outsideFile, leafLink); err != nil {
		t.Skipf("host lacks file symlink privilege (%v)", err)
	}
	leafTargets := map[string]registry.ValidatedWriteTarget{
		"path": {ParamName: "path", CanonicalRel: "dir_a/leaf_link.txt", CanonicalKey: "dir_a/leaf_link.txt"},
	}
	wLeaf := NewScopedFileWriter(ws, []string{"dir_a"}, leafTargets, DefaultCaseInsensitiveFS(), nil)
	if err := wLeaf.WriteFileAtomic("path", []byte("pwned"), 0o644); !errors.Is(err, ErrSymlinkEscaped) {
		t.Fatalf("expected ErrSymlinkEscaped for leaf symlink, got %v", err)
	}
	if _, err := wLeaf.OpenValidatedReadOnly("path"); !errors.Is(err, ErrSymlinkEscaped) {
		t.Fatalf("expected ErrSymlinkEscaped on read-only open of leaf symlink, got %v", err)
	}

	// Verify outside file remained untouched.
	after, err := os.ReadFile(outsideFile)
	if err != nil || string(after) != "original" {
		t.Fatalf("outside victim file modified: %q (%v)", string(after), err)
	}
}
