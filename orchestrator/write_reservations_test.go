package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"testing"
	"time"
)

func TestWriteReservation_CanonicalConflictsQueueRejectLingeringAndClamping(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir_a", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "dir_b"), 0o755); err != nil {
		t.Fatal(err)
	}

	ci := true
	tbl := NewWriteReservationTable(&ci)

	// 1. Relative path + case-folded equivalents resolve to the same canonical key and conflict.
	t1, err := tbl.ResolveTargets(ws, []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "./dir_a//sub/.."}})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := tbl.ResolveTargets(ws, []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "DIR_A/file.json"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Acquire(context.Background(), "sub-A", t1, WriteConflictQueue); err != nil {
		t.Fatal(err)
	}

	// Reject policy fails immediately with ErrWriteConflict.
	if err := tbl.Acquire(context.Background(), "sub-B", t2, WriteConflictReject); !errors.Is(err, ErrWriteConflict) {
		t.Fatalf("expected ErrWriteConflict under WriteConflictReject, got %v", err)
	}

	// Queue policy waits until sub-A releases.
	acquiredB := make(chan error, 1)
	go func() {
		acquiredB <- tbl.Acquire(context.Background(), "sub-B", t2, WriteConflictQueue)
	}()
	select {
	case err := <-acquiredB:
		t.Fatalf("sub-B should block while sub-A holds dir_a, got %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	// MarkLingering keeps lock held and reports LingeringBranchInfo.
	info, ok := tbl.MarkLingering("sub-A", "run-A", time.Now())
	if !ok || len(info.LockedWriteTargets) != 1 {
		t.Fatalf("expected lingering reservation reported, got ok=%v info=%+v", ok, info)
	}
	// Release wakes sub-B.
	tbl.Release("sub-A")
	if err := <-acquiredB; err != nil {
		t.Fatalf("expected sub-B to acquire after sub-A release, got %v", err)
	}
	tbl.Release("sub-B")
	if tbl.ActiveCount() != 0 {
		t.Fatalf("expected 0 active reservations, got %d", tbl.ActiveCount())
	}

	// 2. Illegal/escaping path rejected fail-closed.
	if _, err := tbl.ResolveTargets(ws, []WriteTargetSpec{{Domain: "filesystem", ScopePrefix: "../outside"}}); err == nil {
		t.Fatalf("expected escaping path rejected")
	}

	// 3. ClampAuthorityToReservations restricts dir_a/dir_b parent write grant down to dir_a only (and strips writes for read-only).
	fullAuth := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{
			{Domain: security.DomainFilesystem, Action: "read", ScopePrefixes: []string{"dir_a", "dir_b"}},
			{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a", "dir_b"}},
		},
	}
	chain := security.AuthorityChain{ParentDelegatable: fullAuth, UserGrant: fullAuth, SystemCeiling: fullAuth}
	clampedA := ClampAuthorityToReservations(chain, t1)
	if !security.ScopePrefixCoveredBy(security.DomainFilesystem, "dir_a/x.json", clampedA.UserGrant.Grants[1].ScopePrefixes) {
		t.Fatalf("expected dir_a write preserved: %+v", clampedA.UserGrant)
	}
	if security.ScopePrefixCoveredBy(security.DomainFilesystem, "dir_b/x.json", clampedA.UserGrant.Grants[1].ScopePrefixes) {
		t.Fatalf("expected dir_b write stripped: %+v", clampedA.UserGrant)
	}
	clampedRO := ClampAuthorityToReservations(chain, nil)
	if _, hasWrite := security.ScopeHasGrant(clampedRO.UserGrant, security.DomainFilesystem, "write"); hasWrite {
		t.Fatalf("expected read-only subtask to have ZERO filesystem:write grants, got %+v", clampedRO.UserGrant)
	}
}

func TestIsolatedCopyMerger_SingleFileSuccess_Revoked_MultiFile_Conflict(t *testing.T) {
	ws := t.TempDir()
	targetDir := filepath.Join(ws, "dir_a")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "out.json"), []byte(`{"v":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	baseline, err := SnapshotDirectoryDigests(targetDir)
	if err != nil {
		t.Fatal(err)
	}

	audit := security.NewMemoryAuditSink()
	pe := security.NewPolicyEngine(security.NewMinimalPrivilegeConvergence(), nil, audit)
	writeScope := registry.AuthorizationScope{
		Grants: []registry.PermissionGrant{{Domain: security.DomainFilesystem, Action: "write", ScopePrefixes: []string{"dir_a"}}},
	}
	authProv := runtime.NewMutableAuthorityProvider(security.AuthorityChain{
		ParentDelegatable: writeScope, UserGrant: writeScope, SystemCeiling: writeScope,
	})
	artStore := NewArtifactStore()
	merger := DefaultIsolatedCopyMerger{}

	// 1. Multi-file change -> rejected before modifying target, directory snapshot unchanged, artifacts retained.
	copyMulti := t.TempDir()
	_ = os.WriteFile(filepath.Join(copyMulti, "out.json"), []byte(`{"v":2}`), 0o644)
	_ = os.WriteFile(filepath.Join(copyMulti, "extra.json"), []byte(`{"extra":true}`), 0o644)
	refs, err := merger.MergeSerial(context.Background(), MergeSerialRequest{
		WorkspaceDir: ws, IsolatedCopyDir: copyMulti, TargetRelDir: "dir_a",
		LogicalSubtaskID: "sub-multi", RunID: "r1", AuthorityProvider: authProv, PolicyEngine: pe,
		AuditSink: audit, ArtifactStore: artStore, BaselineDigests: baseline, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
	})
	if !errors.Is(err, ErrMergeMultiFileUnsupported) || len(refs) != 2 {
		t.Fatalf("expected ErrMergeMultiFileUnsupported with 2 retained artifacts, got err=%v refs=%v", err, refs)
	}
	afterMulti, _ := SnapshotDirectoryDigests(targetDir)
	if !reflect.DeepEqual(baseline, afterMulti) {
		t.Fatalf("multi-file rejection must leave target dir snapshot unchanged: before=%v after=%v", baseline, afterMulti)
	}

	// 2. Revoked authority -> rejected before modifying target, directory snapshot unchanged, artifact retained.
	copySingle := t.TempDir()
	_ = os.WriteFile(filepath.Join(copySingle, "out.json"), []byte(`{"v":2}`), 0o644)
	authProv.SetUserGrant(registry.AuthorizationScope{})
	refs, err = merger.MergeSerial(context.Background(), MergeSerialRequest{
		WorkspaceDir: ws, IsolatedCopyDir: copySingle, TargetRelDir: "dir_a",
		LogicalSubtaskID: "sub-revoked", RunID: "r2", AuthorityProvider: authProv, PolicyEngine: pe,
		AuditSink: audit, ArtifactStore: artStore, BaselineDigests: baseline, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
	})
	if !errors.Is(err, ErrMergeAuthRevoked) || len(refs) != 1 {
		t.Fatalf("expected ErrMergeAuthRevoked with 1 retained artifact, got err=%v refs=%v", err, refs)
	}
	afterRevoked, _ := SnapshotDirectoryDigests(targetDir)
	if !reflect.DeepEqual(baseline, afterRevoked) {
		t.Fatalf("revoked merge must leave target dir snapshot unchanged")
	}

	// Restore authority -> baseline conflict when target modified externally.
	authProv.SetUserGrant(writeScope)
	_ = os.WriteFile(filepath.Join(targetDir, "out.json"), []byte(`{"v":99}`), 0o644)
	snapExternal, _ := SnapshotDirectoryDigests(targetDir)
	refs, err = merger.MergeSerial(context.Background(), MergeSerialRequest{
		WorkspaceDir: ws, IsolatedCopyDir: copySingle, TargetRelDir: "dir_a",
		LogicalSubtaskID: "sub-conflict", RunID: "r3", AuthorityProvider: authProv, PolicyEngine: pe,
		AuditSink: audit, ArtifactStore: artStore, BaselineDigests: baseline, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
	})
	if !errors.Is(err, ErrMergeConflict) || len(refs) != 1 {
		t.Fatalf("expected ErrMergeConflict with 1 retained artifact, got err=%v refs=%v", err, refs)
	}
	afterConflict, _ := SnapshotDirectoryDigests(targetDir)
	if !reflect.DeepEqual(snapExternal, afterConflict) {
		t.Fatalf("conflict merge must leave target dir snapshot unchanged")
	}

	// 4. Clean single-file atomic merge succeeds and registers controlled artifact ref with integrity & ownership.
	merged, err := merger.MergeSerial(context.Background(), MergeSerialRequest{
		WorkspaceDir: ws, IsolatedCopyDir: copySingle, TargetRelDir: "dir_a",
		LogicalSubtaskID: "sub-ok", RunID: "r4", AuthorityProvider: authProv, PolicyEngine: pe,
		AuditSink: audit, ArtifactStore: artStore, BaselineDigests: snapExternal, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
	})
	if err != nil || len(merged) != 1 {
		t.Fatalf("expected clean single-file merge with 1 registered artifact, got merged=%v err=%v", merged, err)
	}
	artData, artRec, _, readErr := artStore.ReadArtifact(merged[0])
	if readErr != nil || artRec.Name != "dir_a/out.json" || string(artData) != `{"v":2}` {
		t.Fatalf("expected readable controlled artifact for dir_a/out.json, got rec=%+v data=%q err=%v", artRec, string(artData), readErr)
	}
	raw, _ := os.ReadFile(filepath.Join(targetDir, "out.json"))
	if string(raw) != `{"v":2}` {
		t.Fatalf("expected merged content {\"v\":2}, got %q", string(raw))
	}

	// 5. Overlapping IsolatedCopyDir inside WorkspaceDir MUST be rejected with ErrIsolatedCopyInvalid.
	if _, err := merger.MergeSerial(context.Background(), MergeSerialRequest{
		WorkspaceDir: ws, IsolatedCopyDir: targetDir, TargetRelDir: "dir_a",
		LogicalSubtaskID: "sub-overlap", RunID: "r5", AuthorityProvider: authProv, PolicyEngine: pe,
		AuditSink: audit, ArtifactStore: artStore, BaselineDigests: snapExternal, CaseInsensitiveFS: runtime.DefaultCaseInsensitiveFS(),
	}); !errors.Is(err, ErrIsolatedCopyInvalid) {
		t.Fatalf("overlapping IsolatedCopyDir must fail with ErrIsolatedCopyInvalid, got %v", err)
	}
}
