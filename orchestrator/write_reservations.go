package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
	"time"
)

type writeReservationWaiter struct {
	ownerID  string
	targets  []CanonicalWriteTarget
	ch       chan struct{}
	granted  bool
	canceled bool
}

type heldWriteReservation struct {
	ownerID   string
	runID     string
	targets   []CanonicalWriteTarget
	lingering bool
	markedAt  time.Time
}

// WriteReservationTable manages canonical underlying shared write target reservations (Spec F3).
// Pure leaf lock (Lock Level 5): NEVER waits while holding mu.
type WriteReservationTable struct {
	mu              sync.Mutex
	caseInsensitive bool
	held            map[string]*heldWriteReservation
	waiters         []*writeReservationWaiter
}

// NewWriteReservationTable constructs a WriteReservationTable.
func NewWriteReservationTable(caseInsensitive *bool) *WriteReservationTable {
	ci := runtime.DefaultCaseInsensitiveFS()
	if caseInsensitive != nil {
		ci = *caseInsensitive
	}
	return &WriteReservationTable{
		caseInsensitive: ci,
		held:            make(map[string]*heldWriteReservation),
	}
}

// CaseInsensitive reports whether filesystem conflict keys are case-folded.
func (t *WriteReservationTable) CaseInsensitive() bool {
	return t.caseInsensitive
}

// ResolveTargets resolves declared write specs into canonical underlying write targets,
// rejecting invalid, null-containing, or escaping filesystem paths fail-closed.
func (t *WriteReservationTable) ResolveTargets(workspaceDir string, specs []WriteTargetSpec) ([]CanonicalWriteTarget, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]CanonicalWriteTarget, 0, len(specs))
	seen := make(map[string]bool, len(specs))
	for _, spec := range specs {
		// Isolated-copy subtasks do NOT hold a shared target reservation while working inside their isolated copy;
		// they acquire the shared target reservation later via AcquireForMerge before serial merge.
		if spec.IsolatedCopy || strings.TrimSpace(spec.IsolatedCopyDir) != "" {
			continue
		}
		ct, err := t.ResolveSingleTarget(workspaceDir, spec)
		if err != nil {
			return nil, err
		}
		dedupKey := ct.Domain + "|" + ct.CanonicalKey
		if !seen[dedupKey] {
			seen[dedupKey] = true
			out = append(out, ct)
		}
	}
	return out, nil
}

// ResolveSingleTarget resolves one WriteTargetSpec (including isolated copy merge targets) to CanonicalWriteTarget.
func (t *WriteReservationTable) ResolveSingleTarget(workspaceDir string, spec WriteTargetSpec) (CanonicalWriteTarget, error) {
	domain := strings.ToLower(strings.TrimSpace(spec.Domain))
	if domain == "" {
		domain = security.DomainFilesystem
	}
	action := strings.ToLower(strings.TrimSpace(spec.Action))
	if action == "" {
		action = "write"
	}
	rawScope := strings.TrimSpace(spec.ScopePrefix)
	if rawScope == "" || strings.ContainsRune(rawScope, 0) {
		return CanonicalWriteTarget{}, &OrchestrationError{
			Code:    ErrCodeWriteTargetInvalid,
			Message: fmt.Sprintf("invalid empty or null write target scope for domain %q", domain),
		}
	}
	if domain == security.DomainFilesystem {
		canonRel, canonKey, _, err := runtime.ResolveRealPathUnderRoot(workspaceDir, rawScope, t.caseInsensitive)
		if err != nil {
			return CanonicalWriteTarget{}, &OrchestrationError{
				Code:    ErrCodeWriteTargetInvalid,
				Message: fmt.Sprintf("unsafe filesystem write target %q: %v", rawScope, err),
				Err:     err,
			}
		}
		return CanonicalWriteTarget{
			Domain:        domain,
			Action:        action,
			RawScope:      rawScope,
			CanonicalPath: canonRel,
			CanonicalKey:  canonKey,
		}, nil
	}
	norm := strings.ToLower(strings.TrimSpace(rawScope))
	return CanonicalWriteTarget{
		Domain:        domain,
		Action:        action,
		RawScope:      rawScope,
		CanonicalPath: rawScope,
		CanonicalKey:  domain + ":" + norm,
	}, nil
}

func targetsOverlap(a, b CanonicalWriteTarget) bool {
	if a.Domain != b.Domain {
		return false
	}
	if a.Domain == security.DomainFilesystem {
		ka := strings.TrimSuffix(a.CanonicalKey, "/")
		kb := strings.TrimSuffix(b.CanonicalKey, "/")
		if ka == "." || kb == "." || ka == "" || kb == "" {
			return true
		}
		return ka == kb || strings.HasPrefix(ka, kb+"/") || strings.HasPrefix(kb, ka+"/")
	}
	return a.CanonicalKey == b.CanonicalKey ||
		strings.HasPrefix(a.CanonicalKey, b.CanonicalKey+"/") ||
		strings.HasPrefix(b.CanonicalKey, a.CanonicalKey+"/")
}

func (t *WriteReservationTable) conflictsLocked(ownerID string, targets []CanonicalWriteTarget) (string, bool) {
	for otherOwner, rec := range t.held {
		if otherOwner == ownerID {
			continue
		}
		for _, want := range targets {
			for _, held := range rec.targets {
				if targetsOverlap(want, held) {
					return otherOwner, true
				}
			}
		}
	}
	return "", false
}

// ConflictOwner reports the owner ID of any currently held reservation overlapping targets.
func (t *WriteReservationTable) ConflictOwner(ownerID string, targets []CanonicalWriteTarget) (string, bool) {
	if len(targets) == 0 {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conflictsLocked(ownerID, targets)
}

// Acquire acquires exclusive shared write reservations for ownerID on all canonical targets.
// Under WriteConflictReject, immediately returns ErrWriteConflict on overlap.
// Under WriteConflictQueue, waits in FIFO order respecting ctx.Done().
func (t *WriteReservationTable) Acquire(ctx context.Context, ownerID string, targets []CanonicalWriteTarget, policy WriteConflictPolicy) error {
	if len(targets) == 0 {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if policy == "" {
		policy = WriteConflictQueue
	}

	t.mu.Lock()
	if existing, ok := t.held[ownerID]; ok {
		// Merge additional non-conflicting targets for the same owner (e.g., reassembly).
		var needed []CanonicalWriteTarget
		for _, want := range targets {
			covered := false
			for _, cur := range existing.targets {
				if targetsOverlap(want, cur) && (cur.CanonicalKey == "." || want.CanonicalKey == cur.CanonicalKey || strings.HasPrefix(want.CanonicalKey, cur.CanonicalKey+"/")) {
					covered = true
					break
				}
			}
			if !covered {
				needed = append(needed, want)
			}
		}
		if len(needed) == 0 {
			t.mu.Unlock()
			return nil
		}
		if conflictOwner, hasConflict := t.conflictsLocked(ownerID, needed); hasConflict {
			t.mu.Unlock()
			if policy == WriteConflictReject {
				return &OrchestrationError{
					Code:    ErrCodeWriteConflict,
					Message: fmt.Sprintf("write target conflicts with held reservation owned by %q", conflictOwner),
					Err:     ErrWriteConflict,
				}
			}
			// Fall through to queue wait for needed targets.
			return t.acquireQueued(ctx, ownerID, needed, true)
		}
		existing.targets = append(existing.targets, needed...)
		t.mu.Unlock()
		return nil
	}

	if conflictOwner, hasConflict := t.conflictsLocked(ownerID, targets); !hasConflict && !t.waiterConflictsLocked(targets) {
		t.held[ownerID] = &heldWriteReservation{
			ownerID: ownerID,
			targets: append([]CanonicalWriteTarget(nil), targets...),
		}
		t.mu.Unlock()
		return nil
	} else if policy == WriteConflictReject {
		t.mu.Unlock()
		return &OrchestrationError{
			Code:    ErrCodeWriteConflict,
			Message: fmt.Sprintf("write target conflicts with reservation owned by %q", conflictOwner),
			Err:     ErrWriteConflict,
		}
	}
	t.mu.Unlock()

	return t.acquireQueued(ctx, ownerID, targets, false)
}

func (t *WriteReservationTable) waiterConflictsLocked(targets []CanonicalWriteTarget) bool {
	for _, w := range t.waiters {
		if w.canceled {
			continue
		}
		for _, want := range targets {
			for _, wt := range w.targets {
				if targetsOverlap(want, wt) {
					return true
				}
			}
		}
	}
	return false
}

func (t *WriteReservationTable) acquireQueued(ctx context.Context, ownerID string, targets []CanonicalWriteTarget, mergeIntoExisting bool) error {
	t.mu.Lock()
	if _, hasConflict := t.conflictsLocked(ownerID, targets); !hasConflict && !t.waiterConflictsLocked(targets) {
		if mergeIntoExisting {
			if existing, ok := t.held[ownerID]; ok {
				existing.targets = append(existing.targets, targets...)
				t.mu.Unlock()
				return nil
			}
		}
		t.held[ownerID] = &heldWriteReservation{
			ownerID: ownerID,
			targets: append([]CanonicalWriteTarget(nil), targets...),
		}
		t.mu.Unlock()
		return nil
	}
	w := &writeReservationWaiter{
		ownerID: ownerID,
		targets: append([]CanonicalWriteTarget(nil), targets...),
		ch:      make(chan struct{}),
	}
	t.waiters = append(t.waiters, w)
	t.mu.Unlock()

	if ctx == nil {
		<-w.ch
		return nil
	}

	select {
	case <-w.ch:
		return nil
	case <-ctx.Done():
		t.mu.Lock()
		if w.granted {
			// Granted concurrently with cancellation: release immediately so next waiter proceeds.
			delete(t.held, ownerID)
			t.wakeWaitersLocked()
			t.mu.Unlock()
			return ctx.Err()
		}
		w.canceled = true
		t.removeWaiterLocked(w)
		t.wakeWaitersLocked()
		t.mu.Unlock()
		return ctx.Err()
	}
}

// AcquireForMerge acquires an exclusive write reservation for serial isolated-copy merging.
func (t *WriteReservationTable) AcquireForMerge(ctx context.Context, mergeOwnerID string, target CanonicalWriteTarget, policy WriteConflictPolicy) error {
	return t.Acquire(ctx, mergeOwnerID, []CanonicalWriteTarget{target}, policy)
}

// MarkLingering marks an owner's held reservation as lingering past CancelGracePeriod, keeping it locked.
func (t *WriteReservationTable) MarkLingering(ownerID, runID string, now time.Time) (LingeringBranchInfo, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, ok := t.held[ownerID]
	if !ok {
		return LingeringBranchInfo{
			LogicalSubtaskID: ownerID,
			RunID:            runID,
			MarkedAt:         now.UTC(),
		}, false
	}
	rec.lingering = true
	rec.runID = runID
	rec.markedAt = now.UTC()
	return LingeringBranchInfo{
		LogicalSubtaskID:   ownerID,
		RunID:              runID,
		LockedWriteTargets: append([]CanonicalWriteTarget(nil), rec.targets...),
		MarkedAt:           rec.markedAt,
	}, true
}

// Release releases all write reservations held by ownerID and wakes compatible FIFO waiters.
func (t *WriteReservationTable) Release(ownerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.held[ownerID]; !ok {
		return
	}
	delete(t.held, ownerID)
	t.wakeWaitersLocked()
}

func (t *WriteReservationTable) wakeWaitersLocked() {
	kept := t.waiters[:0]
	for _, w := range t.waiters {
		if w.canceled {
			continue
		}
		// Preserve FIFO fairness: do not jump ahead of an earlier blocked waiter on an overlapping target.
		blockedByEarlier := false
		for _, prev := range kept {
			for _, wt := range w.targets {
				for _, pt := range prev.targets {
					if targetsOverlap(wt, pt) {
						blockedByEarlier = true
						break
					}
				}
				if blockedByEarlier {
					break
				}
			}
			if blockedByEarlier {
				break
			}
		}
		if !blockedByEarlier {
			if _, hasConflict := t.conflictsLocked(w.ownerID, w.targets); !hasConflict {
				if existing, ok := t.held[w.ownerID]; ok {
					existing.targets = append(existing.targets, w.targets...)
				} else {
					t.held[w.ownerID] = &heldWriteReservation{
						ownerID: w.ownerID,
						targets: append([]CanonicalWriteTarget(nil), w.targets...),
					}
				}
				w.granted = true
				close(w.ch)
				continue
			}
		}
		kept = append(kept, w)
	}
	t.waiters = kept
}

func (t *WriteReservationTable) removeWaiterLocked(target *writeReservationWaiter) {
	for i, w := range t.waiters {
		if w == target {
			t.waiters = append(t.waiters[:i], t.waiters[i+1:]...)
			return
		}
	}
}

// HeldTargets returns a copy of currently held canonical targets for ownerID.
func (t *WriteReservationTable) HeldTargets(ownerID string) []CanonicalWriteTarget {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, ok := t.held[ownerID]
	if !ok {
		return nil
	}
	return append([]CanonicalWriteTarget(nil), rec.targets...)
}

// ActiveCount returns the number of currently held reservation owners.
func (t *WriteReservationTable) ActiveCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.held)
}

// LingeringBranches returns all reservations currently marked lingering.
func (t *WriteReservationTable) LingeringBranches() []LingeringBranchInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []LingeringBranchInfo
	for _, rec := range t.held {
		if rec.lingering {
			out = append(out, LingeringBranchInfo{
				LogicalSubtaskID:   rec.ownerID,
				RunID:              rec.runID,
				LockedWriteTargets: append([]CanonicalWriteTarget(nil), rec.targets...),
				MarkedAt:           rec.markedAt,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LogicalSubtaskID < out[j].LogicalSubtaskID })
	return out
}

func isSharedWriteGrant(g registry.PermissionGrant) bool {
	domain := strings.ToLower(strings.TrimSpace(g.Domain))
	action := strings.ToLower(strings.TrimSpace(g.Action))
	switch domain {
	case security.DomainFilesystem:
		return action != "" && action != "read" && action != "stat" && action != "list"
	case security.DomainDatabase:
		return action == "mutate_dml" || action == "ddl" || action == "write" || action == "delete"
	default:
		return false
	}
}

// ClampScopeToReservations intersects all shared write grants in scope with held CanonicalWriteTarget reservations.
// If held has no reservation for a shared-write domain, all shared-write grants in that domain are stripped.
func ClampScopeToReservations(scope registry.AuthorizationScope, held []CanonicalWriteTarget) registry.AuthorizationScope {
	heldByDomain := make(map[string][]string)
	for _, h := range held {
		heldByDomain[h.Domain] = append(heldByDomain[h.Domain], h.CanonicalPath)
	}

	var out []registry.PermissionGrant
	for _, g := range security.NormalizeScope(scope).Grants {
		if !isSharedWriteGrant(g) {
			out = append(out, g)
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(g.Domain))
		heldPaths := heldByDomain[domain]
		if len(heldPaths) == 0 {
			// Unreserved subtask MUST NOT hold any shared write grant in this domain.
			continue
		}
		heldScope := registry.AuthorizationScope{
			Grants: []registry.PermissionGrant{{
				Domain:        g.Domain,
				Action:        g.Action,
				ScopePrefixes: heldPaths,
			}},
		}
		single := registry.AuthorizationScope{Grants: []registry.PermissionGrant{g}}
		inter := security.IntersectScopes(single, heldScope)
		out = append(out, inter.Grants...)
	}
	return security.NormalizeScope(registry.AuthorizationScope{Grants: out})
}

// ClampAuthorityToReservations clamps all three ceilings in AuthorityChain to held write reservations.
func ClampAuthorityToReservations(chain security.AuthorityChain, held []CanonicalWriteTarget) security.AuthorityChain {
	return security.AuthorityChain{
		ParentDelegatable: ClampScopeToReservations(chain.ParentDelegatable, held),
		UserGrant:         ClampScopeToReservations(chain.UserGrant, held),
		SystemCeiling:     ClampScopeToReservations(chain.SystemCeiling, held),
	}
}

type scopedSubtaskAuthorityProvider struct {
	root        runtime.AuthorityProvider
	narrowed    *registry.AuthorizationScope
	held        []CanonicalWriteTarget
	clampWrites bool
}

// NewScopedSubtaskAuthorityProvider wraps root AuthorityProvider so initial assembly, checkpoint resume,
// side-effect resolution, and reassembly all stay monotonically clamped to narrowedScope and held write reservations.
func NewScopedSubtaskAuthorityProvider(
	root runtime.AuthorityProvider,
	narrowed *registry.AuthorizationScope,
	held []CanonicalWriteTarget,
	clampWrites bool,
) runtime.AuthorityProvider {
	var narrowedCopy *registry.AuthorizationScope
	if narrowed != nil {
		cp := security.CloneScope(*narrowed)
		narrowedCopy = &cp
	}
	return &scopedSubtaskAuthorityProvider{
		root:        root,
		narrowed:    narrowedCopy,
		held:        append([]CanonicalWriteTarget(nil), held...),
		clampWrites: clampWrites,
	}
}

func (p *scopedSubtaskAuthorityProvider) CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error) {
	chain, err := p.root.CurrentAuthority(ctx, runID)
	if err != nil {
		return security.AuthorityChain{}, err
	}
	return p.clamp(chain), nil
}

func (p *scopedSubtaskAuthorityProvider) WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error {
	return withMemoryAuthority(ctx, p.root, runID, func(chain security.AuthorityChain) error { return fn(p.clamp(chain)) })
}

func (p *scopedSubtaskAuthorityProvider) clamp(chain security.AuthorityChain) security.AuthorityChain {
	if p.narrowed != nil {
		chain.ParentDelegatable = security.IntersectScopes(chain.ParentDelegatable, *p.narrowed)
	}
	if p.clampWrites {
		chain = ClampAuthorityToReservations(chain, p.held)
	}
	return chain
}

type isolatedCopyAuthorityProvider struct {
	root        runtime.AuthorityProvider
	narrowed    *registry.AuthorizationScope
	mergeTarget CanonicalWriteTarget
}

// NewIsolatedCopyAuthorityProvider verifies latest authority covers mergeTarget in the shared workspace,
// then clamps the isolated-copy subagent's filesystem:write grants strictly to "." inside its validated
// physically disjoint isolated copy workspace (never leaving shared workspace write grants unclamped).
func NewIsolatedCopyAuthorityProvider(
	root runtime.AuthorityProvider,
	narrowed *registry.AuthorizationScope,
	mergeTarget CanonicalWriteTarget,
) runtime.AuthorityProvider {
	var narrowedCopy *registry.AuthorizationScope
	if narrowed != nil {
		cp := security.CloneScope(*narrowed)
		narrowedCopy = &cp
	}
	return &isolatedCopyAuthorityProvider{
		root:        root,
		narrowed:    narrowedCopy,
		mergeTarget: mergeTarget,
	}
}

func (p *isolatedCopyAuthorityProvider) CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error) {
	chain, err := p.root.CurrentAuthority(ctx, runID)
	if err != nil {
		return security.AuthorityChain{}, err
	}
	return p.clamp(chain), nil
}

func (p *isolatedCopyAuthorityProvider) WithLockedAuthority(ctx context.Context, runID string, fn func(security.AuthorityChain) error) error {
	return withMemoryAuthority(ctx, p.root, runID, func(chain security.AuthorityChain) error { return fn(p.clamp(chain)) })
}

func (p *isolatedCopyAuthorityProvider) clamp(chain security.AuthorityChain) security.AuthorityChain {
	if p.narrowed != nil {
		chain.ParentDelegatable = security.IntersectScopes(chain.ParentDelegatable, *p.narrowed)
	}
	// First verify all three tiers still authorize writing the merge target in the shared workspace.
	clampedForTarget := ClampAuthorityToReservations(chain, []CanonicalWriteTarget{p.mergeTarget})
	effectiveForTarget := security.IntersectScopes(
		security.IntersectScopes(clampedForTarget.ParentDelegatable, clampedForTarget.UserGrant),
		clampedForTarget.SystemCeiling,
	)
	hasMergeWriteAuth := false
	for _, g := range effectiveForTarget.Grants {
		if strings.EqualFold(strings.TrimSpace(g.Domain), security.DomainFilesystem) && isSharedWriteGrant(g) {
			hasMergeWriteAuth = true
			break
		}
	}
	clampIsoScope := func(scope registry.AuthorizationScope) registry.AuthorizationScope {
		var out []registry.PermissionGrant
		for _, g := range scope.Grants {
			if strings.EqualFold(strings.TrimSpace(g.Domain), security.DomainFilesystem) && isSharedWriteGrant(g) {
				// Replace shared-workspace write prefixes with ONLY "." inside the verified isolated copy root.
				if hasMergeWriteAuth {
					out = append(out, registry.PermissionGrant{
						Domain:        g.Domain,
						Action:        g.Action,
						ScopePrefixes: []string{"."},
					})
				}
				continue
			}
			out = append(out, g)
		}
		return security.NormalizeScope(registry.AuthorizationScope{Grants: out})
	}
	return security.AuthorityChain{
		ParentDelegatable: clampIsoScope(chain.ParentDelegatable),
		UserGrant:         clampIsoScope(chain.UserGrant),
		SystemCeiling:     clampIsoScope(chain.SystemCeiling),
	}
}

func realDirsOverlap(a, b string, caseInsensitive bool) bool {
	na := strings.TrimRight(filepath.ToSlash(filepath.Clean(a)), "/")
	nb := strings.TrimRight(filepath.ToSlash(filepath.Clean(b)), "/")
	if caseInsensitive {
		na = strings.ToLower(na)
		nb = strings.ToLower(nb)
	}
	if na == nb {
		return true
	}
	if strings.HasPrefix(na, nb+"/") || strings.HasPrefix(nb, na+"/") {
		return true
	}
	return false
}

// ValidateIsolatedCopyDir verifies that isolatedCopyDir exists, is a real directory (not a symlink),
// contains no symlinks, and is physically disjoint from workspaceDir (never equal, nested, or enclosing).
func ValidateIsolatedCopyDir(workspaceDir, isolatedCopyDir string, caseInsensitive bool) (string, error) {
	if strings.TrimSpace(isolatedCopyDir) == "" {
		return "", &OrchestrationError{
			Code:    ErrCodeIsolatedCopyInvalid,
			Message: "isolated copy directory is empty",
			Err:     ErrIsolatedCopyInvalid,
		}
	}
	absWS, err := filepath.Abs(workspaceDir)
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("resolve workspace dir: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	realWS, err := filepath.EvalSymlinks(absWS)
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("eval workspace dir symlinks: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	absIso, err := filepath.Abs(isolatedCopyDir)
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("resolve isolated copy dir: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	linfo, err := os.Lstat(absIso)
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("stat isolated copy dir: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("isolated copy dir %q must not be a symlink", isolatedCopyDir), Err: ErrIsolatedCopyInvalid}
	}
	if !linfo.IsDir() {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("isolated copy path %q is not a directory", isolatedCopyDir), Err: ErrIsolatedCopyInvalid}
	}
	realIso, err := filepath.EvalSymlinks(absIso)
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("eval isolated copy dir symlinks: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	if realDirsOverlap(realIso, realWS, caseInsensitive) {
		return "", &OrchestrationError{
			Code:    ErrCodeIsolatedCopyInvalid,
			Message: fmt.Sprintf("isolated copy dir %q overlaps shared workspace %q", realIso, realWS),
			Err:     ErrIsolatedCopyInvalid,
		}
	}
	if _, err := SnapshotDirectoryDigests(realIso); err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("isolated copy dir contains invalid entries: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	return realIso, nil
}

// CreateManagedIsolatedCopyDir creates a new orchestrator-managed isolated copy directory physically outside
// workspaceDir and seeds it with regular files from workspaceDir/targetRelDir.
func CreateManagedIsolatedCopyDir(workspaceDir, targetRelDir string, caseInsensitive bool) (string, error) {
	isoDir, err := os.MkdirTemp("", "taaf-iso-copy-*")
	if err != nil {
		return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("create managed isolated copy dir: %v", err), Err: ErrIsolatedCopyInvalid}
	}
	realIso, err := ValidateIsolatedCopyDir(workspaceDir, isoDir, caseInsensitive)
	if err != nil {
		_ = os.RemoveAll(isoDir)
		return "", err
	}
	targetAbs := filepath.Join(workspaceDir, filepath.FromSlash(targetRelDir))
	if info, sErr := os.Stat(targetAbs); sErr == nil && info.IsDir() {
		err = filepath.WalkDir(targetAbs, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, rErr := filepath.Rel(targetAbs, path)
			if rErr != nil || rel == "." {
				return rErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink %q not allowed in isolated copy seed", path)
			}
			dst := filepath.Join(realIso, rel)
			if d.IsDir() {
				return os.MkdirAll(dst, 0o755)
			}
			b, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0o644)
		})
		if err != nil {
			_ = os.RemoveAll(realIso)
			return "", &OrchestrationError{Code: ErrCodeIsolatedCopyInvalid, Message: fmt.Sprintf("seed managed isolated copy dir: %v", err), Err: ErrIsolatedCopyInvalid}
		}
	}
	return realIso, nil
}

// RegisterPendingMergeArtifacts snapshots changed files in isolatedCopyDir relative to baselineDigests
// and registers each as a controlled pending-merge artifact in store carrying sourceTaint.
func RegisterPendingMergeArtifacts(
	store *ArtifactStore,
	logicalSubtaskID, runID, isolatedCopyDir string,
	baselineDigests map[string]string,
	sourceTaint security.TaintState,
) ([]string, error) {
	if store == nil {
		return nil, nil
	}
	copyDigests, err := SnapshotDirectoryDigests(isolatedCopyDir)
	if err != nil {
		return nil, err
	}
	changedFiles := make([]string, 0, len(copyDigests))
	for rel, digest := range copyDigests {
		if baseDigest, existed := baselineDigests[rel]; !existed || baseDigest != digest {
			changedFiles = append(changedFiles, rel)
		}
	}
	sort.Strings(changedFiles)
	var refs []string
	for _, rel := range changedFiles {
		b, rErr := os.ReadFile(filepath.Join(isolatedCopyDir, filepath.FromSlash(rel)))
		if rErr != nil {
			continue
		}
		rec, regErr := store.Register(logicalSubtaskID, runID, "pending-merge/"+rel, b, sourceTaint)
		if regErr == nil {
			refs = append(refs, rec.ArtifactID)
		}
	}
	return refs, nil
}

// SnapshotDirectoryDigests computes a deterministic map[relSlashPath]sha256Hex of all regular files under dir.
// Returns an empty map if dir does not exist yet.
func SnapshotDirectoryDigests(dir string) (map[string]string, error) {
	digests := make(map[string]string)
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return digests, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", dir)
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q not allowed in merge snapshot", path)
		}
		rel, rErr := filepath.Rel(dir, path)
		if rErr != nil {
			return rErr
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		sum := sha256.Sum256(b)
		digests[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	return digests, err
}

// DefaultIsolatedCopyMerger implements single-file atomic isolated-copy merging with latest authority
// re-verification, multi-file rejection before touching target, and baseline conflict protection (Spec F3).
type DefaultIsolatedCopyMerger struct{}

// MergeSerial merges changes from req.IsolatedCopyDir into req.WorkspaceDir/req.TargetRelDir.
// Caller MUST already hold the target's write reservation via WriteReservationTable.AcquireForMerge.
func (DefaultIsolatedCopyMerger) MergeSerial(ctx context.Context, req MergeSerialRequest) ([]string, error) {
	clk := req.Clock
	if clk == nil {
		clk = runtime.RealClock{}
	}
	now := clk.Now().UTC()
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !req.Deadline.IsZero() && !now.Before(req.Deadline) {
		return nil, fmt.Errorf("RT_TIMEOUT: merge deadline exceeded")
	}

	// Step 0: Enforce physical isolation of req.IsolatedCopyDir against req.WorkspaceDir even for direct merger calls.
	realIsoDir, isoErr := ValidateIsolatedCopyDir(req.WorkspaceDir, req.IsolatedCopyDir, req.CaseInsensitiveFS)
	if isoErr != nil {
		return nil, isoErr
	}
	req.IsolatedCopyDir = realIsoDir

	// Scan isolated copy changes read-only first so pending artifacts can always be preserved on rejection.
	copyDigests, err := SnapshotDirectoryDigests(req.IsolatedCopyDir)
	if err != nil {
		return nil, fmt.Errorf("scan isolated copy dir: %w", err)
	}
	changedFiles := make([]string, 0, len(copyDigests))
	for rel, digest := range copyDigests {
		if baseDigest, existed := req.BaselineDigests[rel]; !existed || baseDigest != digest {
			changedFiles = append(changedFiles, rel)
		}
	}
	sort.Strings(changedFiles)

	retainPendingArtifacts := func() []string {
		if req.ArtifactStore == nil {
			return nil
		}
		var refs []string
		for _, rel := range changedFiles {
			b, rErr := os.ReadFile(filepath.Join(req.IsolatedCopyDir, filepath.FromSlash(rel)))
			if rErr != nil {
				continue
			}
			rec, regErr := req.ArtifactStore.Register(req.LogicalSubtaskID, req.RunID, "pending-merge/"+rel, b, req.SourceTaint)
			if regErr == nil {
				refs = append(refs, rec.ArtifactID)
			}
		}
		return refs
	}

	recordMergeAudit := func(action, decision, reason string, details map[string]any) {
		if req.AuditSink == nil {
			return
		}
		if details == nil {
			details = map[string]any{}
		}
		if req.TraceID != "" {
			details["trace_id"] = req.TraceID
		}
		details["target_rel_dir"] = req.TargetRelDir
		_ = req.AuditSink.Append(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     req.RunID,
			Category:  "ORCHESTRATION",
			Action:    action,
			Decision:  decision,
			Reason:    reason,
			Details:   details,
		})
	}

	// Step 1: Re-verify latest three-party authority BEFORE touching any target bytes.
	if req.AuthorityProvider != nil && req.PolicyEngine != nil {
		authChain, authErr := req.AuthorityProvider.CurrentAuthority(ctx, req.RunID)
		if authErr != nil {
			refs := retainPendingArtifacts()
			recordMergeAudit("ORCH_MERGE_AUTH_REVOKED", "DENY", authErr.Error(), map[string]any{"pending_artifacts": refs})
			return refs, &OrchestrationError{Code: ErrCodeMergeAuthRevoked, Message: authErr.Error(), Err: ErrMergeAuthRevoked}
		}
		probeDesc := registry.ComponentDescriptor{
			ComponentID: "sys.orch.merge_serial",
			Version:     "1.0.0",
			Type:        registry.ComponentTypeTool,
			Status:      registry.StatusActive,
			SecurityManifest: registry.SecurityManifest{
				PermissionsRequired: []registry.PermissionReq{
					{Domain: security.DomainFilesystem, Action: "write", ScopeParam: "path"},
				},
				ExternalSideEffects: "WORKSPACE_WRITE",
				RiskLevel:           "MEDIUM",
			},
		}
		derived, _, derErr := req.PolicyEngine.DeriveInitial(ctx, req.RunID, security.DerivationRequest{
			Authority:          authChain,
			SelectedTools:      []registry.ComponentDescriptor{probeDesc},
			CurrentDepth:       1,
			MaxDelegationDepth: 1,
		})
		if derErr != nil {
			refs := retainPendingArtifacts()
			recordMergeAudit("ORCH_MERGE_AUTH_REVOKED", "DENY", derErr.Error(), map[string]any{"pending_artifacts": refs})
			return refs, &OrchestrationError{Code: ErrCodeMergeAuthRevoked, Message: derErr.Error(), Err: ErrMergeAuthRevoked}
		}
		// Verify target directory is still covered by the latest derived filesystem:write grants.
		probeRel := strings.Trim(filepath.ToSlash(filepath.Clean(req.TargetRelDir)), "/")
		if probeRel == "" || probeRel == "." {
			probeRel = "merge_probe.tmp"
		} else {
			probeRel = probeRel + "/merge_probe.tmp"
		}
		permitted := false
		for _, g := range derived.DirectExecutionPermissions.Grants {
			if runtime.ValidatePermissionScope(req.WorkspaceDir, probeDesc.SecurityManifest.PermissionsRequired[0], g, map[string]any{"path": probeRel}) {
				permitted = true
				break
			}
		}
		if !permitted {
			refs := retainPendingArtifacts()
			recordMergeAudit("ORCH_MERGE_AUTH_REVOKED", "DENY", "target directory write authority revoked", map[string]any{"pending_artifacts": refs})
			return refs, &OrchestrationError{Code: ErrCodeMergeAuthRevoked, Message: "latest authority does not permit writing target directory", Err: ErrMergeAuthRevoked}
		}
	}

	if len(changedFiles) == 0 {
		return nil, nil
	}

	// Step 2: Enforce single-file atomic merge scope before modifying any target bytes.
	if len(changedFiles) > 1 {
		refs := retainPendingArtifacts()
		recordMergeAudit("ORCH_MERGE_MULTI_FILE_UNSUPPORTED", "DENY", fmt.Sprintf("isolated copy modified %d files; only single-file atomic merge supported", len(changedFiles)), map[string]any{
			"changed_files":     changedFiles,
			"pending_artifacts": refs,
		})
		return refs, &OrchestrationError{
			Code:    ErrCodeMergeMultiFileUnsupport,
			Message: fmt.Sprintf("isolated copy changed %d files (%v); multi-file merge rejected prior to modifying target", len(changedFiles), changedFiles),
			Err:     ErrMergeMultiFileUnsupported,
		}
	}

	// Step 3: Baseline conflict detection on the single changed file.
	relFile := changedFiles[0]
	targetDirAbs := filepath.Join(req.WorkspaceDir, filepath.FromSlash(req.TargetRelDir))
	currentTargetDigests, err := SnapshotDirectoryDigests(targetDirAbs)
	if err != nil {
		refs := retainPendingArtifacts()
		return refs, fmt.Errorf("snapshot target dir before merge: %w", err)
	}
	baseDigest, existedAtBaseline := req.BaselineDigests[relFile]
	curDigest, existsNow := currentTargetDigests[relFile]
	if (existedAtBaseline && (!existsNow || curDigest != baseDigest)) || (!existedAtBaseline && existsNow) {
		refs := retainPendingArtifacts()
		recordMergeAudit("ORCH_MERGE_CONFLICT", "DENY", fmt.Sprintf("target file %q changed concurrently since baseline", relFile), map[string]any{
			"file":              relFile,
			"pending_artifacts": refs,
		})
		return refs, &OrchestrationError{
			Code:    ErrCodeMergeConflict,
			Message: fmt.Sprintf("merge conflict on %q: target modified since baseline", relFile),
			Err:     ErrMergeConflict,
		}
	}

	// Step 4: Single-file atomic write via handle-pinned ScopedFileWriter.
	data, err := os.ReadFile(filepath.Join(req.IsolatedCopyDir, filepath.FromSlash(relFile)))
	if err != nil {
		return nil, err
	}
	targetRelPath := relFile
	cleanTargetDir := strings.Trim(filepath.ToSlash(filepath.Clean(req.TargetRelDir)), "/")
	if cleanTargetDir != "" && cleanTargetDir != "." {
		targetRelPath = cleanTargetDir + "/" + relFile
	}
	writer := req.ScopedWriter
	if writer == nil {
		canonRel, canonKey, absReal, rErr := runtime.ResolveRealPathUnderRoot(req.WorkspaceDir, targetRelPath, req.CaseInsensitiveFS)
		if rErr != nil {
			refs := retainPendingArtifacts()
			return refs, rErr
		}
		writer = runtime.NewScopedFileWriter(
			req.WorkspaceDir,
			[]string{cleanTargetDir},
			map[string]registry.ValidatedWriteTarget{
				"path": {ParamName: "path", CanonicalRel: canonRel, CanonicalKey: canonKey, AbsRealPath: absReal},
			},
			req.CaseInsensitiveFS,
			func() error {
				if ctx != nil && ctx.Err() != nil {
					return ctx.Err()
				}
				return nil
			},
		)
	}
	if err := writer.WriteFileAtomic("path", data, 0o644); err != nil {
		refs := retainPendingArtifacts()
		return refs, err
	}
	recordMergeAudit("ORCH_MERGE_COMMITTED", "ALLOW", "OK", map[string]any{"merged_file": targetRelPath})
	if req.ArtifactStore != nil {
		rec, regErr := req.ArtifactStore.Register(req.LogicalSubtaskID, req.RunID, targetRelPath, data, req.SourceTaint)
		if regErr == nil {
			return []string{rec.ArtifactID}, nil
		}
	}
	return []string{targetRelPath}, nil
}
