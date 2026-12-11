package runtime

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"taaf/registry"
	"taaf/security"
)

var (
	// ErrSymlinkEscaped indicates a symlink or reparse point was encountered inside a scoped write/read target.
	ErrSymlinkEscaped = errors.New("symlink or reparse point rejected in scoped filesystem operation")
	// ErrScopedFSUnsupportedPlatform indicates the host OS lacks handle-pinned scoped filesystem support.
	ErrScopedFSUnsupportedPlatform = errors.New("scoped handle-pinned filesystem writer is unsupported on this platform")
	// ErrScopedTargetNotValidated indicates a handler attempted to access a parameter not validated by PEP.
	ErrScopedTargetNotValidated = errors.New("target parameter not validated by PEP")
)

// DefaultCaseInsensitiveFS reports whether the current host OS uses case-insensitive path matching by default.
func DefaultCaseInsensitiveFS() bool {
	return goruntime.GOOS == "windows" || goruntime.GOOS == "darwin"
}

// ResolveRealPathUnderRoot validates rawPath as a relative path inside workspaceDir, resolves symlinks
// on its longest existing ancestor, rejects root escapes, and returns canonical relative path, conflict key,
// and absolute real path.
func ResolveRealPathUnderRoot(workspaceDir, rawPath string, caseInsensitive bool) (canonicalRel, canonicalKey, absRealPath string, err error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return "", "", "", fmt.Errorf("workspace directory is empty")
	}
	if strings.TrimSpace(rawPath) == "" || strings.ContainsRune(rawPath, 0) {
		return "", "", "", fmt.Errorf("invalid empty or null-containing path")
	}
	trimmed := strings.TrimSpace(rawPath)
	if filepath.IsAbs(trimmed) || filepath.VolumeName(trimmed) != "" ||
		strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") ||
		(len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", "", "", fmt.Errorf("absolute or volume-prefixed path rejected: %q", rawPath)
	}
	normalizedSlash := strings.ReplaceAll(trimmed, "\\", "/")
	cleanedSlash := filepath.ToSlash(filepath.Clean(normalizedSlash))
	if cleanedSlash == ".." || strings.HasPrefix(cleanedSlash, "../") {
		return "", "", "", fmt.Errorf("parent traversal path rejected: %q", rawPath)
	}

	absBase, err := filepath.Abs(workspaceDir)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve workspace abs path: %w", err)
	}
	realBase := absBase
	if resolvedBase, evalErr := filepath.EvalSymlinks(absBase); evalErr == nil {
		realBase = resolvedBase
	}
	realBase = filepath.Clean(realBase)

	joined := filepath.Join(realBase, filepath.FromSlash(cleanedSlash))
	resolvedFull, err := resolveLongestExistingAncestor(joined)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve real target path: %w", err)
	}

	rel, ok := relWithinBase(realBase, resolvedFull, caseInsensitive)
	if !ok {
		return "", "", "", fmt.Errorf("%w: %q escapes workspace root", ErrSymlinkEscaped, rawPath)
	}

	canonicalRel = filepath.ToSlash(filepath.Clean(rel))
	if canonicalRel == "" {
		canonicalRel = "."
	}
	canonicalKey = canonicalRel
	if caseInsensitive {
		canonicalKey = strings.ToLower(canonicalKey)
	}
	return canonicalRel, canonicalKey, resolvedFull, nil
}

func resolveLongestExistingAncestor(target string) (string, error) {
	cur := filepath.Clean(target)
	var suffix []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(target), nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func relWithinBase(realBase, resolvedFull string, caseInsensitive bool) (string, bool) {
	rel, err := filepath.Rel(realBase, resolvedFull)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !strings.HasPrefix(filepath.ToSlash(rel), "../") {
		return rel, true
	}
	if !caseInsensitive {
		return "", false
	}
	baseSlash := strings.TrimRight(filepath.ToSlash(filepath.Clean(realBase)), "/")
	fullSlash := filepath.ToSlash(filepath.Clean(resolvedFull))
	baseLower := strings.ToLower(baseSlash)
	fullLower := strings.ToLower(fullSlash)
	if fullLower == baseLower {
		return ".", true
	}
	if strings.HasPrefix(fullLower, baseLower+"/") {
		return filepath.FromSlash(fullSlash[len(baseSlash)+1:]), true
	}
	return "", false
}

func canonicalKeyCoveredBy(targetKey string, allowedKeys []string) bool {
	if len(allowedKeys) == 0 {
		return true
	}
	for _, prefix := range allowedKeys {
		if prefix == "." || prefix == "" {
			return true
		}
		if targetKey == prefix || strings.HasPrefix(targetKey, prefix+"/") {
			return true
		}
	}
	return false
}

type scopedFileWriterImpl struct {
	workspaceDir     string
	allowedKeys      []string
	validatedTargets map[string]registry.ValidatedWriteTarget
	caseInsensitive  bool
	fenceCheck       func() error
}

// NewScopedFileWriter builds a handle-pinned ScopedFileWriter bound to PEP-validated targets,
// allowed canonical prefixes, and an optional live lease/cancel fence check.
func NewScopedFileWriter(
	workspaceDir string,
	allowedRealPrefixes []string,
	validatedTargets map[string]registry.ValidatedWriteTarget,
	caseInsensitive bool,
	fenceCheck func() error,
) registry.ScopedFileWriter {
	allowedKeys := make([]string, 0, len(allowedRealPrefixes))
	for _, p := range allowedRealPrefixes {
		norm := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))), "/")
		if norm == "" {
			continue
		}
		if caseInsensitive {
			norm = strings.ToLower(norm)
		}
		allowedKeys = append(allowedKeys, norm)
	}
	vtCopy := make(map[string]registry.ValidatedWriteTarget, len(validatedTargets))
	for k, v := range validatedTargets {
		vtCopy[k] = v
	}
	return &scopedFileWriterImpl{
		workspaceDir:     workspaceDir,
		allowedKeys:      allowedKeys,
		validatedTargets: vtCopy,
		caseInsensitive:  caseInsensitive,
		fenceCheck:       fenceCheck,
	}
}

func (w *scopedFileWriterImpl) resolveValidatedParts(paramName string) ([]string, string, error) {
	target, ok := w.validatedTargets[paramName]
	if !ok {
		return nil, "", fmt.Errorf("%w: %q", ErrScopedTargetNotValidated, paramName)
	}
	if !canonicalKeyCoveredBy(target.CanonicalKey, w.allowedKeys) {
		return nil, "", fmt.Errorf("validated target %q outside allowed prefixes", target.CanonicalRel)
	}
	if w.fenceCheck != nil {
		if err := w.fenceCheck(); err != nil {
			return nil, "", err
		}
	}
	rel := strings.Trim(filepath.ToSlash(filepath.Clean(target.CanonicalRel)), "/")
	if rel == "" || rel == "." || rel == ".." {
		return nil, "", fmt.Errorf("invalid file target %q", target.CanonicalRel)
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsRune(p, 0) {
			return nil, "", fmt.Errorf("invalid path component %q in %q", p, target.CanonicalRel)
		}
	}
	return parts[:len(parts)-1], parts[len(parts)-1], nil
}

func (w *scopedFileWriterImpl) WriteFileAtomic(paramName string, data []byte, perm os.FileMode) error {
	parentParts, leafName, err := w.resolveValidatedParts(paramName)
	if err != nil {
		return err
	}
	return scopedWriteFileAtomicOS(w.workspaceDir, parentParts, leafName, data, perm, w.fenceCheck)
}

func (w *scopedFileWriterImpl) OpenValidatedReadOnly(paramName string) (*os.File, error) {
	parentParts, leafName, err := w.resolveValidatedParts(paramName)
	if err != nil {
		return nil, err
	}
	return scopedOpenReadOnlyOS(w.workspaceDir, parentParts, leafName)
}

// ValidatePermissionScope enforces six-dimensional argument scope validation under default-deny semantics (G2-Sec F3).
func ValidatePermissionScope(workspaceDir string, req registry.PermissionReq, grant registry.PermissionGrant, args map[string]any) bool {
	if !strings.EqualFold(strings.TrimSpace(grant.Domain), strings.TrimSpace(req.Domain)) ||
		!strings.EqualFold(strings.TrimSpace(grant.Action), strings.TrimSpace(req.Action)) {
		return false
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))

	// When a grant is unrestricted (empty ScopePrefixes) and no scope param is needed, allow immediately.
	if req.ScopeParam == "" {
		if domain == security.DomainMemory && req.Action == security.ActionMemoryPersistentPurge {
			return len(grant.ScopePrefixes) == 0 || (len(grant.ScopePrefixes) == 1 && grant.ScopePrefixes[0] == "*")
		}
		return true
	}

	rawTarget, ok := args[req.ScopeParam].(string)
	if !ok || strings.TrimSpace(rawTarget) == "" || strings.ContainsRune(rawTarget, 0) {
		// Missing or empty scope argument when ScopeParam is declared is always denied.
		if len(grant.ScopePrefixes) == 0 && domain != security.DomainFilesystem && domain != security.DomainNetwork && domain != security.DomainMemory {
			return true
		}
		return false
	}
	target := strings.TrimSpace(rawTarget)

	switch domain {
	case security.DomainMemory:
		key, valid := security.NormalizeMemoryKey(target)
		return valid && (len(grant.ScopePrefixes) == 0 || security.ScopePrefixCoveredBy(domain, key, grant.ScopePrefixes))
	case security.DomainFilesystem:
		if len(grant.ScopePrefixes) == 0 {
			return validatePathWithinWorkspace(workspaceDir, target, []string{"."})
		}
		return validatePathWithinWorkspace(workspaceDir, target, grant.ScopePrefixes)

	case security.DomainNetwork:
		return validateNetworkTarget(target, grant.ScopePrefixes)

	case security.DomainExternalAPI:
		if len(grant.ScopePrefixes) == 0 {
			return true
		}
		return security.ScopePrefixCoveredBy(domain, target, grant.ScopePrefixes)

	case security.DomainProcess, security.DomainDatabase, security.DomainSensitiveData:
		if len(grant.ScopePrefixes) == 0 {
			return true
		}
		return security.ScopePrefixCoveredBy(domain, target, grant.ScopePrefixes)

	default:
		if len(grant.ScopePrefixes) == 0 {
			return true
		}
		for _, prefix := range grant.ScopePrefixes {
			if strings.HasPrefix(target, prefix) {
				return true
			}
		}
		return false
	}
}

func validatePathWithinWorkspace(workspaceDir, rawPath string, allowedPrefixes []string) bool {
	_, ok := resolveValidatedPathWithinWorkspace(workspaceDir, rawPath, allowedPrefixes, DefaultCaseInsensitiveFS())
	return ok
}

func resolveValidatedPathWithinWorkspace(workspaceDir, rawPath string, allowedPrefixes []string, caseInsensitive bool) (registry.ValidatedWriteTarget, bool) {
	canonicalRel, canonicalKey, absRealPath, err := ResolveRealPathUnderRoot(workspaceDir, rawPath, caseInsensitive)
	if err != nil {
		return registry.ValidatedWriteTarget{}, false
	}
	for _, prefix := range allowedPrefixes {
		trimmed := strings.TrimSpace(prefix)
		if trimmed == "" || trimmed == "." {
			return registry.ValidatedWriteTarget{
				CanonicalRel: canonicalRel,
				CanonicalKey: canonicalKey,
				AbsRealPath:  absRealPath,
			}, true
		}
		_, prefixKey, _, pErr := ResolveRealPathUnderRoot(workspaceDir, trimmed, caseInsensitive)
		if pErr != nil {
			continue
		}
		if prefixKey == "." || canonicalKey == prefixKey || strings.HasPrefix(canonicalKey, prefixKey+"/") {
			return registry.ValidatedWriteTarget{
				CanonicalRel: canonicalRel,
				CanonicalKey: canonicalKey,
				AbsRealPath:  absRealPath,
			}, true
		}
	}
	return registry.ValidatedWriteTarget{}, false
}

func validateNetworkTarget(rawTarget string, allowedPrefixes []string) bool {
	if strings.ContainsRune(rawTarget, 0) || strings.ContainsAny(rawTarget, " \t\r\n") {
		return false
	}

	var host string
	lowerTarget := strings.ToLower(rawTarget)
	if strings.Contains(lowerTarget, "://") {
		u, err := url.Parse(rawTarget)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return false
		}
		host = strings.ToLower(u.Hostname())
	} else {
		// Accept bare host or host:port
		if h, _, err := net.SplitHostPort(rawTarget); err == nil {
			host = strings.ToLower(h)
		} else {
			host = strings.ToLower(strings.Split(rawTarget, "/")[0])
		}
	}
	if host == "" {
		return false
	}

	// Block cloud metadata endpoints by default unless explicitly whitelisted.
	if isMetadataHost(host) {
		explicit := false
		for _, p := range allowedPrefixes {
			pl := strings.ToLower(strings.TrimSpace(p))
			if pl == host || strings.Contains(pl, "://"+host) {
				explicit = true
				break
			}
		}
		if !explicit {
			return false
		}
	}

	if len(allowedPrefixes) == 0 {
		return true
	}

	for _, rawAllowed := range allowedPrefixes {
		allowed := strings.ToLower(strings.TrimSpace(rawAllowed))
		if allowed == "" {
			continue
		}
		if allowed == "*" {
			return true
		}
		if strings.Contains(allowed, "://") {
			// URL prefix match: verify same host as well to prevent userinfo/prefix confusion.
			au, err := url.Parse(allowed)
			if err != nil || au.Host == "" {
				continue
			}
			if strings.ToLower(au.Hostname()) != host {
				continue
			}
			if strings.HasPrefix(lowerTarget, allowed) {
				return true
			}
			continue
		}
		if strings.HasPrefix(allowed, ".") {
			// Subdomain match: ".example.com" matches "api.example.com" (not "evil-example.com").
			if strings.HasSuffix(host, allowed) && len(host) > len(allowed) {
				return true
			}
			continue
		}
		if host == allowed {
			return true
		}
	}
	return false
}

func isMetadataHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "169.254.169.254", "metadata.google.internal", "169.254.170.2", "fd00:ec2::254":
		return true
	default:
		return false
	}
}
