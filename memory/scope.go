package memory

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"taaf/security"
)

// ResolvePersistentScope resolves aliases before constructing the storage key.
func ResolvePersistentScope(principalID, workspaceDir string) (PersistentScope, error) {
	if principalID == "" || strings.TrimSpace(principalID) != principalID || strings.ContainsRune(principalID, 0) ||
		strings.TrimSpace(workspaceDir) == "" || strings.ContainsRune(workspaceDir, 0) {
		return PersistentScope{}, ErrInvalidScope
	}
	path, err := filepath.Abs(workspaceDir)
	if err != nil {
		return PersistentScope{}, err
	}
	var suffix []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr == nil {
			info, statErr := os.Stat(resolved)
			if statErr != nil || !info.IsDir() {
				return PersistentScope{}, fmt.Errorf("%w: workspace ancestor is not a directory", ErrInvalidScope)
			}
			if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
				resolved, err = canonicalDirectorySpelling(resolved)
				if err != nil {
					return PersistentScope{}, fmt.Errorf("%w: %v", ErrInvalidScope, err)
				}
			}
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			canonical := filepath.ToSlash(resolved)
			return PersistentScope{PrincipalID: principalID, RawWorkspaceDir: workspaceDir,
				CanonicalWorkspace: canonical, ScopeKey: SHA256([]byte(principalID + "\x00" + canonical))}, nil
		}
		if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) || !os.IsNotExist(resolveErr) {
			return PersistentScope{}, fmt.Errorf("%w: %v", ErrInvalidScope, resolveErr)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return PersistentScope{}, fs.ErrNotExist
		}
		suffix = append(suffix, filepath.Base(path))
		path = parent
	}
}

// Resolve names against directory entries so case-sensitive volumes can host
// distinct workspaces even when their spelling differs only by letter case.
func canonicalDirectorySpelling(path string) (string, error) {
	parent := filepath.Dir(path)
	if parent == path {
		volume := filepath.VolumeName(path)
		return strings.ToUpper(volume) + path[len(volume):], nil
	}
	canonicalParent, err := canonicalDirectorySpelling(parent)
	if err != nil {
		return "", err
	}
	leaf := filepath.Base(path)
	entries, err := os.ReadDir(canonicalParent)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.Name() == leaf {
			return filepath.Join(canonicalParent, leaf), nil
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), leaf) {
			continue
		}
		candidate, err := entry.Info()
		if err == nil && os.SameFile(info, candidate) {
			return filepath.Join(canonicalParent, entry.Name()), nil
		}
	}
	return "", fs.ErrNotExist
}

func NormalizeMemoryKey(key string) (string, error) {
	normalized, ok := security.NormalizeMemoryKey(key)
	if !ok {
		return "", fmt.Errorf("%w: invalid memory key", ErrInvalidScope)
	}
	return normalized, nil
}

func MemoryKeyMatchesPrefix(key, prefix string) bool {
	if prefix == "" {
		prefix = "*"
	}
	return security.ScopePrefixCoveredBy(security.DomainMemory, key, []string{prefix})
}
