//go:build linux

package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openPinnedParentDirLinux(workspaceDir string, parentParts []string, createDirs bool) (int, error) {
	absRoot, err := filepath.Abs(workspaceDir)
	if err != nil {
		return -1, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return -1, err
	}
	curFD, err := syscall.Open(realRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open scoped workspace root: %w", err)
	}
	for _, part := range parentParts {
		nextFD, openErr := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr == syscall.ENOENT && createDirs {
			if mkErr := syscall.Mkdirat(curFD, part, 0o755); mkErr != nil && mkErr != syscall.EEXIST {
				_ = syscall.Close(curFD)
				return -1, mkErr
			}
			nextFD, openErr = syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = syscall.Close(curFD)
			if openErr == syscall.ELOOP {
				return -1, fmt.Errorf("%w: directory component %q is a symlink", ErrSymlinkEscaped, part)
			}
			return -1, openErr
		}
		_ = syscall.Close(curFD)
		curFD = nextFD
	}
	return curFD, nil
}

func randomTempLeafNameLinux() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf(".taaf-tmp-%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
}

func scopedWriteFileAtomicOS(workspaceDir string, parentParts []string, leafName string, data []byte, perm os.FileMode, fenceCheck func() error) error {
	if perm == 0 {
		perm = 0o644
	}
	parentFD, err := openPinnedParentDirLinux(workspaceDir, parentParts, true)
	if err != nil {
		return err
	}
	defer syscall.Close(parentFD)

	var tmpLeaf string
	var tmpFD int
	var createErr error
	for attempt := 0; attempt < 8; attempt++ {
		tmpLeaf = randomTempLeafNameLinux()
		tmpFD, createErr = syscall.Openat(parentFD, tmpLeaf, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(perm))
		if createErr == nil {
			break
		}
		if createErr != syscall.EEXIST {
			return createErr
		}
	}
	if createErr != nil {
		return createErr
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Unlinkat(parentFD, tmpLeaf)
		}
	}()

	written := 0
	for written < len(data) {
		n, wErr := syscall.Write(tmpFD, data[written:])
		if wErr != nil {
			_ = syscall.Close(tmpFD)
			return fmt.Errorf("write scoped temp file: %w", wErr)
		}
		if n <= 0 {
			_ = syscall.Close(tmpFD)
			return fmt.Errorf("short write to scoped temp file")
		}
		written += n
	}
	if err := syscall.Fsync(tmpFD); err != nil {
		_ = syscall.Close(tmpFD)
		return fmt.Errorf("fsync scoped temp file: %w", err)
	}
	if err := syscall.Close(tmpFD); err != nil {
		return err
	}

	if fenceCheck != nil {
		if err := fenceCheck(); err != nil {
			return err
		}
	}

	// Verify target leaf via standard exported Openat(O_NOFOLLOW): ELOOP rejects symlinks, ENOENT allows new file.
	leafFD, openErr := syscall.Openat(parentFD, leafName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if openErr == syscall.ELOOP {
		return fmt.Errorf("%w: target leaf %q is a symlink", ErrSymlinkEscaped, leafName)
	}
	if openErr != nil && openErr != syscall.ENOENT {
		return openErr
	}
	if openErr == nil {
		var st syscall.Stat_t
		statErr := syscall.Fstat(leafFD, &st)
		_ = syscall.Close(leafFD)
		if statErr != nil {
			return statErr
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return fmt.Errorf("target leaf %q is not a regular file", leafName)
		}
	}

	if err := syscall.Renameat(parentFD, tmpLeaf, parentFD, leafName); err != nil {
		return fmt.Errorf("renameat scoped target %q: %w", leafName, err)
	}
	cleanup = false
	return nil
}

func scopedOpenReadOnlyOS(workspaceDir string, parentParts []string, leafName string) (*os.File, error) {
	parentFD, err := openPinnedParentDirLinux(workspaceDir, parentParts, false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(parentFD)

	fd, err := syscall.Openat(parentFD, leafName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, fmt.Errorf("%w: target leaf %q is a symlink", ErrSymlinkEscaped, leafName)
		}
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("target leaf %q is not a regular file", leafName)
	}
	return os.NewFile(uintptr(fd), leafName), nil
}
