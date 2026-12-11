//go:build windows

package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	winLockfileExclusiveLock   = 0x00000002
	winLockfileFailImmediately = 0x00000001
	winErrLockViolation        = syscall.Errno(33)
)

// acquireOSFileLock acquires an OS-level exclusive file lock on lockPath using Win32 LockFileEx.
// The OS kernel automatically releases the lock if the holding process terminates abruptly.
func acquireOSFileLock(ctx context.Context, lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	var ov syscall.Overlapped
	for {
		r1, _, callErr := procLockFileEx.Call(
			uintptr(f.Fd()),
			uintptr(winLockfileExclusiveLock|winLockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var unlockOv syscall.Overlapped
				_, _, _ = procUnlockFileEx.Call(
					uintptr(f.Fd()),
					0,
					1,
					0,
					uintptr(unsafe.Pointer(&unlockOv)),
				)
				_ = f.Close()
			}, nil
		}
		if callErr != winErrLockViolation {
			_ = f.Close()
			return nil, fmt.Errorf("LockFileEx %q: %w", lockPath, callErr)
		}
		if ctx != nil && ctx.Err() != nil {
			_ = f.Close()
			return nil, ctx.Err()
		}
		timer := time.NewTimer(5 * time.Millisecond)
		if ctx != nil {
			select {
			case <-ctx.Done():
				timer.Stop()
				_ = f.Close()
				return nil, ctx.Err()
			case <-timer.C:
			}
		} else {
			<-timer.C
		}
	}
}
