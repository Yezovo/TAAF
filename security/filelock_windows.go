//go:build windows

package security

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
	auditModKernel32      = syscall.NewLazyDLL("kernel32.dll")
	auditProcLockFileEx   = auditModKernel32.NewProc("LockFileEx")
	auditProcUnlockFileEx = auditModKernel32.NewProc("UnlockFileEx")
)

const (
	auditWinLockfileExclusiveLock   = 0x00000002
	auditWinLockfileFailImmediately = 0x00000001
	auditWinErrLockViolation        = syscall.Errno(33)
)

// acquireAuditOSFileLock acquires an OS-level exclusive file lock on lockPath using Win32 LockFileEx.
// The OS kernel automatically releases the lock if the holding process terminates abruptly.
func acquireAuditOSFileLock(ctx context.Context, lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create audit lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit lock file: %w", err)
	}

	var ov syscall.Overlapped
	for {
		r1, _, callErr := auditProcLockFileEx.Call(
			uintptr(f.Fd()),
			uintptr(auditWinLockfileExclusiveLock|auditWinLockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			return func() {
				var unlockOv syscall.Overlapped
				_, _, _ = auditProcUnlockFileEx.Call(
					uintptr(f.Fd()),
					0,
					1,
					0,
					uintptr(unsafe.Pointer(&unlockOv)),
				)
				_ = f.Close()
			}, nil
		}
		if callErr != auditWinErrLockViolation {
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
