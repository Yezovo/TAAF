//go:build !windows && !linux && !darwin

package filelock

import (
	"context"

	"taaf/memory"
)

// Acquire fails closed on platforms without a supported OS file lock.
func Acquire(context.Context, string) (func(), error) {
	return nil, memory.ErrFileLockUnsupportedPlatform
}
