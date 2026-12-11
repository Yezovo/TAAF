//go:build !windows && !linux && !darwin

package memory

import "context"

func acquireOSFileLock(context.Context, string) (func(), error) {
	return nil, ErrFileLockUnsupportedPlatform
}
