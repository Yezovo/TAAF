//go:build !windows && !linux

package runtime

import "os"

func scopedWriteFileAtomicOS(_ string, _ []string, _ string, _ []byte, _ os.FileMode, _ func() error) error {
	return ErrScopedFSUnsupportedPlatform
}

func scopedOpenReadOnlyOS(_ string, _ []string, _ string) (*os.File, error) {
	return nil, ErrScopedFSUnsupportedPlatform
}
