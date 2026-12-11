package runtime

import (
	"context"
	"time"
)

// FencedCommitExecutor holds the authoritative run and parent cancellation
// locks through publication. Callbacks must not reenter the checkpoint store.
type FencedCommitExecutor interface {
	WithVerifiedFence(ctx context.Context, runID, holderID string, token int64, publish func() error) error
}

// ResolveAuthoritativeTaskDeadline uses the earlier of the runtime and caller deadlines.
func ResolveAuthoritativeTaskDeadline(ctx context.Context, runDeadline *time.Time) *time.Time {
	if ctx != nil {
		if deadline, ok := ctx.Deadline(); ok && (runDeadline == nil || runDeadline.IsZero() || deadline.Before(*runDeadline)) {
			return &deadline
		}
	}
	if runDeadline == nil || runDeadline.IsZero() {
		return nil
	}
	deadline := *runDeadline
	return &deadline
}
