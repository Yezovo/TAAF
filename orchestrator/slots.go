package orchestrator

import (
	"context"
	"sync"
)

type slotWaiter struct {
	ch       chan struct{}
	granted  bool
	canceled bool
}

// SlotPool bounds the number of concurrently active SubAgent execution segments (Spec F3).
// Pure leaf lock (Lock Level 5): NEVER waits while holding mu.
type SlotPool struct {
	mu      sync.Mutex
	max     int
	active  int
	peak    int
	waiters []*slotWaiter
}

// NewSlotPool constructs a FIFO bounded concurrency slot pool (max >= 1).
func NewSlotPool(maxConcurrent int) *SlotPool {
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}
	return &SlotPool{max: maxConcurrent}
}

// Max returns the configured maximum concurrency limit.
func (p *SlotPool) Max() int { return p.max }

// Acquire blocks in FIFO order until a concurrency slot is available or ctx is cancelled.
func (p *SlotPool) Acquire(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	p.mu.Lock()
	if p.active < p.max && len(p.waiters) == 0 {
		p.active++
		if p.active > p.peak {
			p.peak = p.active
		}
		p.mu.Unlock()
		return nil
	}
	w := &slotWaiter{ch: make(chan struct{})}
	p.waiters = append(p.waiters, w)
	p.mu.Unlock()

	if ctx == nil {
		<-w.ch
		return nil
	}

	select {
	case <-w.ch:
		return nil
	case <-ctx.Done():
		p.mu.Lock()
		if w.granted {
			// Granted concurrently with cancellation: immediately release the slot to next waiter.
			p.releaseLocked()
			p.mu.Unlock()
			return ctx.Err()
		}
		w.canceled = true
		p.removeWaiterLocked(w)
		p.mu.Unlock()
		return ctx.Err()
	}
}

// Release returns one held execution slot and wakes the next non-cancelled FIFO waiter.
func (p *SlotPool) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.releaseLocked()
}

func (p *SlotPool) releaseLocked() {
	if p.active <= 0 {
		return
	}
	for len(p.waiters) > 0 {
		w := p.waiters[0]
		p.waiters = p.waiters[1:]
		if w.canceled {
			continue
		}
		w.granted = true
		close(w.ch)
		return
	}
	p.active--
}

func (p *SlotPool) removeWaiterLocked(target *slotWaiter) {
	for i, w := range p.waiters {
		if w == target {
			p.waiters = append(p.waiters[:i], p.waiters[i+1:]...)
			return
		}
	}
}

// ActiveCount returns the current number of active execution slots.
func (p *SlotPool) ActiveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

// PeakActiveCount returns the maximum simultaneous active slots observed.
func (p *SlotPool) PeakActiveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.peak
}
