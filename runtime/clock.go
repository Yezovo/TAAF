package runtime

import (
	"context"
	"sync"
	"time"
)

// Clock abstracts time queries for deterministic deadline, approval TTL, and lease expiry testing.
type Clock interface {
	Now() time.Time
}

// RealClock delegates directly to time.Now().
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

type fakeDeadlineWaiter struct {
	id       uint64
	deadline time.Time
	notify   func()
}

// FakeClock is a concurrency-safe deterministic clock for unit and integration tests.
type FakeClock struct {
	mu      sync.Mutex
	now     time.Time
	nextID  uint64
	waiters map[uint64]fakeDeadlineWaiter
}

// NewFakeClock creates a FakeClock initialized at t (or deterministic UTC timestamp if zero).
func NewFakeClock(t time.Time) *FakeClock {
	if t.IsZero() {
		t = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	}
	return &FakeClock{
		now:     t,
		waiters: make(map[uint64]fakeDeadlineWaiter),
	}
}

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d and fires any expired deadline waiters.
func (c *FakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	expired := c.collectExpiredLocked(now)
	c.mu.Unlock()
	for _, fn := range expired {
		fn()
	}
	return now
}

// Set sets the clock to an explicit timestamp and fires any expired deadline waiters.
func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	expired := c.collectExpiredLocked(t)
	c.mu.Unlock()
	for _, fn := range expired {
		fn()
	}
}

func (c *FakeClock) collectExpiredLocked(now time.Time) []func() {
	var expired []func()
	for id, w := range c.waiters {
		if !now.Before(w.deadline) {
			expired = append(expired, w.notify)
			delete(c.waiters, id)
		}
	}
	return expired
}

func (c *FakeClock) registerDeadline(deadline time.Time, notify func()) func() {
	c.mu.Lock()
	if !c.now.Before(deadline) {
		c.mu.Unlock()
		notify()
		return func() {}
	}
	c.nextID++
	id := c.nextID
	if c.waiters == nil {
		c.waiters = make(map[uint64]fakeDeadlineWaiter)
	}
	c.waiters[id] = fakeDeadlineWaiter{id: id, deadline: deadline, notify: notify}
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.waiters, id)
		c.mu.Unlock()
	}
}

func clockOrDefault(c Clock) Clock {
	if c != nil {
		return c
	}
	return RealClock{}
}

// earliestDeadline returns the earliest non-zero timestamp among deadlines.
func earliestDeadline(deadlines ...time.Time) time.Time {
	var earliest time.Time
	for _, d := range deadlines {
		if d.IsZero() {
			continue
		}
		if earliest.IsZero() || d.Before(earliest) {
			earliest = d
		}
	}
	return earliest
}

// deriveBoundedContext constructs a child context bounded by the earliest non-zero deadline
// (e.g., min(taskDeadline, leaseExpiresAt)). Under RealClock it delegates to context.WithDeadline;
// under FakeClock it exposes the exact logical deadline and cancels immediately when FakeClock advances past it.
func deriveBoundedContext(parent context.Context, clk Clock, deadlines ...time.Time) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	target := earliestDeadline(deadlines...)
	if target.IsZero() {
		return context.WithCancel(parent)
	}
	if pd, ok := parent.Deadline(); ok && pd.Before(target) {
		target = pd
	}
	fc, isFake := clk.(*FakeClock)
	if !isFake {
		return context.WithDeadline(parent, target)
	}

	c := &fakeDeadlineContext{
		parent:   parent,
		deadline: target,
		done:     make(chan struct{}),
	}
	unregClock := fc.registerDeadline(target, func() {
		c.finish(context.DeadlineExceeded)
	})
	stopParent := context.AfterFunc(parent, func() {
		c.finish(parent.Err())
	})
	cancel := func() {
		unregClock()
		stopParent()
		c.finish(context.Canceled)
	}
	return c, cancel
}

type fakeDeadlineContext struct {
	parent   context.Context
	deadline time.Time
	done     chan struct{}
	once     sync.Once
	mu       sync.RWMutex
	err      error
}

func (c *fakeDeadlineContext) finish(err error) {
	c.once.Do(func() {
		if err == nil {
			err = context.Canceled
		}
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.done)
	})
}

func (c *fakeDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c *fakeDeadlineContext) Done() <-chan struct{}       { return c.done }
func (c *fakeDeadlineContext) Err() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.err
}
func (c *fakeDeadlineContext) Value(key any) any { return c.parent.Value(key) }

// AfterDeadline schedules a one-shot callback onFire when clk reaches or passes deadline.
// It supports both RealClock and FakeClock and returns an idempotent stop function.
func AfterDeadline(clk Clock, deadline time.Time, onFire func()) (stop func()) {
	if onFire == nil || deadline.IsZero() {
		return func() {}
	}
	c := clockOrDefault(clk)
	var once sync.Once
	var stopped bool
	var mu sync.Mutex
	fire := func() {
		mu.Lock()
		if stopped {
			mu.Unlock()
			return
		}
		mu.Unlock()
		once.Do(func() {
			go onFire()
		})
	}
	if fc, ok := c.(*FakeClock); ok {
		unreg := fc.registerDeadline(deadline, fire)
		return func() {
			mu.Lock()
			stopped = true
			mu.Unlock()
			unreg()
		}
	}
	d := time.Until(deadline)
	if d <= 0 {
		fire()
		return func() {
			mu.Lock()
			stopped = true
			mu.Unlock()
		}
	}
	timer := time.AfterFunc(d, fire)
	return func() {
		mu.Lock()
		stopped = true
		mu.Unlock()
		timer.Stop()
	}
}
