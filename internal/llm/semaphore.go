package llm

import (
	"context"
	"sync"
	"sync/atomic"
)

// DynamicSemaphore is a hot-resizable concurrency limiter shared across
// background LLM workers and interactive Deep Search. Decreasing the limit
// allows already in-flight permits to finish naturally in the same counter
// without restarting or aborting running requests.
type DynamicSemaphore struct {
	mu     sync.Mutex
	inUse  int
	limit  int
	notify chan struct{}
}

// NewDynamicSemaphore creates a DynamicSemaphore with the given initial limit.
// If limit == 0, DefaultSemaphoreConcurrency (4) is used.
func NewDynamicSemaphore(limit uint8) *DynamicSemaphore {
	if limit == 0 {
		limit = DefaultSemaphoreConcurrency
	}
	return &DynamicSemaphore{
		limit:  int(limit),
		notify: make(chan struct{}),
	}
}

// SetLimit dynamically updates the maximum concurrent permits without
// cancelling or detaching in-flight permits.
func (s *DynamicSemaphore) SetLimit(limit uint8) {
	s.mu.Lock()
	old := s.limit
	s.limit = int(limit)
	if s.limit > old {
		close(s.notify)
		s.notify = make(chan struct{})
	}
	s.mu.Unlock()
}

// Limit returns the current concurrency limit.
func (s *DynamicSemaphore) Limit() int {
	s.mu.Lock()
	n := s.limit
	s.mu.Unlock()
	return n
}

// InUse returns the number of permits currently held.
func (s *DynamicSemaphore) InUse() int {
	s.mu.Lock()
	n := s.inUse
	s.mu.Unlock()
	return n
}

// Acquire blocks until a slot is available (inUse < limit) or ctx is done.
func (s *DynamicSemaphore) Acquire(ctx context.Context) (*Permit, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.inUse < s.limit {
			s.inUse++
			s.mu.Unlock()
			return &Permit{sem: s}, nil
		}
		ch := s.notify
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		}
	}
}

func (s *DynamicSemaphore) release() {
	s.mu.Lock()
	if s.inUse > 0 {
		s.inUse--
	}
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()
}

// Permit represents one acquired slot from a DynamicSemaphore.
// Release is idempotent and safe to defer.
type Permit struct {
	sem      *DynamicSemaphore
	released atomic.Bool
}

// Release returns the permit to the semaphore. Calling Release more than once is a no-op.
func (p *Permit) Release() {
	if p == nil || p.sem == nil {
		return
	}
	if p.released.CompareAndSwap(false, true) {
		p.sem.release()
	}
}
