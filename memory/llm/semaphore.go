package llm

import (
	"context"
	"sync"
	"sync/atomic"
)

type DynamicSemaphore struct {
	mu     sync.Mutex
	inUse  int
	limit  int
	notify chan struct{}
}

func NewDynamicSemaphore(limit uint8) *DynamicSemaphore {
	if limit == 0 {
		limit = DefaultSemaphoreConcurrency
	}
	return &DynamicSemaphore{
		limit:  int(limit),
		notify: make(chan struct{}),
	}
}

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

func (s *DynamicSemaphore) Limit() int {
	s.mu.Lock()
	n := s.limit
	s.mu.Unlock()
	return n
}

func (s *DynamicSemaphore) InUse() int {
	s.mu.Lock()
	n := s.inUse
	s.mu.Unlock()
	return n
}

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

type Permit struct {
	sem      *DynamicSemaphore
	released atomic.Bool
}

func (p *Permit) Release() {
	if p == nil || p.sem == nil {
		return
	}
	if p.released.CompareAndSwap(false, true) {
		p.sem.release()
	}
}
