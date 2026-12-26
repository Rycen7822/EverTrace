//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"evertrace/core/model"
	"evertrace/edge/ipc"
)

const webLeaseShutdownTimeout = 2 * time.Second

var ErrWebNotConfigured = errors.New("daemon: web UI starter not configured")

type WebLeaseStarter interface {
	StartLease(ctx context.Context, port uint16) (boundAddr string, shutdown func(context.Context) error, err error)
}

type WebLeaseStarterFunc func(ctx context.Context, port uint16) (boundAddr string, shutdown func(context.Context) error, err error)

func (f WebLeaseStarterFunc) StartLease(ctx context.Context, port uint16) (string, func(context.Context) error, error) {
	if f == nil {
		return "", nil, ErrWebNotConfigured
	}
	return f(ctx, port)
}

type activeWebLease struct {
	active, closing, teardownOwned bool
	shutdown                       func(context.Context) error
	cancelStart                    context.CancelFunc
	closeDeadline                  time.Time
	closeErr                       error
	doneOnce                       sync.Once
	done                           chan struct{}
}

func (l *activeWebLease) markDone() { l.doneOnce.Do(func() { close(l.done) }) }

type WebLeaseController struct {
	starter WebLeaseStarter
	mu      sync.Mutex
	active  *activeWebLease
	closed  bool
}

func NewWebLeaseController(starter WebLeaseStarter) *WebLeaseController {
	return &WebLeaseController{starter: starter}
}

func (c *WebLeaseController) Active() bool {
	c.mu.Lock()
	active := c.active != nil
	c.mu.Unlock()
	return active
}

func (c *WebLeaseController) Acquire(ctx context.Context, port uint16, release <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	var preErr error
	switch {
	case c.closed:
		preErr = model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
	case c.active != nil:
		preErr = model.NewError(model.ErrorConflict, "web lease already active")
	case c.starter == nil:
		preErr = model.NewError(model.ErrorInternal, ErrWebNotConfigured.Error())
	case channelClosed(release):
		preErr = model.NewError(model.ErrorInternal, "web lease released before start")
	}
	if preErr != nil {
		c.mu.Unlock()
		return ipc.WebLeaseReadyResponse{}, preErr
	}
	startCtx, cancelStart := context.WithCancel(ctx)
	lease := &activeWebLease{cancelStart: cancelStart, done: make(chan struct{})}
	c.active = lease
	c.mu.Unlock()

	finished := false
	defer func() {
		if !finished {
			c.clearLease(lease, nil)
		}
	}()

	if release != nil {
		go func() {
			select {
			case <-release:
				_ = c.teardown(lease, webLeaseShutdownTimeout, time.Time{})
			case <-lease.done:
			}
		}()
	}

	boundAddr, shutdownFn, err := c.starter.StartLease(startCtx, port)
	if err != nil {
		c.mu.Lock()
		closing := c.closed || lease.closing
		c.mu.Unlock()
		c.clearLease(lease, nil)
		finished = true
		if closing && errors.Is(err, context.Canceled) {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
		}
		return ipc.WebLeaseReadyResponse{}, mapWebLeaseStartErr(err)
	}

	ready, parseErr := parseLoopbackReadyResponse(boundAddr)

	c.mu.Lock()
	closing, released := c.closed, lease.closing || channelClosed(release)
	if closing || released || parseErr != nil {
		lease.teardownOwned, lease.closing = true, true
		deadline := lease.closeDeadline
		c.mu.Unlock()
		_ = c.runShutdown(lease, shutdownFn, webLeaseShutdownTimeout, deadline)
		finished = true
		if closing {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
		}
		if parseErr != nil {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, parseErr.Error())
		}
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, "web lease released during start")
	}

	lease.shutdown, lease.active, finished = shutdownFn, true, true
	c.mu.Unlock()
	return ready, nil
}

func (c *WebLeaseController) Close(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = webLeaseShutdownTimeout
	}
	deadline := time.Now().Add(timeout)
	c.mu.Lock()
	c.closed = true
	lease := c.active
	c.mu.Unlock()
	if lease == nil {
		return nil
	}
	return c.teardown(lease, timeout, deadline)
}

func (c *WebLeaseController) teardown(lease *activeWebLease, timeout time.Duration, deadline time.Time) error {
	c.mu.Lock()
	if channelClosed(lease.done) {
		err := lease.closeErr
		c.mu.Unlock()
		return err
	}
	if lease.active && !lease.teardownOwned {
		lease.teardownOwned, lease.closing = true, true
		shutdownFn := lease.shutdown
		lease.shutdown = nil
		c.mu.Unlock()
		return c.runShutdown(lease, shutdownFn, timeout, deadline)
	}
	lease.closing = true
	if !lease.teardownOwned && !deadline.IsZero() && (lease.closeDeadline.IsZero() || !time.Now().Before(lease.closeDeadline)) {
		lease.closeDeadline = deadline
	}
	c.mu.Unlock()

	lease.cancelStart()
	if !deadline.IsZero() {
		waitCtx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		select {
		case <-lease.done:
		case <-waitCtx.Done():
			return context.DeadlineExceeded
		}
	} else {
		<-lease.done
	}
	c.mu.Lock()
	err := lease.closeErr
	c.mu.Unlock()
	return err
}

func (c *WebLeaseController) runShutdown(
	lease *activeWebLease, shutdownFn func(context.Context) error, timeout time.Duration, deadline time.Time,
) (err error) {
	lease.cancelStart()
	defer func() { c.clearLease(lease, err) }()
	if shutdownFn == nil {
		return nil
	}
	shutCtx, cancel := newShutdownContext(timeout, deadline)
	defer cancel()
	return shutdownFn(shutCtx)
}

func (c *WebLeaseController) clearLease(lease *activeWebLease, closeErr error) {
	lease.cancelStart()
	c.mu.Lock()
	lease.closeErr, lease.shutdown, lease.active = closeErr, nil, false
	if c.active == lease {
		c.active = nil
	}
	c.mu.Unlock()
	lease.markDone()
}

func newShutdownContext(timeout time.Duration, deadline time.Time) (context.Context, context.CancelFunc) {
	if !deadline.IsZero() && time.Until(deadline) > 0 {
		return context.WithDeadline(context.Background(), deadline)
	}
	if timeout <= 0 {
		timeout = webLeaseShutdownTimeout
	}
	return context.WithTimeout(context.Background(), timeout)
}

func channelClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func mapWebLeaseStartErr(err error) error {
	if errors.Is(err, syscall.EADDRINUSE) {
		return model.NewError(model.ErrorConflict, err.Error())
	}
	var domErr *model.DomainError
	if errors.As(err, &domErr) && domErr.Code.Valid() {
		return domErr
	}
	if code, ok := ipc.ErrorCodeOf(err); ok {
		return model.NewError(code, err.Error())
	}
	return model.NewError(model.ErrorInternal, err.Error())
}

func parseLoopbackReadyResponse(boundAddr string) (ipc.WebLeaseReadyResponse, error) {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(boundAddr), "http://"), "/")
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease bound addr %q: %w", boundAddr, err)
	}
	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p64 == 0 {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease port in %q", boundAddr)
	}
	urlHost := "127.0.0.1"
	switch strings.ToLower(host) {
	case "", "127.0.0.1":
	case "localhost":
		urlHost = "localhost"
	default:
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return ipc.WebLeaseReadyResponse{}, fmt.Errorf("web lease addr %q is not loopback", boundAddr)
		}
	}
	ready := ipc.WebLeaseReadyResponse{Port: uint16(p64), URL: fmt.Sprintf("http://%s:%d/", urlHost, p64)}
	if !ready.Validate() {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease ready response %+v", ready)
	}
	return ready, nil
}
