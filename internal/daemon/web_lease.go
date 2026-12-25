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

	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const webLeaseShutdownTimeout = 2 * time.Second

// ErrWebNotConfigured indicates that no WebLeaseStarter has been wired into the daemon.
var ErrWebNotConfigured = errors.New("daemon: web UI starter not configured")

// WebLeaseStarter is the minimal on-demand HTTP WebUI lease seam owned by
// internal/daemon so internal/web can be plugged into cmd/evertraced/main.go
// with zero rework in internal/daemon.
type WebLeaseStarter interface {
	StartLease(ctx context.Context, port uint16) (boundAddr string, shutdown func(context.Context) error, err error)
}

// WebLeaseStarterFunc adapts a plain function to WebLeaseStarter.
type WebLeaseStarterFunc func(ctx context.Context, port uint16) (boundAddr string, shutdown func(context.Context) error, err error)

func (f WebLeaseStarterFunc) StartLease(ctx context.Context, port uint16) (string, func(context.Context) error, error) {
	if f == nil {
		return "", nil, ErrWebNotConfigured
	}
	return f(ctx, port)
}

type webLeaseState uint8

const (
	webLeaseStarting webLeaseState = iota
	webLeaseActive
	webLeaseClosing
	webLeaseClosed
)

type activeWebLease struct {
	state           webLeaseState
	boundAddr       string
	shutdown        func(context.Context) error
	cancelStart     context.CancelFunc
	closeDeadline   time.Time
	closeErr        error
	teardownStarted bool
	doneOnce        sync.Once
	done            chan struct{}
}

func (l *activeWebLease) markDone() {
	l.doneOnce.Do(func() {
		close(l.done)
	})
}

// WebLeaseController enforces single-active loopback WebLease ownership and
// guarantees immediate shutdown(2s) as soon as the CLI UDS connection reaches EOF.
type WebLeaseController struct {
	starter WebLeaseStarter

	mu     sync.Mutex
	active *activeWebLease
	closed bool
}

// NewWebLeaseController creates a WebLeaseController backed by starter (may be nil).
func NewWebLeaseController(starter WebLeaseStarter) *WebLeaseController {
	return &WebLeaseController{starter: starter}
}

// SetStarter configures or replaces the WebLeaseStarter before serving begins.
func (c *WebLeaseController) SetStarter(starter WebLeaseStarter) {
	c.mu.Lock()
	c.starter = starter
	c.mu.Unlock()
}

// Active reports whether a WebLease is currently active.
func (c *WebLeaseController) Active() bool {
	c.mu.Lock()
	active := c.active != nil
	c.mu.Unlock()
	return active
}

// Acquire starts an on-demand WebLease when none is active, returning the
// validated WebLeaseReadyResponse and spawning a single watcher goroutine that
// calls shutdown(2s) IMMEDIATELY when release closes (UDS EOF / crash / daemon stop).
func (c *WebLeaseController) Acquire(
	ctx context.Context,
	port uint16,
	release <-chan struct{},
) (ipc.WebLeaseReadyResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
	}
	if c.active != nil {
		c.mu.Unlock()
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "web lease already active")
	}
	starter := c.starter
	if starter == nil {
		c.mu.Unlock()
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, ErrWebNotConfigured.Error())
	}
	if channelClosed(release) {
		c.mu.Unlock()
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, "web lease released before start")
	}
	// Reserve the single-active lease slot while starting the TCP listener so
	// concurrent WebLease requests fail closed with Conflict immediately.
	startCtx, cancelStart := context.WithCancel(ctx)
	lease := &activeWebLease{
		state:       webLeaseStarting,
		cancelStart: cancelStart,
		done:        make(chan struct{}),
	}
	c.active = lease
	c.mu.Unlock()

	finished := false
	defer func() {
		if !finished {
			cancelStart()
			c.mu.Lock()
			lease.shutdown = nil
			lease.state = webLeaseClosed
			if c.active == lease {
				c.active = nil
			}
			c.mu.Unlock()
			lease.markDone()
		}
	}()

	var stopReleaseWatch func()
	if release != nil {
		startDone := make(chan struct{})
		watchDone := make(chan struct{})
		var stopOnce sync.Once
		stopReleaseWatch = func() {
			stopOnce.Do(func() {
				close(startDone)
				<-watchDone
			})
		}
		go func() {
			defer close(watchDone)
			select {
			case <-release:
				cancelStart()
			case <-startDone:
			}
		}()
		defer stopReleaseWatch()
	}

	boundAddr, shutdownFn, err := starter.StartLease(startCtx, port)
	if stopReleaseWatch != nil {
		stopReleaseWatch()
	}
	if err != nil {
		cancelStart()
		c.mu.Lock()
		closing := c.closed || lease.state == webLeaseClosing
		lease.shutdown = nil
		lease.state = webLeaseClosed
		if c.active == lease {
			c.active = nil
		}
		c.mu.Unlock()
		finished = true
		lease.markDone()
		if closing && errors.Is(err, context.Canceled) {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
		}
		return ipc.WebLeaseReadyResponse{}, mapWebLeaseStartErr(err)
	}

	ready, parseErr := parseLoopbackReadyResponse(boundAddr)

	c.mu.Lock()
	closing := c.closed || lease.state == webLeaseClosing
	released := channelClosed(release)
	if closing || released || parseErr != nil {
		lease.teardownStarted = true
		lease.state = webLeaseClosing
		deadline := lease.closeDeadline
		c.mu.Unlock()

		_ = c.runShutdownAndFinish(lease, shutdownFn, webLeaseShutdownTimeout, deadline)
		finished = true
		if closing {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
		}
		if parseErr != nil {
			return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, parseErr.Error())
		}
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, "web lease released during start")
	}

	lease.boundAddr = boundAddr
	lease.shutdown = shutdownFn
	lease.state = webLeaseActive
	finished = true
	c.mu.Unlock()

	if release != nil {
		go func() {
			select {
			case <-release:
				_ = c.teardownLease(lease, webLeaseShutdownTimeout, time.Time{})
			case <-lease.done:
			}
		}()
	}

	return ready, nil
}

// Close shuts down any active WebLease with a bounded timeout and prevents new leases.
func (c *WebLeaseController) Close(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = webLeaseShutdownTimeout
	}
	deadline := time.Now().Add(timeout)

	c.mu.Lock()
	c.closed = true
	lease := c.active
	if lease == nil {
		c.mu.Unlock()
		return nil
	}
	return c.teardownLeaseLocked(lease, timeout, deadline)
}

func (c *WebLeaseController) teardownLease(lease *activeWebLease, timeout time.Duration, deadline time.Time) error {
	c.mu.Lock()
	return c.teardownLeaseLocked(lease, timeout, deadline)
}

// teardownLeaseLocked tears down lease or waits for an in-flight start/teardown.
// Caller MUST hold c.mu; teardownLeaseLocked always releases c.mu before returning.
func (c *WebLeaseController) teardownLeaseLocked(
	lease *activeWebLease,
	timeout time.Duration,
	deadline time.Time,
) error {
	if lease.state == webLeaseClosed {
		err := lease.closeErr
		c.mu.Unlock()
		return err
	}
	if lease.state == webLeaseActive && !lease.teardownStarted {
		lease.teardownStarted = true
		lease.state = webLeaseClosing
		shutdownFn := lease.shutdown
		lease.shutdown = nil
		c.mu.Unlock()
		return c.runShutdownAndFinish(lease, shutdownFn, timeout, deadline)
	}
	// Either StartLease is still in flight (Acquire owns calling shutdownFn once
	// StartLease returns) or another caller already started teardown.
	if lease.state == webLeaseStarting {
		lease.state = webLeaseClosing
	}
	if lease.state == webLeaseClosing && !lease.teardownStarted && !deadline.IsZero() {
		if lease.closeDeadline.IsZero() || !time.Now().Before(lease.closeDeadline) {
			lease.closeDeadline = deadline
		}
	}
	c.mu.Unlock()

	lease.cancelStart()
	return c.waitLeaseDone(lease, deadline)
}

func (c *WebLeaseController) runShutdownAndFinish(
	lease *activeWebLease,
	shutdownFn func(context.Context) error,
	timeout time.Duration,
	deadline time.Time,
) (err error) {
	lease.cancelStart()

	defer func() {
		c.mu.Lock()
		lease.closeErr = err
		lease.shutdown = nil
		lease.state = webLeaseClosed
		if c.active == lease {
			c.active = nil
		}
		c.mu.Unlock()
		lease.markDone()
	}()

	if shutdownFn != nil {
		shutCtx, cancel := newShutdownContext(timeout, deadline)
		defer cancel()
		err = shutdownFn(shutCtx)
	}
	return err
}

func (c *WebLeaseController) waitLeaseDone(lease *activeWebLease, deadline time.Time) error {
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			select {
			case <-lease.done:
			default:
				return context.DeadlineExceeded
			}
		} else {
			timer := time.NewTimer(rem)
			defer timer.Stop()
			select {
			case <-lease.done:
			case <-timer.C:
				return context.DeadlineExceeded
			}
		}
	} else {
		<-lease.done
	}

	c.mu.Lock()
	err := lease.closeErr
	c.mu.Unlock()
	return err
}

func newShutdownContext(timeout time.Duration, deadline time.Time) (context.Context, context.CancelFunc) {
	if !deadline.IsZero() {
		if time.Until(deadline) > 0 {
			return context.WithDeadline(context.Background(), deadline)
		}
		return context.WithTimeout(context.Background(), webLeaseShutdownTimeout)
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
	if err == nil {
		return nil
	}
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
	trimmed := strings.TrimSpace(boundAddr)
	trimmed = strings.TrimPrefix(trimmed, "http://")
	trimmed = strings.TrimSuffix(trimmed, "/")

	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease bound addr %q: %w", boundAddr, err)
	}
	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p64 == 0 {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease port in %q", boundAddr)
	}
	var urlHost string
	switch strings.ToLower(host) {
	case "", "127.0.0.1":
		urlHost = "127.0.0.1"
	case "localhost":
		urlHost = "localhost"
	default:
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return ipc.WebLeaseReadyResponse{}, fmt.Errorf("web lease addr %q is not loopback", boundAddr)
		}
		urlHost = "127.0.0.1"
	}
	ready := ipc.WebLeaseReadyResponse{
		Port: uint16(p64),
		URL:  fmt.Sprintf("http://%s:%d/", urlHost, p64),
	}
	if !ready.Validate() {
		return ipc.WebLeaseReadyResponse{}, fmt.Errorf("invalid web lease ready response %+v", ready)
	}
	return ready, nil
}
