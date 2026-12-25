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

type activeWebLease struct {
	boundAddr string
	shutdown  func(context.Context) error
	once      sync.Once
	done      chan struct{}
}

func (l *activeWebLease) teardown(timeout time.Duration) error {
	var err error
	l.once.Do(func() {
		defer close(l.done)
		if l.shutdown != nil {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			err = l.shutdown(ctx)
		}
	})
	return err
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
	// Reserve the single-active lease slot while starting the TCP listener so
	// concurrent WebLease requests fail closed with Conflict immediately.
	lease := &activeWebLease{done: make(chan struct{})}
	c.active = lease
	c.mu.Unlock()

	clearSlot := func() {
		c.mu.Lock()
		if c.active == lease {
			c.active = nil
		}
		c.mu.Unlock()
	}

	boundAddr, shutdownFn, err := starter.StartLease(ctx, port)
	if err != nil {
		clearSlot()
		close(lease.done)
		return ipc.WebLeaseReadyResponse{}, mapWebLeaseStartErr(err)
	}

	ready, err := parseLoopbackReadyResponse(boundAddr)
	if err != nil {
		if shutdownFn != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), webLeaseShutdownTimeout)
			_ = shutdownFn(shutCtx)
			cancel()
		}
		clearSlot()
		close(lease.done)
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInternal, err.Error())
	}

	c.mu.Lock()
	lease.boundAddr = boundAddr
	lease.shutdown = shutdownFn
	alreadyClosed := c.closed
	c.mu.Unlock()

	if alreadyClosed {
		_ = lease.teardown(webLeaseShutdownTimeout)
		clearSlot()
		return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorMaintenanceMode, "daemon is stopping")
	}

	go func() {
		if release != nil {
			<-release
		}
		_ = lease.teardown(webLeaseShutdownTimeout)
		clearSlot()
	}()

	return ready, nil
}

// Close shuts down any active WebLease with a bounded timeout and prevents new leases.
func (c *WebLeaseController) Close(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = webLeaseShutdownTimeout
	}
	c.mu.Lock()
	c.closed = true
	lease := c.active
	c.mu.Unlock()

	if lease == nil {
		return nil
	}
	err := lease.teardown(timeout)
	<-lease.done
	c.mu.Lock()
	if c.active == lease {
		c.active = nil
	}
	c.mu.Unlock()
	return err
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
