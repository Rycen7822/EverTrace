//go:build linux

package testkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

// DaemonOptions configures a spawned evertraced subprocess.
type DaemonOptions struct {
	// Binary overrides the evertraced executable path. Defaults to BuildBinaries(t).Evertraced.
	Binary string
	// ConfigPath overrides --config. Defaults to env.ConfigPath.
	ConfigPath string
	// DataDir overrides the daemon data dir. Defaults to env.DataDir.
	DataDir string
	// SocketPath overrides the UDS path to poll for readiness. Defaults to env.SocketPath.
	SocketPath string
	// Maintenance passes --maintenance to evertraced.
	Maintenance bool
	// BrowseOnly passes --browse-only to evertraced.
	BrowseOnly bool
	// ExtraArgs are appended after standard flags.
	ExtraArgs []string
	// Env entries are appended to the child process environment.
	Env []string
	// BuildID is sent during IPC handshakes. Defaults to buildinfo.Version.
	BuildID string
	// ReadyTimeout bounds waiting for socket + Health readiness. Defaults to 10s.
	ReadyTimeout time.Duration
	// ShutdownTimeout bounds graceful SIGTERM shutdown. Defaults to 5s.
	ShutdownTimeout time.Duration
	// SkipWaitReady returns immediately after cmd.Start without waiting for Health.
	SkipWaitReady bool
}

// DaemonProcess manages a running evertraced subprocess with live log capture,
// IPC helpers, config reload triggering, and guaranteed clean SIGTERM teardown.
type DaemonProcess struct {
	Cmd             *exec.Cmd
	SocketPath      string
	ConfigPath      string
	DataDir         string
	BuildID         string
	ShutdownTimeout time.Duration

	stdout *lockedBuffer
	stderr *lockedBuffer

	waitDone chan struct{}
	waitMu   sync.Mutex
	waitErr  error

	stopOnce sync.Once
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// StartDaemon spawns evertraced configured from env and opts, waits for UDS
// socket readiness and Health IPC response (unless SkipWaitReady is set), and
// registers SIGTERM cleanup + log capture on failure in t.Cleanup.
func StartDaemon(t testing.TB, env *TestEnv, opts DaemonOptions) *DaemonProcess {
	t.Helper()

	bin := opts.Binary
	if bin == "" {
		bin = BuildBinaries(t).Require(t, "evertraced")
	}
	cfgPath := opts.ConfigPath
	if cfgPath == "" && env != nil {
		cfgPath = env.ConfigPath
	}
	dataDir := opts.DataDir
	if dataDir == "" && env != nil {
		dataDir = env.DataDir
	}
	sockPath := opts.SocketPath
	if sockPath == "" && env != nil {
		sockPath = env.SocketPath
	}
	buildID := opts.BuildID
	if buildID == "" {
		buildID = buildinfo.Version
		if buildID == "" {
			buildID = "0.0.0"
		}
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 10 * time.Second
	}
	shutdownTimeout := opts.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = 5 * time.Second
	}

	args := make([]string, 0, 4+len(opts.ExtraArgs))
	if cfgPath != "" {
		args = append(args, "--config", cfgPath)
	}
	if opts.Maintenance {
		args = append(args, "--maintenance")
	}
	if opts.BrowseOnly {
		args = append(args, "--browse-only")
	}
	args = append(args, opts.ExtraArgs...)

	stdout := &lockedBuffer{}
	stderr := &lockedBuffer{}

	cmd := exec.Command(bin, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	childEnv := append([]string(nil), os.Environ()...)
	if env != nil && env.HomeDir != "" {
		childEnv = replaceOrAppendEnv(childEnv, "HOME", env.HomeDir)
	}
	childEnv = append(childEnv, opts.Env...)
	cmd.Env = childEnv

	procUmaskMu.RLock()
	startErr := cmd.Start()
	procUmaskMu.RUnlock()
	if startErr != nil {
		t.Fatalf("testkit.StartDaemon: start %s %v: %v", bin, args, startErr)
	}

	dp := &DaemonProcess{
		Cmd:             cmd,
		SocketPath:      sockPath,
		ConfigPath:      cfgPath,
		DataDir:         dataDir,
		BuildID:         buildID,
		ShutdownTimeout: shutdownTimeout,
		stdout:          stdout,
		stderr:          stderr,
		waitDone:        make(chan struct{}),
	}

	go func() {
		err := cmd.Wait()
		dp.waitMu.Lock()
		dp.waitErr = err
		dp.waitMu.Unlock()
		close(dp.waitDone)
	}()

	t.Cleanup(func() {
		stopErr := dp.Stop(dp.ShutdownTimeout)
		if t.Failed() {
			t.Logf("testkit.DaemonProcess cleanup (stopErr=%v):\n--- stdout ---\n%s\n--- stderr ---\n%s",
				stopErr, dp.Stdout(), dp.Stderr())
		}
	})

	if !opts.SkipWaitReady {
		expectMode := ipc.HealthModeNormal
		if opts.Maintenance {
			expectMode = ipc.HealthModeMaintenance
		}
		ctx, cancel := context.WithTimeout(context.Background(), readyTimeout)
		defer cancel()
		if _, err := dp.WaitReady(ctx, expectMode); err != nil {
			_ = dp.Stop(2 * time.Second)
			t.Fatalf("testkit.StartDaemon: daemon failed readiness (%s): %v\n--- stdout ---\n%s\n--- stderr ---\n%s",
				expectMode, err, dp.Stdout(), dp.Stderr())
		}
	}

	return dp
}

// Stdout returns captured stdout from the daemon process.
func (d *DaemonProcess) Stdout() string { return d.stdout.String() }

// Stderr returns captured stderr from the daemon process.
func (d *DaemonProcess) Stderr() string { return d.stderr.String() }

// Logs returns combined captured stdout and stderr for diagnostics or CanaryScanner.
func (d *DaemonProcess) Logs() string {
	return d.stdout.String() + "\n" + d.stderr.String()
}

// Exited returns a channel closed once the daemon subprocess has exited.
func (d *DaemonProcess) Exited() <-chan struct{} { return d.waitDone }

// Wait blocks until the daemon exits and returns its exit error.
func (d *DaemonProcess) Wait() error {
	<-d.waitDone
	d.waitMu.Lock()
	defer d.waitMu.Unlock()
	return d.waitErr
}

// Dial opens a new UDS LocalClient connection to this daemon.
func (d *DaemonProcess) Dial(ctx context.Context, kind ipc.ClientKind) (*ipc.LocalClient, error) {
	return ipc.Connect(ctx, d.SocketPath, d.BuildID, kind, 5*time.Second)
}

// Health sends Command::Health over a CLI UDS connection and returns the raw
// HealthResponse (supporting both Normal and Maintenance modes).
func (d *DaemonProcess) Health(ctx context.Context) (ipc.HealthResponse, error) {
	client, err := d.Dial(ctx, ipc.ClientCLI)
	if err != nil {
		return ipc.HealthResponse{}, err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil {
		return ipc.HealthResponse{}, err
	}
	if resp.Kind != ipc.ResponseHealth || resp.Health == nil {
		return ipc.HealthResponse{}, ipc.ErrUnexpectedMessage
	}
	return *resp.Health, nil
}

// WaitReady polls the daemon UDS socket until Health returns expectMode or ctx
// expires (or the daemon exits prematurely).
func (d *DaemonProcess) WaitReady(ctx context.Context, expectMode ipc.HealthMode) (ipc.HealthResponse, error) {
	if d.SocketPath == "" {
		return ipc.HealthResponse{}, errors.New("testkit: empty socket path")
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		select {
		case <-d.waitDone:
			return ipc.HealthResponse{}, fmt.Errorf("daemon exited before ready: %w", d.Wait())
		case <-ctx.Done():
			return ipc.HealthResponse{}, fmt.Errorf("timed out waiting for %s health on %s (last err: %v)",
				expectMode, d.SocketPath, lastErr)
		default:
		}

		if _, err := os.Lstat(d.SocketPath); err == nil {
			probeCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
			h, err := d.Health(probeCtx)
			cancel()
			if err == nil {
				if expectMode == "" || h.Mode == expectMode {
					if expectMode == ipc.HealthModeNormal && !h.Validate() {
						lastErr = ipc.ErrInvalidHealth
					} else {
						return h, nil
					}
				} else {
					lastErr = fmt.Errorf("health mode=%q want %q", h.Mode, expectMode)
				}
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}

		select {
		case <-d.waitDone:
			return ipc.HealthResponse{}, fmt.Errorf("daemon exited before ready: %w", d.Wait())
		case <-ctx.Done():
			return ipc.HealthResponse{}, fmt.Errorf("timed out waiting for %s health on %s (last err: %v)",
				expectMode, d.SocketPath, lastErr)
		case <-ticker.C:
		}
	}
}

// TriggerConfigReload sends Command::ConfigReload over a CLI UDS connection.
func (d *DaemonProcess) TriggerConfigReload(ctx context.Context) (ipc.ConfigReloadResponse, error) {
	client, err := d.Dial(ctx, ipc.ClientCLI)
	if err != nil {
		return ipc.ConfigReloadResponse{}, err
	}
	defer client.Close()

	resp, err := client.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil {
		return ipc.ConfigReloadResponse{}, err
	}
	if resp.Kind != ipc.ResponseConfigReload || resp.ConfigReload == nil {
		return ipc.ConfigReloadResponse{}, ipc.ErrUnexpectedMessage
	}
	return *resp.ConfigReload, nil
}

// Signal delivers an OS signal (e.g. syscall.SIGTERM, syscall.SIGINT) to the daemon.
func (d *DaemonProcess) Signal(sig syscall.Signal) error {
	if d == nil || d.Cmd == nil || d.Cmd.Process == nil {
		return nil
	}
	return d.Cmd.Process.Signal(sig)
}

// Stop cleanly shuts down the daemon with SIGTERM, waiting up to timeout before
// falling back to SIGKILL. Safe to call multiple times.
func (d *DaemonProcess) Stop(timeout time.Duration) error {
	if d == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var stopErr error
	d.stopOnce.Do(func() {
		select {
		case <-d.waitDone:
			stopErr = d.Wait()
			return
		default:
		}
		_ = d.Signal(syscall.SIGTERM)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-d.waitDone:
			stopErr = d.Wait()
		case <-timer.C:
			_ = d.Signal(syscall.SIGKILL)
			<-d.waitDone
			stopErr = fmt.Errorf("daemon did not exit within %s after SIGTERM (killed): %w", timeout, d.Wait())
		}
	})
	return stopErr
}

func replaceOrAppendEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+val)
}
