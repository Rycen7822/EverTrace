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

	"evertrace/core/buildinfo"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

type DaemonOptions struct {
	Binary          string
	ConfigPath      string
	DataDir         string
	SocketPath      string
	Maintenance     bool
	BrowseOnly      bool
	ExtraArgs       []string
	Env             []string
	BuildID         string
	ReadyTimeout    time.Duration
	ShutdownTimeout time.Duration
	SkipWaitReady   bool
}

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

	if startErr := cmd.Start(); startErr != nil {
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

func (d *DaemonProcess) Stdout() string { return d.stdout.String() }

func (d *DaemonProcess) Stderr() string { return d.stderr.String() }

func (d *DaemonProcess) Logs() string {
	return d.stdout.String() + "\n" + d.stderr.String()
}

func (d *DaemonProcess) Wait() error {
	<-d.waitDone
	d.waitMu.Lock()
	defer d.waitMu.Unlock()
	return d.waitErr
}

func (d *DaemonProcess) Dial(ctx context.Context, kind ipc.ClientKind) (*ipc.LocalClient, error) {
	return ipc.Connect(ctx, d.SocketPath, d.BuildID, kind, 5*time.Second)
}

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

func (d *DaemonProcess) Signal(sig syscall.Signal) error {
	if d == nil || d.Cmd == nil || d.Cmd.Process == nil {
		return nil
	}
	return d.Cmd.Process.Signal(sig)
}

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
