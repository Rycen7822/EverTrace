//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

type signalOnWriteWriter struct {
	w      io.Writer
	signal syscall.Signal
	once   sync.Once
}

func (s *signalOnWriteWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.once.Do(func() {
		_ = syscall.Kill(os.Getpid(), s.signal)
	})
	return n, err
}

// TestWebLeaseRealSignalHelper is invoked in a subprocess by
// TestWebLeaseRealSignalRegisteredBeforeReadyURL to exercise the real
// ownSigCh signal.Notify path (Deps.Signals == nil).
func TestWebLeaseRealSignalHelper(t *testing.T) {
	if os.Getenv("EVERTRACE_TEST_WEB_SIG_HELPER") != "1" {
		return
	}
	cfgPath := os.Getenv("EVERTRACE_TEST_WEB_SIG_CFG")
	ver := os.Getenv("EVERTRACE_TEST_WEB_SIG_VER")

	var stdout io.Writer = os.Stdout
	switch os.Getenv("EVERTRACE_TEST_WEB_SIG_SELF") {
	case "SIGTERM":
		stdout = &signalOnWriteWriter{w: os.Stdout, signal: syscall.SIGTERM}
	case "SIGINT":
		stdout = &signalOnWriteWriter{w: os.Stdout, signal: syscall.SIGINT}
	}

	code := Run(context.Background(), []string{"--config", cfgPath, "--web", "--port", "0"}, Deps{
		Stdout:       stdout,
		Stderr:       os.Stderr,
		BuildVersion: ver,
		// Signals intentionally nil to exercise ownSigCh signal.Notify.
	})
	if code != 0 {
		os.Exit(code)
	}
}

func TestWebLeaseRealSignalRegisteredBeforeReadyURL(t *testing.T) {
	const testVer = "2.1.0-websig"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)
	eff, _, err := LoadEffectiveConfig(cfgPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := eff.HashHex()

	var (
		leaseActive atomic.Bool
		tcpAddr     atomic.Value
		tornDown    = make(chan struct{}, 32)
	)

	handler := ipc.Handlers{
		WebLease: func(
			_ context.Context,
			cc *ipc.ConnContext,
			req ipc.WebLeaseCommand,
			release <-chan struct{},
		) (ipc.WebLeaseReadyResponse, error) {
			if cc.ClientKind != ipc.ClientWeb || !cc.VerifiedWeb {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorUntrusted, "not verified web")
			}
			if req.ConfigHash != wantHash {
				return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorConflict, "config hash mismatch")
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return ipc.WebLeaseReadyResponse{}, err
			}
			boundPort := uint16(ln.Addr().(*net.TCPAddr).Port)
			tcpAddr.Store(ln.Addr().String())
			leaseActive.Store(true)

			go func() {
				<-release
				_ = ln.Close()
				leaseActive.Store(false)
				tornDown <- struct{}{}
			}()

			return ipc.WebLeaseReadyResponse{
				Port: boundPort,
				URL:  "http://" + ln.Addr().String() + "/",
			}, nil
		},
	}

	startMockIPCServer(t, dataDir, testVer, handler)

	runSubprocess := func(t *testing.T, selfSig string, extSig syscall.Signal) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWebLeaseRealSignalHelper$")
		cmd.Env = append(
			os.Environ(),
			"EVERTRACE_TEST_WEB_SIG_HELPER=1",
			"EVERTRACE_TEST_WEB_SIG_CFG="+cfgPath,
			"EVERTRACE_TEST_WEB_SIG_VER="+testVer,
			"EVERTRACE_TEST_WEB_SIG_SELF="+selfSig,
		)
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr

		if err := cmd.Start(); err != nil {
			t.Fatalf("Start helper: %v", err)
		}

		urlLine, err := bufio.NewReader(stdoutPipe).ReadString('\n')
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("read ready.URL: %v (stderr=%q)", err, stderr.String())
		}
		if !strings.HasPrefix(urlLine, "http://127.0.0.1:") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("unexpected stdout line: %q (stderr=%q)", urlLine, stderr.String())
		}

		if extSig != 0 {
			if err := cmd.Process.Signal(extSig); err != nil {
				t.Fatalf("signal %v: %v", extSig, err)
			}
		}

		waitErr := cmd.Wait()
		if waitErr != nil {
			var exitErr *exec.ExitError
			if ws, ok := waitErr.(*exec.ExitError); ok {
				exitErr = ws
				if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
					t.Fatalf(
						"child died from uncaught signal %v (exit %d), want exit 0 (stderr=%q)",
						status.Signal(), 128+int(status.Signal()), stderr.String(),
					)
				}
			}
			t.Fatalf("child exited with error: %v (stderr=%q)", waitErr, stderr.String())
		}

		select {
		case <-tornDown:
		case <-time.After(3 * time.Second):
			t.Fatal("daemon did not observe UDS EOF and tear down TCP listener")
		}
		if leaseActive.Load() {
			t.Fatal("lease still marked active after teardown")
		}
		addr := tcpAddr.Load().(string)
		if c, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond); dialErr == nil {
			_ = c.Close()
			t.Fatalf("expected TCP listener %s to be closed after teardown", addr)
		}
	}

	// Deterministic reproducer: signal delivered synchronously inside stdout Write
	// before fmt.Fprintln(d.stdout, ready.URL) returns.
	t.Run("self_sigterm_inside_ready_url_write", func(t *testing.T) {
		runSubprocess(t, "SIGTERM", 0)
	})
	t.Run("self_sigint_inside_ready_url_write", func(t *testing.T) {
		runSubprocess(t, "SIGINT", 0)
	})

	// External signal race check: parent sends SIGTERM/SIGINT the instant stdout
	// emits ready.URL across repeated runs.
	t.Run("external_immediate_sigterm_and_sigint_after_ready_url", func(t *testing.T) {
		for i := range 10 {
			sig := syscall.SIGTERM
			if i%2 == 1 {
				sig = syscall.SIGINT
			}
			t.Run(fmt.Sprintf("iter_%d_%s", i, sig), func(t *testing.T) {
				runSubprocess(t, "", sig)
			})
		}
	})
}

func TestWebLeaseEarlySignalDuringHoldWebLeaseExitsCleanly(t *testing.T) {
	const testVer = "2.1.0-websig-early"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)

	leaseEntered := make(chan struct{}, 1)
	allowReply := make(chan struct{})
	tornDown := make(chan struct{}, 1)
	var closeAllowOnce sync.Once
	releaseReply := func() { closeAllowOnce.Do(func() { close(allowReply) }) }
	t.Cleanup(releaseReply)

	handler := ipc.Handlers{
		WebLease: func(
			_ context.Context,
			_ *ipc.ConnContext,
			_ ipc.WebLeaseCommand,
			release <-chan struct{},
		) (ipc.WebLeaseReadyResponse, error) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return ipc.WebLeaseReadyResponse{}, err
			}
			go func() {
				<-release
				_ = ln.Close()
				tornDown <- struct{}{}
			}()
			leaseEntered <- struct{}{}
			<-allowReply
			return ipc.WebLeaseReadyResponse{
				Port: uint16(ln.Addr().(*net.TCPAddr).Port),
				URL:  "http://" + ln.Addr().String() + "/",
			}, nil
		},
	}

	startMockIPCServer(t, dataDir, testVer, handler)

	sigCh := make(chan os.Signal, 2)
	var stdout, stderr bytes.Buffer
	doneCLI := make(chan int, 1)
	go func() {
		doneCLI <- Run(context.Background(), []string{"--config", cfgPath, "--web", "--port", "0"}, Deps{
			Stdout:       &stdout,
			Stderr:       &stderr,
			BuildVersion: testVer,
			Signals:      sigCh,
		})
	}()

	select {
	case <-leaseEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon never entered WebLease handler")
	}

	// Deliver SIGTERM while HoldWebLease is still blocked awaiting daemon reply.
	sigCh <- syscall.SIGTERM

	select {
	case code := <-doneCLI:
		if code != 0 {
			t.Fatalf("--web exited %d on early SIGTERM during HoldWebLease, want 0 (stderr=%q)", code, stderr.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("--web stalled on early SIGTERM during HoldWebLease")
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout when signaled during HoldWebLease, got %q", stdout.String())
	}

	// Unblock daemon reply so handleWebLease observes closed UDS and closes release.
	releaseReply()
	select {
	case <-tornDown:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not tear down lease after early client disconnect")
	}
}
