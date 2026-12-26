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
	"syscall"
	"testing"
	"time"

	"evertrace/edge/ipc"
)

type signalOnWriteWriter struct {
	w      io.Writer
	signal syscall.Signal
	once   sync.Once
}

func (s *signalOnWriteWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.once.Do(func() { _ = syscall.Kill(os.Getpid(), s.signal) })
	return n, err
}

func TestWebLeaseRealSignalHelper(t *testing.T) {
	if os.Getenv("EVERTRACE_TEST_WEB_SIG_HELPER") != "1" {
		return
	}
	var stdout io.Writer = os.Stdout
	switch os.Getenv("EVERTRACE_TEST_WEB_SIG_SELF") {
	case "SIGTERM":
		stdout = &signalOnWriteWriter{w: os.Stdout, signal: syscall.SIGTERM}
	case "SIGINT":
		stdout = &signalOnWriteWriter{w: os.Stdout, signal: syscall.SIGINT}
	}
	if code := Run(context.Background(), []string{"--config", os.Getenv("EVERTRACE_TEST_WEB_SIG_CFG"), "--web", "--port", "0"}, Deps{
		Stdout: stdout, Stderr: os.Stderr, BuildVersion: os.Getenv("EVERTRACE_TEST_WEB_SIG_VER"),
	}); code != 0 {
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
	handler, st := newMockWebLeaseHandler(eff.HashHex())
	startMockIPCServer(t, dataDir, testVer, handler)

	runSubprocess := func(t *testing.T, selfSig string, extSig syscall.Signal) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWebLeaseRealSignalHelper$")
		cmd.Env = append(os.Environ(),
			"EVERTRACE_TEST_WEB_SIG_HELPER=1", "EVERTRACE_TEST_WEB_SIG_CFG="+cfgPath,
			"EVERTRACE_TEST_WEB_SIG_VER="+testVer, "EVERTRACE_TEST_WEB_SIG_SELF="+selfSig,
		)
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		urlLine, err := bufio.NewReader(stdoutPipe).ReadString('\n')
		if err != nil || !strings.HasPrefix(urlLine, "http://127.0.0.1:") {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("read ready.URL=%q err=%v stderr=%q", urlLine, err, stderr.String())
		}
		if extSig != 0 {
			if err := cmd.Process.Signal(extSig); err != nil {
				t.Fatalf("signal %v: %v", extSig, err)
			}
		}
		if waitErr := cmd.Wait(); waitErr != nil {
			t.Fatalf("child exited with error: %v (stderr=%q)", waitErr, stderr.String())
		}
		select {
		case <-st.tornDown:
		case <-time.After(3 * time.Second):
			t.Fatal("daemon did not tear down TCP listener")
		}
		if st.leaseActive.Load() {
			t.Fatal("lease still active after teardown")
		}
		if c, err := net.DialTimeout("tcp", st.tcpAddr.Load().(string), 200*time.Millisecond); err == nil {
			_ = c.Close()
			t.Fatal("TCP listener still open after teardown")
		}
	}

	t.Run("self_sigterm", func(t *testing.T) { runSubprocess(t, "SIGTERM", 0) })
	t.Run("self_sigint", func(t *testing.T) { runSubprocess(t, "SIGINT", 0) })
	for i := range 4 {
		sig := syscall.SIGTERM
		if i%2 == 1 {
			sig = syscall.SIGINT
		}
		t.Run(fmt.Sprintf("ext_%d_%s", i, sig), func(t *testing.T) { runSubprocess(t, "", sig) })
	}
}

func TestWebLeaseEarlySignalDuringHoldWebLeaseExitsCleanly(t *testing.T) {
	const testVer = "2.1.0-websig-early"
	root := shortTempDir(t)
	dataDir := filepath.Join(root, "data")
	cfgPath := writeTestConfig(t, root, dataDir)

	leaseEntered := make(chan struct{}, 1)
	allowReply := make(chan struct{})
	tornDown := make(chan struct{}, 1)
	var closeOnce sync.Once
	releaseReply := func() { closeOnce.Do(func() { close(allowReply) }) }
	t.Cleanup(releaseReply)

	startMockIPCServer(t, dataDir, testVer, ipc.Handlers{
		WebLease: func(_ context.Context, _ *ipc.ConnContext, _ ipc.WebLeaseCommand, release <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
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
			return ipc.WebLeaseReadyResponse{Port: uint16(ln.Addr().(*net.TCPAddr).Port), URL: "http://" + ln.Addr().String() + "/"}, nil
		},
	})

	sigCh := make(chan os.Signal, 2)
	var stdout, stderr bytes.Buffer
	doneCLI := make(chan int, 1)
	go func() {
		doneCLI <- Run(context.Background(), []string{"--config", cfgPath, "--web", "--port", "0"}, Deps{
			Stdout: &stdout, Stderr: &stderr, BuildVersion: testVer, Signals: sigCh,
		})
	}()

	select {
	case <-leaseEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon never entered WebLease handler")
	}
	sigCh <- syscall.SIGTERM
	select {
	case code := <-doneCLI:
		if code != 0 || stdout.Len() != 0 {
			t.Fatalf("--web early SIGTERM: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("--web stalled on early SIGTERM")
	}
	releaseReply()
	select {
	case <-tornDown:
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not tear down lease after early disconnect")
	}
}
