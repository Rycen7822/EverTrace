//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/daemon"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

func TestMainVersionAndInvalidFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"--version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--version exit code = %d, want 0 (stderr=%q)", code, errOut.String())
	}
	want := fmt.Sprintf("evertraced %s\n", buildinfo.Version)
	if out.String() != want {
		t.Fatalf("--version stdout = %q, want %q", out.String(), want)
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr on --version: %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{"--bogus"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("invalid flag exit code = %d, want 1", code)
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected stdout on invalid flag: %q", out.String())
	}
	if !strings.Contains(errOut.String(), daemon.UsageLine) {
		t.Fatalf("stderr = %q, want usage line %q", errOut.String(), daemon.UsageLine)
	}
}

func TestMainRealWebLeaseHTTPAndImmediateEOFTeardown(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "etd-main-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	home := filepath.Join(root, "h")
	dataDir := filepath.Join(root, "d")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	cfgPath := filepath.Join(root, "config.toml")
	src := fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n", dataDir)
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	envMap := map[string]string{"HOME": home, "EVERTRACE_CONFIG": cfgPath}
	sigCh := make(chan os.Signal, 2)
	d, err := daemon.Open(context.Background(), daemon.Options{
		ConfigPath:      cfgPath,
		BuildVersion:    buildinfo.Version,
		LookupEnv:       func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		SignalCh:        sigCh,
		WebLeaseFactory: newWebLeaseStarter,
	})
	if err != nil {
		t.Fatalf("daemon.Open: %v", err)
	}
	doneCh := make(chan struct{})
	go func() {
		_ = d.Serve(context.Background())
		close(doneCh)
	}()
	t.Cleanup(func() {
		sigCh <- syscall.SIGTERM
		select {
		case <-doneCh:
		case <-time.After(4 * time.Second):
			t.Errorf("daemon did not exit")
		}
	})

	activeHash := d.ConfigManager().Admit().HashHex()

	// Acquire real embedded WebUI lease via UDS ClientWeb.
	webClient, err := ipc.Connect(context.Background(), d.SocketPath(), buildinfo.Version, ipc.ClientWeb, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect ClientWeb: %v", err)
	}
	resp, err := webClient.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:     ipc.CommandWebLease,
		WebLease: &ipc.WebLeaseCommand{Port: 0, ConfigHash: activeHash},
	})
	if err != nil || resp.WebLeaseReady == nil || !resp.WebLeaseReady.Validate() {
		t.Fatalf("WebLease: resp=%+v err=%v", resp, err)
	}
	boundURL := resp.WebLeaseReady.URL
	boundAddr := fmt.Sprintf("127.0.0.1:%d", resp.WebLeaseReady.Port)

	// 1. Real HTTP GET / returns 200 HTML shell.
	httpClient := &http.Client{Timeout: 2 * time.Second}
	getResp, err := httpClient.Get(boundURL)
	if err != nil {
		t.Fatalf("HTTP GET %s: %v", boundURL, err)
	}
	body, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !strings.Contains(string(body), "EverTrace") {
		t.Fatalf("GET / status=%d body_len=%d", getResp.StatusCode, len(body))
	}

	// 2. Real HTTP GET /api/session mints session cookie + CSRF token, then GET /api/status returns daemon health/config status.
	sessReq, err := http.NewRequest(http.MethodGet, boundURL+"api/session", nil)
	if err != nil {
		t.Fatalf("NewRequest(/api/session): %v", err)
	}
	sessReq.Header.Set("X-EverTrace-Web", "1")
	sessResp, err := httpClient.Do(sessReq)
	if err != nil {
		t.Fatalf("GET /api/session: %v", err)
	}
	sessBody, _ := io.ReadAll(sessResp.Body)
	_ = sessResp.Body.Close()
	if sessResp.StatusCode != http.StatusOK || len(sessResp.Cookies()) == 0 {
		t.Fatalf("GET /api/session status=%d cookies=%d body=%s", sessResp.StatusCode, len(sessResp.Cookies()), string(sessBody))
	}

	req, err := http.NewRequest(http.MethodGet, boundURL+"api/status", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for _, ck := range sessResp.Cookies() {
		req.AddCookie(ck)
	}
	req.Header.Set("X-EverTrace-Web", "1")
	statusResp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	statusBody, _ := io.ReadAll(statusResp.Body)
	_ = statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status status=%d body=%s", statusResp.StatusCode, string(statusBody))
	}
	var payload map[string]any
	if err := json.Unmarshal(statusBody, &payload); err != nil {
		t.Fatalf("decode /api/status JSON: %v", err)
	}
	if payload["mode"] != "normal" || payload["config_hash"] != activeHash {
		t.Fatalf("/api/status payload = %+v, want mode=normal config_hash=%s", payload, activeHash)
	}

	// 3. Close UDS WebLease connection -> embedded HTTP TCP listener MUST close immediately!
	_ = webClient.Close()
	httpClient.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	closed := false
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", boundAddr, 100*time.Millisecond)
		if dialErr != nil {
			closed = true
			break
		}
		_ = conn.Close()
		time.Sleep(25 * time.Millisecond)
	}
	if !closed {
		t.Fatalf("HTTP listener %s remained open after WebLease UDS EOF", boundAddr)
	}
}

func TestMainSubprocessSmokeModesAndSIGTERM(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary unavailable in PATH")
	}

	root, err := os.MkdirTemp("/tmp", "etd-bin-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	binPath := filepath.Join(root, "evertraced")
	buildCmd := exec.Command(goBin, "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/evertraced failed: %v\n%s", err, out)
	}

	// 1. --version check
	verOut, err := exec.Command(binPath, "--version").Output()
	if err != nil {
		t.Fatalf("evertraced --version failed: %v", err)
	}
	if strings.TrimSpace(string(verOut)) != "evertraced "+buildinfo.Version {
		t.Fatalf("evertraced --version = %q", string(verOut))
	}

	home := filepath.Join(root, "h")
	dataDir := filepath.Join(root, "d")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	cfgPath := filepath.Join(root, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("config_version = 1\n\n[runtime]\ndata_dir = %q\n", dataDir)), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	sockPath := filepath.Join(dataDir, ipc.SocketRelPath)

	checkMode := func(flags []string, wantMode ipc.HealthMode) {
		t.Helper()
		cmdArgs := append([]string{"--config", cfgPath}, flags...)
		proc := exec.Command(binPath, cmdArgs...)
		proc.Env = append(os.Environ(), "HOME="+home)
		var stderr bytes.Buffer
		proc.Stderr = &stderr
		if err := proc.Start(); err != nil {
			t.Fatalf("start evertraced %v: %v", flags, err)
		}

		var gotHealth *ipc.HealthResponse
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			c, err := ipc.Connect(context.Background(), sockPath, buildinfo.Version, ipc.ClientCLI, time.Second)
			if err == nil {
				resp, rErr := c.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
				_ = c.Close()
				if rErr == nil && resp.Health != nil {
					gotHealth = resp.Health
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if gotHealth == nil {
			_ = proc.Process.Kill()
			_ = proc.Wait()
			t.Fatalf("evertraced %v never responded to Health (stderr=%q)", flags, stderr.String())
		}
		if gotHealth.Mode != wantMode {
			_ = proc.Process.Kill()
			_ = proc.Wait()
			t.Fatalf("evertraced %v Health mode = %q, want %q", flags, gotHealth.Mode, wantMode)
		}

		if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("signal SIGTERM: %v", err)
		}
		waitDone := make(chan error, 1)
		go func() { waitDone <- proc.Wait() }()
		select {
		case err := <-waitDone:
			if err != nil {
				t.Fatalf("evertraced %v non-zero exit after SIGTERM: %v (stderr=%q)", flags, err, stderr.String())
			}
		case <-time.After(4 * time.Second):
			_ = proc.Process.Kill()
			t.Fatalf("evertraced %v did not exit after SIGTERM", flags)
		}
	}

	checkMode([]string{"--browse-only", "--verify-journal"}, ipc.HealthModeNormal)
	checkMode([]string{"--maintenance"}, ipc.HealthModeMaintenance)
}
