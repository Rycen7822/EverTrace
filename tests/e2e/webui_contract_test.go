//go:build linux

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"evertrace/app/web"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

type webuiLeaseProcess struct {
	*testkit.ManagedProcess
	urlStr   string
	hostPort string
	port     uint16
	stdout   *testkit.LockedBuffer
	stderr   *testkit.LockedBuffer
}

func webuiChildEnv(homeDir string) []string {
	out := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "EVERTRACE_CONFIG=") ||
			strings.HasPrefix(kv, "CODEX_HOME=") || strings.HasPrefix(kv, "PI_CODING_AGENT_DIR=") ||
			strings.HasPrefix(kv, "EVERTRACE_AGY_HOME=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "HOME="+homeDir)
}

func webuiStartWebLease(t testing.TB, bins *testkit.Binaries, env *testkit.TestEnv, explicitPort *uint16) *webuiLeaseProcess {
	t.Helper()
	args := []string{"--config", env.ConfigPath, "--web"}
	if explicitPort != nil {
		args = append(args, "--port", strconv.Itoa(int(*explicitPort)))
	}
	cmd := exec.Command(bins.Require(t, "evertrace"), args...)
	cmd.Env = webuiChildEnv(env.HomeDir)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("evertrace --web stdout pipe: %v", err)
	}
	stdoutBuf, stderrBuf := &testkit.LockedBuffer{}, &testkit.LockedBuffer{}
	cmd.Stderr = stderrBuf

	mp, err := testkit.StartManagedProcess(cmd, "evertrace --web")
	if err != nil {
		t.Fatalf("start evertrace --web %v: %v", args, err)
	}
	wp := &webuiLeaseProcess{ManagedProcess: mp, stdout: stdoutBuf, stderr: stderrBuf}

	urlCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			line := sc.Text()
			_, _ = stdoutBuf.Write([]byte(line + "\n"))
			if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "http://127.0.0.1:") {
				select {
				case urlCh <- trimmed:
				default:
				}
			}
		}
	}()

	t.Cleanup(func() {
		_ = wp.Stop(3 * time.Second)
		if t.Failed() {
			t.Logf("evertrace --web logs:\n--- stdout ---\n%s\n--- stderr ---\n%s", wp.stdout.String(), wp.stderr.String())
		}
	})

	select {
	case u := <-urlCh:
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("invalid WebUI URL %q: %v", u, err)
		}
		_, portStr, err := net.SplitHostPort(parsed.Host)
		if err != nil {
			t.Fatalf("invalid WebUI host %q: %v", parsed.Host, err)
		}
		p64, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p64 == 0 {
			t.Fatalf("invalid WebUI port %q: %v", portStr, err)
		}
		wp.urlStr, wp.hostPort, wp.port = u, parsed.Host, uint16(p64)
		return wp
	case <-wp.WaitDone:
		t.Fatalf("evertrace --web exited before URL (err=%v)\nstdout:\n%s\nstderr:\n%s",
			wp.Wait(), wp.stdout.String(), wp.stderr.String())
	case <-time.After(10 * time.Second):
		_ = wp.Stop(2 * time.Second)
		t.Fatalf("timed out waiting for evertrace --web URL\nstdout:\n%s\nstderr:\n%s",
			wp.stdout.String(), wp.stderr.String())
	}
	return nil
}

type webuiHTTPClient struct {
	t        testing.TB
	baseURL  string
	origin   string
	hostPort string
	port     uint16
	client   *http.Client
	csrf     string
}

func webuiNewHTTPClient(t testing.TB, wp *webuiLeaseProcess) *webuiHTTPClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &webuiHTTPClient{
		t: t, baseURL: strings.TrimRight(wp.urlStr, "/"),
		origin: "http://" + wp.hostPort, hostPort: wp.hostPort, port: wp.port,
		client: &http.Client{Jar: jar, Transport: tr, Timeout: 15 * time.Second},
	}
}

func (c *webuiHTTPClient) doRaw(method, path string, headers map[string]string, body []byte) (*http.Response, []byte) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.baseURL+path, rdr)
	if err != nil {
		c.t.Fatalf("NewRequest(%s %s): %v", method, path, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s over loopback TCP failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read response body %s %s: %v", method, path, err)
	}
	return resp, raw
}

func (c *webuiHTTPClient) login() {
	c.t.Helper()
	resp, body := c.doRaw(http.MethodGet, "/api/session", map[string]string{"X-EverTrace-Web": "1"}, nil)
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("GET /api/session failed: status=%d body=%s", resp.StatusCode, string(body))
	}
	webuiAssertSecurityHeaders(c.t, resp.Header, "/api/session")
	var out struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.CSRF) != 64 {
		c.t.Fatalf("unexpected /api/session body: %s", string(body))
	}
	wantCookie := fmt.Sprintf("evertrace_web_%d", c.port)
	var found bool
	for _, ck := range resp.Cookies() {
		if ck.Name == wantCookie {
			found = true
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				c.t.Fatalf("session cookie %s missing HttpOnly/SameSite=Strict: %+v", ck.Name, ck)
			}
		}
	}
	if !found {
		c.t.Fatalf("missing session cookie %q: %+v", wantCookie, resp.Cookies())
	}
	c.csrf = out.CSRF
}

func (c *webuiHTTPClient) postJSON(path string, payload any) (int, map[string]any, *http.Response, []byte) {
	c.t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		c.t.Fatalf("marshal payload for %s: %v", path, err)
	}
	resp, raw := c.doRaw(http.MethodPost, path, map[string]string{
		"Origin": c.origin, "Content-Type": "application/json",
		"X-EverTrace-Web": "1", "X-EverTrace-CSRF": c.csrf,
	}, b)
	var decoded map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	return resp.StatusCode, decoded, resp, raw
}

func (c *webuiHTTPClient) mustPostOK(path string, payload any) map[string]any {
	c.t.Helper()
	code, m, resp, raw := c.postJSON(path, payload)
	if code != http.StatusOK {
		c.t.Fatalf("POST %s expected 200, got %d: %s", path, code, string(raw))
	}
	webuiAssertSecurityHeaders(c.t, resp.Header, path)
	return m
}

func webuiAssertSecurityHeaders(t testing.TB, h http.Header, label string) {
	t.Helper()
	if got := h.Get("Content-Security-Policy"); got != web.CSP {
		t.Errorf("%s: CSP mismatch:\n got: %q\nwant: %q", label, got, web.CSP)
	}
	if got := h.Get("Cache-Control"); got != "no-store" && got != "no-cache" {
		t.Errorf("%s: unexpected Cache-Control %q", label, got)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options=%q want nosniff", label, got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("%s: Referrer-Policy=%q want no-referrer", label, got)
	}
}

var webuiInlineHandlerRe = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)

func webuiSeedSmokeStore(t testing.TB, env *testkit.TestEnv) (repoID string) {
	t.Helper()
	alphaDir := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-alpha")).Dir
	testkit.NewPiFixtureRoot(t, env.HomeDir).WriteTrustJSON(t, map[string]*bool{alphaDir: testkit.BoolPtr(true)})
	rID, wtID := model.NewRepositoryID().String(), model.NewWorktreeID().String()
	atomID, revID := model.NewAtomID().String(), model.NewRevisionID().String()
	nowUS := int64(1_760_000_000_000_000)
	e2eWithStore(t, env.DataDir, func(tx *store.Tx) error {
		if err := e2eSeedRepo(tx, rID, alphaDir, 1, 101, nowUS, `{"label":"demo-alpha"}`); err != nil {
			return err
		}
		if err := e2eSeedWorktree(tx, wtID, rID, "main", alphaDir, nowUS, `{}`); err != nil {
			return err
		}
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID, RevID: revID, IsCurrent: true, RepoID: rID,
			Subject: "WebUISmokeAtom", Predicate: "verifies", Text: "Live loopback WebUI smoke token",
			ObsRef: "obs:" + strings.Repeat("1", 64), CreatedUS: nowUS, IndexDoc: true,
		})
	})
	return rID
}

func TestWebUILiveBinarySmokeContract(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")
	repoID := webuiSeedSmokeStore(t, env)

	testkit.StartDaemon(t, env, testkit.DaemonOptions{Binary: bins.Require(t, "evertraced")})
	ephemeralPort := uint16(0)
	wp := webuiStartWebLease(t, bins, env, &ephemeralPort)
	cli := webuiNewHTTPClient(t, wp)
	repoRoot, err := testkit.RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}

	respRoot, bodyRoot := cli.doRaw(http.MethodGet, "/", nil, nil)
	if respRoot.StatusCode != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", respRoot.StatusCode)
	}
	webuiAssertSecurityHeaders(t, respRoot.Header, "GET /")
	indexHTML := string(bodyRoot)
	if strings.Contains(indexHTML, "<no value>") || webuiInlineHandlerRe.MatchString(indexHTML) ||
		!strings.Contains(indexHTML, `<meta name="color-scheme" content="light" />`) {
		t.Fatalf("GET / failed template/CSP/light-theme check")
	}

	for _, asset := range []struct{ urlPath, relFile, wantCT string }{
		{"/app.js", "app/web/static/app.js", "text/javascript"},
		{"/styles.css", "app/web/static/styles.css", "text/css"},
		{"/favicon.svg", "app/web/static/favicon.svg", "image/svg+xml"},
	} {
		wantBytes, err := os.ReadFile(filepath.Join(repoRoot, asset.relFile))
		if err != nil {
			t.Fatalf("read %s: %v", asset.relFile, err)
		}
		r, gotBytes := cli.doRaw(http.MethodGet, asset.urlPath, nil, nil)
		if r.StatusCode != http.StatusOK || !strings.HasPrefix(r.Header.Get("Content-Type"), asset.wantCT) ||
			!bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("GET %s mismatch: status=%d ct=%q len=%d/%d",
				asset.urlPath, r.StatusCode, r.Header.Get("Content-Type"), len(gotBytes), len(wantBytes))
		}
		webuiAssertSecurityHeaders(t, r.Header, "GET "+asset.urlPath)
	}

	if r, _ := cli.doRaw(http.MethodGet, "/api/session", nil, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("missing X-EverTrace-Web expected 403, got %d", r.StatusCode)
	}
	if r, _ := cli.doRaw(http.MethodGet, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/status expected 401, got %d", r.StatusCode)
	}

	cli.login()

	stResp, stBody := cli.doRaw(http.MethodGet, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil)
	var stJSON map[string]any
	_ = json.Unmarshal(stBody, &stJSON)
	if stResp.StatusCode != http.StatusOK || stJSON["mode"] != "normal" {
		t.Fatalf("GET /api/status unexpected: status=%d body=%s", stResp.StatusCode, string(stBody))
	}

	listResp := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})
	listHTML, _ := listResp["html"].(string)
	if !strings.Contains(listHTML, "WebUISmokeAtom") || strings.Contains(listHTML, "<no value>") {
		t.Fatalf("POST /api/read list missing seeded atom or leaked template")
	}

	createRes := cli.mustPostOK("/api/proposal-creation", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "frontier": listResp["frontier"], "kind": "constraint",
		"scope":   map[string]any{"kind": "repository", "repository_instance_id": repoID},
		"content": map[string]any{"text": "Verify WebUI write round-trip", "subject": "smoke", "predicate": "checks", "object": "webui"},
	})
	if createRes["status"] != "applied" {
		t.Fatalf("POST /api/proposal-creation expected applied, got %#v", createRes)
	}

	if r := cli.mustPostOK("/api/logout", map[string]any{}); r["closed"] != true {
		t.Fatalf("POST /api/logout expected closed=true, got %#v", r)
	}
	if r, _ := cli.doRaw(http.MethodGet, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", r.StatusCode)
	}
}

func TestWebUIDefaultPort18473AndImmediateTeardownOnSignal(t *testing.T) {
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("port 127.0.0.1:18473 is unexpectedly occupied before test start")
	}

	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")
	webuiSeedSmokeStore(t, env)
	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{Binary: bins.Require(t, "evertraced")})

	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("evertraced must NOT listen on 127.0.0.1:18473 before evertrace --web acquires lease")
	}

	p18473 := uint16(18473)
	for i, tc := range []struct {
		name          string
		port          *uint16
		sig           syscall.Signal
		checkExitZero bool
	}{
		{"SIGINT", nil, syscall.SIGINT, true},
		{"SIGTERM", &p18473, syscall.SIGTERM, true},
		{"SIGKILL", &p18473, syscall.SIGKILL, false},
	} {
		wp := webuiStartWebLease(t, bins, env, tc.port)
		if wp.port != 18473 || wp.urlStr != "http://127.0.0.1:18473/" {
			t.Fatalf("%s port mismatch: port=%d url=%q want 18473", tc.name, wp.port, wp.urlStr)
		}
		cli := webuiNewHTTPClient(t, wp)
		cli.login()
		if i == 0 {
			dupCmd := exec.Command(bins.Require(t, "evertrace"), "--config", env.ConfigPath, "--web", "--port", "0")
			dupCmd.Env = webuiChildEnv(env.HomeDir)
			dupOut, dupErr := dupCmd.CombinedOutput()
			var exitErr *exec.ExitError
			if dupErr == nil || !errors.As(dupErr, &exitErr) || exitErr.ExitCode() != 2 {
				t.Errorf("second concurrent --web expected exit code 2, got err=%v output=%s", dupErr, string(dupOut))
			}
		}
		if err := wp.Signal(tc.sig); err != nil {
			t.Fatalf("%s evertrace --web: %v", tc.name, err)
		}
		select {
		case <-wp.WaitDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("evertrace --web did not exit within 2s after %s", tc.name)
		}
		if tc.checkExitZero {
			if err := wp.Wait(); err != nil {
				t.Errorf("evertrace --web %s exit error: %v (stderr=%s)", tc.name, err, wp.stderr.String())
			}
		}
		if !e2ePollUntil(2*time.Second, 30*time.Millisecond, func() bool {
			conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 150*time.Millisecond)
			if err != nil {
				return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused")
			}
			_ = conn.Close()
			return false
		}) {
			t.Fatalf("after %s: TCP listener on 127.0.0.1:18473 did NOT close within 2s", tc.name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		h, err := dp.Health(ctx)
		cancel()
		if err != nil || h.Mode != ipc.HealthModeNormal {
			t.Fatalf("after %s: evertraced health degraded: h=%+v err=%v", tc.name, h, err)
		}
	}
}
