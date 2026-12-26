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
	"sync"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/web"

	"github.com/google/uuid"
)

// ============================================================================
// WebUI Black-Box E2E Harness (Real Static evertraced + evertrace --web)
// ============================================================================

type webuiSeed struct {
	RepoAlphaID      string
	RepoAlphaPath    string
	WTAlphaID        string
	TaskAlphaID      string
	WSAlphaID        string
	RepoBetaID       string
	RepoBetaPath     string
	WTBetaOldID      string
	WTBetaNewID      string
	TaskBetaID       string
	WSBetaID         string
	RepoPurgeID      string
	RepoPurgePath    string
	WTPurgeID        string
	InvJobOldID      string
	InvJobNewID      string
	CodexSessionID   string
	CodexInstID      string
	CodexSrcRev      string
	CodexObsID       string
	PiSessionID      string
	PiInstID         string
	PiSrcRev         string
	PiObsID          string
	AgySessionID     string
	AgyInstID        string
	AgySrcRev        string
	AgyObsID         string
	SubagentInstID   string
	ImportSessionID  string
	ImportInstID     string
	Ep1ID, Ep1Rev    string
	Ep2ID, Ep2Rev    string
	Ep3ID, Ep3Rev    string
	Digest1ID        string
	Digest2ID        string
	Digest3ID        string
	AtomOlderRecID   string
	AtomOlderRecRev1 string
	AtomOlderRecRev2 string
	AtomNewerRecID   string
	AtomNewerRecRev  string
	AtomNewerLongTxt string
	AtomDormantID    string
	AtomDormantRev   string
	AtomGlobalID     string
	AtomGlobalRev    string
	AtomCorrectID    string
	AtomCorrectRev   string
	AtomCoreID       string
	AtomCoreRev      string
	CoreMemID        string
	CoreMemRev       string
	ProcAID          string
	ProcARev         string
	ProcBID          string
	ProcBRev         string
	ProcSuspendID    string
	ProcSuspendRev   string
	NegEvReviewID    string
	NegEvReviewRev   string
	NegEvRevisionID  string
	NegEvRevisionRev string
	PropExplicitID   string
	PropExplicitRev  string
	PropLlmID        string
	PropLlmRev       string
	PropEditAtomID   string
	PropEditAtomRev  string
	PropEditProcID   string
	PropEditProcRev  string
	PropMergeProcID  string
	PropMergeProcRev string
	PropDeferID      string
	PropDeferRev     string
	PropRejectID     string
	PropRejectRev    string
	PropAutoAccID    string
	PropAutoAccRev   string
	PropHistRejID    string
	PropHistRejRev   string
	JobPrimaryOldID  string
	JobPrimaryNewID  string
	JobBackupID      string
	JobFailedHistID  string
	JobNorm1ID       string
	JobNorm2ID       string
}

type webuiLeaseProcess struct {
	cmd      *exec.Cmd
	urlStr   string
	hostPort string
	port     uint16

	stdout *webuiLockedBuf
	stderr *webuiLockedBuf

	waitDone chan struct{}
	waitMu   sync.Mutex
	waitErr  error
	stopOnce sync.Once
}

type webuiLockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *webuiLockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *webuiLockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (w *webuiLeaseProcess) Signal(sig syscall.Signal) error {
	if w == nil || w.cmd == nil || w.cmd.Process == nil {
		return nil
	}
	return w.cmd.Process.Signal(sig)
}

func (w *webuiLeaseProcess) Wait() error {
	<-w.waitDone
	w.waitMu.Lock()
	defer w.waitMu.Unlock()
	return w.waitErr
}

func (w *webuiLeaseProcess) Stop(timeout time.Duration) error {
	if w == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var err error
	w.stopOnce.Do(func() {
		select {
		case <-w.waitDone:
			err = w.Wait()
			return
		default:
		}
		_ = w.Signal(syscall.SIGTERM)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-w.waitDone:
			err = w.Wait()
		case <-timer.C:
			_ = w.Signal(syscall.SIGKILL)
			<-w.waitDone
			err = fmt.Errorf("evertrace --web did not exit within %s: %w", timeout, w.Wait())
		}
	})
	return err
}

func webuiStartWebLease(t testing.TB, bins *testkit.Binaries, env *testkit.TestEnv, explicitPort *uint16) *webuiLeaseProcess {
	t.Helper()
	bin := bins.Require(t, "evertrace")

	args := []string{"--config", env.ConfigPath, "--web"}
	if explicitPort != nil {
		args = append(args, "--port", strconv.Itoa(int(*explicitPort)))
	}

	cmd := exec.Command(bin, args...)
	cmd.Env = webuiChildEnv(env.HomeDir)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("evertrace --web stdout pipe: %v", err)
	}
	stderr := &webuiLockedBuf{}
	stdoutBuf := &webuiLockedBuf{}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start evertrace --web %v: %v", args, err)
	}

	wp := &webuiLeaseProcess{
		cmd:      cmd,
		stdout:   stdoutBuf,
		stderr:   stderr,
		waitDone: make(chan struct{}),
	}

	urlCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			line := sc.Text()
			_, _ = stdoutBuf.Write([]byte(line + "\n"))
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "http://127.0.0.1:") {
				select {
				case urlCh <- trimmed:
				default:
				}
			}
		}
	}()

	go func() {
		waitErr := cmd.Wait()
		wp.waitMu.Lock()
		wp.waitErr = waitErr
		wp.waitMu.Unlock()
		close(wp.waitDone)
	}()

	t.Cleanup(func() {
		_ = wp.Stop(3 * time.Second)
		if t.Failed() {
			t.Logf("evertrace --web logs:\n--- stdout ---\n%s\n--- stderr ---\n%s",
				wp.stdout.String(), wp.stderr.String())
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
		wp.urlStr = u
		wp.hostPort = parsed.Host
		wp.port = uint16(p64)
		return wp
	case <-wp.waitDone:
		t.Fatalf("evertrace --web exited before publishing URL (err=%v)\nstdout:\n%s\nstderr:\n%s",
			wp.Wait(), wp.stdout.String(), wp.stderr.String())
		return nil
	case <-time.After(10 * time.Second):
		_ = wp.Stop(2 * time.Second)
		t.Fatalf("timed out waiting for evertrace --web URL\nstdout:\n%s\nstderr:\n%s",
			wp.stdout.String(), wp.stderr.String())
		return nil
	}
}

func webuiChildEnv(homeDir string) []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "EVERTRACE_CONFIG=") ||
			strings.HasPrefix(kv, "CODEX_HOME=") || strings.HasPrefix(kv, "PI_CODING_AGENT_DIR=") ||
			strings.HasPrefix(kv, "EVERTRACE_AGY_HOME=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+homeDir)
	return out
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
	tr := &http.Transport{
		DisableKeepAlives: false,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &webuiHTTPClient{
		t:        t,
		baseURL:  strings.TrimRight(wp.urlStr, "/"),
		origin:   "http://" + wp.hostPort,
		hostPort: wp.hostPort,
		port:     wp.port,
		client:   &http.Client{Jar: jar, Transport: tr, Timeout: 15 * time.Second},
	}
}

func (c *webuiHTTPClient) login() {
	c.t.Helper()
	resp, body := c.doRaw(http.MethodGet, "/api/session", map[string]string{
		"X-EverTrace-Web": "1",
	}, nil)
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
	// Verify cookie name and flags.
	wantCookie := fmt.Sprintf("evertrace_web_%d", c.port)
	var found bool
	for _, ck := range resp.Cookies() {
		if ck.Name == wantCookie {
			found = true
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				c.t.Fatalf("session cookie %s missing HttpOnly or SameSite=Strict: %+v", ck.Name, ck)
			}
		}
	}
	if !found {
		c.t.Fatalf("missing session cookie %q in Set-Cookie headers: %+v", wantCookie, resp.Cookies())
	}
	c.csrf = out.CSRF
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

func (c *webuiHTTPClient) getAPI(path string) (int, map[string]any, *http.Response, []byte) {
	c.t.Helper()
	resp, raw := c.doRaw(http.MethodGet, path, map[string]string{
		"X-EverTrace-Web": "1",
	}, nil)
	var decoded map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	return resp.StatusCode, decoded, resp, raw
}

func (c *webuiHTTPClient) postJSON(path string, payload any) (int, map[string]any, *http.Response, []byte) {
	c.t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		c.t.Fatalf("marshal payload for %s: %v", path, err)
	}
	resp, raw := c.doRaw(http.MethodPost, path, map[string]string{
		"Origin":           c.origin,
		"Content-Type":     "application/json",
		"X-EverTrace-Web":  "1",
		"X-EverTrace-CSRF": c.csrf,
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

func webuiAssertNoTemplateLeak(t testing.TB, label, htmlStr string) {
	t.Helper()
	if strings.Contains(htmlStr, "<no value>") {
		t.Errorf("%s rendered <no value>:\n%s", label, htmlStr)
	}
	if regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`).MatchString(htmlStr) {
		t.Errorf("%s contains inline on*= handler", label)
	}
}

func webuiAssertDecimalString(t testing.TB, m map[string]any, key, label string) {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Errorf("%s missing %q", label, key)
		return
	}
	s, ok := v.(string)
	if !ok || s == "" {
		t.Errorf("%s.%s must be decimal string, got %T (%#v)", label, key, v, v)
		return
	}
	if _, err := strconv.ParseInt(s, 10, 64); err != nil {
		if _, errU := strconv.ParseUint(s, 10, 64); errU != nil {
			t.Errorf("%s.%s=%q is not valid 64-bit decimal string", label, key, s)
		}
	}
}

func webuiNewUUIDv7(t testing.TB) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func webuiStrPtr(s string) *string { return &s }

func webuiRevPtr(s string) *model.RevisionID {
	r := model.RevisionID(s)
	return &r
}

func webuiSampleProcDraft(repoID, title, summary string, evRefs []string) model.ProcedureDraft {
	if len(evRefs) == 0 {
		evRefs = []string{"obs:" + strings.Repeat("1", 64)}
	}
	return model.ProcedureDraft{
		Title:   title,
		Summary: summary,
		Kind:    model.ProcedureKindWorkflow,
		Scope:   model.RepositoryScope(model.RepositoryID(repoID)),
		When: model.ProcedureWhen{
			Stage:    "verify",
			Goals:    codec.NonNilSlice[string]{"验证 WebUI 端到端行为"},
			Targets:  codec.NonNilSlice[string]{"go test"},
			Signals:  codec.NonNilSlice[string]{"exit code != 0"},
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq("phase_kind", model.TextValue("verify")),
		AvoidExpr:          model.ConstraintEq("phase_kind", model.TextValue("aborted")),
		CompletionExpr:     model.ConstraintEq("phase_kind", model.TextValue("verify")),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"先跑 go vet", "再跑 go test -race"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"跳过回归测试"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"所有测试通过"},
			Abort:   codec.NonNilSlice[string]{"环境不可用"},
			Verify:  codec.NonNilSlice[string]{"exit code == 0"},
		},
		Pitfalls:            codec.NonNilSlice[string]{"避免端口冲突"},
		EvidenceRefs:        codec.NonNilSlice[string](evRefs),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func webuiSampleAtomModel(atomID, revID, subject, predicate, text string, scope model.Scope, obsRef string, createdUS int64) model.Atom {
	obj := "evertrace"
	return model.Atom{
		AtomID:                  model.AtomID(atomID),
		RevisionID:              model.RevisionID(revID),
		Kind:                    model.AtomKindFact,
		EpistemicStatus:         model.EpistemicSupported,
		LifecycleStatus:         model.AtomLifecycleActive,
		Authority:               model.AuthorityUserExplicit,
		Scope:                   scope,
		ConditionIRVersion:      1,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: createdUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsRef)},
		EvidenceRefs:            codec.NonNilSlice[string]{obsRef},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             createdUS,
		Value: model.AtomValue{
			Subject:              subject,
			Predicate:            predicate,
			Object:               &obj,
			Text:                 text,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
}

func webuiSeedRichStore(t testing.TB, env *testkit.TestEnv) *webuiSeed {
	t.Helper()
	ctx := context.Background()

	// Initialize real hermetic git repositories & write host trust config so all
	// 3 stages of ReadAuthority trust our seeded repos cleanly.
	alphaRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-alpha"))
	betaRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-beta"))
	purgeRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-purge"))

	piRoot := testkit.NewPiFixtureRoot(t, env.HomeDir)
	piRoot.WriteTrustJSON(t, map[string]*bool{
		alphaRepo.Dir: testkit.BoolPtr(true),
		betaRepo.Dir:  testkit.BoolPtr(true),
		purgeRepo.Dir: testkit.BoolPtr(true),
	})

	// Also create a real Codex rollout file on disk for the not_imported session
	// so session_import_admin has real paths if inspected.
	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	importRollout := codexRoot.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID:  "019d0000-0000-7000-8000-000000009901",
		Timestamp: time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC),
		Cwd:       alphaRepo.Dir,
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(time.Date(2026, 10, 18, 12, 0, 1, 0, time.UTC), "Queue import smoke check"),
		},
	})

	// Deterministic ordered UUIDv7 IDs for explicit sorting checks.
	seed := &webuiSeed{
		RepoAlphaID:      "repo:019d0000-0000-7000-8000-000000000010",
		RepoAlphaPath:    alphaRepo.Dir,
		WTAlphaID:        "wt:019d0000-0000-7000-8000-000000000011",
		TaskAlphaID:      "task:019d0000-0000-7000-8000-000000000012",
		WSAlphaID:        "ws:019d0000-0000-7000-8000-000000000013",
		RepoBetaID:       "repo:019d0000-0000-7000-8000-000000000020",
		RepoBetaPath:     betaRepo.Dir,
		WTBetaOldID:      "wt:019d0000-0000-7000-8000-000000000021",
		WTBetaNewID:      "wt:019d0000-0000-7000-8000-000000000022",
		TaskBetaID:       "task:019d0000-0000-7000-8000-000000000023",
		WSBetaID:         "ws:019d0000-0000-7000-8000-000000000024",
		RepoPurgeID:      "repo:019d0000-0000-7000-8000-000000000005",
		RepoPurgePath:    purgeRepo.Dir,
		WTPurgeID:        "wt:019d0000-0000-7000-8000-000000000006",
		InvJobOldID:      "019d0000-0000-7000-8000-000000000081",
		InvJobNewID:      "019d0000-0000-7000-8000-000000000082",
		CodexSessionID:   "sess-codex-01",
		CodexInstID:      "session-rollout:sess-codex-01:c1",
		CodexSrcRev:      strings.Repeat("a", 64),
		CodexObsID:       "obs:" + strings.Repeat("1", 64),
		PiSessionID:      "sess-pi-01",
		PiInstID:         "pi-session:sess-pi-01:p1",
		PiSrcRev:         strings.Repeat("b", 64),
		PiObsID:          "obs:" + strings.Repeat("2", 64),
		AgySessionID:     "sess-agy-01",
		AgyInstID:        "agy-transcript:sess-agy-01:g1",
		AgySrcRev:        strings.Repeat("c", 64),
		AgyObsID:         "obs:" + strings.Repeat("3", 64),
		SubagentInstID:   "session-rollout:sess-sub-01:s1",
		ImportSessionID:  importRollout.ThreadID,
		ImportInstID:     "session-rollout:" + importRollout.ThreadID + ":imp1",
		Ep1ID:            "ep:019d0000-0000-7000-8000-000000000101",
		Ep1Rev:           "019d0000-0000-7000-8000-000000000111",
		Ep2ID:            "ep:019d0000-0000-7000-8000-000000000102",
		Ep2Rev:           "019d0000-0000-7000-8000-000000000112",
		Ep3ID:            "ep:019d0000-0000-7000-8000-000000000103",
		Ep3Rev:           "019d0000-0000-7000-8000-000000000113",
		Digest1ID:        "sdig:019d0000-0000-7000-8000-000000000121",
		Digest2ID:        "sdig:019d0000-0000-7000-8000-000000000122",
		Digest3ID:        "sdig:019d0000-0000-7000-8000-000000000123",
		AtomOlderRecID:   "atom:019d0000-0000-7000-8000-000000000201",
		AtomOlderRecRev1: "019d0000-0000-7000-8000-000000000211",
		AtomOlderRecRev2: "019d0000-0000-7000-8000-000000000212",
		AtomNewerRecID:   "atom:019d0000-0000-7000-8000-000000000202",
		AtomNewerRecRev:  "019d0000-0000-7000-8000-000000000213",
		AtomNewerLongTxt: strings.Repeat("中文回环验证分块内容测试。", 350), // ~13.6 KiB UTF-8 (> 8 KiB chunk)
		AtomDormantID:    "atom:019d0000-0000-7000-8000-000000000203",
		AtomDormantRev:   "019d0000-0000-7000-8000-000000000214",
		AtomGlobalID:     "atom:019d0000-0000-7000-8000-000000000204",
		AtomGlobalRev:    "019d0000-0000-7000-8000-000000000215",
		AtomCorrectID:    "atom:019d0000-0000-7000-8000-000000000205",
		AtomCorrectRev:   "019d0000-0000-7000-8000-000000000216",
		AtomCoreID:       "atom:019d0000-0000-7000-8000-000000000206",
		AtomCoreRev:      "019d0000-0000-7000-8000-000000000217",
		CoreMemID:        "coremem:019d0000-0000-7000-8000-000000000250",
		CoreMemRev:       "019d0000-0000-7000-8000-000000000251",
		ProcAID:          "proc:019d0000-0000-7000-8000-000000000301",
		ProcARev:         "019d0000-0000-7000-8000-000000000311",
		ProcBID:          "proc:019d0000-0000-7000-8000-000000000302",
		ProcBRev:         "019d0000-0000-7000-8000-000000000312",
		ProcSuspendID:    "proc:019d0000-0000-7000-8000-000000000303",
		ProcSuspendRev:   "019d0000-0000-7000-8000-000000000313",
		NegEvReviewID:    "pneg:019d0000-0000-7000-8000-000000000351",
		NegEvReviewRev:   "019d0000-0000-7000-8000-000000000361",
		NegEvRevisionID:  "pneg:019d0000-0000-7000-8000-000000000352",
		NegEvRevisionRev: "019d0000-0000-7000-8000-000000000362",
		PropExplicitID:   "proposal:019d0000-0000-7000-8000-000000000401",
		PropExplicitRev:  "019d0000-0000-7000-8000-000000000411",
		PropLlmID:        "proposal:019d0000-0000-7000-8000-000000000402",
		PropLlmRev:       "019d0000-0000-7000-8000-000000000412",
		PropEditAtomID:   "proposal:019d0000-0000-7000-8000-000000000403",
		PropEditAtomRev:  "019d0000-0000-7000-8000-000000000413",
		PropEditProcID:   "proposal:019d0000-0000-7000-8000-000000000404",
		PropEditProcRev:  "019d0000-0000-7000-8000-000000000414",
		PropMergeProcID:  "proposal:019d0000-0000-7000-8000-000000000405",
		PropMergeProcRev: "019d0000-0000-7000-8000-000000000415",
		PropDeferID:      "proposal:019d0000-0000-7000-8000-000000000406",
		PropDeferRev:     "019d0000-0000-7000-8000-000000000416",
		PropRejectID:     "proposal:019d0000-0000-7000-8000-000000000407",
		PropRejectRev:    "019d0000-0000-7000-8000-000000000417",
		PropAutoAccID:    "proposal:019d0000-0000-7000-8000-000000000408",
		PropAutoAccRev:   "019d0000-0000-7000-8000-000000000418",
		PropHistRejID:    "proposal:019d0000-0000-7000-8000-000000000409",
		PropHistRejRev:   "019d0000-0000-7000-8000-000000000419",
		JobPrimaryOldID:  "019d0000-0000-7000-8000-000000000501",
		JobPrimaryNewID:  "019d0000-0000-7000-8000-000000000505",
		JobBackupID:      "019d0000-0000-7000-8000-000000000503",
		JobFailedHistID:  "019d0000-0000-7000-8000-000000000504",
		JobNorm1ID:       "019d0000-0000-7000-8000-000000000502",
		JobNorm2ID:       "019d0000-0000-7000-8000-000000000506",
	}

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("close seeded store: %v", err)
		}
	}()

	baseUS := int64(1_760_000_000_000_000)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// 1. Repositories, Worktrees, Capability Inventories, Tasks, Workstreams
		for _, r := range []store.Repository{
			{
				RepositoryID: seed.RepoPurgeID, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 100, CurrentPath: seed.RepoPurgePath,
				RecordedAtUS: baseUS, PayloadJSON: `{"label":"demo-purge"}`,
			},
			{
				RepositoryID: seed.RepoAlphaID, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 101, CurrentPath: seed.RepoAlphaPath,
				RecordedAtUS: baseUS + 1000, PayloadJSON: `{"label":"demo-alpha"}`,
			},
			{
				RepositoryID: seed.RepoBetaID, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 102, CurrentPath: seed.RepoBetaPath,
				RecordedAtUS: baseUS + 2000, PayloadJSON: `{"label":"demo-beta"}`,
			},
		} {
			if err := tx.UpsertRepository(r); err != nil {
				return fmt.Errorf("upsert repo %s: %w", r.RepositoryID, err)
			}
		}

		for _, wt := range []store.Worktree{
			{
				WorktreeID: seed.WTPurgeID, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: seed.RepoPurgeID, Kind: "main", Lifecycle: "active",
				CurrentPath: webuiStrPtr(seed.RepoPurgePath), RecordedAtUS: baseUS, PayloadJSON: `{}`,
			},
			{
				WorktreeID: seed.WTAlphaID, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: seed.RepoAlphaID, Kind: "main", Lifecycle: "active",
				CurrentPath: webuiStrPtr(seed.RepoAlphaPath), RecordedAtUS: baseUS + 1000, PayloadJSON: `{}`,
			},
			{
				WorktreeID: seed.WTBetaOldID, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: seed.RepoBetaID, Kind: "main", Lifecycle: "active",
				CurrentPath: webuiStrPtr(seed.RepoBetaPath), RecordedAtUS: baseUS + 2000, PayloadJSON: `{}`,
			},
			{
				WorktreeID: seed.WTBetaNewID, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: seed.RepoBetaID, Kind: "linked", Lifecycle: "active",
				CurrentPath: webuiStrPtr(seed.RepoBetaPath), RecordedAtUS: baseUS + 3000, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorktree(wt); err != nil {
				return fmt.Errorf("upsert wt %s: %w", wt.WorktreeID, err)
			}
		}

		// Inventory refs on RepoAlpha (old then new -> overview must list InvJobNewID before InvJobOldID).
		for _, inv := range []store.CapabilityInventory{
			{
				JobID: seed.InvJobOldID, RepositoryID: seed.RepoAlphaID, WorktreeID: seed.WTAlphaID,
				Cwd: seed.RepoAlphaPath, RepositoryRevision: 1, SnapshotCasRef: strings.Repeat("7", 64),
				RecordedAtUS: baseUS + 10_000, PayloadJSON: `{}`,
			},
			{
				JobID: seed.InvJobNewID, RepositoryID: seed.RepoAlphaID, WorktreeID: seed.WTAlphaID,
				Cwd: seed.RepoAlphaPath, RepositoryRevision: 1, SnapshotCasRef: strings.Repeat("8", 64),
				RecordedAtUS: baseUS + 50_000, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertCapabilityInventory(inv); err != nil {
				return fmt.Errorf("upsert inventory %s: %w", inv.JobID, err)
			}
		}

		for _, tk := range []store.Task{
			{
				RevisionID: webuiNewUUIDv7(t), TaskID: seed.TaskAlphaID, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Alpha WebUI E2E Verification",
				CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS, PayloadJSON: `{}`,
			},
			{
				RevisionID: webuiNewUUIDv7(t), TaskID: seed.TaskBetaID, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Beta Sorting Verification",
				CreatedAtUS: baseUS + 1000, OccurredAtUS: baseUS + 1000, IngestedAtUS: baseUS + 1000, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return fmt.Errorf("upsert task %s: %w", tk.TaskID, err)
			}
		}

		for _, ws := range []store.Workstream{
			{
				RevisionID: webuiNewUUIDv7(t), WorkstreamID: seed.WSAlphaID, IsCurrent: true,
				TaskID: seed.TaskAlphaID, RepositoryID: webuiStrPtr(seed.RepoAlphaID),
				WorktreeID: webuiStrPtr(seed.WTAlphaID), Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: webuiNewUUIDv7(t), WorkstreamID: seed.WSBetaID, IsCurrent: true,
				TaskID: seed.TaskBetaID, RepositoryID: webuiStrPtr(seed.RepoBetaID),
				WorktreeID: webuiStrPtr(seed.WTBetaNewID), Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return fmt.Errorf("upsert ws %s: %w", ws.WorkstreamID, err)
			}
		}

		// 2. All 3 Hosts Sessions (Codex newest, Pi middle, AGY oldest) + Subagent + ImportTarget
		tAgy := baseUS + 100_000_000
		tPi := baseUS + 200_000_000
		tCodex := baseUS + 300_000_000
		tSub := baseUS + 350_000_000
		tImp := baseUS + 50_000_000

		for _, sess := range []store.Session{
			{
				SourceKey: seed.AgyInstID, SessionID: seed.AgySessionID, SourceInstanceID: webuiStrPtr(seed.AgyInstID),
				Revision: 1, SourcePath: filepath.Join(env.HomeDir, ".gemini", "antigravity", "brain", seed.AgySessionID, "transcript.jsonl"),
				SourceFormat: "agy_transcript_jsonl_v1", SourceRevision: seed.AgySrcRev, SourceFingerprint: seed.AgySrcRev,
				Host: webuiStrPtr("agy"), Title: webuiStrPtr("AGY Planner Session"),
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", WorkspaceHint: webuiStrPtr(seed.RepoAlphaPath),
				ResolvedRepositoryID: webuiStrPtr(seed.RepoAlphaID), ResolvedWorktreeID: webuiStrPtr(seed.WTAlphaID),
				FileSize: 4096, FileMtimeUS: tAgy, StartedAtUS: &tAgy, EndedAtUS: &tAgy, UpdatedAtUS: tAgy, MetadataJSON: `{}`,
			},
			{
				SourceKey: seed.PiInstID, SessionID: seed.PiSessionID, SourceInstanceID: webuiStrPtr(seed.PiInstID),
				Revision: 1, SourcePath: filepath.Join(env.HomeDir, ".pi", "agent", "sessions", "sess-pi-01.jsonl"),
				SourceFormat: "pi_session_jsonl_v1", SourceRevision: seed.PiSrcRev, SourceFingerprint: seed.PiSrcRev,
				Host: webuiStrPtr("pi"), Title: webuiStrPtr("Pi Debugging Session"),
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", WorkspaceHint: webuiStrPtr(seed.RepoAlphaPath),
				ResolvedRepositoryID: webuiStrPtr(seed.RepoAlphaID), ResolvedWorktreeID: webuiStrPtr(seed.WTAlphaID),
				FileSize: 3072, FileMtimeUS: tPi, StartedAtUS: &tPi, EndedAtUS: &tPi, UpdatedAtUS: tPi, MetadataJSON: `{}`,
			},
			{
				SourceKey: seed.CodexInstID, SessionID: seed.CodexSessionID, SourceInstanceID: webuiStrPtr(seed.CodexInstID),
				Revision: 1, SourcePath: filepath.Join(env.HomeDir, ".codex", "sessions", "sess-codex-01.jsonl"),
				SourceFormat: "codex_rollout_jsonl_v1", SourceRevision: seed.CodexSrcRev, SourceFingerprint: seed.CodexSrcRev,
				Host: webuiStrPtr("codex"), Title: webuiStrPtr("Codex Main Architecture Session"),
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", WorkspaceHint: webuiStrPtr(seed.RepoAlphaPath),
				ResolvedRepositoryID: webuiStrPtr(seed.RepoAlphaID), ResolvedWorktreeID: webuiStrPtr(seed.WTAlphaID),
				FileSize: 8192, FileMtimeUS: tCodex, StartedAtUS: &tCodex, EndedAtUS: &tCodex, UpdatedAtUS: tCodex, MetadataJSON: `{}`,
			},
			{
				SourceKey: seed.SubagentInstID, SessionID: "sess-sub-01", SourceInstanceID: webuiStrPtr(seed.SubagentInstID),
				Revision: 1, SourcePath: filepath.Join(env.HomeDir, ".codex", "sessions", "sess-sub-01.jsonl"),
				SourceFormat: "codex_rollout_jsonl_v1", SourceRevision: strings.Repeat("d", 64), SourceFingerprint: strings.Repeat("d", 64),
				Host: webuiStrPtr("codex"), Title: webuiStrPtr("Hidden Subagent Session"), IsSubagent: true,
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", WorkspaceHint: webuiStrPtr(seed.RepoAlphaPath),
				ResolvedRepositoryID: webuiStrPtr(seed.RepoAlphaID),
				FileSize: 1024, FileMtimeUS: tSub, StartedAtUS: &tSub, EndedAtUS: &tSub, UpdatedAtUS: tSub, MetadataJSON: `{}`,
			},
			{
				SourceKey: seed.ImportInstID, SessionID: seed.ImportSessionID, SourceInstanceID: webuiStrPtr(seed.ImportInstID),
				Revision: 1, SourcePath: importRollout.AbsPath,
				SourceFormat: "codex_rollout_jsonl_v1", SourceRevision: strings.Repeat("e", 64), SourceFingerprint: strings.Repeat("e", 64),
				Host: webuiStrPtr("codex"), Title: webuiStrPtr("Pending Import Session"),
				MetadataState: "indexed", BodyState: "not_imported",
				WorkspaceResolutionKind: "repository", WorkspaceHint: webuiStrPtr(seed.RepoAlphaPath),
				ResolvedRepositoryID: webuiStrPtr(seed.RepoAlphaID), ResolvedWorktreeID: webuiStrPtr(seed.WTAlphaID),
				FileSize: 512, FileMtimeUS: tImp, StartedAtUS: &tImp, EndedAtUS: &tImp, UpdatedAtUS: tImp, MetadataJSON: `{}`,
			},
		} {
			if err := tx.UpsertSession(sess); err != nil {
				return fmt.Errorf("upsert session %s: %w", sess.SessionID, err)
			}
		}

		// Watermarks & Source Records across Codex, Pi, and AGY
		for _, wm := range []store.SourceWatermark{
			{SourceInstanceID: seed.CodexInstID, SourceRevision: seed.CodexSrcRev, SourceSequence: 33},
			{SourceInstanceID: seed.PiInstID, SourceRevision: seed.PiSrcRev, SourceSequence: 2},
			{SourceInstanceID: seed.AgyInstID, SourceRevision: seed.AgySrcRev, SourceSequence: 2},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}

		codexUserMsg := `{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Codex 原文对话：检查回环端口 18473 行为"}]}}`
		codexAssistMsg := `{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"已确认 127.0.0.1:18473 按需监听与立即释放。"}]}}`
		piUserMsg := `{"type":"message","timestamp":"2026-10-18T12:00:00Z","message":{"role":"user","content":[{"type":"text","text":"Pi 宿主会话：检查 UTF-8 截断与工具折叠"}]}}`
		agyUserMsg := `{"step_index":0,"type":"USER_INPUT","created_at":"2026-10-18T11:00:00Z","content":"<ADDITIONAL_METADATA>secret_meta_strip</ADDITIONAL_METADATA><USER_REQUEST>AGY 宿主对话保留字面量 <ADDITIONAL_METADATA> 检查</USER_REQUEST>"}`

		for _, rec := range []store.SourceRecord{
			{
				SourceObservationID: seed.CodexObsID, SourceReceiptID: "src:" + strings.Repeat("1", 64),
				SourceInstanceID: seed.CodexInstID, SourceRevision: seed.CodexSrcRev, SourceRecordIdentity: "codex-1",
				SourceSessionRef: seed.CodexSessionID, SourceKind: "codex_rollout_jsonl_v1", ObservationRole: "user_utterance",
				ArchiveMode: "exact", SourceSequence: 10, ProtectedLength: int64(len(codexUserMsg)), OriginalLength: int64(len(codexUserMsg)),
				EventTimeUS: tCodex, RecordedAtUS: tCodex, SurfaceText: &codexUserMsg,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user","content_trust":"observed","completeness":"complete"}`,
			},
			{
				SourceObservationID: "obs:" + strings.Repeat("4", 64), SourceReceiptID: "src:" + strings.Repeat("4", 64),
				SourceInstanceID: seed.CodexInstID, SourceRevision: seed.CodexSrcRev, SourceRecordIdentity: "codex-2",
				SourceSessionRef: seed.CodexSessionID, SourceKind: "codex_rollout_jsonl_v1", ObservationRole: "assistant_utterance",
				ArchiveMode: "exact", SourceSequence: 31, ProtectedLength: int64(len(codexAssistMsg)), OriginalLength: int64(len(codexAssistMsg)),
				EventTimeUS: tCodex + 5000, RecordedAtUS: tCodex + 5000, SurfaceText: &codexAssistMsg,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"assistant","content_trust":"observed","completeness":"complete"}`,
			},
			{
				SourceObservationID: seed.PiObsID, SourceReceiptID: "src:" + strings.Repeat("2", 64),
				SourceInstanceID: seed.PiInstID, SourceRevision: seed.PiSrcRev, SourceRecordIdentity: "pi-1",
				SourceSessionRef: seed.PiSessionID, SourceKind: "pi_session_jsonl_v1", ObservationRole: "user_utterance",
				ArchiveMode: "exact", SourceSequence: 1, ProtectedLength: int64(len(piUserMsg)), OriginalLength: int64(len(piUserMsg)),
				EventTimeUS: tPi, RecordedAtUS: tPi, SurfaceText: &piUserMsg,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user","content_trust":"observed","completeness":"complete"}`,
			},
			{
				SourceObservationID: seed.AgyObsID, SourceReceiptID: "src:" + strings.Repeat("3", 64),
				SourceInstanceID: seed.AgyInstID, SourceRevision: seed.AgySrcRev, SourceRecordIdentity: "agy-1",
				SourceSessionRef: seed.AgySessionID, SourceKind: "agy_transcript_jsonl_v1", ObservationRole: "user_utterance",
				ArchiveMode: "exact", SourceSequence: 1, ProtectedLength: int64(len(agyUserMsg)), OriginalLength: int64(len(agyUserMsg)),
				EventTimeUS: tAgy, RecordedAtUS: tAgy, SurfaceText: &agyUserMsg,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user","content_trust":"observed","completeness":"complete"}`,
			},
		} {
			if err := tx.UpsertSourceRecord(rec); err != nil {
				return fmt.Errorf("upsert source record %s: %w", rec.SourceObservationID, err)
			}
		}

		// 3. Work Episodes (3 on Codex session: wm 10, 20, 30) + Semantic Digests
		epSpecs := []struct {
			id, rev, digestID, label, goal, insight string
			wm                                      int64
			score                                   uint8
			openLoops                               []string
		}{
			{seed.Ep1ID, seed.Ep1Rev, seed.Digest1ID, "Episode-10-Init", "Initial setup", "Insight 10", 10, 72, nil},
			{seed.Ep2ID, seed.Ep2Rev, seed.Digest2ID, "Episode-20-WebUI", "Build WebUI routes", "Insight 20", 20, 85, []string{"Verify anti-flicker poll stability"}},
			{seed.Ep3ID, seed.Ep3Rev, seed.Digest3ID, "Episode-30-Final", "Verify E2E contracts", "Insight 30", 30, 94, nil},
		}
		for _, es := range epSpecs {
			ep := model.WorkEpisode{
				EpisodeID:       model.WorkEpisodeID(es.id),
				RevisionID:      model.RevisionID(es.rev),
				TaskID:          model.TaskID(seed.TaskAlphaID),
				WorkstreamID:    model.WorkstreamID(seed.WSAlphaID),
				LifecycleStatus: model.EpisodeClosed,
				BoundaryStatus:  model.BoundaryConfirmed,
				SourceWatermark: uint64(es.wm),
				PhaseContract: model.PhaseContract{
					PhaseKind:  model.PhaseImplement,
					PhaseLabel: es.label,
					LocalGoal:  es.goal,
				},
				OpenLoops:             codec.NonNilSlice[string](es.openLoops),
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(seed.CodexObsID)},
			}
			rawEp, _ := codec.MarshalCanonical(ep)
			ts := tCodex + es.wm*1000
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: es.rev, EpisodeID: es.id, IsCurrent: true,
				TaskID: seed.TaskAlphaID, WorkstreamID: seed.WSAlphaID,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: es.wm, SemanticWatermark: es.wm,
				HasOpenLoops: len(es.openLoops) > 0, OpenLoopCount: int64(len(es.openLoops)),
				StartedAtUS: &ts, EndedAtUS: &ts, OccurredAtUS: ts, IngestedAtUS: ts,
				PayloadJSON: string(rawEp),
			}, seed.CodexSessionID); err != nil {
				return err
			}

			epIDObj := model.WorkEpisodeID(es.id)
			epRevObj := model.RevisionID(es.rev)
			ki := es.insight
			ap := "1. Run vet\n2. Run race tests"
			sc := es.score
			dig := model.SemanticDigest{
				SemanticDigestID:   model.SemanticDigestID(es.digestID),
				EpisodeID:          &epIDObj,
				EpisodeRevisionID:  &epRevObj,
				Status:             model.DigestStatusLLMEnriched,
				Trigger:            model.DigestTriggerEpisodeFinal,
				FromWatermark:      uint64(es.wm - 5),
				ToWatermark:        uint64(es.wm),
				CreatedAtUS:        ts,
				SelectedDirectRefs: codec.NonNilSlice[string]{seed.CodexObsID},
				Application: model.SemanticDigestApplication{
					Completeness:  model.CompletenessComplete,
					KeyInsight:    &ki,
					Approach:      &ap,
					OutcomeScore:  &sc,
					DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "port", Value: "18473", DirectRefs: codec.NonNilSlice[string]{seed.CodexObsID}}},
				},
			}
			rawDig, _ := codec.MarshalCanonical(dig)
			epIDCopy := es.id
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: es.digestID, EpisodeID: &epIDCopy,
				SourceInstanceID: webuiStrPtr(seed.CodexInstID),
				Status:           "llm_enriched", TriggerKind: "episode_final",
				FromWatermark: es.wm - 5, ToWatermark: es.wm,
				RepositoryID: webuiStrPtr(seed.RepoAlphaID), WorktreeID: webuiStrPtr(seed.WTAlphaID),
				TaskID: webuiStrPtr(seed.TaskAlphaID), CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts,
				PayloadJSON: string(rawDig),
			}); err != nil {
				return err
			}
		}

		// 4. Atoms (initial rev1 in main tx; rev2, newer atom, and proposals split into
		// separate write txs below so store_meta.seq_counter and updated_seq stay strictly consistent!)
		scopeAlpha := model.RepositoryScope(model.RepositoryID(seed.RepoAlphaID))
		scopeGlobal := model.GlobalScope()

		// AtomOlderRec Rev1 (historical)
		aOld1 := webuiSampleAtomModel(seed.AtomOlderRecID, seed.AtomOlderRecRev1, "AtomOlderRecorded", "uses", "Initial older revision text", scopeAlpha, seed.CodexObsID, baseUS+500_000_000)
		rawOld1, _ := codec.MarshalCanonical(aOld1)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomOlderRecRev1, AtomID: seed.AtomOlderRecID, IsCurrent: false,
			Kind: "fact", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "superseded", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: aOld1.Value.Subject, Predicate: aOld1.Value.Predicate, Text: aOld1.Value.Text,
			CreatedAtUS: baseUS + 500_000_000, OccurredAtUS: baseUS + 500_000_000, IngestedAtUS: baseUS + 1000,
			PayloadJSON: string(rawOld1),
		}); err != nil {
			return err
		}

		// Dedicated atom for Core Membership so CoreMembership never shadows AtomOlderRecorded in list sorting assertions.
		aCore := webuiSampleAtomModel(seed.AtomCoreID, seed.AtomCoreRev, "DedicatedCoreRuleAtom", "enforces", "Strict loopback binding core rule", scopeAlpha, seed.CodexObsID, baseUS+250_000_000)
		rawCore, _ := codec.MarshalCanonical(aCore)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomCoreRev, AtomID: seed.AtomCoreID, IsCurrent: true,
			Kind: "constraint", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "active", EpistemicStatus: "not_applicable", Authority: "user_explicit",
			Subject: aCore.Value.Subject, Predicate: aCore.Value.Predicate, Text: aCore.Value.Text,
			CreatedAtUS: baseUS + 250_000_000, OccurredAtUS: baseUS + 250_000_000, IngestedAtUS: baseUS + 2500,
			PayloadJSON: string(rawCore),
		}); err != nil {
			return err
		}

		// Dormant atom for /api/wake-memory
		aDorm := webuiSampleAtomModel(seed.AtomDormantID, seed.AtomDormantRev, "AtomDormantItem", "tracks", "Dormant memory awaiting manual wake", scopeAlpha, seed.CodexObsID, baseUS+50_000_000)
		rawDorm, _ := codec.MarshalCanonical(aDorm)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomDormantRev, AtomID: seed.AtomDormantID, IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: aDorm.Value.Subject, Predicate: aDorm.Value.Predicate, Text: aDorm.Value.Text,
			CreatedAtUS: baseUS + 50_000_000, OccurredAtUS: baseUS + 50_000_000, IngestedAtUS: baseUS + 4000,
			PayloadJSON: string(rawDorm),
		}); err != nil {
			return err
		}
		dormReason := forgetting.ReasonIdleExpired
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        forgetting.ObjectKindAtom,
			ObjectID:          seed.AtomDormantID,
			State:             forgetting.StateDormant,
			DormantAtUS:       &baseUS,
			DormantReason:     &dormReason,
			FadeMultiplierBPS: 5000,
			UpdatedAtUS:       baseUS,
		}); err != nil {
			return err
		}

		// Global atom
		aGlob := webuiSampleAtomModel(seed.AtomGlobalID, seed.AtomGlobalRev, "GlobalPreference", "prefers", "Light color scheme with zero dark media query", scopeGlobal, seed.CodexObsID, baseUS+60_000_000)
		rawGlob, _ := codec.MarshalCanonical(aGlob)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomGlobalRev, AtomID: seed.AtomGlobalID, IsCurrent: true,
			Kind: "constraint", ScopeKind: "global",
			LifecycleStatus: "active", EpistemicStatus: "not_applicable", Authority: "user_explicit",
			Subject: aGlob.Value.Subject, Predicate: aGlob.Value.Predicate, Text: aGlob.Value.Text,
			CreatedAtUS: baseUS + 60_000_000, OccurredAtUS: baseUS + 60_000_000, IngestedAtUS: baseUS + 5000,
			PayloadJSON: string(rawGlob),
		}); err != nil {
			return err
		}

		// Atom for inline correction (/api/proposal-correction)
		aCorr := webuiSampleAtomModel(seed.AtomCorrectID, seed.AtomCorrectRev, "CorrectionTarget", "expects", "Before correction text", scopeAlpha, seed.CodexObsID, baseUS+70_000_000)
		rawCorr, _ := codec.MarshalCanonical(aCorr)
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomCorrectRev, AtomID: seed.AtomCorrectID, IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: aCorr.Value.Subject, Predicate: aCorr.Value.Predicate, Text: aCorr.Value.Text,
			CreatedAtUS: baseUS + 70_000_000, OccurredAtUS: baseUS + 70_000_000, IngestedAtUS: baseUS + 6000,
			PayloadJSON: string(rawCorr),
		}); err != nil {
			return err
		}

		// Core Membership on AtomCoreRev (for forget_preview + forget-object)
		cm := governance.ReviewCoreMembership{
			CoreMembershipID:       model.CoreMembershipID(seed.CoreMemID),
			MembershipRevisionID:   model.RevisionID(seed.CoreMemRev),
			AtomRevisionID:         model.RevisionID(seed.AtomCoreRev),
			ScopeIdentity:          model.RepositoryCoreScope(model.RepositoryID(seed.RepoAlphaID)),
			SupportContractRef:     model.RevisionID("019d0000-0000-7000-8000-000000000299"),
			CreatedByAcceptanceRef: model.RevisionID("019d0000-0000-7000-8000-000000000298"),
			Active:                 true,
		}
		rawCM, _ := codec.MarshalCanonical(cm)
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: seed.CoreMemRev, CoreMembershipID: seed.CoreMemID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			AtomRevisionID: seed.AtomCoreRev, SupportContractRef: cm.SupportContractRef.String(),
			Active: true, OccurredAtUS: baseUS + 250_000_000, IngestedAtUS: baseUS + 7000, PayloadJSON: string(rawCM),
		}); err != nil {
			return err
		}

		// SearchDoc for /api/search
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "doc:" + seed.AtomOlderRecRev2, RowVariant: "object",
			CandidateID: webuiStrPtr(seed.AtomOlderRecRev2), SourceRef: webuiStrPtr(seed.AtomOlderRecID),
			ObjectKind: webuiStrPtr("atom_revision"), Currentness: webuiStrPtr("current"),
			Lifecycle: webuiStrPtr("active"), Epistemic: webuiStrPtr("supported"),
			Authority: webuiStrPtr("user_explicit"), InstructionAuthority: "none",
			ContentTrust: webuiStrPtr("observed"), CaptureCompleteness: webuiStrPtr("complete"),
			RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			EventTimeUS:  baseUS + 500_000_000, RecordedAtUS: baseUS + 2000,
			TimeDomain: "event_time", RetrievalCompleteness: "complete",
			Text: "AtomOlderRecorded Higher event time atom with unique_search_token_alpha",
		}); err != nil {
			return err
		}

		// 5. Procedures + Negative Evidence
		for _, ps := range []struct {
			id, rev, title, summary string
		}{
			{seed.ProcAID, seed.ProcARev, "Procedure Alpha Build", "Standard build routine A"},
			{seed.ProcBID, seed.ProcBRev, "Procedure Beta Build", "Standard build routine B"},
			{seed.ProcSuspendID, seed.ProcSuspendRev, "Procedure Suspend Target", "Procedure slated for suspension"},
		} {
			draft := webuiSampleProcDraft(seed.RepoAlphaID, ps.title, ps.summary, []string{seed.CodexObsID})
			pr := model.ProcedureRevision{
				ProcedureID:        model.ProcedureID(ps.id),
				RevisionID:         model.RevisionID(ps.rev),
				RevisionGeneration: 1,
				Draft:              draft,
				SourceWatermark:    10,
				CreatedAtUS:        baseUS + 8000,
			}
			rawPr, _ := codec.MarshalCanonical(pr)
			if err := tx.UpsertProcedure(store.Procedure{
				RevisionID: ps.rev, ProcedureID: ps.id, IsCurrent: true,
				ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
				PublicationState: "active_stable", Title: ps.title, Summary: ps.summary,
				CreatedAtUS: baseUS + 8000, OccurredAtUS: baseUS + 8000, IngestedAtUS: baseUS + 8000,
				PayloadJSON: string(rawPr),
			}); err != nil {
				return err
			}
		}

		for _, neg := range []store.ProcedureNegativeEvidence{
			{
				NegativeEvidenceID: seed.NegEvReviewID, ProcedureRevisionID: seed.ProcARev,
				TaskID: seed.TaskAlphaID, RepositoryID: webuiStrPtr(seed.RepoAlphaID),
				Level: "ineffective", ReviewStatus: "pending",
				LatestReviewID: webuiStrPtr(seed.NegEvReviewRev),
				PayloadJSON:    `{"note":"flaky network retry"}`,
			},
			{
				NegativeEvidenceID: seed.NegEvRevisionID, ProcedureRevisionID: seed.ProcBRev,
				TaskID: seed.TaskAlphaID, RepositoryID: webuiStrPtr(seed.RepoAlphaID),
				Level: "ineffective", ReviewStatus: "pending",
				LatestReviewID: webuiStrPtr(seed.NegEvRevisionRev),
				PayloadJSON:    `{"note":"needs stricter check"}`,
			},
		} {
			if err := tx.UpsertProcedureNegativeEvidence(neg); err != nil {
				return err
			}
		}

		// 6. Proposals:
		//  - PropExplicitID (older updated_seq, ProvenanceAgentClaimed -> pinned FIRST in pending inbox!)
		//  - PropLlmID (newer updated_seq, ProvenanceLlmDerived -> AFTER PropExplicitID!)
		//  - PropEditAtomID (pending atom edit + accept)
		//  - PropEditProcID (pending procedure edit + accept)
		//  - PropMergeProcID (pending procedure merge of ProcARev + ProcBRev)
		//  - PropDeferID (pending defer)
		//  - PropRejectID (pending reject)
		//  - PropAutoAccID (accepted automatic DeepDreamDescriptive -> visible in view="automatic")
		//  - PropHistRejID (historical rejected)
		seedAtomProposal := func(propID, propRev, subj, text string, prov model.AtomProvenance, status model.ProposalStatus, elig model.ProposalEligibility, createdBy model.ProposalCreatedBy, reason *string, acc *model.ProposalAcceptance, updatedSeq int64) error {
			draft := model.AtomDraft{
				Kind:              model.AtomKindConstraint,
				EpistemicStatus:   model.EpistemicNotApplicable,
				Scope:             scopeAlpha,
				ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval:  model.ValidityInterval{ValidFromUS: baseUS},
				Provenance:        codec.NonNilSlice[model.AtomProvenance]{prov},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
					model.SourceObservationID(seed.CodexObsID),
				},
				EvidenceRefs: codec.NonNilSlice[string]{seed.CodexObsID},
				Value: model.AtomValue{
					Subject:              subj,
					Predicate:            "requires",
					Text:                 text,
					Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
					CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
			}
			p := model.RevisionProposal{
				ProposalID:         model.RevisionProposalID(propID),
				ProposalRevisionID: model.RevisionID(propRev),
				Operation:          model.ProposalOpCreate,
				TargetKind:         model.ProposalTargetAtom,
				Status:             status,
				Eligibility:        elig,
				CreatedAtUS:        baseUS,
				EvidenceRefs:       codec.NonNilSlice[string]{seed.Digest2ID},
				SourceCohortRefs:   codec.NonNilSlice[string]{seed.CodexObsID},
				ReviewReason:       reason,
				Acceptance:         acc,
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
				},
			}
			p.SourceCohortHash, _ = p.RecomputeSourceCohortHash()
			p.Fingerprint, _ = p.RecomputeFingerprint()
			rawP, _ := codec.MarshalCanonical(p)
			var accAuth *string
			if acc != nil {
				s := string(acc.AuthorityBasis.Kind)
				accAuth = &s
			}
			return tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: propRev, ProposalID: propID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: string(status),
				CreatedBy: string(createdBy), AcceptanceAuthority: accAuth, ReviewReason: reason,
				ScopeKind: webuiStrPtr("repository"), RepositoryID: webuiStrPtr(seed.RepoAlphaID),
				CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS,
				PayloadJSON: string(rawP),
			})
		}

		// Older explicit_add seeded in tx 1 (lower seq); newer LLM proposal seeded in a later tx!
		if err := seedAtomProposal(
			seed.PropExplicitID, seed.PropExplicitRev,
			"PinnedExplicitAddSubject", "Agent explicitly added durable constraint",
			model.ProvenanceAgentClaimed, model.ProposalStatusPending, model.EligibilityManualRequired,
			model.ProposalCreatedByAgent, nil, nil, 0,
		); err != nil {
			return err
		}
		if err := seedAtomProposal(
			seed.PropEditAtomID, seed.PropEditAtomRev,
			"EditAtomSubject", "Editable atom draft before review edit",
			model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired,
			model.ProposalCreatedBySystem, nil, nil, 0,
		); err != nil {
			return err
		}
		if err := seedAtomProposal(
			seed.PropDeferID, seed.PropDeferRev,
			"DeferAtomSubject", "Proposal to defer via manual_review",
			model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired,
			model.ProposalCreatedBySystem, nil, nil, 0,
		); err != nil {
			return err
		}
		if err := seedAtomProposal(
			seed.PropRejectID, seed.PropRejectRev,
			"RejectAtomSubject", "Proposal to reject cleanly",
			model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired,
			model.ProposalCreatedBySystem, nil, nil, 0,
		); err != nil {
			return err
		}

		// Automatic accepted proposal (DeepDreamDescriptive)
		ddMerged := "deep_dream_merged"
		if err := seedAtomProposal(
			seed.PropAutoAccID, seed.PropAutoAccRev,
			"AutoAcceptedSubject", "Automatically accepted descriptive fact",
			model.ProvenanceLlmDerived, model.ProposalStatusAccepted, model.EligibilityAutoEligible,
			model.ProposalCreatedBySystem, &ddMerged,
			&model.ProposalAcceptance{
				ReviewerIdentity:           "deep_dream_v1:" + seed.JobPrimaryNewID,
				AcceptanceEventRef:         seed.JobPrimaryNewID,
				ReviewedProposalRevisionID: model.RevisionID(seed.PropAutoAccRev),
				AcceptedTarget: model.AcceptedProposalTarget{
					Kind:           model.AcceptedTargetAtom,
					AtomID:         model.AtomID(seed.AtomOlderRecID),
					AtomRevisionID: model.RevisionID(seed.AtomOlderRecRev2),
				},
				AuthorityBasis: model.ProposalAcceptanceAuthority{
					Kind:              model.AcceptanceAuthorityDeepDreamDescriptive,
					JobID:             model.JobID(seed.JobPrimaryNewID),
					CorroboratingRefs: codec.NonNilSlice[string]{seed.Digest1ID, seed.Digest2ID},
				},
				AcceptedAtUS: baseUS,
			}, 0,
		); err != nil {
			return err
		}

		// Historical rejected proposal
		if err := seedAtomProposal(
			seed.PropHistRejID, seed.PropHistRejRev,
			"HistoricalRejectedSubject", "Previously rejected draft",
			model.ProvenanceLlmDerived, model.ProposalStatusRejected, model.EligibilityManualRequired,
			model.ProposalCreatedBySystem, nil, nil, 0,
		); err != nil {
			return err
		}

		// Procedure Create proposal (for proposal_procedure_edit)
		procEditDraft := webuiSampleProcDraft(seed.RepoAlphaID, "Editable Procedure Draft", "Summary before edit", []string{seed.CodexObsID})
		procEditProp := model.RevisionProposal{
			ProposalID:         model.RevisionProposalID(seed.PropEditProcID),
			ProposalRevisionID: model.RevisionID(seed.PropEditProcRev),
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetProcedure,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        baseUS,
			EvidenceRefs:       codec.NonNilSlice[string]{seed.Digest2ID},
			SourceCohortRefs:   codec.NonNilSlice[string]{seed.CodexObsID},
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &procEditDraft},
			},
		}
		procEditProp.SourceCohortHash, _ = procEditProp.RecomputeSourceCohortHash()
		procEditProp.Fingerprint, _ = procEditProp.RecomputeFingerprint()
		rawProcEdit, _ := codec.MarshalCanonical(procEditProp)
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: seed.PropEditProcRev, ProposalID: seed.PropEditProcID, IsCurrent: true,
			TargetKind: "procedure", Operation: "create", Status: "pending", CreatedBy: "system",
			ScopeKind: webuiStrPtr("repository"), RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS, PayloadJSON: string(rawProcEdit),
		}); err != nil {
			return err
		}

		// Procedure Merge proposal (ProcARev + ProcBRev)
		mergedDraft := webuiSampleProcDraft(seed.RepoAlphaID, "Merged Unified Build Procedure", "Unified build steps A+B", []string{seed.CodexObsID})
		mergeTarget := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(seed.ProcAID)}
		mergeReason := "deep_dream_v1:merged duplicate build procedures"
		procMergeProp := model.RevisionProposal{
			ProposalID:         model.RevisionProposalID(seed.PropMergeProcID),
			ProposalRevisionID: model.RevisionID(seed.PropMergeProcRev),
			TargetID:           &mergeTarget,
			BaseRevisionID:     webuiRevPtr(seed.ProcARev),
			Operation:          model.ProposalOpMerge,
			TargetKind:         model.ProposalTargetProcedure,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        baseUS,
			EvidenceRefs:       codec.NonNilSlice[string]{seed.Digest1ID, seed.Digest2ID},
			SourceCohortRefs:   codec.NonNilSlice[string]{seed.CodexObsID},
			ReviewReason:       &mergeReason,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation:          model.ProposalOpMerge,
					Draft:              &mergedDraft,
					MergedRevisionRefs: codec.NonNilSlice[model.RevisionID]{model.RevisionID(seed.ProcARev), model.RevisionID(seed.ProcBRev)},
				},
			},
		}
		procMergeProp.SourceCohortHash, _ = procMergeProp.RecomputeSourceCohortHash()
		procMergeProp.Fingerprint, _ = procMergeProp.RecomputeFingerprint()
		rawProcMerge, _ := codec.MarshalCanonical(procMergeProp)
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: seed.PropMergeProcRev, ProposalID: seed.PropMergeProcID, IsCurrent: true,
			TargetKind: "procedure", TargetID: webuiStrPtr(seed.ProcAID), BaseRevisionID: webuiStrPtr(seed.ProcARev),
			Operation: "merge", Status: "pending", CreatedBy: "system", ReviewReason: &mergeReason,
			ScopeKind: webuiStrPtr("repository"), RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS, PayloadJSON: string(rawProcMerge),
		}); err != nil {
			return err
		}

		// 7. Background Jobs (primary old/new, backup with summary, failed historical, 2x physical_normalization)
		backupTerm := `{"reason":"completed","result_ref":"backup:e2e-01","result":{"kind":"backup","frontier":12,"file_count":3,"total_bytes":4096,"required_space_bytes":4096,"available_space_bytes_at_preflight":1048576,"verify_job":false}}`
		failedTerm := `{"reason":"provider_unavailable"}`
		okTerm := `{"reason":"completed"}`

		for _, j := range []store.Job{
			{
				JobID: seed.JobPrimaryOldID, IdempotencyKey: "job:import:old", Kind: "session_import_v1",
				TargetRevision: seed.CodexSrcRev, TargetWatermark: 10, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "succeeded", Attempt: 1, TerminalJSON: &okTerm,
				OccurredAtUS: baseUS + 1000,
			},
			{
				JobID: seed.JobNorm1ID, IdempotencyKey: "job:norm:1", Kind: "physical_normalization",
				TargetRevision: seed.CodexSrcRev, TargetWatermark: 11, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "succeeded", Attempt: 1, TerminalJSON: &okTerm,
				OccurredAtUS: baseUS + 2000,
			},
			{
				JobID: seed.JobBackupID, IdempotencyKey: "job:backup:1", Kind: "create_backup",
				TargetRevision: seed.RepoAlphaID, TargetWatermark: 12, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "succeeded", Attempt: 1, TerminalJSON: &backupTerm,
				OccurredAtUS: baseUS + 3000,
			},
			{
				JobID: seed.JobFailedHistID, IdempotencyKey: "job:failed:hist", Kind: "validation_v1",
				TargetRevision: seed.PropLlmRev, TargetWatermark: 13, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "failed", Attempt: 2, TerminalJSON: &failedTerm,
				OccurredAtUS: baseUS + 4000,
			},
			{
				JobID: seed.JobPrimaryNewID, IdempotencyKey: "job:dream:new", Kind: "deep_dream_v1",
				TargetRevision: seed.RepoAlphaID, TargetWatermark: 14, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "succeeded", Attempt: 1, TerminalJSON: &okTerm,
				OccurredAtUS: baseUS + 5000,
			},
			{
				JobID: seed.JobNorm2ID, IdempotencyKey: "job:norm:2", Kind: "physical_normalization",
				TargetRevision: seed.PiSrcRev, TargetWatermark: 15, TargetGeneration: 1,
				AlgorithmRevision: "1", State: "succeeded", Attempt: 1, TerminalJSON: &okTerm,
				OccurredAtUS: baseUS + 6000,
			},
		} {
			if err := tx.UpsertJob(j); err != nil {
				return fmt.Errorf("upsert job %s: %w", j.JobID, err)
			}
		}

		return nil
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx1: %v", err)
	}

	// Subsequent ordered write transactions so store_meta.seq_counter increments naturally:
	// tx2: AtomOlderRecRev2 (seq 2, supersedes Rev1 seq 1)
	// tx3: AtomNewerRec (seq 3, higher updated_seq than AtomOlderRecRev2, lower occurred_at_us)
	// tx4: PropLlmID (seq 4, strictly newer than PropExplicitID seq 1, proving explicit_add pins first!)
	scopeAlpha := model.RepositoryScope(model.RepositoryID(seed.RepoAlphaID))
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		aOld2 := webuiSampleAtomModel(seed.AtomOlderRecID, seed.AtomOlderRecRev2, "AtomOlderRecorded", "uses", "Higher event time atom with unique_search_token_alpha", scopeAlpha, seed.CodexObsID, baseUS+500_000_000)
		rawOld2, _ := codec.MarshalCanonical(aOld2)
		return tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomOlderRecRev2, AtomID: seed.AtomOlderRecID, IsCurrent: true,
			ParentRevisionID: webuiStrPtr(seed.AtomOlderRecRev1),
			Kind:             "fact", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: aOld2.Value.Subject, Predicate: aOld2.Value.Predicate, Text: aOld2.Value.Text,
			CreatedAtUS: baseUS + 500_000_000, OccurredAtUS: baseUS + 500_000_000, IngestedAtUS: baseUS + 2000,
			PayloadJSON: string(rawOld2),
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx2 (AtomOlderRecRev2): %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		aNew := webuiSampleAtomModel(seed.AtomNewerRecID, seed.AtomNewerRecRev, "AtomNewerRecorded", "stores", seed.AtomNewerLongTxt, scopeAlpha, seed.PiObsID, baseUS+100_000_000)
		rawNew, _ := codec.MarshalCanonical(aNew)
		return tx.UpsertAtom(store.Atom{
			RevisionID: seed.AtomNewerRecRev, AtomID: seed.AtomNewerRecID, IsCurrent: true,
			Kind: "fact", ScopeKind: "repository", RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: aNew.Value.Subject, Predicate: aNew.Value.Predicate, Text: aNew.Value.Text,
			CreatedAtUS: baseUS + 100_000_000, OccurredAtUS: baseUS + 100_000_000, IngestedAtUS: baseUS + 3000,
			PayloadJSON: string(rawNew),
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx3 (AtomNewerRec): %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		draft := model.AtomDraft{
			Kind:              model.AtomKindConstraint,
			EpistemicStatus:   model.EpistemicNotApplicable,
			Scope:             scopeAlpha,
			ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval:  model.ValidityInterval{ValidFromUS: baseUS},
			Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
				model.SourceObservationID(seed.CodexObsID),
			},
			EvidenceRefs: codec.NonNilSlice[string]{seed.CodexObsID},
			Value: model.AtomValue{
				Subject:              "NewerLlmDerivedSubject",
				Predicate:            "requires",
				Text:                 "LLM derived constraint recorded later",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
		}
		p := model.RevisionProposal{
			ProposalID:         model.RevisionProposalID(seed.PropLlmID),
			ProposalRevisionID: model.RevisionID(seed.PropLlmRev),
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetAtom,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        baseUS,
			EvidenceRefs:       codec.NonNilSlice[string]{seed.Digest2ID},
			SourceCohortRefs:   codec.NonNilSlice[string]{seed.CodexObsID},
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
		}
		p.SourceCohortHash, _ = p.RecomputeSourceCohortHash()
		p.Fingerprint, _ = p.RecomputeFingerprint()
		rawP, _ := codec.MarshalCanonical(p)
		return tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: seed.PropLlmRev, ProposalID: seed.PropLlmID, IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "system",
			ScopeKind: webuiStrPtr("repository"), RepositoryID: webuiStrPtr(seed.RepoAlphaID),
			CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS,
			PayloadJSON: string(rawP),
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx4 (PropLlm): %v", err)
	}
	return seed
}

func webuiExtractAttr(t testing.TB, htmlStr, attrName string) string {
	t.Helper()
	re := regexp.MustCompile(regexp.QuoteMeta(attrName) + `="([^"]+)"`)
	m := re.FindStringSubmatch(htmlStr)
	if len(m) < 2 {
		t.Fatalf("attribute %q not found in HTML snippet:\n%s", attrName, htmlStr[:min(len(htmlStr), 1200)])
	}
	return m[1]
}

// ============================================================================
// Test 1: All 29 HTTP Routes + All 20 /api/read Kinds + Verbatim Assets + Security
// ============================================================================

func TestWebUILiveAll29RoutesAnd20ReadKindsAndSecurity(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	seed := webuiSeedRichStore(t, env)

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Binary:     bins.Require(t, "evertraced"),
		BrowseOnly: true,
	})
	_ = dp

	ephemeralPort := uint16(0)
	wp := webuiStartWebLease(t, bins, env, &ephemeralPort)
	cli := webuiNewHTTPClient(t, wp)

	// --- Routes 1-4: Shell HTML + Verbatim Static Assets (app.js, styles.css, favicon.svg) ---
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
	webuiAssertNoTemplateLeak(t, "GET /", indexHTML)
	if !strings.Contains(indexHTML, `<meta name="color-scheme" content="light" />`) {
		t.Fatalf("GET / missing exact light color-scheme meta tag")
	}
	for _, routeAttr := range []string{
		`data-route="overview"`,
		`data-route="memories"`,
		`data-route="sources"`,
		`data-route="review"`,
		`data-route="system"`,
	} {
		if !strings.Contains(indexHTML, routeAttr) {
			t.Errorf("GET / missing sidebar route %s", routeAttr)
		}
	}

	for _, asset := range []struct {
		urlPath string
		relFile string
		wantCT  string
	}{
		{"/app.js", "internal/web/static/app.js", "text/javascript"},
		{"/styles.css", "internal/web/static/styles.css", "text/css"},
		{"/favicon.svg", "internal/web/static/favicon.svg", "image/svg+xml"},
	} {
		wantBytes, err := os.ReadFile(filepath.Join(repoRoot, asset.relFile))
		if err != nil {
			t.Fatalf("read reference static asset %s: %v", asset.relFile, err)
		}
		r, gotBytes := cli.doRaw(http.MethodGet, asset.urlPath, nil, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", asset.urlPath, r.StatusCode)
		}
		webuiAssertSecurityHeaders(t, r.Header, "GET "+asset.urlPath)
		if !strings.HasPrefix(r.Header.Get("Content-Type"), asset.wantCT) {
			t.Errorf("GET %s Content-Type=%q want prefix %q", asset.urlPath, r.Header.Get("Content-Type"), asset.wantCT)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("GET %s bytes differ from embedded verbatim asset %s (got %d vs want %d)",
				asset.urlPath, asset.relFile, len(gotBytes), len(wantBytes))
		}
		if asset.urlPath == "/styles.css" && strings.Contains(string(gotBytes), "prefers-color-scheme") {
			t.Errorf("styles.css must NOT contain @media (prefers-color-scheme: dark)")
		}
	}

	// --- Security Guards over Real Loopback TCP ---
	{
		// Missing X-EverTrace-Web header on /api/session -> 403
		r, _ := cli.doRaw(http.MethodGet, "/api/session", nil, nil)
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("missing X-EverTrace-Web expected 403, got %d", r.StatusCode)
		}
		webuiAssertSecurityHeaders(t, r.Header, "403 missing web header")

		// Unauthenticated /api/status -> 401
		r, _ = cli.doRaw(http.MethodGet, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil)
		if r.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated /api/status expected 401, got %d", r.StatusCode)
		}

		// Wrong Origin on GET -> 403
		r, _ = cli.doRaw(http.MethodGet, "/api/session", map[string]string{
			"X-EverTrace-Web": "1",
			"Origin":          "http://evil.example",
		}, nil)
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("wrong Origin expected 403, got %d", r.StatusCode)
		}

		// Wrong Host header over raw HTTP request -> 403
		badHostReq, _ := http.NewRequest(http.MethodGet, cli.baseURL+"/api/session", nil)
		badHostReq.Host = "evil.local:" + strconv.Itoa(int(wp.port))
		badHostReq.Header.Set("X-EverTrace-Web", "1")
		badHostResp, err := cli.client.Do(badHostReq)
		if err != nil {
			t.Fatalf("bad host request error: %v", err)
		}
		_ = badHostResp.Body.Close()
		if badHostResp.StatusCode != http.StatusForbidden {
			t.Errorf("wrong Host expected 403, got %d", badHostResp.StatusCode)
		}

		// Duplicate sensitive header -> 400
		dupReq, _ := http.NewRequest(http.MethodGet, cli.baseURL+"/api/session", nil)
		dupReq.Header.Add("X-EverTrace-Web", "1")
		dupReq.Header.Add("X-EverTrace-Web", "1")
		dupResp, err := cli.client.Do(dupReq)
		if err != nil {
			t.Fatalf("dup header request error: %v", err)
		}
		_ = dupResp.Body.Close()
		if dupResp.StatusCode != http.StatusBadRequest {
			t.Errorf("duplicate sensitive header expected 400, got %d", dupResp.StatusCode)
		}
	}

	// --- Route 5: GET /api/session ---
	cli.login()

	// Post-login security guards: wrong method (405), wrong CSRF (403), wrong Content-Type (403), oversized body (413)
	{
		r, _ := cli.doRaw(http.MethodDelete, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil)
		if r.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("DELETE /api/status expected 405, got %d", r.StatusCode)
		}
		r, _ = cli.doRaw(http.MethodGet, "/api/read", map[string]string{"X-EverTrace-Web": "1"}, nil)
		if r.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET /api/read expected 405, got %d", r.StatusCode)
		}
		r, _ = cli.doRaw(http.MethodPost, "/api/read", map[string]string{
			"Origin":           cli.origin,
			"Content-Type":     "application/json",
			"X-EverTrace-Web":  "1",
			"X-EverTrace-CSRF": strings.Repeat("0", 64),
		}, []byte(`{"kind":"list"}`))
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("wrong CSRF expected 403, got %d", r.StatusCode)
		}
		r, _ = cli.doRaw(http.MethodPost, "/api/read", map[string]string{
			"Origin":           cli.origin,
			"Content-Type":     "text/plain",
			"X-EverTrace-Web":  "1",
			"X-EverTrace-CSRF": cli.csrf,
		}, []byte(`{"kind":"list"}`))
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("wrong Content-Type expected 403, got %d", r.StatusCode)
		}
		bigNonEdit := fmt.Sprintf(`{"kind":"list","pad":%q}`, strings.Repeat("x", 9000))
		r, _ = cli.doRaw(http.MethodPost, "/api/read", map[string]string{
			"Origin":           cli.origin,
			"Content-Type":     "application/json",
			"X-EverTrace-Web":  "1",
			"X-EverTrace-CSRF": cli.csrf,
		}, []byte(bigNonEdit))
		if r.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized >8KiB non-edit /api/read expected 413, got %d", r.StatusCode)
		}
		// Non-empty /api/logout -> 400
		cBadLogout, _, _, _ := cli.postJSON("/api/logout", map[string]any{"extra": 1})
		if cBadLogout != http.StatusBadRequest {
			t.Errorf("non-empty /api/logout expected 400, got %d", cBadLogout)
		}
	}

	// --- Route 6: GET /api/status ---
	stCode, stResp, stHTTP, _ := cli.getAPI("/api/status")
	if stCode != http.StatusOK || stResp["mode"] != "normal" || len(stResp["config_hash"].(string)) != 64 {
		t.Fatalf("GET /api/status unexpected: code=%d resp=%#v", stCode, stResp)
	}
	webuiAssertSecurityHeaders(t, stHTTP.Header, "GET /api/status")

	// --- Route 8: POST /api/read — ALL 20 kinds! ---
	// Kind 1: list
	listResp := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})
	webuiAssertNoTemplateLeak(t, "read:list", listResp["html"].(string))
	webuiAssertDecimalString(t, listResp, "frontier", "read:list")
	webuiAssertDecimalString(t, listResp, "total_count", "read:list")
	webuiAssertDecimalString(t, listResp, "matching_count", "read:list")
	frontier := listResp["frontier"].(string)

	// Kind 2: overview
	ovResp := cli.mustPostOK("/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	webuiAssertNoTemplateLeak(t, "read:overview", ovResp["html"].(string))
	webuiAssertDecimalString(t, ovResp, "observed_at_us", "read:overview")

	// Kind 3: jobs
	jobsResp := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})
	webuiAssertNoTemplateLeak(t, "read:jobs", jobsResp["html"].(string))
	if !strings.Contains(jobsResp["html"].(string), "后台格式整理任务") {
		t.Errorf("read:jobs missing physical_normalization fold")
	}

	// Kind 4: job
	jobResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "job", "job_id": seed.JobBackupID, "frontier": frontier,
	})
	webuiAssertNoTemplateLeak(t, "read:job", jobResp["html"].(string))
	if !strings.Contains(jobResp["html"].(string), "4.0 KB") {
		t.Errorf("read:job missing backup result summary")
	}

	// Kind 5: inbox (pending + automatic)
	inboxResp := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})
	webuiAssertNoTemplateLeak(t, "read:inbox:pending", inboxResp["html"].(string))
	if inboxResp["degraded"] != true {
		t.Errorf("read:inbox expected degraded=true due to historical failed job")
	}
	inboxAuto := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "automatic"})
	webuiAssertNoTemplateLeak(t, "read:inbox:automatic", inboxAuto["html"].(string))
	if !strings.Contains(inboxAuto["html"].(string), seed.PropAutoAccID) {
		t.Errorf("read:inbox automatic missing accepted DeepDream proposal")
	}

	// Kind 6: source_archive (revisions + records)
	archRevs := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind": "revisions", "source_instance_id": seed.CodexInstID,
		},
	})
	webuiAssertNoTemplateLeak(t, "read:source_archive:revisions", archRevs["html"].(string))
	archRecs := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind": "records", "source_instance_id": seed.CodexInstID,
			"source_revision": seed.CodexSrcRev, "from_sequence": "1", "until_sequence": "50",
		},
	})
	webuiAssertNoTemplateLeak(t, "read:source_archive:records:codex", archRecs["html"].(string))
	if !strings.Contains(archRecs["html"].(string), "18473") {
		t.Errorf("read:source_archive:records missing Codex transcript preview")
	}
	// Verify Pi and AGY host transcripts also render safely (AGY strips outer ADDITIONAL_METADATA while keeping literal inside USER_REQUEST).
	archPi := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind": "records", "source_instance_id": seed.PiInstID, "source_revision": seed.PiSrcRev,
		},
	})
	webuiAssertNoTemplateLeak(t, "read:source_archive:records:pi", archPi["html"].(string))
	if !strings.Contains(archPi["html"].(string), "UTF-8") {
		t.Errorf("read:source_archive:records missing Pi transcript preview")
	}
	archAgy := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind": "records", "source_instance_id": seed.AgyInstID, "source_revision": seed.AgySrcRev,
		},
	})
	archAgyHTML := archAgy["html"].(string)
	webuiAssertNoTemplateLeak(t, "read:source_archive:records:agy", archAgyHTML)
	if strings.Contains(archAgyHTML, "secret_meta_strip") {
		t.Errorf("AGY source_archive leaked stripped <ADDITIONAL_METADATA> content")
	}
	if !strings.Contains(archAgyHTML, "AGY 宿主对话保留字面量") {
		t.Errorf("AGY source_archive missing USER_REQUEST content")
	}

	// Kind 7: source_catalog
	catResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "all"},
			"source_instance_id": seed.CodexInstID,
		},
	})
	webuiAssertNoTemplateLeak(t, "read:source_catalog", catResp["html"].(string))
	webuiAssertNoTemplateLeak(t, "read:source_catalog_detail", catResp["detail_html"].(string))
	webuiAssertDecimalString(t, catResp, "matching_count", "read:source_catalog")

	// Kind 8: session_episodes
	epResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 3, "descending": true,
	})
	webuiAssertNoTemplateLeak(t, "read:session_episodes", epResp["html"].(string))
	webuiAssertDecimalString(t, epResp, "matching_count", "read:session_episodes")

	// Kind 9: scopes
	scopesResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": nil, "name": ""},
	})
	webuiAssertNoTemplateLeak(t, "read:scopes", scopesResp["html"].(string))
	if !strings.Contains(scopesResp["html"].(string), "demo-alpha") {
		t.Errorf("read:scopes missing demo-alpha repository")
	}

	// Kind 10: content (8 KiB UTF-8 chunk pagination forward & backward!)
	cnt1 := cli.mustPostOK("/api/read", map[string]any{
		"kind": "content", "reference": seed.AtomNewerRecID, "revision": seed.AtomNewerRecRev,
		"frontier": frontier, "representation": "text", "after": nil,
	})
	webuiAssertDecimalString(t, cnt1, "total_bytes", "read:content")
	if cnt1["next_cursor"] == nil {
		t.Fatalf("read:content expected multi-chunk next_cursor for >10KiB UTF-8 atom")
	}
	cnt2 := cli.mustPostOK("/api/read", map[string]any{
		"kind": "content", "reference": seed.AtomNewerRecID, "revision": seed.AtomNewerRecRev,
		"frontier": frontier, "representation": "text", "after": cnt1["next_cursor"],
	})
	if cnt1["text"].(string)+cnt2["text"].(string) != seed.AtomNewerLongTxt {
		t.Errorf("read:content UTF-8 reassembled chunks mismatch")
	}

	// Kind 11: sources
	srcsResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "sources", "reference": seed.AtomOlderRecID, "revision": seed.AtomOlderRecRev2, "frontier": frontier,
	})
	webuiAssertNoTemplateLeak(t, "read:sources", srcsResp["html"].(string))

	// Kind 12: revisions
	revsResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "revisions", "reference": seed.AtomOlderRecID, "revision": seed.AtomOlderRecRev2, "frontier": frontier,
	})
	webuiAssertNoTemplateLeak(t, "read:revisions", revsResp["html"].(string))

	// Kind 17: detail across all semantic & source object kinds (Atom, Procedure, CoreMembership, WorkEpisode, SemanticDigest, SourceObservation, Proposal)
	for _, dt := range []struct {
		ref, rev, kind, want string
	}{
		{seed.AtomOlderRecID, seed.AtomOlderRecRev2, "atom_revision", "AtomOlderRecorded"},
		{seed.ProcAID, seed.ProcARev, "procedure_revision", "Procedure Alpha Build"},
		{seed.CoreMemID, seed.CoreMemRev, "core_membership", "layer-tag-l3"},
		{seed.Ep3ID, seed.Ep3Rev, "work_episode", "Episode-30-Final"},
		{seed.Digest3ID, seed.Digest3ID, "semantic_digest", "Insight 30"},
		{seed.CodexObsID, seed.CodexObsID, "source_observation", "layer-tag-l0"},
	} {
		dRes := cli.mustPostOK("/api/read", map[string]any{
			"kind": "detail", "reference": dt.ref, "revision": dt.rev,
			"frontier": frontier, "surface": "explorer", "object_kind": dt.kind,
		})
		dHTML := dRes["html"].(string)
		webuiAssertNoTemplateLeak(t, "read:detail:"+dt.kind, dHTML)
		if !strings.Contains(dHTML, dt.want) {
			t.Errorf("read:detail:%s missing %q", dt.kind, dt.want)
		}
	}
	propDetail := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropExplicitID, "revision": seed.PropExplicitRev,
		"frontier": frontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	webuiAssertNoTemplateLeak(t, "read:detail:proposal", propDetail["html"].(string))
	explicitDigest := webuiExtractAttr(t, propDetail["html"].(string), "data-review-digest")
	explicitFrontier := webuiExtractAttr(t, propDetail["html"].(string), "data-frontier")

	// Kind 13: proposal_confirmation (recheck: match + mismatch)
	confOK := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_confirmation", "proposal_id": seed.PropExplicitID,
		"revision": seed.PropExplicitRev, "frontier": explicitFrontier, "review_digest": explicitDigest,
	})
	if confOK["confirmation"] != "matches" {
		t.Fatalf("read:proposal_confirmation expected matches, got %#v", confOK)
	}
	confBad := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_confirmation", "proposal_id": seed.PropExplicitID,
		"revision": seed.PropExplicitRev, "frontier": explicitFrontier, "review_digest": strings.Repeat("a", 64),
	})
	if confBad["confirmation"] != "conflict" {
		t.Fatalf("read:proposal_confirmation bad digest expected conflict, got %#v", confBad)
	}

	// Kind 14: proposal_creation_form
	createForm := cli.mustPostOK("/api/read", map[string]any{
		"kind":     "proposal_creation_form",
		"scope":    map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
		"frontier": frontier,
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_creation_form", createForm["html"].(string))
	if !strings.Contains(createForm["html"].(string), "procedure_seed") {
		t.Errorf("read:proposal_creation_form missing procedure_seed option")
	}

	// Kind 15: proposal_atom_edit
	editAtomDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropEditAtomID, "revision": seed.PropEditAtomRev,
		"frontier": frontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	editAtomDigest := webuiExtractAttr(t, editAtomDet["html"].(string), "data-review-digest")
	editAtomFrontier := webuiExtractAttr(t, editAtomDet["html"].(string), "data-frontier")
	atomEditPayload := map[string]any{
		"text":      "Edited atom constraint over real loopback HTTP",
		"subject":   "EditAtomSubject",
		"predicate": "requires",
		"object":    "loopback",
	}
	atomEditPrev := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_atom_edit", "proposal_id": seed.PropEditAtomID,
		"revision": seed.PropEditAtomRev, "frontier": editAtomFrontier,
		"review_digest": editAtomDigest, "atom_edit": atomEditPayload,
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_atom_edit", atomEditPrev["html"].(string))
	editedAtomDigest := webuiExtractAttr(t, atomEditPrev["html"].(string), "data-review-digest")
	editedAtomFrontier := webuiExtractAttr(t, atomEditPrev["html"].(string), "data-frontier")

	// Kind 16: proposal_procedure_edit
	editProcDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropEditProcID, "revision": seed.PropEditProcRev,
		"frontier": frontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	editProcDigest := webuiExtractAttr(t, editProcDet["html"].(string), "data-review-digest")
	editProcFrontier := webuiExtractAttr(t, editProcDet["html"].(string), "data-frontier")
	procEditPayload := map[string]any{
		"title":   "Edited Procedure Over HTTP",
		"summary": "Edited summary verified over TCP",
		"stages":  []string{"Run go vet", "Run go test -race"},
		"done": map[string]any{
			"success": []string{"Tests pass"},
			"abort":   []string{"Build broken"},
			"verify":  []string{"Exit 0"},
		},
	}
	procEditPrev := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_procedure_edit", "proposal_id": seed.PropEditProcID,
		"revision": seed.PropEditProcRev, "frontier": editProcFrontier,
		"review_digest": editProcDigest, "procedure_edit": procEditPayload,
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_procedure_edit", procEditPrev["html"].(string))

	// Kind 18: system_diagnostics
	sysDiag := cli.mustPostOK("/api/read", map[string]any{"kind": "system_diagnostics"})
	sysDiagHTML := sysDiag["html"].(string)
	webuiAssertNoTemplateLeak(t, "read:system_diagnostics", sysDiagHTML)
	initialFileHash := webuiExtractAttr(t, sysDiagHTML, "data-file-hash")
	rawCfgBytes, err := os.ReadFile(env.ConfigPath)
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	initialCfgSource := string(rawCfgBytes)

	// Kind 19: forget_preview
	fpResp := cli.mustPostOK("/api/read", map[string]any{
		"kind":   "forget_preview",
		"target": map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})
	if fpResp["status"] != "available" || fpResp["core_membership_atom_retained"] != true {
		t.Fatalf("read:forget_preview unexpected: %#v", fpResp)
	}

	// Kind 20: purge_preview
	ppResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "purge_preview", "repository_id": seed.RepoPurgeID, "repository_revision": 1,
	})
	if ppResp["status"] != "available" {
		t.Fatalf("read:purge_preview unexpected: %#v", ppResp)
	}

	// --- Route 9: POST /api/search ---
	srResp := cli.mustPostOK("/api/search", map[string]any{
		"text":      "unique_search_token_alpha",
		"selection": map[string]any{"kind": "repository", "repository_id": seed.RepoAlphaID},
		"after":     nil,
		"filters":   map[string]any{"answer_shape": "source_snippet", "temporal_mode": "current"},
	})
	webuiAssertNoTemplateLeak(t, "POST /api/search", srResp["html"].(string))

	// --- Route 10: POST /api/proposal-accept (plain accept + edit accept + merge accept!) ---
	accPlain := cli.mustPostOK("/api/proposal-accept", map[string]any{
		"request_id": webuiNewUUIDv7(t), "proposal_id": seed.PropExplicitID,
		"revision": seed.PropExplicitRev, "frontier": explicitFrontier, "review_digest": explicitDigest,
	})
	if accPlain["status"] != "applied" {
		t.Fatalf("plain proposal-accept failed: %#v", accPlain)
	}

	accEdit := cli.mustPostOK("/api/proposal-accept", map[string]any{
		"request_id": webuiNewUUIDv7(t), "proposal_id": seed.PropEditAtomID,
		"revision": seed.PropEditAtomRev, "frontier": editedAtomFrontier,
		"review_digest": editedAtomDigest, "atom_edit": atomEditPayload,
	})
	if accEdit["status"] != "applied" {
		t.Fatalf("edit proposal-accept failed: %#v", accEdit)
	}

	// Refresh frontier before reading merge proposal detail (work around review.go Frontier/Digest mismatch bug reported to @coordinator while still exercising merge accept).
	freshMergeFrontier := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})["frontier"].(string)
	mergeDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropMergeProcID, "revision": seed.PropMergeProcRev,
		"frontier": freshMergeFrontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	mergeDigest := webuiExtractAttr(t, mergeDet["html"].(string), "data-review-digest")
	mergeFrontier := webuiExtractAttr(t, mergeDet["html"].(string), "data-frontier")
	accMerge := cli.mustPostOK("/api/proposal-accept", map[string]any{
		"request_id": webuiNewUUIDv7(t), "proposal_id": seed.PropMergeProcID,
		"revision": seed.PropMergeProcRev, "frontier": mergeFrontier, "review_digest": mergeDigest,
	})
	if accMerge["status"] != "applied" {
		t.Fatalf("merge proposal-accept failed: %#v", accMerge)
	}

	// --- Route 11: POST /api/proposal-disposition (defer + reject!) ---
	freshDeferFrontier := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})["frontier"].(string)
	deferDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropDeferID, "revision": seed.PropDeferRev,
		"frontier": freshDeferFrontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	deferRes := cli.mustPostOK("/api/proposal-disposition", map[string]any{
		"request_id":    webuiNewUUIDv7(t),
		"proposal_id":   seed.PropDeferID,
		"revision":      seed.PropDeferRev,
		"frontier":      webuiExtractAttr(t, deferDet["html"].(string), "data-frontier"),
		"review_digest": webuiExtractAttr(t, deferDet["html"].(string), "data-review-digest"),
		"decision":      map[string]any{"kind": "defer", "waiting_on": "manual_review"},
	})
	if deferRes["status"] != "applied" {
		t.Fatalf("proposal defer failed: %#v", deferRes)
	}

	freshRejFrontier := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})["frontier"].(string)
	rejDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.PropRejectID, "revision": seed.PropRejectRev,
		"frontier": freshRejFrontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	rejRes := cli.mustPostOK("/api/proposal-disposition", map[string]any{
		"request_id":    webuiNewUUIDv7(t),
		"proposal_id":   seed.PropRejectID,
		"revision":      seed.PropRejectRev,
		"frontier":      webuiExtractAttr(t, rejDet["html"].(string), "data-frontier"),
		"review_digest": webuiExtractAttr(t, rejDet["html"].(string), "data-review-digest"),
		"decision":      map[string]any{"kind": "reject"},
	})
	if rejRes["status"] != "applied" {
		t.Fatalf("proposal reject failed: %#v", rejRes)
	}

	// Refresh latest frontier via list
	curFrontier := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)

	// --- Route 12: POST /api/negative-revision ---
	negRevDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.NegEvRevisionID, "revision": seed.NegEvRevisionID,
		"frontier": curFrontier, "surface": "explorer", "object_kind": "procedure_negative_evidence",
	})
	negRevHTML := negRevDet["html"].(string)
	webuiAssertNoTemplateLeak(t, "read:detail:negative_revision", negRevHTML)
	negRevRev := webuiExtractAttr(t, negRevHTML, "data-review-revision")
	negRevFrontier := webuiExtractAttr(t, negRevHTML, "data-frontier")
	if negRevRev != seed.NegEvRevisionRev {
		t.Fatalf("negative-revision detail review_revision=%q want %q", negRevRev, seed.NegEvRevisionRev)
	}
	negRevStale := cli.mustPostOK("/api/negative-revision", map[string]any{
		"request_id":           webuiNewUUIDv7(t),
		"negative_evidence_id": seed.NegEvRevisionID,
		"review_revision":      webuiNewUUIDv7(t),
		"frontier":             negRevFrontier,
	})
	if negRevStale["status"] != "conflict" || negRevStale["reason"] != "optimistic_conflict" {
		t.Fatalf("negative-revision stale review_revision expected optimistic_conflict, got %#v", negRevStale)
	}
	negRevRes := cli.mustPostOK("/api/negative-revision", map[string]any{
		"request_id":           webuiNewUUIDv7(t),
		"negative_evidence_id": seed.NegEvRevisionID,
		"review_revision":      negRevRev,
		"frontier":             negRevFrontier,
	})
	if negRevRes["status"] != "applied" {
		t.Fatalf("negative-revision failed: %#v", negRevRes)
	}

	// --- Route 13: POST /api/negative-review ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	negReviewDet := cli.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": seed.NegEvReviewID, "revision": seed.NegEvReviewID,
		"frontier": curFrontier, "surface": "explorer", "object_kind": "procedure_negative_evidence",
	})
	negReviewHTML := negReviewDet["html"].(string)
	webuiAssertNoTemplateLeak(t, "read:detail:negative_review", negReviewHTML)
	negReviewRev := webuiExtractAttr(t, negReviewHTML, "data-review-revision")
	negReviewFrontier := webuiExtractAttr(t, negReviewHTML, "data-frontier")
	if negReviewRev != seed.NegEvReviewRev {
		t.Fatalf("negative-review detail review_revision=%q want %q", negReviewRev, seed.NegEvReviewRev)
	}
	negReviewStale := cli.mustPostOK("/api/negative-review", map[string]any{
		"request_id":           webuiNewUUIDv7(t),
		"negative_evidence_id": seed.NegEvReviewID,
		"review_revision":      webuiNewUUIDv7(t),
		"frontier":             negReviewFrontier,
		"decision":             "dismiss_attribution",
	})
	if negReviewStale["status"] != "conflict" || negReviewStale["reason"] != "optimistic_conflict" {
		t.Fatalf("negative-review stale review_revision expected optimistic_conflict, got %#v", negReviewStale)
	}
	negReviewRes := cli.mustPostOK("/api/negative-review", map[string]any{
		"request_id":           webuiNewUUIDv7(t),
		"negative_evidence_id": seed.NegEvReviewID,
		"review_revision":      negReviewRev,
		"frontier":             negReviewFrontier,
		"decision":             "dismiss_attribution",
	})
	if negReviewRes["status"] != "applied" {
		t.Fatalf("negative-review failed: %#v", negReviewRes)
	}

	// --- Route 14: POST /api/procedure-suspend ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	suspRes := cli.mustPostOK("/api/procedure-suspend", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"revision":   seed.ProcSuspendRev,
		"frontier":   curFrontier,
	})
	if suspRes["status"] != "applied" {
		t.Fatalf("procedure-suspend failed: %#v", suspRes)
	}

	// --- Route 15: POST /api/proposal-correction ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	corrRes := cli.mustPostOK("/api/proposal-correction", map[string]any{
		"request_id":       webuiNewUUIDv7(t),
		"frontier":         curFrontier,
		"atom_id":          seed.AtomCorrectID,
		"base_revision_id": seed.AtomCorrectRev,
		"content": map[string]any{
			"text":      "Corrected atom content via WebUI E2E",
			"subject":   "CorrectionTarget",
			"predicate": "expects",
			"object":    "evertrace",
		},
	})
	if corrRes["status"] != "applied" {
		t.Fatalf("proposal-correction failed: %#v", corrRes)
	}

	// --- Route 16: POST /api/proposal-creation (constraint + procedure_seed) ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	createAtomRes := cli.mustPostOK("/api/proposal-creation", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"frontier":   curFrontier,
		"scope":      map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
		"kind":       "constraint",
		"content": map[string]any{
			"text":      "Always verify E2E contracts under -race",
			"subject":   "ci_gate",
			"predicate": "enforces",
			"object":    "race",
		},
	})
	if createAtomRes["status"] != "applied" {
		t.Fatalf("proposal-creation (constraint) failed: %#v", createAtomRes)
	}
	createSeedRes := cli.mustPostOK("/api/proposal-creation", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"frontier":   curFrontier,
		"scope":      map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
		"kind":       "procedure_seed",
		"content": map[string]any{
			"kind":        "workflow",
			"title":       "E2E Seeded Procedure",
			"description": "Created from WebUI modal",
			"excludes":    []string{"prod_mutation"},
		},
	})
	if createSeedRes["status"] != "applied" {
		t.Fatalf("proposal-creation (procedure_seed) failed: %#v", createSeedRes)
	}

	// --- Route 17: POST /api/session-import-admin ---
	impQueueRes := cli.mustPostOK("/api/session-import-admin", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"session_id": seed.ImportSessionID,
		"action":     "queue_import",
	})
	if impQueueRes["status"] == nil || impQueueRes["status"] == "" {
		t.Fatalf("session-import-admin queue_import unexpected: %#v", impQueueRes)
	}
	impRevokeRes := cli.mustPostOK("/api/session-import-admin", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"session_id": seed.ImportSessionID,
		"action":     "revoke_access",
	})
	if impRevokeRes["status"] == nil || impRevokeRes["status"] == "" {
		t.Fatalf("session-import-admin revoke_access unexpected: %#v", impRevokeRes)
	}

	// --- Route 18: POST /api/repository-access (disable + enable on RepoBeta) ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	repoDis := cli.mustPostOK("/api/repository-access", map[string]any{
		"request_id":          webuiNewUUIDv7(t),
		"frontier":            curFrontier,
		"repository_id":       seed.RepoBetaID,
		"repository_revision": 1,
		"action":              "disable",
	})
	if repoDis["status"] != "applied" {
		t.Fatalf("repository-access disable failed: %#v", repoDis)
	}
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	repoEn := cli.mustPostOK("/api/repository-access", map[string]any{
		"request_id":          webuiNewUUIDv7(t),
		"frontier":            curFrontier,
		"repository_id":       seed.RepoBetaID,
		"repository_revision": 2,
		"action":              "enable",
		"worktree_id":         seed.WTBetaNewID,
	})
	if repoEn["status"] != "applied" {
		t.Fatalf("repository-access enable failed: %#v", repoEn)
	}

	// --- Route 19: POST /api/forget-object ---
	fpFresh := cli.mustPostOK("/api/read", map[string]any{
		"kind":   "forget_preview",
		"target": map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})
	fpPrev := fpFresh["preview"].(map[string]any)
	forgetRes := cli.mustPostOK("/api/forget-object", map[string]any{
		"request_id":                   webuiNewUUIDv7(t),
		"frontier":                     fpFresh["frontier"],
		"target":                       map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
		"expected_revision_ids":        fpPrev["exact_revision_ids"],
		"expected_deletion_generation": fpPrev["deletion_generation"],
	})
	if forgetRes["status"] != "applied" {
		t.Fatalf("forget-object failed: %#v", forgetRes)
	}

	// --- Route 20: POST /api/wake-memory (rejects core_membership 400, wakes dormant atom 200) ---
	cWakeBad, _, _, _ := cli.postJSON("/api/wake-memory", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"frontier":   fpFresh["frontier"],
		"target":     map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})
	if cWakeBad != http.StatusBadRequest {
		t.Errorf("wake-memory on core_membership expected 400, got %d", cWakeBad)
	}
	wakeRes := cli.mustPostOK("/api/wake-memory", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"frontier":   fpFresh["frontier"],
		"target":     map[string]any{"kind": "atom", "atom_id": seed.AtomDormantID},
	})
	if wakeRes["status"] != "applied" {
		t.Fatalf("wake-memory atom failed: %#v", wakeRes)
	}

	// --- Route 21: POST /api/purge-repository (on disposable RepoPurgeID) ---
	ppFresh := cli.mustPostOK("/api/read", map[string]any{
		"kind": "purge_preview", "repository_id": seed.RepoPurgeID, "repository_revision": 1,
	})
	ppPrev := ppFresh["preview"].(map[string]any)
	// Mismatched confirmation -> 400
	cPurgeBad, _, _, _ := cli.postJSON("/api/purge-repository", map[string]any{
		"request_id":                   webuiNewUUIDv7(t),
		"frontier":                     ppFresh["frontier"],
		"repository_id":                seed.RepoPurgeID,
		"repository_confirmation":      "wrong",
		"repository_revision":          1,
		"expected_deletion_generation": ppPrev["deletion_generation"],
	})
	if cPurgeBad != http.StatusBadRequest {
		t.Errorf("purge-repository mismatched confirmation expected 400, got %d", cPurgeBad)
	}
	purgeRes := cli.mustPostOK("/api/purge-repository", map[string]any{
		"request_id":                   webuiNewUUIDv7(t),
		"frontier":                     ppFresh["frontier"],
		"repository_id":                seed.RepoPurgeID,
		"repository_confirmation":      seed.RepoPurgeID,
		"repository_revision":          1,
		"expected_deletion_generation": ppPrev["deletion_generation"],
	})
	if purgeRes["status"] != "applied" {
		t.Fatalf("purge-repository failed: %#v", purgeRes)
	}

	// --- Route 22: POST /api/maintenance-job ---
	curFrontier = cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	maintRes := cli.mustPostOK("/api/maintenance-job", map[string]any{
		"request_id": webuiNewUUIDv7(t),
		"frontier":   curFrontier,
		"job_kind":   "collect_garbage",
	})
	if maintRes["status"] != "queued" && maintRes["status"] != "applied" {
		t.Fatalf("maintenance-job collect_garbage unexpected: %#v", maintRes)
	}

	// --- Route 23: POST /api/config-precheck ---
	preBad := cli.mustPostOK("/api/config-precheck", map[string]any{"source": "config_version = 2\n"})
	if preBad["valid"] != false || preBad["authoritative"] != false {
		t.Fatalf("config-precheck invalid version unexpected: %#v", preBad)
	}
	updatedCfgSrc := strings.TrimRight(initialCfgSource, "\n") + "\nlog_level = \"debug\"\n"
	preGood := cli.mustPostOK("/api/config-precheck", map[string]any{"source": updatedCfgSrc})
	if preGood["valid"] != true || preGood["authoritative"] != false {
		t.Fatalf("config-precheck valid TOML unexpected: %#v", preGood)
	}

	// --- Route 24: POST /api/config-write (409 on stale hash + 200 applied optimistic edit!) ---
	cStaleCfg, staleCfgResp, _, _ := cli.postJSON("/api/config-write", map[string]any{
		"request_id":         webuiNewUUIDv7(t),
		"source":             updatedCfgSrc,
		"expected_file_hash": strings.Repeat("0", 64),
	})
	if cStaleCfg != http.StatusConflict || staleCfgResp["error"] != "conflict" {
		t.Fatalf("config-write stale hash expected 409 conflict, got %d %#v", cStaleCfg, staleCfgResp)
	}
	cfgWriteRes := cli.mustPostOK("/api/config-write", map[string]any{
		"request_id":         webuiNewUUIDv7(t),
		"source":             updatedCfgSrc,
		"expected_file_hash": initialFileHash,
	})
	if cfgWriteRes["outcome"] != "applied" {
		t.Fatalf("config-write optimistic edit expected applied, got %#v", cfgWriteRes)
	}
	if cfgWriteRes["file_hash"] == initialFileHash {
		t.Errorf("expected config-write to return new file_hash")
	}

	// --- Route 25: POST /api/config-reload ---
	cfgReloadRes := cli.mustPostOK("/api/config-reload", map[string]any{
		"request_id": webuiNewUUIDv7(t),
	})
	if cfgReloadRes["outcome"] != "prepared" && cfgReloadRes["outcome"] != "applied" {
		t.Fatalf("config-reload unexpected: %#v", cfgReloadRes)
	}

	// --- Route 26: POST /api/export (strict path redaction: result.Path == nil!) ---
	expResp := cli.mustPostOK("/api/export", map[string]any{
		"selections": []map[string]any{
			{"object_ref": seed.AtomOlderRecID, "expected_revision_ref": seed.AtomOlderRecRev2},
			{"object_ref": seed.AtomNewerRecID, "expected_revision_ref": seed.AtomNewerRecRev},
		},
	})
	if expResp["status"] != "published" {
		t.Fatalf("POST /api/export expected published, got %#v", expResp)
	}
	if _, leaked := expResp["path"]; leaked {
		t.Fatalf("SECURITY VIOLATION: POST /api/export leaked local path: %#v", expResp)
	}
	exportID, _ := expResp["export_id"].(string)
	expFiles, _ := expResp["files"].([]any)
	if exportID == "" || len(expFiles) < 2 {
		t.Fatalf("expected export_id and >=2 files, got %#v", expResp)
	}
	f0 := expFiles[0].(map[string]any)["file_name"].(string)
	f1 := expFiles[1].(map[string]any)["file_name"].(string)
	if f0 != "01-object.md" || f1 != "02-object.md" {
		t.Errorf("export files not sorted lexicographically: %q, %q", f0, f1)
	}

	// --- Route 27: POST /api/export-download (streaming + chunk-0 preflight 404) ---
	dlCode, _, dlHTTP, dlBytes := cli.postJSON("/api/export-download", map[string]any{
		"export_id": exportID,
		"file_name": f0,
	})
	if dlCode != http.StatusOK {
		t.Fatalf("POST /api/export-download expected 200, got %d: %s", dlCode, string(dlBytes))
	}
	webuiAssertSecurityHeaders(t, dlHTTP.Header, "POST /api/export-download")
	if !strings.Contains(dlHTTP.Header.Get("Content-Disposition"), `attachment; filename="`+f0+`"`) {
		t.Errorf("unexpected Content-Disposition: %q", dlHTTP.Header.Get("Content-Disposition"))
	}
	if !strings.Contains(string(dlBytes), "AtomOlderRecorded") && !strings.Contains(string(dlBytes), "AtomNewerRecorded") {
		t.Errorf("downloaded export content missing expected atom body")
	}
	// Missing file -> chunk-0 preflight returns clean JSON 404 (never 200 stream)
	missCode, missErr, _, _ := cli.postJSON("/api/export-download", map[string]any{
		"export_id": exportID,
		"file_name": "64-object.md",
	})
	if missCode != http.StatusNotFound || missErr["error"] != "not_found" {
		t.Errorf("missing export file expected 404 not_found, got %d %#v", missCode, missErr)
	}

	// --- Route 28: POST /api/host-check ---
	badHostCode, _, _, _ := cli.postJSON("/api/host-check", map[string]any{"host_id": "invalid_host"})
	if badHostCode != http.StatusBadRequest {
		t.Errorf("invalid host_id expected 400, got %d", badHostCode)
	}
	hostCheckRes := cli.mustPostOK("/api/host-check", map[string]any{"host_id": "codex_installed"})
	if hostCheckRes["host_id"] != "codex_installed" || hostCheckRes["paid_provider_authorized"] != false {
		t.Fatalf("host-check unexpected: %#v", hostCheckRes)
	}

	// --- Route 29: POST /api/trigger-deep-dream ---
	badDDCode, _, _, _ := cli.postJSON("/api/trigger-deep-dream", map[string]any{"repository_id": "repo:bad"})
	if badDDCode != http.StatusBadRequest {
		t.Errorf("invalid trigger-deep-dream repo expected 400, got %d", badDDCode)
	}
	ddRes := cli.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": seed.RepoAlphaID})
	if ddRes["status"] != "llm_unavailable" && ddRes["status"] != "queued" && ddRes["status"] != "already_active" {
		t.Fatalf("trigger-deep-dream unexpected status: %#v", ddRes)
	}

	// --- Route 7: POST /api/logout ---
	logoutRes := cli.mustPostOK("/api/logout", map[string]any{})
	if logoutRes["closed"] != true {
		t.Fatalf("POST /api/logout expected closed=true, got %#v", logoutRes)
	}
	afterLogoutCode, _, _, _ := cli.getAPI("/api/status")
	if afterLogoutCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLogoutCode)
	}
}

// ============================================================================
// Test 2: All 6+3 Time-Descending Sorting Contracts + Anti-Flicker + Manual Deep Dream Queueing
// ============================================================================

func TestWebUILiveAll6Plus3SortingAntiFlickerAndDeepDreamQueue(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)

	// Enable [llm] in config while running daemon in --browse-only so manual
	// Deep Dream trigger queues a real deep_dream_v1 job deterministically!
	env.WriteConfig(t, `
[llm]
enabled = true
base_url = "http://127.0.0.1:1/v1"
model = "test-model"
api_key_env = "EVERTRACE_TEST_LLM_KEY"
`)
	seed := webuiSeedRichStore(t, env)

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Binary:     bins.Require(t, "evertraced"),
		BrowseOnly: true,
		Env:        []string{"EVERTRACE_TEST_LLM_KEY=sk-test-dummy-not-called"},
	})
	_ = dp

	ephemeralPort := uint16(0)
	wp := webuiStartWebLease(t, bins, env, &ephemeralPort)
	cli := webuiNewHTTPClient(t, wp)
	cli.login()

	// 1. Memories sorting (recorded_newest default vs recorded_oldest vs event_newest vs event_oldest)
	assertOrder := func(label, htmlStr, first, second string) {
		t.Helper()
		i1 := strings.Index(htmlStr, first)
		i2 := strings.Index(htmlStr, second)
		if i1 < 0 || i2 < 0 || i1 >= i2 {
			t.Errorf("%s: expected %q before %q (idx1=%d idx2=%d)", label, first, second, i1, i2)
		}
	}
	memRecNew := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["html"].(string)
	assertOrder("Sort #1 (memories recorded_newest)", memRecNew, "AtomNewerRecorded", "AtomOlderRecorded")
	memRecOld := cli.mustPostOK("/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"order": "recorded_oldest"},
	})["html"].(string)
	assertOrder("Sort #1 (memories recorded_oldest)", memRecOld, "AtomOlderRecorded", "AtomNewerRecorded")
	memEvNew := cli.mustPostOK("/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"order": "event_newest"},
	})["html"].(string)
	assertOrder("Sort #1 (memories event_newest)", memEvNew, "AtomOlderRecorded", "AtomNewerRecorded")
	memEvOld := cli.mustPostOK("/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"order": "event_oldest"},
	})["html"].(string)
	assertOrder("Sort #1 (memories event_oldest)", memEvOld, "AtomNewerRecorded", "AtomOlderRecorded")

	// 2. Overview sorting + Anti-Flicker byte-identical overview.html across repeated polls!
	ov1 := cli.mustPostOK("/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	ov1HTML := ov1["html"].(string)
	assertOrder("Sort #2 (overview recorded)", ov1HTML, "AtomNewerRecorded", "AtomOlderRecorded")
	time.Sleep(150 * time.Millisecond)
	ov2 := cli.mustPostOK("/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	if ov1HTML != ov2["html"].(string) {
		t.Errorf("Anti-Flicker violated: overview.html changed across repeated polls at same frontier!")
	}
	if ov1["observed_at_us"].(string) == ov2["observed_at_us"].(string) {
		t.Errorf("expected observed_at_us to advance across 150ms sleep")
	}
	ovEv := cli.mustPostOK("/api/read", map[string]any{
		"kind": "overview",
		"query": map[string]any{
			"time_range": map[string]any{"basis": "event", "from_us": nil, "until_us": nil},
		},
	})["html"].(string)
	assertOrder("Sort #2 (overview event basis)", ovEv, "AtomOlderRecorded", "AtomNewerRecorded")

	// 3. Source Catalog sorting (3 hosts: Codex newest -> Pi middle -> AGY oldest; subagent hidden by default!)
	catDef := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
	})["html"].(string)
	idxCodex := strings.Index(catDef, "Codex Main Architecture Session")
	idxPi := strings.Index(catDef, "Pi Debugging Session")
	idxAgy := strings.Index(catDef, "AGY Planner Session")
	if idxCodex < 0 || idxPi < 0 || idxAgy < 0 {
		t.Fatalf("Sort #3 (source_catalog): missing one of 3 hosts (codex=%d pi=%d agy=%d)", idxCodex, idxPi, idxAgy)
	}
	if !(idxCodex < idxPi && idxPi < idxAgy) {
		t.Errorf("Sort #3 (source_catalog): expected time-descending Codex -> Pi -> AGY, got indices %d, %d, %d", idxCodex, idxPi, idxAgy)
	}
	if strings.Contains(catDef, "Hidden Subagent Session") {
		t.Errorf("Sort #3 (source_catalog): subagent must be hidden by default (include_subagents=false)")
	}
	catWithSub := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}, "include_subagents": true},
	})["html"].(string)
	if !strings.Contains(catWithSub, "Hidden Subagent Session") {
		t.Errorf("Sort #3 (source_catalog): subagent should appear when include_subagents=true")
	}

	// 4. Session Episodes sorting (default descending=true -> #3 Ep3, #2 Ep2, #1 Ep1; asc toggles reverse!)
	epDesc := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 3, "descending": true,
	})["html"].(string)
	if !(strings.Index(epDesc, "Episode-30-Final") < strings.Index(epDesc, "Episode-20-WebUI") &&
		strings.Index(epDesc, "Episode-20-WebUI") < strings.Index(epDesc, "Episode-10-Init")) {
		t.Errorf("Sort #4 (session_episodes desc): expected Ep30 -> Ep20 -> Ep10")
	}
	epAsc := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 1, "descending": false,
	})["html"].(string)
	if !(strings.Index(epAsc, "Episode-10-Init") < strings.Index(epAsc, "Episode-20-WebUI") &&
		strings.Index(epAsc, "Episode-20-WebUI") < strings.Index(epAsc, "Episode-30-Final")) {
		t.Errorf("Sort #4 (session_episodes asc): expected Ep10 -> Ep20 -> Ep30")
	}

	// 5. Review Inbox sorting: explicit_add (older updated_seq) MUST pin BEFORE newer LLM proposal!
	inboxPending := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})
	inHTML := inboxPending["html"].(string)
	idxPin := strings.Index(inHTML, "PinnedExplicitAddSubject")
	idxLlm := strings.Index(inHTML, "NewerLlmDerivedSubject")
	if idxPin < 0 || idxLlm < 0 || idxPin >= idxLlm {
		t.Errorf("Sort #5 (review inbox): expected explicit_add pinned before newer LLM proposal (pin=%d llm=%d)", idxPin, idxLlm)
	}
	if !strings.Contains(inHTML, "主动添加") {
		t.Errorf("Sort #5 (review inbox): missing 主动添加 badge")
	}

	// 6. Background Jobs sorting: primary jobs DESC (JobPrimaryNew before JobPrimaryOld) + physical_normalization folded in <details>!
	jobsHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})["html"].(string)
	idxJobNew := strings.Index(jobsHTML, seed.JobPrimaryNewID)
	idxJobOld := strings.Index(jobsHTML, seed.JobPrimaryOldID)
	idxFold := strings.Index(jobsHTML, `<details class="compact-meta">`)
	idxNorm1 := strings.Index(jobsHTML, seed.JobNorm1ID)
	idxNorm2 := strings.Index(jobsHTML, seed.JobNorm2ID)
	if idxJobNew < 0 || idxJobOld < 0 || idxJobNew >= idxJobOld {
		t.Errorf("Sort #6 (jobs): expected primary jobs DESC (new=%d old=%d)", idxJobNew, idxJobOld)
	}
	if idxFold < 0 || idxNorm1 <= idxFold || idxNorm2 <= idxFold || idxJobOld >= idxFold {
		t.Errorf("Sort #6 (jobs): expected physical_normalization jobs folded inside <details> beneath primary jobs")
	}

	// Aux 7. Revision History sorting (source_event_seq DESC -> Rev2 before Rev1)
	curFrontier := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
	revsHTML := cli.mustPostOK("/api/read", map[string]any{
		"kind": "revisions", "reference": seed.AtomOlderRecID, "revision": seed.AtomOlderRecRev2, "frontier": curFrontier,
	})["html"].(string)
	if strings.Index(revsHTML, seed.AtomOlderRecRev2) >= strings.Index(revsHTML, seed.AtomOlderRecRev1) {
		t.Errorf("Sort #7 (revisions): expected newer rev2 before older rev1")
	}

	// Aux 8. Repositories, Worktrees & Latest Inventory Refs DESC in system_diagnostics!
	sysHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "system_diagnostics"})["html"].(string)
	if strings.Index(sysHTML, seed.RepoBetaID) >= strings.Index(sysHTML, seed.RepoAlphaID) {
		t.Errorf("Sort #8 (repositories): expected repo_id DESC (RepoBeta before RepoAlpha)")
	}
	if strings.Index(sysHTML, seed.WTBetaNewID) >= strings.Index(sysHTML, seed.WTBetaOldID) {
		t.Errorf("Sort #8 (worktrees): expected worktree_id DESC (WTBetaNew before WTBetaOld)")
	}
	if strings.Index(sysHTML, seed.InvJobNewID) >= strings.Index(sysHTML, seed.InvJobOldID) {
		t.Errorf("Sort #8 (inventory refs): expected InvJobNewID before InvJobOldID")
	}

	// Aux 9. Export Files sorted lexicographically (01-object.md, 02-object.md)
	expResp := cli.mustPostOK("/api/export", map[string]any{
		"selections": []map[string]any{
			{"object_ref": seed.AtomOlderRecID},
			{"object_ref": seed.AtomNewerRecID},
		},
	})
	files := expResp["files"].([]any)
	if len(files) < 2 || files[0].(map[string]any)["file_name"] != "01-object.md" || files[1].(map[string]any)["file_name"] != "02-object.md" {
		t.Errorf("Sort #9 (export files): expected 01-object.md, 02-object.md, got %#v", files)
	}

	// Manual Deep Dream trigger with LLM enabled -> queues real deep_dream_v1 job!
	ddQueued := cli.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": seed.RepoAlphaID})
	if ddQueued["status"] != "queued" {
		t.Fatalf("manual Deep Dream with llm.enabled=true expected queued, got %#v", ddQueued)
	}
	qJobs, _ := ddQueued["queued_job_ids"].([]any)
	if len(qJobs) != 1 {
		t.Fatalf("expected 1 queued deep_dream_v1 job, got %#v", qJobs)
	}
	jobsAfterDD := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})["html"].(string)
	if !strings.Contains(jobsAfterDD, qJobs[0].(string)) {
		t.Errorf("newly queued deep_dream_v1 job %v not visible in jobs list", qJobs[0])
	}
}

// ============================================================================
// Test 3: Default Port 18473 + Single-Lease Mutex + Immediate Teardown (<2s)
//         on SIGINT / SIGTERM / SIGKILL while evertraced stays healthy on UDS!
// ============================================================================

func TestWebUIDefaultPort18473AndImmediateTeardownOnSignal(t *testing.T) {
	// Guard against another host process already holding 18473.
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("port 127.0.0.1:18473 is unexpectedly occupied before test start")
	}

	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	webuiSeedRichStore(t, env)

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Binary:     bins.Require(t, "evertraced"),
		BrowseOnly: true,
	})

	// 1. Daemon alone must open ZERO TCP listeners on 18473!
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("evertraced must NOT listen on 127.0.0.1:18473 before evertrace --web acquires lease")
	}

	assertPortClosedWithin := func(addr string, limit time.Duration, label string) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
			if err != nil {
				if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused") {
					return
				}
			} else {
				_ = conn.Close()
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("%s: TCP listener on %s did NOT return connection refused within %s", label, addr, limit)
	}

	assertDaemonHealthy := func(label string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		h, err := dp.Health(ctx)
		if err != nil || h.Mode != ipc.HealthModeNormal {
			t.Fatalf("%s: evertraced UDS health degraded after WebUI teardown: h=%+v err=%v", label, h, err)
		}
	}

	// 2. Start `evertrace --web` with NO --port flag -> MUST default to exact 127.0.0.1:18473!
	wp1 := webuiStartWebLease(t, bins, env, nil)
	if wp1.port != 18473 || wp1.urlStr != "http://127.0.0.1:18473/" {
		t.Fatalf("default --web port mismatch: port=%d url=%q want 18473", wp1.port, wp1.urlStr)
	}
	cli1 := webuiNewHTTPClient(t, wp1)
	cli1.login()
	r1, b1 := cli1.doRaw(http.MethodGet, "/", nil, nil)
	if r1.StatusCode != http.StatusOK || !strings.Contains(string(b1), `<meta name="color-scheme" content="light" />`) {
		t.Fatalf("GET http://127.0.0.1:18473/ failed: status=%d", r1.StatusCode)
	}

	// 3. Single-active WebLease mutex: second concurrent `--web` must fail cleanly with exit 2!
	dupCmd := exec.Command(bins.Require(t, "evertrace"), "--config", env.ConfigPath, "--web", "--port", "0")
	dupCmd.Env = webuiChildEnv(env.HomeDir)
	dupOut, dupErr := dupCmd.CombinedOutput()
	if dupErr == nil {
		t.Fatalf("second concurrent --web unexpectedly succeeded: %s", string(dupOut))
	}
	var exitErr *exec.ExitError
	if !errors.As(dupErr, &exitErr) || exitErr.ExitCode() != 2 {
		t.Errorf("second concurrent --web expected exit code 2, got err=%v output=%s", dupErr, string(dupOut))
	}

	// 4. SIGINT -> clean exit + immediate TCP teardown (<2s) + daemon stays healthy on UDS!
	if err := wp1.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("SIGINT evertrace --web: %v", err)
	}
	select {
	case <-wp1.waitDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("evertrace --web did not exit within 2s after SIGINT")
	}
	if err := wp1.Wait(); err != nil {
		t.Errorf("evertrace --web SIGINT exit error: %v (stderr=%s)", err, wp1.stderr.String())
	}
	assertPortClosedWithin("127.0.0.1:18473", 2*time.Second, "after SIGINT")
	assertDaemonHealthy("after SIGINT")

	// 5. Re-acquire explicit `--port 18473` -> SIGTERM -> immediate TCP teardown (<2s) + daemon healthy!
	p18473 := uint16(18473)
	wp2 := webuiStartWebLease(t, bins, env, &p18473)
	cli2 := webuiNewHTTPClient(t, wp2)
	cli2.login()
	if err := wp2.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM evertrace --web: %v", err)
	}
	select {
	case <-wp2.waitDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("evertrace --web did not exit within 2s after SIGTERM")
	}
	if err := wp2.Wait(); err != nil {
		t.Errorf("evertrace --web SIGTERM exit error: %v", err)
	}
	assertPortClosedWithin("127.0.0.1:18473", 2*time.Second, "after SIGTERM")
	assertDaemonHealthy("after SIGTERM")

	// 6. Re-acquire explicit `--port 18473` -> SIGKILL (hard crash) -> kernel closes UDS -> immediate teardown (<2s)!
	wp3 := webuiStartWebLease(t, bins, env, &p18473)
	cli3 := webuiNewHTTPClient(t, wp3)
	cli3.login()
	if err := wp3.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL evertrace --web: %v", err)
	}
	select {
	case <-wp3.waitDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("evertrace --web did not exit within 2s after SIGKILL")
	}
	assertPortClosedWithin("127.0.0.1:18473", 2*time.Second, "after SIGKILL")
	assertDaemonHealthy("after SIGKILL")
}
