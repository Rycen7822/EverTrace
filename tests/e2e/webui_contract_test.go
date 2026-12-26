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

	"evertrace/app/governance"
	"evertrace/app/web"
	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

type webuiSeed struct {
	RepoAlphaID      string
	RepoBetaID       string
	WTBetaOldID      string
	WTBetaNewID      string
	RepoPurgeID      string
	InvJobOldID      string
	InvJobNewID      string
	CodexSessionID   string
	CodexInstID      string
	CodexSrcRev      string
	CodexObsID       string
	PiInstID         string
	PiSrcRev         string
	AgyInstID        string
	AgySrcRev        string
	ImportSessionID  string
	Ep3ID, Ep3Rev    string
	Digest3ID        string
	AtomOlderRecID   string
	AtomOlderRecRev1 string
	AtomOlderRecRev2 string
	AtomNewerRecID   string
	AtomNewerRecRev  string
	AtomNewerLongTxt string
	AtomDormantID    string
	AtomCorrectID    string
	AtomCorrectRev   string
	CoreMemID        string
	CoreMemRev       string
	ProcAID          string
	ProcARev         string
	ProcSuspendRev   string
	PropExplicitID   string
	PropExplicitRev  string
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
	JobPrimaryOldID  string
	JobPrimaryNewID  string
	JobBackupID      string
	JobNorm1ID       string
	JobNorm2ID       string
}

func webuiID(prefix, tail string) string {
	const base = "019d0000-0000-7000-8000-00000000"
	if prefix == "" {
		return base + tail
	}
	return prefix + ":" + base + tail
}

type webuiLeaseProcess struct {
	*testkit.ManagedProcess
	urlStr   string
	hostPort string
	port     uint16
	stdout   *testkit.LockedBuffer
	stderr   *testkit.LockedBuffer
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
	stdoutBuf := &testkit.LockedBuffer{}
	stderrBuf := &testkit.LockedBuffer{}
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
	resp, raw := c.doRaw(http.MethodGet, path, map[string]string{"X-EverTrace-Web": "1"}, nil)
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

func (c *webuiHTTPClient) mustApplied(path string, payload map[string]any) map[string]any {
	c.t.Helper()
	if _, has := payload["request_id"]; !has {
		payload["request_id"] = testkit.NewLowerUUIDv7(c.t)
	}
	res := c.mustPostOK(path, payload)
	if res["status"] != "applied" {
		c.t.Fatalf("POST %s expected applied, got %#v", path, res)
	}
	return res
}

func (c *webuiHTTPClient) listFrontier() string {
	c.t.Helper()
	return c.mustPostOK("/api/read", map[string]any{"kind": "list"})["frontier"].(string)
}

func (c *webuiHTTPClient) proposalDetail(propID, propRev, frontier string) (html, digest, detFrontier string) {
	c.t.Helper()
	if frontier == "" {
		frontier = c.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})["frontier"].(string)
	}
	det := c.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "reference": propID, "revision": propRev,
		"frontier": frontier, "surface": "inbox", "object_kind": "revision_proposal_revision",
	})
	html = det["html"].(string)
	webuiAssertNoTemplateLeak(c.t, "read:detail:proposal", html)
	return html, webuiExtractAttr(c.t, html, "data-review-digest"), webuiExtractAttr(c.t, html, "data-frontier")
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

func webuiAssertNoTemplateLeak(t testing.TB, label, htmlStr string) {
	t.Helper()
	if strings.Contains(htmlStr, "<no value>") {
		t.Errorf("%s rendered <no value>:\n%s", label, htmlStr)
	}
	if webuiInlineHandlerRe.MatchString(htmlStr) {
		t.Errorf("%s contains inline on*= handler", label)
	}
}

func webuiAssertDecimalString(t testing.TB, m map[string]any, key, label string) {
	t.Helper()
	s, ok := m[key].(string)
	if !ok || s == "" {
		t.Errorf("%s.%s must be decimal string, got %T (%#v)", label, key, m[key], m[key])
		return
	}
	if _, err := strconv.ParseInt(s, 10, 64); err != nil {
		if _, errU := strconv.ParseUint(s, 10, 64); errU != nil {
			t.Errorf("%s.%s=%q is not valid 64-bit decimal string", label, key, s)
		}
	}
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

func webuiSampleProcDraft(repoID, title, summary, evRef string) model.ProcedureDraft {
	if evRef == "" {
		evRef = "obs:" + strings.Repeat("1", 64)
	}
	return model.ProcedureDraft{
		Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow,
		Scope: model.RepositoryScope(model.RepositoryID(repoID)),
		When: model.ProcedureWhen{
			Stage:    "verify",
			Goals:    codec.NonNilSlice[string]{"验证 WebUI 端到端行为"},
			Targets:  codec.NonNilSlice[string]{"go test"},
			Signals:  codec.NonNilSlice[string]{"exit code != 0"},
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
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
		EvidenceRefs:        codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

type webuiAtomPropSpec struct {
	id, rev, subj, text string
	prov                model.AtomProvenance
	status              model.ProposalStatus
	elig                model.ProposalEligibility
	createdBy           model.ProposalCreatedBy
	reason              *string
	acc                 *model.ProposalAcceptance
}

func webuiSeedAtomProposal(tx *store.Tx, repoID, obsID, digestID string, baseUS int64, sp webuiAtomPropSpec) error {
	draft := model.AtomDraft{
		Kind:                  model.AtomKindConstraint,
		EpistemicStatus:       model.EpistemicNotApplicable,
		Scope:                 model.RepositoryScope(model.RepositoryID(repoID)),
		ApplicabilityExpr:     model.ApplicabilityAlways(),
		ValidityInterval:      model.ValidityInterval{ValidFromUS: baseUS},
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{sp.prov},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsID)},
		EvidenceRefs:          codec.NonNilSlice[string]{obsID},
		Value: model.AtomValue{
			Subject: sp.subj, Predicate: "requires", Text: sp.text,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
	p := model.RevisionProposal{
		ProposalID:         model.RevisionProposalID(sp.id),
		ProposalRevisionID: model.RevisionID(sp.rev),
		Operation:          model.ProposalOpCreate,
		TargetKind:         model.ProposalTargetAtom,
		Status:             sp.status,
		Eligibility:        sp.elig,
		CreatedAtUS:        baseUS,
		EvidenceRefs:       codec.NonNilSlice[string]{digestID},
		SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
		ReviewReason:       sp.reason,
		Acceptance:         sp.acc,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
	}
	p.SourceCohortHash, _ = p.RecomputeSourceCohortHash()
	p.Fingerprint, _ = p.RecomputeFingerprint()
	rawP, _ := codec.MarshalCanonical(p)
	var accAuth *string
	if sp.acc != nil {
		accAuth = strPtr(string(sp.acc.AuthorityBasis.Kind))
	}
	return tx.UpsertProposal(store.Proposal{
		ProposalRevisionID: sp.rev, ProposalID: sp.id, IsCurrent: true,
		TargetKind: "atom", Operation: "create", Status: string(sp.status),
		CreatedBy: string(sp.createdBy), AcceptanceAuthority: accAuth, ReviewReason: sp.reason,
		ScopeKind: strPtr("repository"), RepositoryID: strPtr(repoID),
		CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS, PayloadJSON: string(rawP),
	})
}

func webuiSeedProcProposal(
	tx *store.Tx, repoID, obsID, propID, propRev string,
	op model.ProposalOperation, targetID, baseRev string, mergedRevs []model.RevisionID,
	evRefs []string, reason *string, draft model.ProcedureDraft, baseUS int64,
) error {
	p := model.RevisionProposal{
		ProposalID:         model.RevisionProposalID(propID),
		ProposalRevisionID: model.RevisionID(propRev),
		Operation:          op,
		TargetKind:         model.ProposalTargetProcedure,
		Status:             model.ProposalStatusPending,
		Eligibility:        model.EligibilityManualRequired,
		CreatedAtUS:        baseUS,
		EvidenceRefs:       codec.NonNilSlice[string](evRefs),
		SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
		ReviewReason:       reason,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: op, Draft: &draft, MergedRevisionRefs: codec.NonNilSlice[model.RevisionID](mergedRevs),
			},
		},
	}
	var targetPtr, basePtr *string
	if targetID != "" {
		tID := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(targetID)}
		p.TargetID = &tID
		targetPtr = strPtr(targetID)
	}
	if baseRev != "" {
		p.BaseRevisionID = revPtr(baseRev)
		basePtr = strPtr(baseRev)
	}
	p.SourceCohortHash, _ = p.RecomputeSourceCohortHash()
	p.Fingerprint, _ = p.RecomputeFingerprint()
	rawP, _ := codec.MarshalCanonical(p)
	return tx.UpsertProposal(store.Proposal{
		ProposalRevisionID: propRev, ProposalID: propID, IsCurrent: true,
		TargetKind: "procedure", TargetID: targetPtr, BaseRevisionID: basePtr,
		Operation: string(op), Status: "pending", CreatedBy: "system", ReviewReason: reason,
		ScopeKind: strPtr("repository"), RepositoryID: strPtr(repoID),
		CreatedAtUS: baseUS, OccurredAtUS: baseUS, IngestedAtUS: baseUS, PayloadJSON: string(rawP),
	})
}

func webuiSeedRichStore(t testing.TB, env *testkit.TestEnv) *webuiSeed {
	t.Helper()
	alphaDir := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-alpha")).Dir
	betaDir := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-beta")).Dir
	purgeDir := testkit.InitGitRepo(t, filepath.Join(env.Root, "repos", "demo-purge")).Dir

	testkit.NewPiFixtureRoot(t, env.HomeDir).WriteTrustJSON(t, map[string]*bool{
		alphaDir: testkit.BoolPtr(true), betaDir: testkit.BoolPtr(true), purgeDir: testkit.BoolPtr(true),
	})
	importRollout := testkit.NewCodexFixtureRoot(t, env.HomeDir).WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID:  webuiID("", "9901"),
		Timestamp: time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC),
		Cwd:       alphaDir,
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(time.Date(2026, 10, 18, 12, 0, 1, 0, time.UTC), "Queue import smoke check"),
		},
	})

	wtAlpha, wtPurge := webuiID("wt", "0011"), webuiID("wt", "0006")
	taskAlpha, taskBeta := webuiID("task", "0012"), webuiID("task", "0023")
	wsAlpha, wsBeta := webuiID("ws", "0013"), webuiID("ws", "0024")
	piObsID, agyObsID := "obs:"+strings.Repeat("2", 64), "obs:"+strings.Repeat("3", 64)
	digest1ID, digest2ID := webuiID("sdig", "0121"), webuiID("sdig", "0122")
	atomCoreID, atomCoreRev := webuiID("atom", "0206"), webuiID("", "0217")
	atomDormRev := webuiID("", "0214")
	atomGlobalID, atomGlobalRev := webuiID("atom", "0204"), webuiID("", "0215")
	procBID, procBRev := webuiID("proc", "0302"), webuiID("", "0312")
	procSuspendID := webuiID("proc", "0303")
	propLlmID, propLlmRev := webuiID("proposal", "0402"), webuiID("", "0412")
	propAutoAccRev := webuiID("", "0418")
	propHistRejID, propHistRejRev := webuiID("proposal", "0409"), webuiID("", "0419")
	jobFailedHistID := webuiID("", "0504")

	seed := &webuiSeed{
		RepoAlphaID:      webuiID("repo", "0010"),
		RepoBetaID:       webuiID("repo", "0020"),
		WTBetaOldID:      webuiID("wt", "0021"),
		WTBetaNewID:      webuiID("wt", "0022"),
		RepoPurgeID:      webuiID("repo", "0005"),
		InvJobOldID:      webuiID("", "0081"),
		InvJobNewID:      webuiID("", "0082"),
		CodexSessionID:   "sess-codex-01",
		CodexInstID:      "session-rollout:sess-codex-01:c1",
		CodexSrcRev:      strings.Repeat("a", 64),
		CodexObsID:       "obs:" + strings.Repeat("1", 64),
		PiInstID:         "pi-session:sess-pi-01:p1",
		PiSrcRev:         strings.Repeat("b", 64),
		AgyInstID:        "agy-transcript:sess-agy-01:g1",
		AgySrcRev:        strings.Repeat("c", 64),
		ImportSessionID:  importRollout.ThreadID,
		Ep3ID:            webuiID("ep", "0103"),
		Ep3Rev:           webuiID("", "0113"),
		Digest3ID:        webuiID("sdig", "0123"),
		AtomOlderRecID:   webuiID("atom", "0201"),
		AtomOlderRecRev1: webuiID("", "0211"),
		AtomOlderRecRev2: webuiID("", "0212"),
		AtomNewerRecID:   webuiID("atom", "0202"),
		AtomNewerRecRev:  webuiID("", "0213"),
		AtomNewerLongTxt: strings.Repeat("中文回环验证分块内容测试。", 350),
		AtomDormantID:    webuiID("atom", "0203"),
		AtomCorrectID:    webuiID("atom", "0205"),
		AtomCorrectRev:   webuiID("", "0216"),
		CoreMemID:        webuiID("coremem", "0250"),
		CoreMemRev:       webuiID("", "0251"),
		ProcAID:          webuiID("proc", "0301"),
		ProcARev:         webuiID("", "0311"),
		ProcSuspendRev:   webuiID("", "0313"),
		PropExplicitID:   webuiID("proposal", "0401"),
		PropExplicitRev:  webuiID("", "0411"),
		PropEditAtomID:   webuiID("proposal", "0403"),
		PropEditAtomRev:  webuiID("", "0413"),
		PropEditProcID:   webuiID("proposal", "0404"),
		PropEditProcRev:  webuiID("", "0414"),
		PropMergeProcID:  webuiID("proposal", "0405"),
		PropMergeProcRev: webuiID("", "0415"),
		PropDeferID:      webuiID("proposal", "0406"),
		PropDeferRev:     webuiID("", "0416"),
		PropRejectID:     webuiID("proposal", "0407"),
		PropRejectRev:    webuiID("", "0417"),
		PropAutoAccID:    webuiID("proposal", "0408"),
		JobPrimaryOldID:  webuiID("", "0501"),
		JobPrimaryNewID:  webuiID("", "0505"),
		JobBackupID:      webuiID("", "0503"),
		JobNorm1ID:       webuiID("", "0502"),
		JobNorm2ID:       webuiID("", "0506"),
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

	ctx := context.Background()
	baseUS := int64(1_760_000_000_000_000)
	tAgy, tPi, tCodex := baseUS+100_000_000, baseUS+200_000_000, baseUS+300_000_000
	tSub, tImp := baseUS+350_000_000, baseUS+50_000_000
	objET := strPtr("evertrace")

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, r := range []struct {
			id, path, label string
			ino, dt         int64
		}{
			{seed.RepoPurgeID, purgeDir, "demo-purge", 100, 0},
			{seed.RepoAlphaID, alphaDir, "demo-alpha", 101, 1000},
			{seed.RepoBetaID, betaDir, "demo-beta", 102, 2000},
		} {
			if err := e2eSeedRepo(tx, r.id, r.path, 1, r.ino, baseUS+r.dt, `{"label":"`+r.label+`"}`); err != nil {
				return err
			}
		}
		for _, w := range []struct {
			id, repo, kind, path string
			dt                   int64
		}{
			{wtPurge, seed.RepoPurgeID, "main", purgeDir, 0},
			{wtAlpha, seed.RepoAlphaID, "main", alphaDir, 1000},
			{seed.WTBetaOldID, seed.RepoBetaID, "main", betaDir, 2000},
			{seed.WTBetaNewID, seed.RepoBetaID, "linked", betaDir, 3000},
		} {
			if err := e2eSeedWorktree(tx, w.id, w.repo, w.kind, w.path, baseUS+w.dt, `{}`); err != nil {
				return err
			}
		}
		for _, inv := range []struct {
			id, casChar string
			dt          int64
		}{
			{seed.InvJobOldID, "7", 10_000},
			{seed.InvJobNewID, "8", 50_000},
		} {
			if err := tx.UpsertCapabilityInventory(store.CapabilityInventory{
				JobID: inv.id, RepositoryID: seed.RepoAlphaID, WorktreeID: wtAlpha,
				Cwd: alphaDir, RepositoryRevision: 1, SnapshotCasRef: strings.Repeat(inv.casChar, 64),
				RecordedAtUS: baseUS + inv.dt, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for _, tk := range []struct {
			id, goal string
			dt       int64
		}{
			{taskAlpha, "Alpha WebUI E2E Verification", 0},
			{taskBeta, "Beta Sorting Verification", 1000},
		} {
			ts := baseUS + tk.dt
			if err := tx.UpsertTask(store.Task{
				RevisionID: testkit.NewLowerUUIDv7(t), TaskID: tk.id, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: tk.goal,
				CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for _, ws := range []struct{ id, task, repo, wt string }{
			{wsAlpha, taskAlpha, seed.RepoAlphaID, wtAlpha},
			{wsBeta, taskBeta, seed.RepoBetaID, seed.WTBetaNewID},
		} {
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: testkit.NewLowerUUIDv7(t), WorkstreamID: ws.id, IsCurrent: true,
				TaskID: ws.task, RepositoryID: strPtr(ws.repo), WorktreeID: strPtr(ws.wt),
				Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}

		for _, s := range []struct {
			inst, sid, path, format, rev, host, title, bodyState string
			wt                                                   *string
			sub                                                  bool
			size, ts                                             int64
		}{
			{
				seed.AgyInstID, "sess-agy-01",
				filepath.Join(env.HomeDir, ".gemini", "antigravity", "brain", "sess-agy-01", "transcript.jsonl"),
				"agy_transcript_jsonl_v1", seed.AgySrcRev, "agy", "AGY Planner Session", "imported",
				strPtr(wtAlpha), false, 4096, tAgy,
			},
			{
				seed.PiInstID, "sess-pi-01",
				filepath.Join(env.HomeDir, ".pi", "agent", "sessions", "sess-pi-01.jsonl"),
				"pi_session_jsonl_v1", seed.PiSrcRev, "pi", "Pi Debugging Session", "imported",
				strPtr(wtAlpha), false, 3072, tPi,
			},
			{
				seed.CodexInstID, seed.CodexSessionID,
				filepath.Join(env.HomeDir, ".codex", "sessions", "sess-codex-01.jsonl"),
				"codex_rollout_jsonl_v1", seed.CodexSrcRev, "codex", "Codex Main Architecture Session", "imported",
				strPtr(wtAlpha), false, 8192, tCodex,
			},
			{
				"session-rollout:sess-sub-01:s1", "sess-sub-01",
				filepath.Join(env.HomeDir, ".codex", "sessions", "sess-sub-01.jsonl"),
				"codex_rollout_jsonl_v1", strings.Repeat("d", 64), "codex", "Hidden Subagent Session", "imported",
				nil, true, 1024, tSub,
			},
			{
				"session-rollout:" + importRollout.ThreadID + ":imp1", importRollout.ThreadID,
				importRollout.AbsPath, "codex_rollout_jsonl_v1", strings.Repeat("e", 64),
				"codex", "Pending Import Session", "not_imported",
				strPtr(wtAlpha), false, 512, tImp,
			},
		} {
			ts := s.ts
			if err := tx.UpsertSession(store.Session{
				SourceKey: s.inst, SessionID: s.sid, SourceInstanceID: strPtr(s.inst),
				Revision: 1, SourcePath: s.path, SourceFormat: s.format,
				SourceRevision: s.rev, SourceFingerprint: s.rev,
				Host: strPtr(s.host), Title: strPtr(s.title), IsSubagent: s.sub,
				MetadataState: "indexed", BodyState: s.bodyState,
				WorkspaceResolutionKind: "repository", WorkspaceHint: strPtr(alphaDir),
				ResolvedRepositoryID: strPtr(seed.RepoAlphaID), ResolvedWorktreeID: s.wt,
				FileSize: s.size, FileMtimeUS: ts, StartedAtUS: &ts, EndedAtUS: &ts, UpdatedAtUS: ts,
				MetadataJSON: `{}`,
			}); err != nil {
				return err
			}
		}

		for _, wm := range []store.SourceWatermark{
			{SourceInstanceID: seed.CodexInstID, SourceRevision: seed.CodexSrcRev, SourceSequence: 33},
			{SourceInstanceID: seed.PiInstID, SourceRevision: seed.PiSrcRev, SourceSequence: 2},
			{SourceInstanceID: seed.AgyInstID, SourceRevision: seed.AgySrcRev, SourceSequence: 2},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}

		codexUserMsg := `{"type":"response_item","payload":{"type":"message","role":"user",` +
			`"content":[{"type":"input_text","text":"Codex 原文对话：检查回环端口 18473 行为"}]}}`
		codexAssistMsg := `{"type":"response_item","payload":{"type":"message","role":"assistant",` +
			`"content":[{"type":"output_text","text":"已确认 127.0.0.1:18473 按需监听与立即释放。"}]}}`
		piUserMsg := `{"type":"message","timestamp":"2026-10-18T12:00:00Z",` +
			`"message":{"role":"user","content":[{"type":"text","text":"Pi 宿主会话：检查 UTF-8 截断与工具折叠"}]}}`
		agyUserMsg := `{"step_index":0,"type":"USER_INPUT","created_at":"2026-10-18T11:00:00Z",` +
			`"content":"<ADDITIONAL_METADATA>secret_meta_strip</ADDITIONAL_METADATA>` +
			`<USER_REQUEST>AGY 宿主对话保留字面量 <ADDITIONAL_METADATA> 检查</USER_REQUEST>"}`

		for _, sr := range []struct {
			obs, recKey, inst, rev, recID, sid, kind, role, srcRole, txt string
			seq, ts                                                      int64
		}{
			{seed.CodexObsID, "1", seed.CodexInstID, seed.CodexSrcRev, "codex-1", seed.CodexSessionID,
				"codex_rollout_jsonl_v1", "user_utterance", "user", codexUserMsg, 10, tCodex},
			{"obs:" + strings.Repeat("4", 64), "4", seed.CodexInstID, seed.CodexSrcRev, "codex-2", seed.CodexSessionID,
				"codex_rollout_jsonl_v1", "assistant_utterance", "assistant", codexAssistMsg, 31, tCodex + 5000},
			{piObsID, "2", seed.PiInstID, seed.PiSrcRev, "pi-1", "sess-pi-01",
				"pi_session_jsonl_v1", "user_utterance", "user", piUserMsg, 1, tPi},
			{agyObsID, "3", seed.AgyInstID, seed.AgySrcRev, "agy-1", "sess-agy-01",
				"agy_transcript_jsonl_v1", "user_utterance", "user", agyUserMsg, 1, tAgy},
		} {
			txt := sr.txt
			obsJSON := fmt.Sprintf(`{"source_role":%q,"content_trust":"observed","completeness":"complete"}`, sr.srcRole)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: sr.obs, SourceReceiptID: "src:" + strings.Repeat(sr.recKey, 64),
				SourceInstanceID: sr.inst, SourceRevision: sr.rev, SourceRecordIdentity: sr.recID,
				SourceSessionRef: sr.sid, SourceKind: sr.kind, ObservationRole: sr.role,
				ArchiveMode: "exact", SourceSequence: sr.seq,
				ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
				EventTimeUS: sr.ts, RecordedAtUS: sr.ts, SurfaceText: &txt,
				RepositoryID: strPtr(seed.RepoAlphaID), WorktreeID: strPtr(wtAlpha),
				ReceiptJSON: `{}`, ObservationJSON: obsJSON,
			}); err != nil {
				return err
			}
		}

		for _, es := range []struct {
			id, rev, digestID, label, goal, insight string
			wm                                      int64
			score                                   uint8
			openLoops                               []string
		}{
			{webuiID("ep", "0101"), webuiID("", "0111"), digest1ID, "Episode-10-Init", "Initial setup", "Insight 10", 10, 72, nil},
			{webuiID("ep", "0102"), webuiID("", "0112"), digest2ID, "Episode-20-WebUI", "Build WebUI routes", "Insight 20", 20, 85,
				[]string{"Verify anti-flicker poll stability"}},
			{seed.Ep3ID, seed.Ep3Rev, seed.Digest3ID, "Episode-30-Final", "Verify E2E contracts", "Insight 30", 30, 94, nil},
		} {
			ep := model.WorkEpisode{
				EpisodeID: model.WorkEpisodeID(es.id), RevisionID: model.RevisionID(es.rev),
				TaskID: model.TaskID(taskAlpha), WorkstreamID: model.WorkstreamID(wsAlpha),
				LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
				SourceWatermark: uint64(es.wm),
				PhaseContract:   model.PhaseContract{PhaseKind: model.PhaseImplement, PhaseLabel: es.label, LocalGoal: es.goal},
				OpenLoops:       codec.NonNilSlice[string](es.openLoops),
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
					model.SourceObservationID(seed.CodexObsID),
				},
			}
			rawEp, _ := codec.MarshalCanonical(ep)
			ts := tCodex + es.wm*1000
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: es.rev, EpisodeID: es.id, IsCurrent: true,
				TaskID: taskAlpha, WorkstreamID: wsAlpha,
				RepositoryID: strPtr(seed.RepoAlphaID), WorktreeID: strPtr(wtAlpha),
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: es.wm, SemanticWatermark: es.wm,
				HasOpenLoops: len(es.openLoops) > 0, OpenLoopCount: int64(len(es.openLoops)),
				StartedAtUS: &ts, EndedAtUS: &ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: string(rawEp),
			}, seed.CodexSessionID); err != nil {
				return err
			}

			epIDObj, epRevObj := model.WorkEpisodeID(es.id), model.RevisionID(es.rev)
			ki, ap, sc := es.insight, "1. Run vet\n2. Run race tests", es.score
			dig := model.SemanticDigest{
				SemanticDigestID: model.SemanticDigestID(es.digestID),
				EpisodeID:        &epIDObj, EpisodeRevisionID: &epRevObj,
				Status: model.DigestStatusLLMEnriched, Trigger: model.DigestTriggerEpisodeFinal,
				FromWatermark: uint64(es.wm - 5), ToWatermark: uint64(es.wm), CreatedAtUS: ts,
				SelectedDirectRefs: codec.NonNilSlice[string]{seed.CodexObsID},
				Application: model.SemanticDigestApplication{
					Completeness: model.CompletenessComplete, KeyInsight: &ki, Approach: &ap, OutcomeScore: &sc,
					DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{
						{Label: "port", Value: "18473", DirectRefs: codec.NonNilSlice[string]{seed.CodexObsID}},
					},
				},
			}
			rawDig, _ := codec.MarshalCanonical(dig)
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: es.digestID, EpisodeID: strPtr(es.id), SourceInstanceID: strPtr(seed.CodexInstID),
				Status: "llm_enriched", TriggerKind: "episode_final",
				FromWatermark: es.wm - 5, ToWatermark: es.wm,
				RepositoryID: strPtr(seed.RepoAlphaID), WorktreeID: strPtr(wtAlpha),
				TaskID: strPtr(taskAlpha), CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: string(rawDig),
			}); err != nil {
				return err
			}
		}

		for _, asp := range []e2eAtomSpec{
			{
				AtomID: seed.AtomOlderRecID, RevID: seed.AtomOlderRecRev1, IsCurrent: false,
				Lifecycle: model.AtomLifecycleSuperseded, RepoID: seed.RepoAlphaID,
				Subject: "AtomOlderRecorded", Predicate: "uses", Object: objET, Text: "Initial older revision text",
				ObsRef: seed.CodexObsID, CreatedUS: baseUS + 500_000_000, IngestedUS: baseUS + 1000,
			},
			{
				AtomID: atomCoreID, RevID: atomCoreRev, IsCurrent: true,
				Kind: model.AtomKindConstraint, Epistemic: model.EpistemicNotApplicable, RepoID: seed.RepoAlphaID,
				Subject: "DedicatedCoreRuleAtom", Predicate: "enforces", Object: objET, Text: "Strict loopback binding core rule",
				ObsRef: seed.CodexObsID, CreatedUS: baseUS + 250_000_000, IngestedUS: baseUS + 2500,
			},
			{
				AtomID: seed.AtomDormantID, RevID: atomDormRev, IsCurrent: true, RepoID: seed.RepoAlphaID,
				Subject: "AtomDormantItem", Predicate: "tracks", Object: objET, Text: "Dormant memory awaiting manual wake",
				ObsRef: seed.CodexObsID, CreatedUS: baseUS + 50_000_000, IngestedUS: baseUS + 4000,
			},
			{
				AtomID: atomGlobalID, RevID: atomGlobalRev, IsCurrent: true,
				Kind: model.AtomKindConstraint, Epistemic: model.EpistemicNotApplicable,
				Subject: "GlobalPreference", Predicate: "prefers", Object: objET, Text: "Light color scheme with zero dark media query",
				ObsRef: seed.CodexObsID, CreatedUS: baseUS + 60_000_000, IngestedUS: baseUS + 5000,
			},
			{
				AtomID: seed.AtomCorrectID, RevID: seed.AtomCorrectRev, IsCurrent: true, RepoID: seed.RepoAlphaID,
				Subject: "CorrectionTarget", Predicate: "expects", Object: objET, Text: "Before correction text",
				ObsRef: seed.CodexObsID, CreatedUS: baseUS + 70_000_000, IngestedUS: baseUS + 6000,
			},
		} {
			if err := e2eSeedAtom(tx, asp); err != nil {
				return err
			}
		}

		dormReason := forgetting.ReasonIdleExpired
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: forgetting.ObjectKindAtom, ObjectID: seed.AtomDormantID,
			State: forgetting.StateDormant, DormantAtUS: &baseUS, DormantReason: &dormReason,
			FadeMultiplierBPS: 5000, UpdatedAtUS: baseUS,
		}); err != nil {
			return err
		}

		cm := governance.ReviewCoreMembership{
			CoreMembershipID:       model.CoreMembershipID(seed.CoreMemID),
			MembershipRevisionID:   model.RevisionID(seed.CoreMemRev),
			AtomRevisionID:         model.RevisionID(atomCoreRev),
			ScopeIdentity:          model.RepositoryCoreScope(model.RepositoryID(seed.RepoAlphaID)),
			SupportContractRef:     model.RevisionID(webuiID("", "0299")),
			CreatedByAcceptanceRef: model.RevisionID(webuiID("", "0298")),
			Active:                 true,
		}
		rawCM, _ := codec.MarshalCanonical(cm)
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: seed.CoreMemRev, CoreMembershipID: seed.CoreMemID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: strPtr(seed.RepoAlphaID),
			AtomRevisionID: atomCoreRev, SupportContractRef: cm.SupportContractRef.String(),
			Active: true, OccurredAtUS: baseUS + 250_000_000, IngestedAtUS: baseUS + 7000, PayloadJSON: string(rawCM),
		}); err != nil {
			return err
		}

		for _, ps := range []struct{ id, rev, title, summary string }{
			{seed.ProcAID, seed.ProcARev, "Procedure Alpha Build", "Standard build routine A"},
			{procBID, procBRev, "Procedure Beta Build", "Standard build routine B"},
			{procSuspendID, seed.ProcSuspendRev, "Procedure Suspend Target", "Procedure slated for suspension"},
		} {
			pr := model.ProcedureRevision{
				ProcedureID: model.ProcedureID(ps.id), RevisionID: model.RevisionID(ps.rev),
				RevisionGeneration: 1, Draft: webuiSampleProcDraft(seed.RepoAlphaID, ps.title, ps.summary, seed.CodexObsID),
				SourceWatermark: 10, CreatedAtUS: baseUS + 8000,
			}
			rawPr, _ := codec.MarshalCanonical(pr)
			if err := tx.UpsertProcedure(store.Procedure{
				RevisionID: ps.rev, ProcedureID: ps.id, IsCurrent: true,
				ScopeKind: "repository", RepositoryID: strPtr(seed.RepoAlphaID),
				PublicationState: "active_stable", Title: ps.title, Summary: ps.summary,
				CreatedAtUS: baseUS + 8000, OccurredAtUS: baseUS + 8000, IngestedAtUS: baseUS + 8000,
				PayloadJSON: string(rawPr),
			}); err != nil {
				return err
			}
		}

		ddMerged := "deep_dream_merged"
		autoAcc := &model.ProposalAcceptance{
			ReviewerIdentity:           "deep_dream_v1:" + seed.JobPrimaryNewID,
			AcceptanceEventRef:         seed.JobPrimaryNewID,
			ReviewedProposalRevisionID: model.RevisionID(propAutoAccRev),
			AcceptedTarget: model.AcceptedProposalTarget{
				Kind: model.AcceptedTargetAtom, AtomID: model.AtomID(seed.AtomOlderRecID),
				AtomRevisionID: model.RevisionID(seed.AtomOlderRecRev2),
			},
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind:              model.AcceptanceAuthorityDeepDreamDescriptive,
				JobID:             model.JobID(seed.JobPrimaryNewID),
				CorroboratingRefs: codec.NonNilSlice[string]{digest1ID, digest2ID},
			},
			AcceptedAtUS: baseUS,
		}
		for _, ap := range []webuiAtomPropSpec{
			{seed.PropExplicitID, seed.PropExplicitRev, "PinnedExplicitAddSubject", "Agent explicitly added durable constraint",
				model.ProvenanceAgentClaimed, model.ProposalStatusPending, model.EligibilityManualRequired, model.ProposalCreatedByAgent, nil, nil},
			{seed.PropEditAtomID, seed.PropEditAtomRev, "EditAtomSubject", "Editable atom draft before review edit",
				model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired, model.ProposalCreatedBySystem, nil, nil},
			{seed.PropDeferID, seed.PropDeferRev, "DeferAtomSubject", "Proposal to defer via manual_review",
				model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired, model.ProposalCreatedBySystem, nil, nil},
			{seed.PropRejectID, seed.PropRejectRev, "RejectAtomSubject", "Proposal to reject cleanly",
				model.ProvenanceLlmDerived, model.ProposalStatusPending, model.EligibilityManualRequired, model.ProposalCreatedBySystem, nil, nil},
			{seed.PropAutoAccID, propAutoAccRev, "AutoAcceptedSubject", "Automatically accepted descriptive fact",
				model.ProvenanceLlmDerived, model.ProposalStatusAccepted, model.EligibilityAutoEligible,
				model.ProposalCreatedBySystem, &ddMerged, autoAcc},
			{propHistRejID, propHistRejRev, "HistoricalRejectedSubject", "Previously rejected draft",
				model.ProvenanceLlmDerived, model.ProposalStatusRejected, model.EligibilityManualRequired, model.ProposalCreatedBySystem, nil, nil},
		} {
			if err := webuiSeedAtomProposal(tx, seed.RepoAlphaID, seed.CodexObsID, digest2ID, baseUS, ap); err != nil {
				return err
			}
		}

		if err := webuiSeedProcProposal(tx, seed.RepoAlphaID, seed.CodexObsID, seed.PropEditProcID, seed.PropEditProcRev,
			model.ProposalOpCreate, "", "", nil, []string{digest2ID}, nil,
			webuiSampleProcDraft(seed.RepoAlphaID, "Editable Procedure Draft", "Summary before edit", seed.CodexObsID), baseUS); err != nil {
			return err
		}
		mergeReason := "deep_dream_v1:merged duplicate build procedures"
		if err := webuiSeedProcProposal(tx, seed.RepoAlphaID, seed.CodexObsID, seed.PropMergeProcID, seed.PropMergeProcRev,
			model.ProposalOpMerge, seed.ProcAID, seed.ProcARev,
			[]model.RevisionID{model.RevisionID(seed.ProcARev), model.RevisionID(procBRev)},
			[]string{digest1ID, digest2ID}, &mergeReason,
			webuiSampleProcDraft(seed.RepoAlphaID, "Merged Unified Build Procedure", "Unified build steps A+B", seed.CodexObsID), baseUS); err != nil {
			return err
		}

		backupTerm := `{"reason":"completed","result_ref":"backup:e2e-01","result":{"kind":"backup","frontier":12,` +
			`"file_count":3,"total_bytes":4096,"required_space_bytes":4096,` +
			`"available_space_bytes_at_preflight":1048576,"verify_job":false}}`
		failedTerm, okTerm := `{"reason":"provider_unavailable"}`, `{"reason":"completed"}`
		for _, j := range []struct {
			id, key, kind, targetRev, state, term string
			wm, attempt, dt                       int64
		}{
			{seed.JobPrimaryOldID, "job:import:old", "session_import_v1", seed.CodexSrcRev, "succeeded", okTerm, 10, 1, 1000},
			{seed.JobNorm1ID, "job:norm:1", "physical_normalization", seed.CodexSrcRev, "succeeded", okTerm, 11, 1, 2000},
			{seed.JobBackupID, "job:backup:1", "create_backup", seed.RepoAlphaID, "succeeded", backupTerm, 12, 1, 3000},
			{jobFailedHistID, "job:failed:hist", "validation_v1", propLlmRev, "failed", failedTerm, 13, 2, 4000},
			{seed.JobPrimaryNewID, "job:dream:new", "deep_dream_v1", seed.RepoAlphaID, "succeeded", okTerm, 14, 1, 5000},
			{seed.JobNorm2ID, "job:norm:2", "physical_normalization", seed.PiSrcRev, "succeeded", okTerm, 15, 1, 6000},
		} {
			term := j.term
			if err := tx.UpsertJob(store.Job{
				JobID: j.id, IdempotencyKey: j.key, Kind: j.kind, TargetRevision: j.targetRev,
				TargetWatermark: j.wm, TargetGeneration: 1, AlgorithmRevision: "1",
				State: j.state, Attempt: j.attempt, TerminalJSON: &term, OccurredAtUS: baseUS + j.dt,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx1: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: seed.AtomOlderRecID, RevID: seed.AtomOlderRecRev2, ParentRevID: seed.AtomOlderRecRev1,
			IsCurrent: true, RepoID: seed.RepoAlphaID, Subject: "AtomOlderRecorded", Predicate: "uses", Object: objET,
			Text: "Higher event time atom with unique_search_token_alpha", ObsRef: seed.CodexObsID,
			CreatedUS: baseUS + 500_000_000, IngestedUS: baseUS + 2000, IndexDoc: true,
			SearchText: "AtomOlderRecorded Higher event time atom with unique_search_token_alpha",
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx2: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: seed.AtomNewerRecID, RevID: seed.AtomNewerRecRev, IsCurrent: true,
			RepoID: seed.RepoAlphaID, Subject: "AtomNewerRecorded", Predicate: "stores", Object: objET,
			Text: seed.AtomNewerLongTxt, ObsRef: piObsID,
			CreatedUS: baseUS + 100_000_000, IngestedUS: baseUS + 3000,
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx3: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return webuiSeedAtomProposal(tx, seed.RepoAlphaID, seed.CodexObsID, digest2ID, baseUS, webuiAtomPropSpec{
			id: propLlmID, rev: propLlmRev, subj: "NewerLlmDerivedSubject", text: "LLM derived constraint recorded later",
			prov: model.ProvenanceLlmDerived, status: model.ProposalStatusPending,
			elig: model.EligibilityManualRequired, createdBy: model.ProposalCreatedBySystem,
		})
	}); err != nil {
		t.Fatalf("webuiSeedRichStore tx4: %v", err)
	}
	return seed
}

func TestWebUILiveAll29RoutesAnd20ReadKindsAndSecurity(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	seed := webuiSeedRichStore(t, env)

	testkit.StartDaemon(t, env, testkit.DaemonOptions{Binary: bins.Require(t, "evertraced"), BrowseOnly: true})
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
	webuiAssertNoTemplateLeak(t, "GET /", indexHTML)
	if !strings.Contains(indexHTML, `<meta name="color-scheme" content="light" />`) {
		t.Fatalf("GET / missing exact light color-scheme meta tag")
	}
	for _, route := range []string{"overview", "memories", "sources", "review", "system"} {
		if !strings.Contains(indexHTML, `data-route="`+route+`"`) {
			t.Errorf("GET / missing sidebar route %s", route)
		}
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
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", asset.urlPath, r.StatusCode)
		}
		webuiAssertSecurityHeaders(t, r.Header, "GET "+asset.urlPath)
		if !strings.HasPrefix(r.Header.Get("Content-Type"), asset.wantCT) {
			t.Errorf("GET %s Content-Type=%q want prefix %q", asset.urlPath, r.Header.Get("Content-Type"), asset.wantCT)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("GET %s bytes differ from %s", asset.urlPath, asset.relFile)
		}
		if asset.urlPath == "/styles.css" && strings.Contains(string(gotBytes), "prefers-color-scheme") {
			t.Errorf("styles.css must NOT contain @media (prefers-color-scheme: dark)")
		}
	}

	for _, sc := range []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		want    int
		checkH  bool
	}{
		{"missing_web_header", http.MethodGet, "/api/session", nil, http.StatusForbidden, true},
		{"unauth_status", http.MethodGet, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, http.StatusUnauthorized, false},
		{"wrong_origin", http.MethodGet, "/api/session", map[string]string{"X-EverTrace-Web": "1", "Origin": "http://evil.example"},
			http.StatusForbidden, false},
	} {
		r, _ := cli.doRaw(sc.method, sc.path, sc.headers, nil)
		if r.StatusCode != sc.want {
			t.Errorf("%s expected %d, got %d", sc.name, sc.want, r.StatusCode)
		}
		if sc.checkH {
			webuiAssertSecurityHeaders(t, r.Header, sc.name)
		}
	}
	badHostReq, _ := http.NewRequest(http.MethodGet, cli.baseURL+"/api/session", nil)
	badHostReq.Host = "evil.local:" + strconv.Itoa(int(wp.port))
	badHostReq.Header.Set("X-EverTrace-Web", "1")
	if resp, err := cli.client.Do(badHostReq); err != nil {
		t.Fatalf("bad host request: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("wrong Host expected 403, got %d", resp.StatusCode)
		}
	}
	dupReq, _ := http.NewRequest(http.MethodGet, cli.baseURL+"/api/session", nil)
	dupReq.Header.Add("X-EverTrace-Web", "1")
	dupReq.Header.Add("X-EverTrace-Web", "1")
	if resp, err := cli.client.Do(dupReq); err != nil {
		t.Fatalf("dup header request: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("duplicate sensitive header expected 400, got %d", resp.StatusCode)
		}
	}

	cli.login()

	bigNonEdit := fmt.Sprintf(`{"kind":"list","pad":%q}`, strings.Repeat("x", 9000))
	for _, sc := range []struct {
		name, method, path string
		headers            map[string]string
		body               []byte
		want               int
	}{
		{"delete_status", http.MethodDelete, "/api/status", map[string]string{"X-EverTrace-Web": "1"}, nil, http.StatusMethodNotAllowed},
		{"get_read", http.MethodGet, "/api/read", map[string]string{"X-EverTrace-Web": "1"}, nil, http.StatusMethodNotAllowed},
		{"wrong_csrf", http.MethodPost, "/api/read", map[string]string{
			"Origin": cli.origin, "Content-Type": "application/json", "X-EverTrace-Web": "1",
			"X-EverTrace-CSRF": strings.Repeat("0", 64),
		}, []byte(`{"kind":"list"}`), http.StatusForbidden},
		{"wrong_ct", http.MethodPost, "/api/read", map[string]string{
			"Origin": cli.origin, "Content-Type": "text/plain", "X-EverTrace-Web": "1", "X-EverTrace-CSRF": cli.csrf,
		}, []byte(`{"kind":"list"}`), http.StatusForbidden},
		{"oversized_read", http.MethodPost, "/api/read", map[string]string{
			"Origin": cli.origin, "Content-Type": "application/json", "X-EverTrace-Web": "1", "X-EverTrace-CSRF": cli.csrf,
		}, []byte(bigNonEdit), http.StatusRequestEntityTooLarge},
	} {
		if r, _ := cli.doRaw(sc.method, sc.path, sc.headers, sc.body); r.StatusCode != sc.want {
			t.Errorf("%s expected %d, got %d", sc.name, sc.want, r.StatusCode)
		}
	}
	if code, _, _, _ := cli.postJSON("/api/logout", map[string]any{"extra": 1}); code != http.StatusBadRequest {
		t.Errorf("non-empty /api/logout expected 400, got %d", code)
	}

	stCode, stResp, stHTTP, _ := cli.getAPI("/api/status")
	if stCode != http.StatusOK || stResp["mode"] != "normal" || len(stResp["config_hash"].(string)) != 64 {
		t.Fatalf("GET /api/status unexpected: code=%d resp=%#v", stCode, stResp)
	}
	webuiAssertSecurityHeaders(t, stHTTP.Header, "GET /api/status")

	listResp := cli.mustPostOK("/api/read", map[string]any{"kind": "list"})
	webuiAssertNoTemplateLeak(t, "read:list", listResp["html"].(string))
	for _, k := range []string{"frontier", "total_count", "matching_count"} {
		webuiAssertDecimalString(t, listResp, k, "read:list")
	}
	frontier := listResp["frontier"].(string)

	ovResp := cli.mustPostOK("/api/read", map[string]any{"kind": "overview", "query": map[string]any{}})
	webuiAssertNoTemplateLeak(t, "read:overview", ovResp["html"].(string))
	webuiAssertDecimalString(t, ovResp, "observed_at_us", "read:overview")

	jobsResp := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})
	webuiAssertNoTemplateLeak(t, "read:jobs", jobsResp["html"].(string))
	if !strings.Contains(jobsResp["html"].(string), "后台格式整理任务") {
		t.Errorf("read:jobs missing physical_normalization fold")
	}

	jobResp := cli.mustPostOK("/api/read", map[string]any{"kind": "job", "job_id": seed.JobBackupID, "frontier": frontier})
	webuiAssertNoTemplateLeak(t, "read:job", jobResp["html"].(string))
	if !strings.Contains(jobResp["html"].(string), "4.0 KB") {
		t.Errorf("read:job missing backup result summary")
	}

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

	archRevs := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_archive", "query": map[string]any{"kind": "revisions", "source_instance_id": seed.CodexInstID},
	})
	webuiAssertNoTemplateLeak(t, "read:source_archive:revisions", archRevs["html"].(string))
	for _, arc := range []struct {
		label string
		query map[string]any
		want  string
		avoid string
	}{
		{"codex", map[string]any{"kind": "records", "source_instance_id": seed.CodexInstID,
			"source_revision": seed.CodexSrcRev, "from_sequence": "1", "until_sequence": "50"}, "18473", ""},
		{"pi", map[string]any{"kind": "records", "source_instance_id": seed.PiInstID,
			"source_revision": seed.PiSrcRev}, "UTF-8", ""},
		{"agy", map[string]any{"kind": "records", "source_instance_id": seed.AgyInstID,
			"source_revision": seed.AgySrcRev}, "AGY 宿主对话保留字面量", "secret_meta_strip"},
	} {
		h := cli.mustPostOK("/api/read", map[string]any{"kind": "source_archive", "query": arc.query})["html"].(string)
		webuiAssertNoTemplateLeak(t, "read:source_archive:records:"+arc.label, h)
		if !strings.Contains(h, arc.want) {
			t.Errorf("source_archive:%s missing %q", arc.label, arc.want)
		}
		if arc.avoid != "" && strings.Contains(h, arc.avoid) {
			t.Errorf("source_archive:%s leaked %q", arc.label, arc.avoid)
		}
	}

	catResp := cli.mustPostOK("/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"selection": map[string]any{"kind": "all"}, "source_instance_id": seed.CodexInstID},
	})
	webuiAssertNoTemplateLeak(t, "read:source_catalog", catResp["html"].(string))
	webuiAssertNoTemplateLeak(t, "read:source_catalog_detail", catResp["detail_html"].(string))
	webuiAssertDecimalString(t, catResp, "matching_count", "read:source_catalog")

	epResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 3, "descending": true,
	})
	webuiAssertNoTemplateLeak(t, "read:session_episodes", epResp["html"].(string))
	webuiAssertDecimalString(t, epResp, "matching_count", "read:session_episodes")

	scopesResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": nil, "name": ""},
	})
	webuiAssertNoTemplateLeak(t, "read:scopes", scopesResp["html"].(string))
	if !strings.Contains(scopesResp["html"].(string), "demo-alpha") {
		t.Errorf("read:scopes missing demo-alpha repository")
	}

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

	for _, kind := range []string{"sources", "revisions"} {
		r := cli.mustPostOK("/api/read", map[string]any{
			"kind": kind, "reference": seed.AtomOlderRecID, "revision": seed.AtomOlderRecRev2, "frontier": frontier,
		})
		webuiAssertNoTemplateLeak(t, "read:"+kind, r["html"].(string))
	}

	for _, dt := range []struct{ ref, rev, kind, want string }{
		{seed.AtomOlderRecID, seed.AtomOlderRecRev2, "atom_revision", "AtomOlderRecorded"},
		{seed.ProcAID, seed.ProcARev, "procedure_revision", "Procedure Alpha Build"},
		{seed.CoreMemID, seed.CoreMemRev, "core_membership", "layer-tag-l3"},
		{seed.Ep3ID, seed.Ep3Rev, "work_episode", "Episode-30-Final"},
		{seed.Digest3ID, seed.Digest3ID, "semantic_digest", "Insight 30"},
		{seed.CodexObsID, seed.CodexObsID, "source_observation", "layer-tag-l0"},
	} {
		dHTML := cli.mustPostOK("/api/read", map[string]any{
			"kind": "detail", "reference": dt.ref, "revision": dt.rev,
			"frontier": frontier, "surface": "explorer", "object_kind": dt.kind,
		})["html"].(string)
		webuiAssertNoTemplateLeak(t, "read:detail:"+dt.kind, dHTML)
		if !strings.Contains(dHTML, dt.want) {
			t.Errorf("read:detail:%s missing %q", dt.kind, dt.want)
		}
	}

	_, explicitDigest, explicitFrontier := cli.proposalDetail(seed.PropExplicitID, seed.PropExplicitRev, frontier)
	for _, cf := range []struct{ digest, want string }{{explicitDigest, "matches"}, {strings.Repeat("a", 64), "conflict"}} {
		got := cli.mustPostOK("/api/read", map[string]any{
			"kind": "proposal_confirmation", "proposal_id": seed.PropExplicitID,
			"revision": seed.PropExplicitRev, "frontier": explicitFrontier, "review_digest": cf.digest,
		})
		if got["confirmation"] != cf.want {
			t.Fatalf("read:proposal_confirmation expected %s, got %#v", cf.want, got)
		}
	}

	createForm := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_creation_form", "frontier": frontier,
		"scope": map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_creation_form", createForm["html"].(string))
	if !strings.Contains(createForm["html"].(string), "procedure_seed") {
		t.Errorf("read:proposal_creation_form missing procedure_seed option")
	}

	_, editAtomDigest, editAtomFrontier := cli.proposalDetail(seed.PropEditAtomID, seed.PropEditAtomRev, frontier)
	atomEditPayload := map[string]any{
		"text":    "Edited atom constraint over real loopback HTTP",
		"subject": "EditAtomSubject", "predicate": "requires", "object": "loopback",
	}
	atomEditPrev := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_atom_edit", "proposal_id": seed.PropEditAtomID, "revision": seed.PropEditAtomRev,
		"frontier": editAtomFrontier, "review_digest": editAtomDigest, "atom_edit": atomEditPayload,
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_atom_edit", atomEditPrev["html"].(string))
	editedAtomDigest := webuiExtractAttr(t, atomEditPrev["html"].(string), "data-review-digest")
	editedAtomFrontier := webuiExtractAttr(t, atomEditPrev["html"].(string), "data-frontier")

	_, editProcDigest, editProcFrontier := cli.proposalDetail(seed.PropEditProcID, seed.PropEditProcRev, frontier)
	procEditPrev := cli.mustPostOK("/api/read", map[string]any{
		"kind": "proposal_procedure_edit", "proposal_id": seed.PropEditProcID, "revision": seed.PropEditProcRev,
		"frontier": editProcFrontier, "review_digest": editProcDigest,
		"procedure_edit": map[string]any{
			"title": "Edited Procedure Over HTTP", "summary": "Edited summary verified over TCP",
			"stages": []string{"Run go vet", "Run go test -race"},
			"done":   map[string]any{"success": []string{"Tests pass"}, "abort": []string{"Build broken"}, "verify": []string{"Exit 0"}},
		},
	})
	webuiAssertNoTemplateLeak(t, "read:proposal_procedure_edit", procEditPrev["html"].(string))

	sysDiagHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "system_diagnostics"})["html"].(string)
	webuiAssertNoTemplateLeak(t, "read:system_diagnostics", sysDiagHTML)
	initialFileHash := webuiExtractAttr(t, sysDiagHTML, "data-file-hash")
	rawCfgBytes, err := os.ReadFile(env.ConfigPath)
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	initialCfgSource := string(rawCfgBytes)

	fpResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "forget_preview", "target": map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})
	if fpResp["status"] != "available" || fpResp["core_membership_atom_retained"] != true {
		t.Fatalf("read:forget_preview unexpected: %#v", fpResp)
	}
	ppResp := cli.mustPostOK("/api/read", map[string]any{
		"kind": "purge_preview", "repository_id": seed.RepoPurgeID, "repository_revision": 1,
	})
	if ppResp["status"] != "available" {
		t.Fatalf("read:purge_preview unexpected: %#v", ppResp)
	}

	srResp := cli.mustPostOK("/api/search", map[string]any{
		"text": "unique_search_token_alpha", "after": nil,
		"selection": map[string]any{"kind": "repository", "repository_id": seed.RepoAlphaID},
		"filters":   map[string]any{"answer_shape": "source_snippet", "temporal_mode": "current"},
	})
	webuiAssertNoTemplateLeak(t, "POST /api/search", srResp["html"].(string))

	cli.mustApplied("/api/proposal-accept", map[string]any{
		"proposal_id": seed.PropExplicitID, "revision": seed.PropExplicitRev,
		"frontier": explicitFrontier, "review_digest": explicitDigest,
	})
	cli.mustApplied("/api/proposal-accept", map[string]any{
		"proposal_id": seed.PropEditAtomID, "revision": seed.PropEditAtomRev,
		"frontier": editedAtomFrontier, "review_digest": editedAtomDigest, "atom_edit": atomEditPayload,
	})
	_, mergeDigest, mergeFrontier := cli.proposalDetail(seed.PropMergeProcID, seed.PropMergeProcRev, "")
	cli.mustApplied("/api/proposal-accept", map[string]any{
		"proposal_id": seed.PropMergeProcID, "revision": seed.PropMergeProcRev,
		"frontier": mergeFrontier, "review_digest": mergeDigest,
	})
	_, deferDigest, deferFrontier := cli.proposalDetail(seed.PropDeferID, seed.PropDeferRev, "")
	cli.mustApplied("/api/proposal-disposition", map[string]any{
		"proposal_id": seed.PropDeferID, "revision": seed.PropDeferRev,
		"frontier": deferFrontier, "review_digest": deferDigest,
		"decision": map[string]any{"kind": "defer", "waiting_on": "manual_review"},
	})
	_, rejDigest, rejFrontier := cli.proposalDetail(seed.PropRejectID, seed.PropRejectRev, "")
	cli.mustApplied("/api/proposal-disposition", map[string]any{
		"proposal_id": seed.PropRejectID, "revision": seed.PropRejectRev,
		"frontier": rejFrontier, "review_digest": rejDigest, "decision": map[string]any{"kind": "reject"},
	})
	cli.mustApplied("/api/procedure-suspend", map[string]any{"revision": seed.ProcSuspendRev, "frontier": cli.listFrontier()})
	cli.mustApplied("/api/proposal-correction", map[string]any{
		"frontier": cli.listFrontier(), "atom_id": seed.AtomCorrectID, "base_revision_id": seed.AtomCorrectRev,
		"content": map[string]any{
			"text": "Corrected atom content via WebUI E2E", "subject": "CorrectionTarget",
			"predicate": "expects", "object": "evertrace",
		},
	})

	curFrontier := cli.listFrontier()
	cli.mustApplied("/api/proposal-creation", map[string]any{
		"frontier": curFrontier, "kind": "constraint",
		"scope":   map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
		"content": map[string]any{"text": "Always verify E2E contracts under -race", "subject": "ci_gate", "predicate": "enforces", "object": "race"},
	})
	cli.mustApplied("/api/proposal-creation", map[string]any{
		"frontier": curFrontier, "kind": "procedure_seed",
		"scope": map[string]any{"kind": "repository", "repository_instance_id": seed.RepoAlphaID},
		"content": map[string]any{
			"kind": "workflow", "title": "E2E Seeded Procedure",
			"description": "Created from WebUI modal", "excludes": []string{"prod_mutation"},
		},
	})

	for _, action := range []string{"queue_import", "revoke_access"} {
		res := cli.mustPostOK("/api/session-import-admin", map[string]any{
			"request_id": testkit.NewLowerUUIDv7(t), "session_id": seed.ImportSessionID, "action": action,
		})
		if res["status"] == nil || res["status"] == "" {
			t.Fatalf("session-import-admin %s unexpected: %#v", action, res)
		}
	}

	cli.mustApplied("/api/repository-access", map[string]any{
		"frontier": cli.listFrontier(), "repository_id": seed.RepoBetaID, "repository_revision": 1, "action": "disable",
	})
	cli.mustApplied("/api/repository-access", map[string]any{
		"frontier": cli.listFrontier(), "repository_id": seed.RepoBetaID, "repository_revision": 2,
		"action": "enable", "worktree_id": seed.WTBetaNewID,
	})

	fpFresh := cli.mustPostOK("/api/read", map[string]any{
		"kind": "forget_preview", "target": map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})
	fpPrev := fpFresh["preview"].(map[string]any)
	cli.mustApplied("/api/forget-object", map[string]any{
		"frontier": fpFresh["frontier"], "expected_revision_ids": fpPrev["exact_revision_ids"],
		"expected_deletion_generation": fpPrev["deletion_generation"],
		"target":                       map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	})

	if code, _, _, _ := cli.postJSON("/api/wake-memory", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "frontier": fpFresh["frontier"],
		"target": map[string]any{"kind": "core_membership", "core_membership_id": seed.CoreMemID},
	}); code != http.StatusBadRequest {
		t.Errorf("wake-memory on core_membership expected 400, got %d", code)
	}
	cli.mustApplied("/api/wake-memory", map[string]any{
		"frontier": fpFresh["frontier"], "target": map[string]any{"kind": "atom", "atom_id": seed.AtomDormantID},
	})

	ppFresh := cli.mustPostOK("/api/read", map[string]any{
		"kind": "purge_preview", "repository_id": seed.RepoPurgeID, "repository_revision": 1,
	})
	ppPrev := ppFresh["preview"].(map[string]any)
	if code, _, _, _ := cli.postJSON("/api/purge-repository", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "frontier": ppFresh["frontier"],
		"repository_id": seed.RepoPurgeID, "repository_confirmation": "wrong",
		"repository_revision": 1, "expected_deletion_generation": ppPrev["deletion_generation"],
	}); code != http.StatusBadRequest {
		t.Errorf("purge-repository mismatched confirmation expected 400, got %d", code)
	}
	cli.mustApplied("/api/purge-repository", map[string]any{
		"frontier": ppFresh["frontier"], "repository_id": seed.RepoPurgeID,
		"repository_confirmation": seed.RepoPurgeID, "repository_revision": 1,
		"expected_deletion_generation": ppPrev["deletion_generation"],
	})

	maintRes := cli.mustPostOK("/api/maintenance-job", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "frontier": cli.listFrontier(), "job_kind": "collect_garbage",
	})
	if maintRes["status"] != "queued" && maintRes["status"] != "applied" {
		t.Fatalf("maintenance-job collect_garbage unexpected: %#v", maintRes)
	}

	preBad := cli.mustPostOK("/api/config-precheck", map[string]any{"source": "config_version = 2\n"})
	if preBad["valid"] != false || preBad["authoritative"] != false {
		t.Fatalf("config-precheck invalid version unexpected: %#v", preBad)
	}
	updatedCfgSrc := strings.TrimRight(initialCfgSource, "\n") + "\nlog_level = \"debug\"\n"
	preGood := cli.mustPostOK("/api/config-precheck", map[string]any{"source": updatedCfgSrc})
	if preGood["valid"] != true || preGood["authoritative"] != false {
		t.Fatalf("config-precheck valid TOML unexpected: %#v", preGood)
	}
	if code, resp, _, _ := cli.postJSON("/api/config-write", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "source": updatedCfgSrc, "expected_file_hash": strings.Repeat("0", 64),
	}); code != http.StatusConflict || resp["error"] != "conflict" {
		t.Fatalf("config-write stale hash expected 409 conflict, got %d %#v", code, resp)
	}
	cfgWriteRes := cli.mustPostOK("/api/config-write", map[string]any{
		"request_id": testkit.NewLowerUUIDv7(t), "source": updatedCfgSrc, "expected_file_hash": initialFileHash,
	})
	if cfgWriteRes["outcome"] != "applied" || cfgWriteRes["file_hash"] == initialFileHash {
		t.Fatalf("config-write unexpected: %#v", cfgWriteRes)
	}
	cfgReload := cli.mustPostOK("/api/config-reload", map[string]any{"request_id": testkit.NewLowerUUIDv7(t)})
	if cfgReload["outcome"] != "prepared" && cfgReload["outcome"] != "applied" {
		t.Fatalf("config-reload unexpected: %#v", cfgReload)
	}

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
	f0, f1 := expFiles[0].(map[string]any)["file_name"].(string), expFiles[1].(map[string]any)["file_name"].(string)
	if f0 != "01-object.md" || f1 != "02-object.md" {
		t.Errorf("export files not sorted lexicographically: %q, %q", f0, f1)
	}
	dlCode, _, dlHTTP, dlBytes := cli.postJSON("/api/export-download", map[string]any{"export_id": exportID, "file_name": f0})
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
	missCode, missErr, _, _ := cli.postJSON("/api/export-download", map[string]any{
		"export_id": exportID, "file_name": "64-object.md",
	})
	if missCode != http.StatusNotFound || missErr["error"] != "not_found" {
		t.Errorf("missing export file expected 404 not_found, got %d %#v", missCode, missErr)
	}

	if code, _, _, _ := cli.postJSON("/api/host-check", map[string]any{"host_id": "invalid_host"}); code != http.StatusBadRequest {
		t.Errorf("invalid host_id expected 400, got %d", code)
	}
	hostCheckRes := cli.mustPostOK("/api/host-check", map[string]any{"host_id": "codex_installed"})
	if hostCheckRes["host_id"] != "codex_installed" || hostCheckRes["paid_provider_authorized"] != false {
		t.Fatalf("host-check unexpected: %#v", hostCheckRes)
	}
	if code, _, _, _ := cli.postJSON("/api/trigger-deep-dream", map[string]any{"repository_id": "repo:bad"}); code != http.StatusBadRequest {
		t.Errorf("invalid trigger-deep-dream repo expected 400, got %d", code)
	}
	ddRes := cli.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": seed.RepoAlphaID})
	if ddRes["status"] != "llm_unavailable" && ddRes["status"] != "queued" && ddRes["status"] != "already_active" {
		t.Fatalf("trigger-deep-dream unexpected status: %#v", ddRes)
	}
	if r := cli.mustPostOK("/api/logout", map[string]any{}); r["closed"] != true {
		t.Fatalf("POST /api/logout expected closed=true, got %#v", r)
	}
	if code, _, _, _ := cli.getAPI("/api/status"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", code)
	}
}

func TestWebUILiveAll6Plus3SortingAntiFlickerAndDeepDreamQueue(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = true\nbase_url = \"http://127.0.0.1:1/v1\"\nmodel = \"test-model\"\napi_key_env = \"EVERTRACE_TEST_LLM_KEY\"\n")
	seed := webuiSeedRichStore(t, env)

	testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Binary:     bins.Require(t, "evertraced"),
		BrowseOnly: true,
		Env:        []string{"EVERTRACE_TEST_LLM_KEY=sk-test-dummy-not-called"},
	})
	ephemeralPort := uint16(0)
	cli := webuiNewHTTPClient(t, webuiStartWebLease(t, bins, env, &ephemeralPort))
	cli.login()

	assertOrder := func(label, htmlStr, first, second string) {
		t.Helper()
		i1, i2 := strings.Index(htmlStr, first), strings.Index(htmlStr, second)
		if i1 < 0 || i2 < 0 || i1 >= i2 {
			t.Errorf("%s: expected %q before %q (idx1=%d idx2=%d)", label, first, second, i1, i2)
		}
	}

	for _, sc := range []struct {
		order, first, second string
	}{
		{"", "AtomNewerRecorded", "AtomOlderRecorded"},
		{"recorded_oldest", "AtomOlderRecorded", "AtomNewerRecorded"},
		{"event_newest", "AtomOlderRecorded", "AtomNewerRecorded"},
		{"event_oldest", "AtomNewerRecorded", "AtomOlderRecorded"},
	} {
		req := map[string]any{"kind": "list"}
		if sc.order != "" {
			req["query"] = map[string]any{"order": sc.order}
		}
		assertOrder("Sort #1 (memories "+sc.order+")", cli.mustPostOK("/api/read", req)["html"].(string), sc.first, sc.second)
	}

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
		"kind":  "overview",
		"query": map[string]any{"time_range": map[string]any{"basis": "event", "from_us": nil, "until_us": nil}},
	})["html"].(string)
	assertOrder("Sort #2 (overview event basis)", ovEv, "AtomOlderRecorded", "AtomNewerRecorded")

	catDef := cli.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
	})["html"].(string)
	assertOrder("Sort #3 (source_catalog Codex->Pi)", catDef, "Codex Main Architecture Session", "Pi Debugging Session")
	assertOrder("Sort #3 (source_catalog Pi->AGY)", catDef, "Pi Debugging Session", "AGY Planner Session")
	if strings.Contains(catDef, "Hidden Subagent Session") {
		t.Errorf("Sort #3: subagent must be hidden by default")
	}
	catWithSub := cli.mustPostOK("/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"selection": map[string]any{"kind": "all"}, "include_subagents": true},
	})["html"].(string)
	if !strings.Contains(catWithSub, "Hidden Subagent Session") {
		t.Errorf("Sort #3: subagent should appear when include_subagents=true")
	}

	epDesc := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 3, "descending": true,
	})["html"].(string)
	assertOrder("Sort #4 desc 30->20", epDesc, "Episode-30-Final", "Episode-20-WebUI")
	assertOrder("Sort #4 desc 20->10", epDesc, "Episode-20-WebUI", "Episode-10-Init")
	epAsc := cli.mustPostOK("/api/read", map[string]any{
		"kind": "session_episodes", "session_id": seed.CodexSessionID,
		"source_instance_id": seed.CodexInstID, "limit": 12, "start_index": 1, "descending": false,
	})["html"].(string)
	assertOrder("Sort #4 asc 10->20", epAsc, "Episode-10-Init", "Episode-20-WebUI")
	assertOrder("Sort #4 asc 20->30", epAsc, "Episode-20-WebUI", "Episode-30-Final")

	inHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "inbox", "view": "pending"})["html"].(string)
	assertOrder("Sort #5 (review inbox)", inHTML, "PinnedExplicitAddSubject", "NewerLlmDerivedSubject")
	if !strings.Contains(inHTML, "主动添加") {
		t.Errorf("Sort #5 (review inbox): missing 主动添加 badge")
	}

	jobsHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})["html"].(string)
	assertOrder("Sort #6 (jobs primary DESC)", jobsHTML, seed.JobPrimaryNewID, seed.JobPrimaryOldID)
	assertOrder("Sort #6 (fold after primary)", jobsHTML, seed.JobPrimaryOldID, `<details class="compact-meta">`)
	assertOrder("Sort #6 (norm1 inside fold)", jobsHTML, `<details class="compact-meta">`, seed.JobNorm1ID)
	assertOrder("Sort #6 (norm2 inside fold)", jobsHTML, `<details class="compact-meta">`, seed.JobNorm2ID)

	revsHTML := cli.mustPostOK("/api/read", map[string]any{
		"kind": "revisions", "reference": seed.AtomOlderRecID, "revision": seed.AtomOlderRecRev2, "frontier": cli.listFrontier(),
	})["html"].(string)
	assertOrder("Sort #7 (revisions)", revsHTML, seed.AtomOlderRecRev2, seed.AtomOlderRecRev1)

	sysHTML := cli.mustPostOK("/api/read", map[string]any{"kind": "system_diagnostics"})["html"].(string)
	assertOrder("Sort #8 (repositories)", sysHTML, seed.RepoBetaID, seed.RepoAlphaID)
	assertOrder("Sort #8 (worktrees)", sysHTML, seed.WTBetaNewID, seed.WTBetaOldID)
	assertOrder("Sort #8 (inventory refs)", sysHTML, seed.InvJobNewID, seed.InvJobOldID)

	expResp := cli.mustPostOK("/api/export", map[string]any{
		"selections": []map[string]any{{"object_ref": seed.AtomOlderRecID}, {"object_ref": seed.AtomNewerRecID}},
	})
	files := expResp["files"].([]any)
	if len(files) < 2 || files[0].(map[string]any)["file_name"] != "01-object.md" || files[1].(map[string]any)["file_name"] != "02-object.md" {
		t.Errorf("Sort #9 (export files): expected 01-object.md, 02-object.md, got %#v", files)
	}

	ddQueued := cli.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": seed.RepoAlphaID})
	qJobs, _ := ddQueued["queued_job_ids"].([]any)
	if ddQueued["status"] != "queued" || len(qJobs) != 1 {
		t.Fatalf("manual Deep Dream expected queued with 1 job, got %#v", ddQueued)
	}
	if jobsAfterDD := cli.mustPostOK("/api/read", map[string]any{"kind": "jobs"})["html"].(string); !strings.Contains(jobsAfterDD, qJobs[0].(string)) {
		t.Errorf("newly queued deep_dream_v1 job %v not visible in jobs list", qJobs[0])
	}
}

func TestWebUIDefaultPort18473AndImmediateTeardownOnSignal(t *testing.T) {
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("port 127.0.0.1:18473 is unexpectedly occupied before test start")
	}

	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	webuiSeedRichStore(t, env)
	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{Binary: bins.Require(t, "evertraced"), BrowseOnly: true})

	if conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("evertraced must NOT listen on 127.0.0.1:18473 before evertrace --web acquires lease")
	}

	assertPortClosed := func(label string) {
		t.Helper()
		ok := e2ePollUntil(2*time.Second, 30*time.Millisecond, func() bool {
			conn, err := net.DialTimeout("tcp", "127.0.0.1:18473", 150*time.Millisecond)
			if err != nil {
				return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused")
			}
			_ = conn.Close()
			return false
		})
		if !ok {
			t.Fatalf("%s: TCP listener on 127.0.0.1:18473 did NOT close within 2s", label)
		}
	}
	assertDaemonHealthy := func(label string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if h, err := dp.Health(ctx); err != nil || h.Mode != ipc.HealthModeNormal {
			t.Fatalf("%s: evertraced UDS health degraded after WebUI teardown: h=%+v err=%v", label, h, err)
		}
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
			r1, b1 := cli.doRaw(http.MethodGet, "/", nil, nil)
			if r1.StatusCode != http.StatusOK || !strings.Contains(string(b1), `<meta name="color-scheme" content="light" />`) {
				t.Fatalf("GET http://127.0.0.1:18473/ failed: status=%d", r1.StatusCode)
			}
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
		assertPortClosed("after " + tc.name)
		assertDaemonHealthy("after " + tc.name)
	}
}
