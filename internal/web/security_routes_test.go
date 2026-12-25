package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// --- Shared Test Harness ---

const (
	testConfigHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testRepoID     = "repo:019d0000-0000-7000-8000-000000000001"
	testWorktreeID = "wt:019d0000-0000-7000-8000-000000000002"
	testTaskID     = "task:019d0000-0000-7000-8000-000000000003"
	testJobID      = "019d0000-0000-7000-8000-0000000000aa"
	testPropID     = "proposal:019d0000-0000-7000-8000-000000000010"
	testPropRevID  = "019d0000-0000-7000-8000-000000000011"
	testProcID     = "proc:019d0000-0000-7000-8000-000000000020"
	testProcRevA   = "019d0000-0000-7000-8000-000000000021"
	testProcRevB   = "019d0000-0000-7000-8000-000000000022"
	testAtomID     = "atom:019d0000-0000-7000-8000-000000000030"
	testAtomRevID  = "019d0000-0000-7000-8000-000000000031"
	testDigest1    = "sdig:019d0000-0000-7000-8000-000000000041"
	testDigest2    = "sdig:019d0000-0000-7000-8000-000000000042"
	testReqID      = "019d0000-0000-7000-8000-0000000000ff"
	testDigestHex  = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

type testEnv struct {
	t          *testing.T
	dir        string
	cfgPath    string
	store      *store.Store
	cfgMgr     *config.Manager
	review     *governance.ReviewService
	ops        *governance.OpsService
	forgetting *forgetting.Engine
	srv        *Server
	clockMu    sync.Mutex
	curTime    time.Time
}

func newTestEnv(t *testing.T, customize func(*Options)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	cfgSrc := "config_version = 1\n\n[runtime]\ndata_dir = " + strconv.Quote(dataDir) + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgSrc), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	effCfg, err := config.ParseTOML(cfgSrc)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	cfgMgr, err := config.NewManager(cfgPath, effCfg, config.ManagerHooks{})
	if err != nil {
		t.Fatalf("new config manager: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	env := &testEnv{
		t:       t,
		dir:     dir,
		cfgPath: cfgPath,
		store:   st,
		cfgMgr:  cfgMgr,
		curTime: time.Unix(1_700_000_000, 0),
	}
	clk := func() time.Time {
		env.clockMu.Lock()
		defer env.clockMu.Unlock()
		return env.curTime
	}

	rev := governance.NewReviewService(st, governance.WithReviewClock(clk))
	ops, err := governance.NewOpsService(st, governance.OpsServiceOptions{
		ConfigManager: cfgMgr,
		Clock:         clk,
		RegisteredHosts: []ipc.RegisteredHostInfo{
			{HostID: "codex_installed", Label: "Codex (受管接入)", WiringVerified: true},
			{HostID: "pi_installed", Label: "Pi (受管接入)", WiringVerified: true},
			{HostID: "agy_installed", Label: "Antigravity (受管接入)", WiringVerified: true},
		},
	})
	if err != nil {
		t.Fatalf("new ops: %v", err)
	}
	fg, err := forgetting.New(st, forgetting.WithClock(clk))
	if err != nil {
		t.Fatalf("new forgetting: %v", err)
	}
	env.review = rev
	env.ops = ops
	env.forgetting = fg

	opts := Options{
		Store:         st,
		ConfigManager: cfgMgr,
		Review:        rev,
		Ops:           ops,
		Forgetting:    fg,
		Clock:         clk,
		Port:          8765,
	}
	if customize != nil {
		customize(&opts)
	}
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	env.srv = srv
	return env
}

func (e *testEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	e.curTime = e.curTime.Add(d)
	e.clockMu.Unlock()
}

func (e *testEnv) login() (cookie *http.Cookie, csrf string) {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/session", nil)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("X-EverTrace-Web", "1")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("login /api/session failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.CSRF == "" {
		e.t.Fatalf("invalid session response: %s", rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		e.t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	return cookies[0], out.CSRF
}

func (e *testEnv) postJSON(cookie *http.Cookie, csrf, urlPath string, body any) (int, map[string]any, *httptest.ResponseRecorder) {
	e.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		e.t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765"+urlPath, bytes.NewReader(raw))
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Origin", "http://127.0.0.1:8765")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EverTrace-Web", "1")
	if csrf != "" {
		req.Header.Set("X-EverTrace-CSRF", csrf)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec.Code, decoded, rec
}

func (e *testEnv) getAPI(cookie *http.Cookie, urlPath string) (int, map[string]any, *httptest.ResponseRecorder) {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765"+urlPath, nil)
	req.Host = "127.0.0.1:8765"
	req.Header.Set("X-EverTrace-Web", "1")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec.Code, decoded, rec
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Content-Security-Policy"); got != CSP {
		t.Errorf("CSP mismatch: got %q", got)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control mismatch: got %q", got)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options mismatch: got %q", got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy mismatch: got %q", got)
	}
}

func seedRepoAndWorktree(t *testing.T, st *store.Store, repoPath string) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       testRepoID,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        repoPath,
			RecordedAtUS:       1_700_000_000_000_000,
			PayloadJSON:        "{}",
		}); err != nil {
			return err
		}
		wtPath := repoPath
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       testWorktreeID,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     testRepoID,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &wtPath,
			RecordedAtUS:     1_700_000_000_000_000,
			PayloadJSON:      "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertTask(store.Task{
			RevisionID:    newUUIDv7String(),
			TaskID:        testTaskID,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Verify Go v2 WebUI parity",
			CreatedAtUS:   1_700_000_000_000_000,
			OccurredAtUS:  1_700_000_000_000_000,
			IngestedAtUS:  1_700_000_000_000_000,
			PayloadJSON:   "{}",
		})
	}); err != nil {
		t.Fatalf("seed repo/worktree/task: %v", err)
	}
}

func sampleAtom(atomID, revID, subject, text string, scope model.Scope) model.Atom {
	obj := "target"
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
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_700_000_000_000_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string]{"obs:" + strings.Repeat("1", 64)},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             1_700_000_000_000_000,
		Value: model.AtomValue{
			Subject:              subject,
			Predicate:            "requires",
			Object:               &obj,
			Text:                 text,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
	}
}

func seedAtom(t *testing.T, st *store.Store, a model.Atom, seqOffset int64) {
	t.Helper()
	raw, err := codec.MarshalCanonical(a)
	if err != nil {
		t.Fatalf("marshal atom: %v", err)
	}
	var repoPtr, wtPtr, taskPtr *string
	if a.Scope.RepositoryID != "" {
		s := a.Scope.RepositoryID.String()
		repoPtr = &s
	}
	if a.Scope.WorktreeID != "" {
		s := a.Scope.WorktreeID.String()
		wtPtr = &s
	}
	if a.Scope.TaskID != "" {
		s := a.Scope.TaskID.String()
		taskPtr = &s
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID:      a.RevisionID.String(),
			AtomID:          a.AtomID.String(),
			IsCurrent:       true,
			Kind:            string(a.Kind),
			ScopeKind:       string(a.Scope.Kind),
			RepositoryID:    repoPtr,
			WorktreeID:      wtPtr,
			TaskID:          taskPtr,
			LifecycleStatus: string(a.LifecycleStatus),
			EpistemicStatus: string(a.EpistemicStatus),
			Authority:       string(a.Authority),
			Subject:         a.Value.Subject,
			Predicate:       a.Value.Predicate,
			Text:            a.Value.Text,
			CreatedAtUS:     a.CreatedAtUS,
			OccurredAtUS:    a.CreatedAtUS + seqOffset,
			IngestedAtUS:    a.CreatedAtUS + seqOffset,
			PayloadJSON:     string(raw),
		})
	}); err != nil {
		t.Fatalf("seed atom: %v", err)
	}
}

// --- 1. Static Assets SHA-256 Parity & Template Invariants ---

func TestStaticAssetsUnchangedSHA256AndNoInlineHandlers(t *testing.T) {
	expected := map[string]string{
		"/app.js":      "6cfc437a51a1d6fb3fb85e64906bd102d6da1b631749b16000a34e0304cc705e",
		"/styles.css":  "c71e8c4d6beffa30e6c53db66c3d2f486857e823d2e22b2e06cdcb53040c373b",
		"/favicon.svg": "5ae88fc70a38a4d7a218192b12eead65abcbf9513ec178643b4c4a67881dfebe",
	}
	for urlPath, wantHash := range expected {
		data, _, ok := readStaticAsset(urlPath)
		if !ok {
			t.Fatalf("embedded static asset %s missing", urlPath)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != wantHash {
			t.Fatalf("static asset %s SHA-256 modified! got %s, want %s", urlPath, got, wantHash)
		}
	}

	// Verify all 29 templates parse cleanly & index.html preserves light color-scheme, 5 routes, zero inline on*= handlers.
	tmpls, err := ParseTemplates()
	if err != nil {
		t.Fatalf("ParseTemplates failed: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpls.ExecuteTemplate(&buf, "index.html", IndexPageData{SearchForm: buildSearchFormData()}); err != nil {
		t.Fatalf("render index.html: %v", err)
	}
	html := buf.String()
	if !strings.Contains(html, `<meta name="color-scheme" content="light" />`) {
		t.Errorf("index.html missing light color-scheme meta")
	}
	reInlineEvent := regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	if reInlineEvent.MatchString(html) {
		t.Errorf("index.html contains forbidden inline event handler")
	}
	reRoute := regexp.MustCompile(`data-route="([^"]+)"`)
	matches := reRoute.FindAllStringSubmatch(html, -1)
	var routes []string
	for _, m := range matches {
		routes = append(routes, m[1])
	}
	wantRoutes := []string{"overview", "memories", "sources", "review", "system"}
	if strings.Join(routes, ",") != strings.Join(wantRoutes, ",") {
		t.Errorf("sidebar routes mismatch: got %v, want %v", routes, wantRoutes)
	}
	if !strings.Contains(html, `id="proposal-history-revision" type="text" maxlength="64"`) {
		t.Errorf("index.html missing proposal-history-revision input")
	}
	if !strings.Contains(html, `class="layer-legend"`) || !strings.Contains(html, "L2/L3 事实与约束") {
		t.Errorf("index.html missing layer legend")
	}
	if strings.Contains(html, `value="references"`) {
		t.Errorf("index.html should not contain value=\"references\"")
	}
}

func TestFuncMapAndXSSEscaping(t *testing.T) {
	fns := TemplateFuncs()
	if len(fns) != 15 {
		t.Fatalf("expected exact 15 FuncMap entries, got %d", len(fns))
	}
	if got := SlicePrefix("abcdef", 3); got != "abc" {
		t.Errorf("SlicePrefix: got %q", got)
	}
	if got := SlicePrefix("ab", 10); got != "ab" {
		t.Errorf("SlicePrefix short: got %q", got)
	}
	if got := ShortRef("atom:019d0000-0000-7000-8000-000000000030"); got != "atom:019d0000" {
		t.Errorf("ShortRef prefixed: got %q", got)
	}
	if got := ShortRef("abcdefghijklmnopqrstuvwxyz"); got != "abcdefghijkl…" {
		t.Errorf("ShortRef long: got %q", got)
	}
	if got := HumanBytes(512); got != "512 B" {
		t.Errorf("HumanBytes 512: got %q", got)
	}
	if got := HumanBytes(2048); got != "2.0 KB" {
		t.Errorf("HumanBytes 2048: got %q", got)
	}
	if got := FormatLocalTimeAny(nil, false); got != "未记录" {
		t.Errorf("localTime nil: got %q", got)
	}
	if _, err := templateDict("odd"); err == nil {
		t.Errorf("dict should reject odd arg count")
	}
	if _, err := templateDict(123, "val"); err == nil {
		t.Errorf("dict should reject non-string key")
	}

	// XSS escape-first on humanProse & wbrSnake!
	prose := string(HumanProse(`Hello <script>alert(1)</script> **bold** ` + "`code`" + ` [link](http://evil)`))
	if strings.Contains(prose, "<script>") {
		t.Errorf("humanProse failed to escape script tag: %s", prose)
	}
	if !strings.Contains(prose, "&lt;script&gt;alert(1)&lt;/script&gt;") ||
		!strings.Contains(prose, "<strong>bold</strong>") ||
		!strings.Contains(prose, `<code class="inline-code">code</code>`) ||
		!strings.Contains(prose, `<span class="prose-link">link</span>`) {
		t.Errorf("humanProse unexpected output: %s", prose)
	}
	wbr := string(WbrSnake(`foo_<img src=x onerror=alert(1)>`))
	if strings.Contains(wbr, "<img") || !strings.Contains(wbr, "foo_<wbr>&lt;img") {
		t.Errorf("wbrSnake failed escape-first: %s", wbr)
	}
}

// --- 2. Security Guards: Host, Origin, Referer, Headers, Body Limits, Duplicate JSON, Session TTL, CSRF, Logout ---

func TestSecurityGuardsAndSessionLifecycle(t *testing.T) {
	env := newTestEnv(t, nil)

	// Static & shell routes include all 4 strict security headers.
	for _, p := range []string{"/", "/styles.css", "/app.js", "/favicon.svg"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765"+p, nil)
		req.Host = "127.0.0.1:8765"
		rec := httptest.NewRecorder()
		env.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// localhost:<port> also allowed.
	reqLocal := httptest.NewRequest(http.MethodGet, "http://localhost:8765/", nil)
	reqLocal.Host = "localhost:8765"
	recLocal := httptest.NewRecorder()
	env.srv.ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusOK {
		t.Fatalf("GET / on localhost:8765 expected 200, got %d", recLocal.Code)
	}

	// Invalid Host -> 403 wrong_origin.
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.example:8765/", nil)
	reqBadHost.Host = "evil.example:8765"
	recBadHost := httptest.NewRecorder()
	env.srv.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Errorf("bad Host expected 403, got %d", recBadHost.Code)
	}
	assertSecurityHeaders(t, recBadHost.Header())

	// GET with mismatched Origin -> 403.
	reqBadOrig := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/", nil)
	reqBadOrig.Host = "127.0.0.1:8765"
	reqBadOrig.Header.Set("Origin", "http://evil.example")
	recBadOrig := httptest.NewRecorder()
	env.srv.ServeHTTP(recBadOrig, reqBadOrig)
	if recBadOrig.Code != http.StatusForbidden {
		t.Errorf("bad Origin expected 403, got %d", recBadOrig.Code)
	}

	// Bad Referer -> 403.
	reqBadRef := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/", nil)
	reqBadRef.Host = "127.0.0.1:8765"
	reqBadRef.Header.Set("Referer", "http://evil.example/phish")
	recBadRef := httptest.NewRecorder()
	env.srv.ServeHTTP(recBadRef, reqBadRef)
	if recBadRef.Code != http.StatusForbidden {
		t.Errorf("bad Referer expected 403, got %d", recBadRef.Code)
	}

	// >32 headers -> 400 invalid_headers.
	reqManyHdrs := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/", nil)
	reqManyHdrs.Host = "127.0.0.1:8765"
	for i := 0; i < 33; i++ {
		reqManyHdrs.Header.Add("X-Pad-"+strconv.Itoa(i), "v")
	}
	recMany := httptest.NewRecorder()
	env.srv.ServeHTTP(recMany, reqManyHdrs)
	if recMany.Code != http.StatusBadRequest {
		t.Errorf(">32 headers expected 400, got %d", recMany.Code)
	}

	// >16 KiB headers -> 400.
	reqBigHdr := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/", nil)
	reqBigHdr.Host = "127.0.0.1:8765"
	reqBigHdr.Header.Set("X-Big", strings.Repeat("a", 17*1024))
	recBig := httptest.NewRecorder()
	env.srv.ServeHTTP(recBig, reqBigHdr)
	if recBig.Code != http.StatusBadRequest {
		t.Errorf(">16KiB headers expected 400, got %d", recBig.Code)
	}

	// Duplicate sensitive header -> 400.
	reqDup := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/status", nil)
	reqDup.Host = "127.0.0.1:8765"
	reqDup.Header.Add("X-EverTrace-Web", "1")
	reqDup.Header.Add("X-EverTrace-Web", "1")
	recDup := httptest.NewRecorder()
	env.srv.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusBadRequest {
		t.Errorf("duplicate sensitive header expected 400, got %d", recDup.Code)
	}

	// Method PUT -> 405.
	reqPut := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:8765/api/status", nil)
	reqPut.Host = "127.0.0.1:8765"
	recPut := httptest.NewRecorder()
	env.srv.ServeHTTP(recPut, reqPut)
	if recPut.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT expected 405, got %d", recPut.Code)
	}

	// Missing X-EverTrace-Web -> 403.
	reqNoWeb := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/status", nil)
	reqNoWeb.Host = "127.0.0.1:8765"
	recNoWeb := httptest.NewRecorder()
	env.srv.ServeHTTP(recNoWeb, reqNoWeb)
	if recNoWeb.Code != http.StatusForbidden {
		t.Errorf("missing X-EverTrace-Web expected 403, got %d", recNoWeb.Code)
	}

	// Login -> cookie attributes HttpOnly, SameSite=Strict, name evertrace_web_8765.
	cookie, csrf := env.login()
	if cookie.Name != "evertrace_web_8765" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("unexpected cookie attributes: %+v", cookie)
	}

	// Wrong CSRF -> 403.
	codeBadCSRF, _, _ := env.postJSON(cookie, "wrong", "/api/read", map[string]any{"kind": "list"})
	if codeBadCSRF != http.StatusForbidden {
		t.Errorf("wrong CSRF expected 403, got %d", codeBadCSRF)
	}

	// Wrong Content-Type -> 403.
	reqWrongCT := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/read", strings.NewReader(`{"kind":"list"}`))
	reqWrongCT.Host = "127.0.0.1:8765"
	reqWrongCT.Header.Set("Origin", "http://127.0.0.1:8765")
	reqWrongCT.Header.Set("Content-Type", "text/plain")
	reqWrongCT.Header.Set("X-EverTrace-Web", "1")
	reqWrongCT.Header.Set("X-EverTrace-CSRF", csrf)
	reqWrongCT.AddCookie(cookie)
	recWrongCT := httptest.NewRecorder()
	env.srv.ServeHTTP(recWrongCT, reqWrongCT)
	if recWrongCT.Code != http.StatusForbidden {
		t.Errorf("wrong Content-Type expected 403, got %d", recWrongCT.Code)
	}

	// Duplicate JSON key smuggling -> 400.
	reqDupJSON := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/read", strings.NewReader(`{"kind":"list","kind":"jobs"}`))
	reqDupJSON.Host = "127.0.0.1:8765"
	reqDupJSON.Header.Set("Origin", "http://127.0.0.1:8765")
	reqDupJSON.Header.Set("Content-Type", "application/json")
	reqDupJSON.Header.Set("X-EverTrace-Web", "1")
	reqDupJSON.Header.Set("X-EverTrace-CSRF", csrf)
	reqDupJSON.AddCookie(cookie)
	recDupJSON := httptest.NewRecorder()
	env.srv.ServeHTTP(recDupJSON, reqDupJSON)
	if recDupJSON.Code != http.StatusBadRequest {
		t.Errorf("duplicate JSON key expected 400, got %d", recDupJSON.Code)
	}

	// Body > 8 KiB on ordinary /api/read list -> 413 body_too_large.
	bigPad := strings.Repeat("x", 9*1024)
	codeBig, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{"kind": "list", "after": bigPad})
	if codeBig != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized /api/read list expected 413, got %d", codeBig)
	}

	// /api/logout rejects non-empty body (400), succeeds with empty {}, invalidates session & cache.
	codeBadLogout, _, _ := env.postJSON(cookie, csrf, "/api/logout", map[string]any{"extra": 1})
	if codeBadLogout != http.StatusBadRequest {
		t.Errorf("non-empty /api/logout expected 400, got %d", codeBadLogout)
	}
	epochBefore := env.srv.cacheEpoch.Load()
	codeLogout, respLogout, recLogout := env.postJSON(cookie, csrf, "/api/logout", map[string]any{})
	if codeLogout != http.StatusOK || respLogout["closed"] != true {
		t.Fatalf("/api/logout expected 200 closed=true, got %d %v", codeLogout, respLogout)
	}
	if env.srv.cacheEpoch.Load() <= epochBefore {
		t.Errorf("expected cacheEpoch to advance on logout")
	}
	if delCookies := recLogout.Result().Cookies(); len(delCookies) != 1 || delCookies[0].MaxAge >= 0 {
		t.Errorf("expected MaxAge<0 cookie deletion on logout, got %+v", delCookies)
	}
	// Old cookie now returns 401.
	codeAfterLogout, _, _ := env.getAPI(cookie, "/api/status")
	if codeAfterLogout != http.StatusUnauthorized {
		t.Errorf("expected 401 after logout, got %d", codeAfterLogout)
	}

	// 15m idle TTL expiry.
	cookie2, _ := env.login()
	env.advance(16 * time.Minute)
	codeIdle, _, _ := env.getAPI(cookie2, "/api/status")
	if codeIdle != http.StatusUnauthorized {
		t.Errorf("expected 401 after 15m idle TTL, got %d", codeIdle)
	}

	// 8h absolute TTL expiry (even while continuously touching every 10m).
	cookie3, _ := env.login()
	for i := 0; i < 47; i++ {
		env.advance(10 * time.Minute)
		if c, _, _ := env.getAPI(cookie3, "/api/status"); c != http.StatusOK {
			t.Fatalf("expected active session at step %d, got %d", i, c)
		}
	}
	env.advance(11 * time.Minute) // total > 8h
	if c, _, _ := env.getAPI(cookie3, "/api/status"); c != http.StatusUnauthorized {
		t.Errorf("expected 401 after 8h absolute TTL, got %d", c)
	}
}

func TestSecurityGuardsRejectDuplicateRefererAndSmuggledHeaders(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()

	type headerPair struct{ k, v string }
	cases := []struct {
		name     string
		headers  []headerPair
		wantCode int
		wantErr  string
	}{
		{
			name:     "single same-origin Referer allowed",
			headers:  []headerPair{{"Referer", "http://127.0.0.1:8765/"}},
			wantCode: http.StatusOK,
		},
		{
			name: "duplicate Referer same-origin then cross-origin rejected",
			headers: []headerPair{
				{"Referer", "http://127.0.0.1:8765/"},
				{"Referer", "http://evil.example/smuggled"},
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid_headers",
		},
		{
			name: "duplicate same-origin Referer rejected",
			headers: []headerPair{
				{"Referer", "http://127.0.0.1:8765/"},
				{"Referer", "http://127.0.0.1:8765/memories"},
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid_headers",
		},
		{
			name: "duplicate Origin same-origin then cross-origin rejected",
			headers: []headerPair{
				{"Origin", "http://127.0.0.1:8765"},
				{"Origin", "http://evil.example"},
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid_headers",
		},
		{
			name:     "Sec-Fetch-Site same-origin allowed",
			headers:  []headerPair{{"Sec-Fetch-Site", "same-origin"}},
			wantCode: http.StatusOK,
		},
		{
			name:     "Sec-Fetch-Site none allowed",
			headers:  []headerPair{{"Sec-Fetch-Site", "none"}},
			wantCode: http.StatusOK,
		},
		{
			name:     "Sec-Fetch-Site cross-site rejected",
			headers:  []headerPair{{"Sec-Fetch-Site", "cross-site"}},
			wantCode: http.StatusForbidden,
			wantErr:  "wrong_origin",
		},
		{
			name:     "Sec-Fetch-Site same-site rejected",
			headers:  []headerPair{{"Sec-Fetch-Site", "same-site"}},
			wantCode: http.StatusForbidden,
			wantErr:  "wrong_origin",
		},
		{
			name: "duplicate Sec-Fetch-Site rejected",
			headers: []headerPair{
				{"Sec-Fetch-Site", "same-origin"},
				{"Sec-Fetch-Site", "cross-site"},
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "invalid_headers",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/", nil)
			req.Host = "127.0.0.1:8765"
			for _, h := range tc.headers {
				req.Header.Add(h.k, h.v)
			}
			rec := httptest.NewRecorder()
			env.srv.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status=%d, want %d (body=%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			assertSecurityHeaders(t, rec.Header())
			if tc.wantErr != "" {
				var out map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["error"] != tc.wantErr {
					t.Fatalf("error body=%q, want %q", rec.Body.String(), tc.wantErr)
				}
			}
		})
	}

	// Raw HTTP/1.1 wire parsing with mixed-case duplicate Referer headers must also reject.
	rawWire := "GET /api/status HTTP/1.1\r\n" +
		"Host: 127.0.0.1:8765\r\n" +
		"X-EverTrace-Web: 1\r\n" +
		"Cookie: " + cookie.Name + "=" + cookie.Value + "\r\n" +
		"Referer: http://127.0.0.1:8765/\r\n" +
		"referer: http://evil.example/smuggled\r\n\r\n"
	wireReq, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawWire)))
	if err != nil {
		t.Fatalf("http.ReadRequest: %v", err)
	}
	wireRec := httptest.NewRecorder()
	env.srv.ServeHTTP(wireRec, wireReq)
	if wireRec.Code != http.StatusBadRequest {
		t.Fatalf("wire duplicate Referer status=%d, want 400 (body=%s)", wireRec.Code, wireRec.Body.String())
	}
	assertSecurityHeaders(t, wireRec.Header())

	// Duplicate Content-Type on authenticated POST must reject before JSON parsing.
	reqDupCT := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/read", strings.NewReader(`{"kind":"list"}`))
	reqDupCT.Host = "127.0.0.1:8765"
	reqDupCT.Header.Set("Origin", "http://127.0.0.1:8765")
	reqDupCT.Header.Add("Content-Type", "application/json")
	reqDupCT.Header.Add("Content-Type", "text/plain")
	reqDupCT.Header.Set("X-EverTrace-Web", "1")
	reqDupCT.Header.Set("X-EverTrace-CSRF", csrf)
	reqDupCT.AddCookie(cookie)
	recDupCT := httptest.NewRecorder()
	env.srv.ServeHTTP(recDupCT, reqDupCT)
	if recDupCT.Code != http.StatusBadRequest {
		t.Fatalf("duplicate Content-Type status=%d, want 400 (body=%s)", recDupCT.Code, recDupCT.Body.String())
	}
	assertSecurityHeaders(t, recDupCT.Header())
}

// --- 3. Real TCP Loopback Server: Ephemeral Port 0, 16-Connection Cap & Graceful Shutdown ---

func TestLoopbackServerPort0Max16ConnsAndShutdown(t *testing.T) {
	env := newTestEnv(t, nil)
	url, err := env.srv.Start(0)
	if err != nil {
		t.Fatalf("Start(0) failed: %v", err)
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("unexpected loopback URL: %s", url)
	}
	addr := env.srv.Addr()

	// Verify live HTTP GET / succeeds over real TCP.
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}
	assertSecurityHeaders(t, resp.Header)

	// Open 16 concurrent raw TCP connections and verify 17th is immediately closed!
	conns := make([]net.Conn, 0, maxConcurrentConns)
	for i := 0; i < maxConcurrentConns; i++ {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial conn %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	// Give listener goroutine a brief moment to accept all 16 sockets.
	time.Sleep(50 * time.Millisecond)

	extra, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err == nil {
		_ = extra.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 1)
		_, readErr := extra.Read(buf)
		_ = extra.Close()
		if readErr == nil {
			t.Errorf("expected 17th concurrent connection to be rejected/closed immediately")
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}

	// Graceful Shutdown (simulating WebLease EOF teardown).
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := env.srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if _, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond); err == nil {
		t.Errorf("expected port %s to be closed after Shutdown", addr)
	}
}

// --- 4. Complete 29-Route Matrix Smoke Verification ---

func TestAll29RoutesMatrix(t *testing.T) {
	env := newTestEnv(t, func(o *Options) {
		o.TriggerDeepDream = func(_ context.Context, _ *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error) {
			return &ipc.DeepDreamTriggerResponse{
				Status:       ipc.DeepDreamQueued,
				QueuedJobIDs: codec.NonNilSlice[model.JobID]{model.JobID(testJobID)},
			}, nil
		}
		o.QueueSessionImport = func(_ context.Context, _, _ string) (*ipc.SessionImportAdminResponse, error) {
			return &ipc.SessionImportAdminResponse{Status: ipc.SessionImportQueued}, nil
		}
		o.RevokeSessionAccess = func(_ context.Context, _, _ string) (*ipc.SessionImportAdminResponse, error) {
			return &ipc.SessionImportAdminResponse{Status: ipc.SessionImportRevoked}, nil
		}
		o.RunRegisteredHostCanary = func(_ context.Context, _ string) (*ipc.HostCanaryDiagnostic, error) {
			return &ipc.HostCanaryDiagnostic{
				Status:                 ipc.HostCanaryObserved,
				NativeDeliveryObserved: true,
				McpClaimConsumed:       true,
				CaptureReceiptObserved: true,
			}, nil
		}
	})
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))
	seedAtom(t, env.store, sampleAtom(testAtomID, testAtomRevID, "Go v2", "Native embedded Go WebUI", model.RepositoryScope(testRepoID)), 0)

	// 1-4: GET /, /styles.css, /app.js, /favicon.svg
	for _, p := range []string{"/", "/styles.css", "/app.js", "/favicon.svg"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765"+p, nil)
		req.Host = "127.0.0.1:8765"
		rec := httptest.NewRecorder()
		env.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("route %s failed: %d", p, rec.Code)
		}
	}

	// 5: GET /api/session
	cookie, csrf := env.login()

	// 6: GET /api/status
	code, st, _ := env.getAPI(cookie, "/api/status")
	if code != 200 || st["mode"] != "normal" || st["config_hash"] == "" {
		t.Fatalf("/api/status failed: %d %v", code, st)
	}

	// 8: POST /api/read (key kinds)
	for _, body := range []map[string]any{
		{"kind": "list"},
		{"kind": "overview", "query": map[string]any{}},
		{"kind": "jobs"},
		{"kind": "inbox", "view": "pending"},
		{"kind": "inbox", "view": "automatic"},
		{"kind": "source_catalog"},
		{"kind": "scopes"},
		{"kind": "system_diagnostics"},
		{"kind": "forget_preview", "target": map[string]any{"kind": "atom", "atom_id": testAtomID}},
		{"kind": "purge_preview", "repository_id": testRepoID, "repository_revision": 1},
		{"kind": "proposal_creation_form", "scope": map[string]any{"kind": "repository", "repository_instance_id": testRepoID}, "frontier": "1"},
		{"kind": "detail", "reference": testAtomID, "revision": testAtomRevID, "frontier": "1", "surface": "explorer", "object_kind": "atom_revision"},
		{"kind": "content", "reference": testAtomID, "revision": testAtomRevID, "frontier": "1", "representation": "text", "after": nil},
		{"kind": "sources", "reference": testAtomID, "revision": testAtomRevID, "frontier": "1", "after": nil},
		{"kind": "revisions", "reference": testAtomID, "revision": testAtomRevID, "frontier": "1", "after": nil},
		{"kind": "job", "job_id": testJobID, "frontier": "1"},
	} {
		c, resp, _ := env.postJSON(cookie, csrf, "/api/read", body)
		if c != 200 {
			t.Fatalf("/api/read kind=%v failed: %d %v", body["kind"], c, resp)
		}
	}

	// 9: POST /api/search
	c, _, _ := env.postJSON(cookie, csrf, "/api/search", map[string]any{
		"text": "Native", "selection": map[string]any{"kind": "all"}, "filters": map[string]any{}, "after": nil,
	})
	if c != 200 {
		t.Fatalf("/api/search failed: %d", c)
	}

	// 16: POST /api/proposal-creation -> creates proposal -> then test proposal-accept / proposal-disposition
	c, created, _ := env.postJSON(cookie, csrf, "/api/proposal-creation", map[string]any{
		"request_id": newUUIDv7String(),
		"frontier":   "1",
		"scope":      map[string]any{"kind": "repository", "repository_instance_id": testRepoID},
		"kind":       "claim",
		"content": map[string]any{
			"text": "All WebUI routes work in Go", "subject": "WebUI", "predicate": "works", "object": nil,
		},
	})
	if c != 200 || created["status"] != "applied" {
		t.Fatalf("/api/proposal-creation failed: %d %v", c, created)
	}

	// 15: POST /api/proposal-correction
	c, corr, _ := env.postJSON(cookie, csrf, "/api/proposal-correction", map[string]any{
		"request_id":       newUUIDv7String(),
		"frontier":         "1",
		"atom_id":          testAtomID,
		"base_revision_id": testAtomRevID,
		"content": map[string]any{
			"text": "Corrected text", "subject": "Go v2", "predicate": "requires", "object": "tests",
		},
	})
	if c != 200 || corr["status"] != "applied" {
		t.Fatalf("/api/proposal-correction failed: %d %v", c, corr)
	}

	// 10 & 11: proposal-accept & proposal-disposition validated on bad digest/unavailable cleanly
	c, _, _ = env.postJSON(cookie, csrf, "/api/proposal-accept", map[string]any{
		"request_id":    newUUIDv7String(),
		"proposal_id":   testPropID,
		"revision":      testPropRevID,
		"frontier":      "1",
		"review_digest": testDigestHex,
	})
	if c != 200 {
		t.Fatalf("/api/proposal-accept unexpected status: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/proposal-disposition", map[string]any{
		"request_id":    newUUIDv7String(),
		"proposal_id":   testPropID,
		"revision":      testPropRevID,
		"frontier":      "1",
		"review_digest": testDigestHex,
		"decision":      map[string]any{"kind": "reject"},
	})
	if c != 200 {
		t.Fatalf("/api/proposal-disposition unexpected status: %d", c)
	}

	// 12, 13, 14: negative-revision, negative-review, procedure-suspend
	negID := "pneg:" + newUUIDv7String()
	c, _, _ = env.postJSON(cookie, csrf, "/api/negative-revision", map[string]any{
		"request_id": newUUIDv7String(), "negative_evidence_id": negID, "review_revision": newUUIDv7String(), "frontier": "1",
	})
	if c != 200 {
		t.Fatalf("/api/negative-revision failed: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/negative-review", map[string]any{
		"request_id": newUUIDv7String(), "negative_evidence_id": negID, "review_revision": newUUIDv7String(), "frontier": "1", "decision": "dismiss_attribution",
	})
	if c != 200 {
		t.Fatalf("/api/negative-review failed: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/procedure-suspend", map[string]any{
		"request_id": newUUIDv7String(), "revision": testProcRevA, "frontier": "1",
	})
	if c != 200 {
		t.Fatalf("/api/procedure-suspend failed: %d", c)
	}

	// 17: /api/session-import-admin
	c, impResp, _ := env.postJSON(cookie, csrf, "/api/session-import-admin", map[string]any{
		"request_id": newUUIDv7String(), "session_id": "sess-01", "action": "queue_import",
	})
	if c != 200 || impResp["status"] != "queued" {
		t.Fatalf("/api/session-import-admin failed: %d %v", c, impResp)
	}

	// 18: /api/repository-access
	c, _, _ = env.postJSON(cookie, csrf, "/api/repository-access", map[string]any{
		"request_id": newUUIDv7String(), "frontier": "1", "repository_id": testRepoID, "repository_revision": 1, "action": "disable",
	})
	if c != 200 {
		t.Fatalf("/api/repository-access failed: %d", c)
	}

	// 19-22: forget-object, wake-memory, purge-repository, maintenance-job
	c, _, _ = env.postJSON(cookie, csrf, "/api/wake-memory", map[string]any{
		"request_id": newUUIDv7String(), "frontier": "1", "target": map[string]any{"kind": "atom", "atom_id": testAtomID},
	})
	if c != 200 {
		t.Fatalf("/api/wake-memory failed: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/forget-object", map[string]any{
		"request_id": newUUIDv7String(), "frontier": "1", "target": map[string]any{"kind": "atom", "atom_id": testAtomID},
		"expected_revision_ids": []string{testAtomRevID}, "expected_deletion_generation": 1,
	})
	if c != 200 {
		t.Fatalf("/api/forget-object failed: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/purge-repository", map[string]any{
		"request_id": newUUIDv7String(), "frontier": "1", "repository_id": testRepoID, "repository_confirmation": testRepoID,
		"repository_revision": 2, "expected_deletion_generation": 1,
	})
	if c != 200 {
		t.Fatalf("/api/purge-repository failed: %d", c)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/maintenance-job", map[string]any{
		"request_id": newUUIDv7String(), "frontier": "1", "job_kind": "collect_garbage",
	})
	if c != 200 {
		t.Fatalf("/api/maintenance-job failed: %d", c)
	}

	// 23-25: config-precheck, config-reload, config-write
	c, pre, _ := env.postJSON(cookie, csrf, "/api/config-precheck", map[string]any{"source": "config_version = 1\n"})
	if c != 200 || pre["valid"] != true || pre["authoritative"] != false {
		t.Fatalf("/api/config-precheck failed: %d %v", c, pre)
	}
	c, rel, _ := env.postJSON(cookie, csrf, "/api/config-reload", map[string]any{"request_id": newUUIDv7String()})
	if c != 200 || rel["file_hash"] == "" {
		t.Fatalf("/api/config-reload failed: %d %v", c, rel)
	}
	c, wr, _ := env.postJSON(cookie, csrf, "/api/config-write", map[string]any{
		"request_id": newUUIDv7String(), "source": rel["source"], "expected_file_hash": rel["file_hash"],
	})
	if c != 200 || wr["outcome"] != "applied" {
		t.Fatalf("/api/config-write failed: %d %v", c, wr)
	}

	// 26-27: export & export-download
	c, exp, _ := env.postJSON(cookie, csrf, "/api/export", map[string]any{
		"selections": []map[string]any{{"object_ref": testAtomID, "expected_revision_ref": testAtomRevID}},
	})
	if c != 200 {
		t.Fatalf("/api/export failed: %d %v", c, exp)
	}
	if _, hasPath := exp["path"]; hasPath {
		t.Fatalf("/api/export leaked path field: %v", exp)
	}
	c, _, _ = env.postJSON(cookie, csrf, "/api/export-download", map[string]any{
		"export_id": "export-" + newUUIDv7String(), "file_name": "01-object.md",
	})
	if c != http.StatusNotFound {
		t.Fatalf("/api/export-download missing export expected 404, got %d", c)
	}

	// 28-29: host-check & trigger-deep-dream
	c, hc, _ := env.postJSON(cookie, csrf, "/api/host-check", map[string]any{"host_id": "codex_installed"})
	if c != 200 || hc["paid_provider_authorized"] != false {
		t.Fatalf("/api/host-check failed: %d %v", c, hc)
	}
	c, dd, _ := env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{"repository_id": testRepoID})
	if c != 200 || dd["status"] != "queued" {
		t.Fatalf("/api/trigger-deep-dream failed: %d %v", c, dd)
	}

	// 7: POST /api/logout
	c, _, _ = env.postJSON(cookie, csrf, "/api/logout", map[string]any{})
	if c != 200 {
		t.Fatalf("/api/logout failed: %d", c)
	}
}

func TestSecurityRoutesRejectPercentEncodedSlashesAndDelimiters(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()

	// Reject percent-encoded slashes, backslashes, NUL bytes, and encoded route chars with 404.
	getRejectPaths := []string{
		"/api%2fstatus",
		"/api%2Fstatus",
		"/api%2fsession",
		"/api%5cstatus",
		"/api%5Cstatus",
		"/api/status%00",
		"/styles.css%00.html",
		"/%61pi/status",
		"/api/%73tatus",
		"/%73tyles.css",
		"/%2f",
		"/%2e%2e/styles.css",
		"//api/status",
		"/./styles.css",
	}
	for _, p := range getRejectPaths {
		t.Run("GET "+p, func(t *testing.T) {
			code, _, rec := env.getAPI(cookie, p)
			if code != http.StatusNotFound {
				t.Fatalf("GET %s status=%d, want 404 (body=%s)", p, code, rec.Body.String())
			}
			assertSecurityHeaders(t, rec.Header())
		})
	}

	postRejectCases := []struct {
		path string
		body map[string]any
	}{
		{path: "/api%2Fread", body: map[string]any{"kind": "list"}},
		{path: "/api%2fread", body: map[string]any{"kind": "list"}},
		{path: "/api%2fsearch", body: map[string]any{
			"text": "test", "selection": map[string]any{"kind": "all"}, "filters": map[string]any{}, "after": nil,
		}},
		{path: "/api%2Fsearch", body: map[string]any{
			"text": "test", "selection": map[string]any{"kind": "all"}, "filters": map[string]any{}, "after": nil,
		}},
		{path: "/api%5cread", body: map[string]any{"kind": "list"}},
		{path: "/api/read%00", body: map[string]any{"kind": "list"}},
		{path: "/api%2flogout", body: map[string]any{}},
	}
	for _, tc := range postRejectCases {
		t.Run("POST "+tc.path, func(t *testing.T) {
			code, _, rec := env.postJSON(cookie, csrf, tc.path, tc.body)
			if code != http.StatusNotFound {
				t.Fatalf("POST %s status=%d, want 404 (body=%s)", tc.path, code, rec.Body.String())
			}
			assertSecurityHeaders(t, rec.Header())
		})
	}

	// Raw HTTP/1.1 wire parsing must also reject /api%2fstatus and /api%2Fread with 404.
	rawGet := "GET /api%2fstatus HTTP/1.1\r\n" +
		"Host: 127.0.0.1:8765\r\n" +
		"X-EverTrace-Web: 1\r\n" +
		"Cookie: " + cookie.Name + "=" + cookie.Value + "\r\n\r\n"
	wireReq, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawGet)))
	if err != nil {
		t.Fatalf("http.ReadRequest GET: %v", err)
	}
	wireRec := httptest.NewRecorder()
	env.srv.ServeHTTP(wireRec, wireReq)
	if wireRec.Code != http.StatusNotFound {
		t.Fatalf("wire GET /api%%2fstatus status=%d, want 404 (body=%s)", wireRec.Code, wireRec.Body.String())
	}
	assertSecurityHeaders(t, wireRec.Header())

	rawPostBody := `{"kind":"list"}`
	rawPost := "POST /api%2Fread HTTP/1.1\r\n" +
		"Host: 127.0.0.1:8765\r\n" +
		"Origin: http://127.0.0.1:8765\r\n" +
		"Content-Type: application/json\r\n" +
		"X-EverTrace-Web: 1\r\n" +
		"X-EverTrace-CSRF: " + csrf + "\r\n" +
		"Cookie: " + cookie.Name + "=" + cookie.Value + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(rawPostBody)) + "\r\n\r\n" +
		rawPostBody
	wirePostReq, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawPost)))
	if err != nil {
		t.Fatalf("http.ReadRequest POST: %v", err)
	}
	wirePostRec := httptest.NewRecorder()
	env.srv.ServeHTTP(wirePostRec, wirePostReq)
	if wirePostRec.Code != http.StatusNotFound {
		t.Fatalf("wire POST /api%%2Fread status=%d, want 404 (body=%s)", wirePostRec.Code, wirePostRec.Body.String())
	}
	assertSecurityHeaders(t, wirePostRec.Header())

	// Legitimate API, static, and HTML routes (including percent-encoded query strings) still return 200.
	code, st, rec := env.getAPI(cookie, "/api/status")
	if code != http.StatusOK || st["mode"] != "normal" || st["config_hash"] == "" {
		t.Fatalf("GET /api/status failed: %d %v", code, st)
	}
	assertSecurityHeaders(t, rec.Header())

	codeQ, stQ, _ := env.getAPI(cookie, "/api/status?q=a%2fb&bs=%5c&nul=%00")
	if codeQ != http.StatusOK || stQ["mode"] != "normal" {
		t.Fatalf("GET /api/status with encoded query failed: %d %v", codeQ, stQ)
	}

	for _, p := range []string{
		"/?tab=review&q=a%2fb%5cc%00",
		"/styles.css?v=1%2F2",
		"/app.js?v=1%2f2",
		"/favicon.svg?v=1%2f2",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765"+p, nil)
		req.Host = "127.0.0.1:8765"
		rRec := httptest.NewRecorder()
		env.srv.ServeHTTP(rRec, req)
		if rRec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rRec.Code)
		}
		assertSecurityHeaders(t, rRec.Header())
	}

	// Real TCP loopback check: raw wire GET /api%2fstatus returns 404 while GET /api/status returns 200.
	if _, err := env.srv.Start(0); err != nil {
		t.Fatalf("Start(0): %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = env.srv.Shutdown(shutCtx)
	})
	addr := env.srv.Addr()
	// Re-login after Start(0) updates the bound port & cookie name.
	sessReq, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/session", nil)
	if err != nil {
		t.Fatalf("new session req: %v", err)
	}
	sessReq.Header.Set("X-EverTrace-Web", "1")
	sessResp, err := http.DefaultClient.Do(sessReq)
	if err != nil {
		t.Fatalf("GET /api/session over TCP: %v", err)
	}
	_, _ = io.ReadAll(sessResp.Body)
	_ = sessResp.Body.Close()
	if sessResp.StatusCode != http.StatusOK || len(sessResp.Cookies()) != 1 {
		t.Fatalf("TCP login failed: status=%d cookies=%d", sessResp.StatusCode, len(sessResp.Cookies()))
	}
	tcpCookie := sessResp.Cookies()[0]

	sendRaw := func(target string) int {
		conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		raw := "GET " + target + " HTTP/1.1\r\n" +
			"Host: " + addr + "\r\n" +
			"X-EverTrace-Web: 1\r\n" +
			"Cookie: " + tcpCookie.Name + "=" + tcpCookie.Value + "\r\n" +
			"Connection: close\r\n\r\n"
		if _, err := conn.Write([]byte(raw)); err != nil {
			t.Fatalf("write raw %s: %v", target, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read raw response %s: %v", target, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := sendRaw("/api%2fstatus"); got != http.StatusNotFound {
		t.Fatalf("TCP raw GET /api%%2fstatus status=%d, want 404", got)
	}
	if got := sendRaw("/api/status"); got != http.StatusOK {
		t.Fatalf("TCP raw GET /api/status status=%d, want 200", got)
	}
}

func TestExportDownloadLogoutRaceReturns401SessionExpired(t *testing.T) {
	env := newTestEnv(t, nil)

	expID := "export-019d0000-0000-7000-8000-000000000909"
	expDir := filepath.Join(env.dir, "data", "exports", expID)
	if err := os.MkdirAll(expDir, 0o700); err != nil {
		t.Fatalf("mkdir export dir: %v", err)
	}
	payloadBytes := []byte("# Exported Memory\nhello world\n")
	if err := os.WriteFile(filepath.Join(expDir, "01-object.md"), payloadBytes, 0o600); err != nil {
		t.Fatalf("write export file: %v", err)
	}
	dlPayload := map[string]any{"export_id": expID, "file_name": "01-object.md"}

	// 1. Deterministic race window: session destroyed by logout between authenticate() and OpenExportDownloadStream().
	cookie, csrf := env.login()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/export-download", nil)
	req.Host = "127.0.0.1:8765"
	req.AddCookie(cookie)
	current := env.srv.authenticate(req, false)
	if current == nil {
		t.Fatalf("expected active session before logout")
	}
	env.srv.destroySession()

	rec := httptest.NewRecorder()
	env.srv.handleExportDownload(rec, req, current, dlPayload)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("logout race status=%d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())
	var errResp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp["error"] != "session_expired" {
		t.Fatalf("logout race error=%q, want session_expired", rec.Body.String())
	}

	// 2. Deterministic idle-TTL expiry between authenticate() and OpenExportDownloadStream().
	cookieExp, _ := env.login()
	reqExp := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/export-download", nil)
	reqExp.Host = "127.0.0.1:8765"
	reqExp.AddCookie(cookieExp)
	currentExp := env.srv.authenticate(reqExp, false)
	if currentExp == nil {
		t.Fatalf("expected active session before TTL expiry")
	}
	env.advance(16 * time.Minute)

	recExp := httptest.NewRecorder()
	env.srv.handleExportDownload(recExp, reqExp, currentExp, dlPayload)
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("TTL expiry race status=%d, want 401 (body=%s)", recExp.Code, recExp.Body.String())
	}
	assertSecurityHeaders(t, recExp.Header())
	var errExp map[string]string
	if err := json.Unmarshal(recExp.Body.Bytes(), &errExp); err != nil || errExp["error"] != "session_expired" {
		t.Fatalf("TTL expiry error=%q, want session_expired", recExp.Body.String())
	}

	// 3. Active session with missing export still returns 404 not_found (domain errors preserved).
	cookieOK, csrfOK := env.login()
	missingCode, missingResp, _ := env.postJSON(cookieOK, csrfOK, "/api/export-download", map[string]any{
		"export_id": "export-019d0000-0000-7000-8000-000000000999",
		"file_name": "01-object.md",
	})
	if missingCode != http.StatusNotFound || missingResp["error"] != "not_found" {
		t.Fatalf("active missing export expected 404 not_found, got %d %v", missingCode, missingResp)
	}
	_, _, _ = env.postJSON(cookieOK, csrfOK, "/api/logout", map[string]any{})
	_ = csrf

	// 4. Concurrent POST /api/export-download + POST /api/logout must only yield 200 or 401 session_expired, never 403.
	for i := 0; i < 25; i++ {
		cCookie, cCSRF := env.login()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var dlCode int
		var dlBody []byte
		go func() {
			defer wg.Done()
			<-start
			code, _, rRec := env.postJSON(cCookie, cCSRF, "/api/export-download", dlPayload)
			dlCode = code
			dlBody = append([]byte(nil), rRec.Body.Bytes()...)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, _ = env.postJSON(cCookie, cCSRF, "/api/logout", map[string]any{})
		}()

		close(start)
		wg.Wait()

		switch dlCode {
		case http.StatusOK:
			if !bytes.Equal(dlBody, payloadBytes) {
				t.Fatalf("iter %d: 200 download body mismatch: got %q", i, string(dlBody))
			}
		case http.StatusUnauthorized:
			var out map[string]string
			if err := json.Unmarshal(dlBody, &out); err != nil || out["error"] != "session_expired" {
				t.Fatalf("iter %d: 401 body=%q, want session_expired", i, string(dlBody))
			}
		default:
			t.Fatalf("iter %d: concurrent export-download+logout status=%d body=%q, want 200 or 401",
				i, dlCode, string(dlBody))
		}
	}
}
