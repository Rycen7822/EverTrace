package web

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var inlineEventRe = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)

func TestStaticAssetsHeadersAndNoInlineHandlers(t *testing.T) {
	env := newTestEnv(t, nil)

	rec := env.doReq(http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", rec.Code)
	}
	assertSecHeaders(t, rec.Header(), "GET /")
	html := rec.Body.String()
	if strings.Contains(html, "<no value>") || inlineEventRe.MatchString(html) ||
		!strings.Contains(html, `<meta name="color-scheme" content="light" />`) {
		t.Fatalf("GET / failed CSP/light-theme/no-inline check")
	}

	for _, tc := range []struct {
		urlPath, relPath, ctPrefix string
	}{
		{"/app.js", "static/app.js", "text/javascript"},
		{"/styles.css", "static/styles.css", "text/css"},
		{"/favicon.svg", "static/favicon.svg", "image/svg+xml"},
	} {
		want, err := os.ReadFile(filepath.Join(tc.relPath))
		if err != nil {
			t.Fatalf("read %s: %v", tc.relPath, err)
		}
		r := env.doReq(http.MethodGet, tc.urlPath, nil, nil)
		if r.Code != http.StatusOK || !strings.HasPrefix(r.Header().Get("Content-Type"), tc.ctPrefix) || !bytes.Equal(r.Body.Bytes(), want) {
			t.Fatalf("GET %s mismatch: code=%d ct=%q len=%d/%d", tc.urlPath, r.Code, r.Header().Get("Content-Type"), r.Body.Len(), len(want))
		}
		assertSecHeaders(t, r.Header(), tc.urlPath)
	}

	// Verify kept type-pill-* classes exist and deleted dead classes are gone.
	cssBytes, err := os.ReadFile("static/styles.css")
	if err != nil {
		t.Fatalf("read styles.css: %v", err)
	}
	css := string(cssBytes)
	for _, keep := range []string{".type-pill-procedure", ".type-pill-rule", ".type-pill-digest", ".type-pill-episode"} {
		if !strings.Contains(css, keep) {
			t.Errorf("styles.css missing required class %s", keep)
		}
	}
	deadClasses := []string{
		".checkbox-row", ".evidence-card", ".harm-evidence-block", ".heading-with-layer",
		".probation-banner", ".procedure-evidence-panel", ".usage-ledger-block",
	}
	for _, dead := range deadClasses {
		if strings.Contains(css, dead) {
			t.Errorf("styles.css still contains dead class %s", dead)
		}
	}
}

func TestLoopbackHostOriginFetchSiteAndBodyLimitGuards(t *testing.T) {
	env := newTestEnv(t, nil)

	// Host allowlist
	badHostReq := env.doReq(http.MethodGet, "/api/status", nil, nil)
	if badHostReq.Code != http.StatusOK {
		t.Fatalf("valid loopback GET /api/status expected 200, got %d", badHostReq.Code)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://evil.example:8765/api/status", nil)
	req.Host = "evil.example:8765"
	rec := newRecorderServe(env.srv, req)
	if rec.StatusCode != http.StatusForbidden {
		t.Fatalf("evil Host expected 403, got %d", rec.StatusCode)
	}

	// Cross-site Origin & Sec-Fetch-Site
	if r := env.doReq(http.MethodGet, "/api/status", map[string]string{"Origin": "http://evil.com"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("bad Origin expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/status", map[string]string{"Sec-Fetch-Site": "cross-site"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodPost, "/api/read", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"kind":"list"}`)); r.Code != http.StatusForbidden {
		t.Fatalf("POST missing Origin expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodPost, "/api/read", map[string]string{
		"Origin": "http://127.0.0.1:8765", "Content-Type": "text/plain",
	}, []byte(`{"kind":"list"}`)); r.Code != http.StatusForbidden {
		t.Fatalf("POST non-JSON Content-Type expected 403, got %d", r.Code)
	}

	// Body limit (>256 KiB -> 413)
	big := append([]byte(`{"kind":"list","after":"`), bytes.Repeat([]byte("a"), maxBodyBytes+128)...)
	big = append(big, []byte(`"}`)...)
	if r := env.doReq(http.MethodPost, "/api/read", map[string]string{
		"Origin": "http://127.0.0.1:8765", "Content-Type": "application/json",
	}, big); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body expected 413, got %d", r.Code)
	}

	// Removed routes / methods / read kinds rejected
	if r := env.doReq(http.MethodGet, "/api/read", nil, nil); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/read expected 405, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/nonexistent", nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET /api/nonexistent expected 404, got %d", r.Code)
	}
	removedKinds := []string{
		"overview", "proposal_confirmation", "proposal_atom_edit", "proposal_procedure_edit", "proposal_creation_form",
	}
	for _, removedKind := range removedKinds {
		code, _, _ := env.postJSON("/api/read", map[string]any{"kind": removedKind})
		if code != http.StatusBadRequest {
			t.Errorf("removed kind %q expected 400, got %d", removedKind, code)
		}
	}
}

func TestLoopbackServerPort0AndShutdown(t *testing.T) {
	env := newTestEnv(t, func(o *Options) { o.Port = 0 })
	urlStr, err := env.srv.Start(0)
	if err != nil {
		t.Fatalf("Start(0): %v", err)
	}
	if !strings.HasPrefix(urlStr, "http://127.0.0.1:") || env.srv.Port() == 0 {
		t.Fatalf("unexpected URL=%q port=%d", urlStr, env.srv.Port())
	}
	resp, err := http.Get(urlStr + "api/status")
	if err != nil {
		t.Fatalf("GET status over loopback: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status expected 200, got %d", resp.StatusCode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := env.srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, err := validateLoopbackAddr(&net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 8080}); err == nil {
		t.Fatal("expected non-loopback address to be rejected")
	}
}

func assertSecHeaders(t *testing.T, h http.Header, label string) {
	t.Helper()
	if h.Get("Content-Security-Policy") != CSP {
		t.Errorf("%s: CSP mismatch", label)
	}
	if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("%s: missing security headers: %v", label, h)
	}
}

func newRecorderServe(h http.Handler, req *http.Request) *http.Response {
	rec := newHTTPTestRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func newHTTPTestRecorder() *responseCapture { return &responseCapture{header: http.Header{}} }

type responseCapture struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *responseCapture) Header() http.Header         { return r.header }
func (r *responseCapture) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *responseCapture) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *responseCapture) Result() *http.Response {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return &http.Response{StatusCode: r.code, Header: r.header}
}
