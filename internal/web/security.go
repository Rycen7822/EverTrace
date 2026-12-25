package web

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"evertrace/internal/model"
)

const (
	// DefaultPort is the fixed default loopback port (preserves per-origin browser extensions).
	DefaultPort uint16 = 18473

	maxConcurrentConns = 16
	maxHeaderCount     = 32
	maxHeaderBytes     = 16 * 1024

	ordinaryTimeout = 9 * time.Second
	slowTimeout     = 36 * time.Second

	sessionAbsoluteTTL = 8 * time.Hour
	sessionIdleTTL     = 15 * time.Minute

	ordinaryBodyLimit = 8 * 1024
	exportBodyLimit   = 64 * 1024
	searchBodyLimit   = 96 * 1024
	editBodyLimit     = 128 * 1024
	configBodyLimit   = 192 * 1024
)

// CSP is the strict Content-Security-Policy applied to every response (zero inline scripts/handlers).
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; " +
	"img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; " +
	"frame-ancestors 'none'; form-action 'none'"

var securityHeaders = [][2]string{
	{"Content-Security-Policy", CSP},
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
}

var sensitiveHeaders = []string{
	"Host",
	"Origin",
	"Referer",
	"Sec-Fetch-Site",
	"Cookie",
	"Content-Type",
	"X-Evertrace-Web",
	"X-Evertrace-Csrf",
	"Content-Length",
	"Transfer-Encoding",
}

func applySecurityHeaders(h http.Header) {
	for _, kv := range securityHeaders {
		h.Set(kv[0], kv[1])
	}
}

// limitedListener enforces at most maxConns concurrent active TCP connections,
// immediately closing excess connections (matching BoundedHTTP).
type limitedListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitedListener(ln net.Listener, maxConns int) *limitedListener {
	return &limitedListener{
		Listener: ln,
		sem:      make(chan struct{}, maxConns),
	}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitedConn{Conn: c, sem: l.sem}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		<-c.sem
	})
	return err
}

// webSession holds the single in-memory session for this WebUI server instance.
type webSession struct {
	token   string
	csrf    string
	started time.Time
	seen    time.Time
}

func randomHex32() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Server) cookieName() string {
	s.mu.RLock()
	name := s.cookie
	s.mu.RUnlock()
	return name
}

func (s *Server) allowedHost(host string) bool {
	if host == "" {
		return false
	}
	s.mu.RLock()
	ok := s.allowedHosts[host]
	s.mu.RUnlock()
	return ok
}

// validateHeaders enforces <=32 headers, <=16 KiB total header bytes, and no
// duplicate sensitive headers.
func validateHeaders(r *http.Request) bool {
	count := 0
	totalBytes := 0
	if r.Host != "" {
		count++
		totalBytes += len("Host") + len(r.Host) + 4
	}
	if len(r.TransferEncoding)+len(r.Header.Values("Transfer-Encoding")) > 1 {
		return false
	}
	if len(r.TransferEncoding) == 1 {
		count++
		totalBytes += len("Transfer-Encoding") + len(r.TransferEncoding[0]) + 4
	}
	for k, vals := range r.Header {
		count += len(vals)
		for _, v := range vals {
			totalBytes += len(k) + len(v) + 4
		}
	}
	if count > maxHeaderCount || totalBytes > maxHeaderBytes {
		return false
	}
	for _, name := range sensitiveHeaders {
		if len(r.Header.Values(name)) > 1 {
			return false
		}
	}
	return true
}

func validateOriginAndReferer(r *http.Request, expectedOrigin string) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	for _, origin := range origins {
		if origin != "" && origin != expectedOrigin {
			return false
		}
	}
	referers := r.Header.Values("Referer")
	if len(referers) > 1 {
		return false
	}
	for _, ref := range referers {
		if ref != "" && ref != expectedOrigin && !strings.HasPrefix(ref, expectedOrigin+"/") {
			return false
		}
	}
	fetchSites := r.Header.Values("Sec-Fetch-Site")
	if len(fetchSites) > 1 {
		return false
	}
	for _, site := range fetchSites {
		if site != "" && site != "same-origin" && site != "none" {
			return false
		}
	}
	return true
}

func (s *Server) extractSessionCookie(r *http.Request) (string, bool) {
	name := s.cookieName()
	cookies := r.Header.Values("Cookie")
	if len(cookies) != 1 || cookies[0] == "" {
		return "", false
	}
	var matched []string
	for _, part := range strings.Split(cookies[0], ";") {
		trimmed := strings.TrimSpace(part)
		k, v, ok := strings.Cut(trimmed, "=")
		if ok && k == name {
			matched = append(matched, v)
		}
	}
	if len(matched) != 1 {
		return "", false
	}
	return matched[0], true
}

func (s *Server) sessionExpiredLocked(sess *webSession, now time.Time) bool {
	if sess == nil {
		return true
	}
	return now.Sub(sess.started) >= sessionAbsoluteTTL || now.Sub(sess.seen) >= sessionIdleTTL
}

// authenticate checks the active in-memory session cookie and TTLs.
// Returns the authenticated session pointer (for post-handler re-checks).
func (s *Server) authenticate(r *http.Request, touch bool) *webSession {
	now := s.now()
	cookieVal, ok := s.extractSessionCookie(r)

	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()

	if s.session == nil {
		return nil
	}
	if s.sessionExpiredLocked(s.session, now) {
		s.session = nil
		s.clearFieldsCache()
		return nil
	}
	if !ok || subtle.ConstantTimeCompare([]byte(cookieVal), []byte(s.session.token)) != 1 {
		return nil
	}
	if touch {
		s.session.seen = now
	}
	return s.session
}

func (s *Server) sessionStillActive(r *http.Request, expected *webSession) bool {
	if expected == nil {
		return false
	}
	now := s.now()
	cookieVal, ok := s.extractSessionCookie(r)

	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()

	if s.session != expected || s.session == nil {
		return false
	}
	if s.sessionExpiredLocked(s.session, now) {
		s.session = nil
		s.clearFieldsCache()
		return false
	}
	return ok && subtle.ConstantTimeCompare([]byte(cookieVal), []byte(s.session.token)) == 1
}

func (s *Server) getOrCreateSession(r *http.Request) (*webSession, error) {
	now := s.now()
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()

	if s.session == nil || s.sessionExpiredLocked(s.session, now) {
		if s.session != nil {
			s.clearFieldsCache()
		}
		tok, err := randomHex32()
		if err != nil {
			return nil, err
		}
		csrf, err := randomHex32()
		if err != nil {
			return nil, err
		}
		s.session = &webSession{
			token:   tok,
			csrf:    csrf,
			started: now,
			seen:    now,
		}
	} else {
		s.session.seen = now
	}
	return s.session, nil
}

func (s *Server) destroySession() {
	s.sessionMu.Lock()
	s.session = nil
	s.sessionMu.Unlock()
	s.clearFieldsCache()
}

// --- Strict JSON Body Parsing (No Duplicate Keys, Exact Numbers, Size Capped) ---

var (
	errBodyTooLarge = errors.New("body_too_large")
	errInvalidBody  = errors.New("invalid_body")
)

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, errBodyTooLarge
	}
	lr := io.LimitReader(r.Body, limit+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return nil, errInvalidBody
	}
	if int64(len(raw)) > limit {
		return nil, errBodyTooLarge
	}
	return raw, nil
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	v, err := decodeStrictJSON(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errInvalidBody
	}
	return obj, nil
}

func decodeStrictJSON(raw []byte) (any, error) {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return nil, errInvalidBody
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := decodeStrictValue(dec, 0)
	if err != nil {
		return nil, errInvalidBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errInvalidBody
	}
	return val, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errInvalidBody
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeStrictFromToken(dec, tok, depth)
}

func decodeStrictFromToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := make(map[string]any)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errInvalidBody
				}
				if _, dup := m[key]; dup {
					return nil, errInvalidBody
				}
				val, err := decodeStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errInvalidBody
			}
			return m, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errInvalidBody
			}
			return arr, nil
		default:
			return nil, errInvalidBody
		}
	case json.Number:
		// Validate finite number (reject NaN/Inf/huge floats).
		if _, err := strconv.ParseInt(string(t), 10, 64); err != nil {
			if _, errU := strconv.ParseUint(string(t), 10, 64); errU != nil {
				f, errF := strconv.ParseFloat(string(t), 64)
				if errF != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					return nil, errInvalidBody
				}
			}
		}
		return t, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, errInvalidBody
	}
}

// --- Input Validators Matching backend.py & server.py ---

func validUUID7(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 36 {
		return false
	}
	_, err := model.ParseUUIDv7(s)
	return err == nil
}

func validPrefixedID(v any, prefix string) bool {
	s, ok := v.(string)
	if !ok || !strings.HasPrefix(s, prefix) {
		return false
	}
	return validUUID7(s[len(prefix):])
}

func validHex64(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validWireRef(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r < 32 || (r >= 127 && r < 160) {
			return false
		}
	}
	return true
}

func validRef(v any, optional bool) bool {
	if v == nil {
		return optional
	}
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, r := range s {
		if r < 32 {
			return false
		}
	}
	return true
}

func validBoundedText(v any, maxBytes int) bool {
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > maxBytes {
		return false
	}
	for _, r := range s {
		if r < 32 || (r >= 127 && r < 160) {
			return false
		}
	}
	return true
}

func validUsageCursor(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 128 {
		return false
	}
	for i := 0; i < 128; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseFrontier(v any, optional, positive bool) (*uint64, error) {
	if v == nil {
		if optional {
			return nil, nil
		}
		return nil, errInvalidInput()
	}
	var parsed uint64
	switch x := v.(type) {
	case string:
		if len(x) == 0 || len(x) > 20 || !isASCIIDecimal(x) {
			return nil, errInvalidInput()
		}
		u, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return nil, errInvalidInput()
		}
		parsed = u
	case json.Number:
		s := string(x)
		if !isASCIIDecimal(s) {
			return nil, errInvalidInput()
		}
		u, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return nil, errInvalidInput()
		}
		parsed = u
	case int:
		if x < 0 {
			return nil, errInvalidInput()
		}
		parsed = uint64(x)
	case int64:
		if x < 0 {
			return nil, errInvalidInput()
		}
		parsed = uint64(x)
	case uint64:
		parsed = x
	default:
		return nil, errInvalidInput()
	}
	if positive && parsed == 0 {
		return nil, errInvalidInput()
	}
	return &parsed, nil
}

func parseExactInt(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		s := string(x)
		if strings.ContainsAny(s, ".eE") {
			return 0, errInvalidInput()
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, errInvalidInput()
		}
		return n, nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	default:
		return 0, errInvalidInput()
	}
}

func parseSignedMicros(v any) (*int64, error) {
	if v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case string:
		if len(x) == 0 || len(x) > 20 {
			return nil, errInvalidInput()
		}
		digits := x
		if strings.HasPrefix(digits, "-") {
			digits = digits[1:]
		}
		if len(digits) == 0 || !isASCIIDecimal(digits) {
			return nil, errInvalidInput()
		}
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return nil, errInvalidInput()
		}
		return &n, nil
	case json.Number:
		n, err := parseExactInt(x)
		if err != nil {
			return nil, err
		}
		return &n, nil
	case int64:
		return &x, nil
	default:
		return nil, errInvalidInput()
	}
}

func isASCIIDecimal(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasOnlyKeys(m map[string]any, allowed ...string) bool {
	set := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		set[k] = struct{}{}
	}
	for k := range m {
		if _, ok := set[k]; !ok {
			return false
		}
	}
	return true
}

func hasExactKeys(m map[string]any, required ...string) bool {
	if len(m) != len(required) {
		return false
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func errInvalidInput() error {
	return model.NewError(model.ErrorInvalidInput, "invalid_input")
}

func validateLoopbackAddr(addr net.Addr) (uint16, error) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return 0, fmt.Errorf("web: listener must bind strictly to 127.0.0.1, got %v", addr)
	}
	if tcpAddr.Port <= 0 || tcpAddr.Port > 65535 {
		return 0, fmt.Errorf("web: invalid bound port %d", tcpAddr.Port)
	}
	return uint16(tcpAddr.Port), nil
}
