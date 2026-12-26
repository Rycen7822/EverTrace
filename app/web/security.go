package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/core/model"
)

const (
	DefaultPort uint16 = 18473

	maxBodyBytes    = 256 * 1024
	ordinaryTimeout = 9 * time.Second
	slowTimeout     = 36 * time.Second
)

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; " +
	"img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; " +
	"frame-ancestors 'none'; form-action 'none'"

var securityHeaders = [][2]string{
	{"Content-Security-Policy", CSP},
	{"Cache-Control", "no-store"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
}

func applySecurityHeaders(h http.Header) {
	for _, kv := range securityHeaders {
		h.Set(kv[0], kv[1])
	}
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

func validateOriginAndFetchSite(r *http.Request, expectedOrigin string) bool {
	if origin := r.Header.Get("Origin"); origin != "" && origin != expectedOrigin {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	return true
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

var (
	errBodyTooLarge = errors.New("body_too_large")
	errInvalidBody  = errors.New("invalid_body")
)

func errInvalidInput() error {
	return model.NewError(model.ErrorInvalidInput, "invalid_input")
}

func readBoundedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errBodyTooLarge
		}
		return nil, errInvalidBody
	}
	if len(raw) == 0 || !utf8.Valid(raw) {
		return nil, errInvalidBody
	}
	return raw, nil
}

func decodeStrictStruct[T any](raw []byte) (T, error) {
	var zero, out T
	if len(raw) == 0 || !utf8.Valid(raw) {
		return zero, errInvalidInput()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, errInvalidInput()
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return zero, errInvalidInput()
	}
	return out, nil
}

// flexUint64 accepts a non-negative integer encoded as a JSON number or decimal string.
type flexUint64 uint64

func (f *flexUint64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if len(s) == 0 || len(s) > 20 || !isASCIIDecimal(s) {
		return errInvalidInput()
	}
	u, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return errInvalidInput()
	}
	*f = flexUint64(u)
	return nil
}

// flexInt64 accepts a signed 64-bit integer encoded as a JSON number or decimal string.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if len(s) == 0 || len(s) > 20 {
		return errInvalidInput()
	}
	digits := strings.TrimPrefix(s, "-")
	if len(digits) == 0 || !isASCIIDecimal(digits) {
		return errInvalidInput()
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return errInvalidInput()
	}
	*f = flexInt64(n)
	return nil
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

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validUUID7(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := model.ParseUUIDv7(s)
	return err == nil
}

func validPrefixedID(s, prefix string) bool {
	rest, ok := strings.CutPrefix(s, prefix)
	return ok && validUUID7(rest)
}

func validHex64(s string) bool {
	return len(s) == 64 && isLowerHex(s)
}

func validBoundedText(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes {
		return false
	}
	for _, r := range s {
		if r < 32 || (r >= 127 && r < 160) {
			return false
		}
	}
	return true
}

func validRef(s string) bool {
	if len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, r := range s {
		if r < 32 {
			return false
		}
	}
	return true
}

func clampLimit(limit, defVal, maxVal int) (int, error) {
	if limit == 0 {
		return defVal, nil
	}
	if limit < 1 || limit > maxVal {
		return 0, errInvalidInput()
	}
	return limit, nil
}

func encodeCursor[P any](p P) string {
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor[P any](s string) (P, error) {
	var zero, out P
	if s == "" || len(s) > 4096 {
		return zero, errInvalidInput()
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return zero, errInvalidInput()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, errInvalidInput()
	}
	return out, nil
}
