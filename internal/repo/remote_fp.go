package repo

import (
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"evertrace/internal/canonical"
)

// NormalizeRemoteLocator canonicalizes a Git remote URL into a credential-free
// locator suitable for hashing. Any control character or embedded password
// fails closed ("", false) and is never echoed in errors or logs.
func NormalizeRemoteLocator(raw string) (string, bool) {
	if raw == "" || hasASCIIControlOrNUL(raw) {
		return "", false
	}
	if strings.Contains(raw, "://") {
		if strings.ContainsAny(raw, " \t") {
			return "", false
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return "", false
		}
		if parsed.User != nil {
			if _, hasPassword := parsed.User.Password(); hasPassword {
				return "", false
			}
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme == "" {
			return "", false
		}
		if scheme == "file" {
			if parsed.User != nil && parsed.User.Username() != "" {
				return "", false
			}
			if parsed.Host != "" {
				return "", false
			}
			p := strings.TrimRight(parsed.EscapedPath(), "/")
			if p == "" {
				return "", false
			}
			return "file://" + p, true
		}

		host := strings.ToLower(parsed.Hostname())
		if host == "" {
			return "", false
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}

		portPart := ""
		if rawPort := parsed.Port(); rawPort != "" {
			portNum, err := strconv.Atoi(rawPort)
			if err != nil || portNum < 0 || portNum > 65535 {
				return "", false
			}
			if !isDefaultSchemePort(scheme, portNum) {
				portPart = ":" + strconv.Itoa(portNum)
			}
		} else if strings.Contains(parsed.Host, ":") && !strings.HasSuffix(parsed.Host, "]") {
			// Reject malformed non-numeric ports such as host:notaport.
			idx := strings.LastIndexByte(parsed.Host, ':')
			if trailing := parsed.Host[idx+1:]; trailing != "" {
				return "", false
			}
		}

		p := strings.TrimRight(parsed.EscapedPath(), "/")
		return scheme + "://" + host + portPart + p, true
	}

	if strings.HasPrefix(raw, "/") {
		return "file://" + raw, true
	}

	// SCP-style locator: [user@]host:path -> ssh://host/path.
	// Fail closed on spaces or credentialed forms like user:pass@host:path.
	userHost, path, ok := strings.Cut(raw, ":")
	if !ok || userHost == "" || path == "" {
		return "", false
	}
	if strings.ContainsAny(userHost, " \t") || strings.ContainsAny(path, " \t") {
		return "", false
	}
	if !strings.Contains(userHost, "@") {
		// Detect `user:pass@host:path` where `:` split between user and pass.
		if atIdx := strings.IndexByte(path, '@'); atIdx >= 0 {
			slashIdx := strings.IndexByte(path, '/')
			colonIdx := strings.IndexByte(path[atIdx+1:], ':')
			if colonIdx >= 0 && (slashIdx < 0 || atIdx < slashIdx) {
				return "", false
			}
		}
	}
	host := userHost
	if at := strings.LastIndexByte(userHost, '@'); at >= 0 {
		host = userHost[at+1:]
	}
	if host == "" {
		return "", false
	}
	return "ssh://" + strings.ToLower(host) + "/" + path, true
}

// isDefaultSchemePort matches WHATWG / Rust `url::Url::port()` default-port
// stripping: http(80), https(443), ws(80), wss(443), ftp(21). Notably ssh has
// NO default port in WHATWG URL, so ssh://host:22 preserves `:22` for exact
// fingerprint parity with Rust v1.
func isDefaultSchemePort(scheme string, port int) bool {
	switch scheme {
	case "http", "ws":
		return port == 80
	case "https", "wss":
		return port == 443
	case "ftp":
		return port == 21
	default:
		return false
	}
}

// RemoteFingerprint returns the only persisted form of a Git remote locator:
// `s11-remote-fp-v1:<64 lowercase hex>`. Credentialed or malformed URLs fail
// closed with ErrInvalidRemoteLocator without echoing any raw URL bytes.
func RemoteFingerprint(raw string) (string, error) {
	normalized, ok := NormalizeRemoteLocator(raw)
	if !ok {
		return "", ErrInvalidRemoteLocator
	}
	digest, err := canonical.SHA256(remoteFingerprintTag, 1, canonical.String(normalized))
	if err != nil {
		return "", ErrInvalidRemoteLocator
	}
	return RemoteFingerprintPrefix + hex.EncodeToString(digest[:]), nil
}

// ValidRemoteFingerprint verifies exact `s11-remote-fp-v1:<64 lowercase hex>` syntax.
func ValidRemoteFingerprint(value string) bool {
	hexPart, ok := strings.CutPrefix(value, RemoteFingerprintPrefix)
	return ok && isLowerHex64(hexPart)
}
