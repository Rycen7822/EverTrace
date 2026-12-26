package repo

import (
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"evertrace/core/canonical"
)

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
			idx := strings.LastIndexByte(parsed.Host, ':')
			if trailing := parsed.Host[idx+1:]; trailing != "" {
				return "", false
			}
		}

		p := strings.TrimRight(parsed.EscapedPath(), "/")
		return scheme + "://" + host + portPart + p, true
	}

	if strings.HasPrefix(raw, "/") {
		p := strings.TrimRight(raw, "/")
		if p == "" {
			p = "/"
		}
		return "file://" + p, true
	}

	userHost, path, ok := strings.Cut(raw, ":")
	if !ok || userHost == "" || path == "" {
		return "", false
	}
	if strings.ContainsAny(userHost, " \t") || strings.ContainsAny(path, " \t") {
		return "", false
	}
	// Reject SCP user:pass@host:path where the first ':' split inside credentials.
	if atIdx := strings.IndexByte(path, '@'); atIdx >= 0 && strings.IndexByte(path[atIdx+1:], ':') >= 0 {
		return "", false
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

// Matches WHATWG URL default ports (https://url.spec.whatwg.org/#default-port);
// ssh has no WHATWG default port, so ssh://host:22 intentionally preserves :22.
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

func ValidRemoteFingerprint(value string) bool {
	hexPart, ok := strings.CutPrefix(value, RemoteFingerprintPrefix)
	return ok && isLowerHex64(hexPart)
}
