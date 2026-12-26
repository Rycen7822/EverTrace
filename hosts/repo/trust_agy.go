package repo

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/edge/wire"
)

func DecodeFileURI(raw string) (string, bool) {
	if raw == "" || len(raw) > maxLocatorBytes || !utf8.ValidString(raw) || strings.ContainsAny(raw, "?#\\") {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	rest, ok := strings.CutPrefix(raw, "file://")
	if !ok {
		return "", false
	}
	var rawPath string
	switch {
	case strings.HasPrefix(rest, "localhost/"):
		rawPath = rest[len("localhost"):]
	case strings.HasPrefix(rest, "/"):
		rawPath = rest
	default:
		return "", false
	}
	if !strings.HasPrefix(rawPath, "/") || hasUnsafeURIEscapes(rawPath) {
		return "", false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		unescaped := strings.ReplaceAll(strings.ToLower(seg), "%2e", ".")
		if unescaped == "." || unescaped == ".." {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "file" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Host != "" && parsed.Host != "localhost") {
		return "", false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", false
	}
	return wire.NormalizeLexicalAbsolute(decoded)
}

func hasUnsafeURIEscapes(rawPath string) bool {
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] != '%' {
			continue
		}
		if i+2 >= len(rawPath) {
			return true
		}
		v, err := strconv.ParseUint(rawPath[i+1:i+3], 16, 8)
		if err != nil {
			return true
		}
		b := byte(v)
		if b == 0 || b == '/' || b == '\\' || b < 0x20 || b == 0x7f {
			return true
		}
		i += 2
	}
	return false
}

func ParseAgyProjectJSON(raw []byte) ([]string, error) {
	body, err := prepareTrustJSONBytes(raw, maxHostTrustJSONBytes)
	if err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return nil, ErrTrustInvalidFormat
	}
	rawPR, exists := root["projectResources"]
	if !exists {
		return nil, nil
	}
	var pr map[string]json.RawMessage
	if err := json.Unmarshal(rawPR, &pr); err != nil || pr == nil {
		return nil, nil
	}
	rawResources, exists := pr["resources"]
	if !exists || bytes.Equal(bytes.TrimSpace(rawResources), []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawResources, &items); err != nil {
		return nil, ErrTrustInvalidFormat
	}
	var out []string
	for _, item := range items {
		var entry struct {
			FolderURI string `json:"folderUri"`
			GitFolder *struct {
				FolderURI string `json:"folderUri"`
			} `json:"gitFolder"`
		}
		if json.Unmarshal(item, &entry) != nil {
			continue
		}
		if p, ok := DecodeFileURI(entry.FolderURI); ok {
			out = append(out, p)
		}
		if entry.GitFolder != nil {
			if p, ok := DecodeFileURI(entry.GitFolder.FolderURI); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}
