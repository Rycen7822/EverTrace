package adapter

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func ParseScalarSkillFrontmatter(data []byte, fallbackName string) (name, description string, err error) {
	if !utf8.Valid(data) {
		return "", "", ErrInventoryInvalid
	}
	lines := splitFrontmatterLines(string(data))
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", "", ErrInventoryInvalid
	}
	fields := make(map[string]*string)
	closed := false
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "---" {
			closed = true
			break
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if r, _ := utf8.DecodeRuneInString(line); unicode.IsSpace(r) {
			return "", "", ErrInventoryUnsupported
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok || !validScalarFrontmatterKey(key) {
			return "", "", ErrInventoryUnsupported
		}
		if val != "" {
			if r, _ := utf8.DecodeRuneInString(val); !unicode.IsSpace(r) {
				return "", "", ErrInventoryUnsupported
			}
		}
		v := strings.TrimSpace(val)
		var scalar *string
		switch {
		case strings.HasPrefix(v, `"`):
			var decoded string
			if err := json.Unmarshal([]byte(v), &decoded); err != nil {
				return "", "", ErrInventoryUnsupported
			}
			scalar = &decoded
		case v == "" || v == "null" || v == "Null" || v == "NULL" || v == "~":
			if key != "name" && key != "description" {
				return "", "", ErrInventoryUnsupported
			}
			scalar = nil
		default:
			if strings.ContainsAny(v, "#[]{}&*!|>'\"%@`") ||
				strings.Contains(v, ": ") ||
				strings.HasPrefix(v, "-") || strings.HasPrefix(v, "?") || strings.HasPrefix(v, ":") ||
				v == "true" || v == "false" || v == "yes" || v == "no" {
				return "", "", ErrInventoryUnsupported
			}
			if _, err := strconv.ParseFloat(v, 64); err == nil {
				return "", "", ErrInventoryUnsupported
			}
			cp := v
			scalar = &cp
		}
		if _, dup := fields[key]; dup {
			if key == "name" || key == "description" {
				return "", "", ErrInventoryInvalid
			}
			return "", "", ErrInventoryUnsupported
		}
		fields[key] = scalar
	}
	if !closed || len(fields) == 0 {
		return "", "", ErrInventoryInvalid
	}
	if _, hasMeta := fields["metadata"]; hasMeta {
		return "", "", ErrInventoryUnsupported
	}
	cleanWS := func(s string) string {
		return strings.Join(strings.Fields(s), " ")
	}
	resolvedName := fallbackName
	if np := fields["name"]; np != nil {
		if c := cleanWS(*np); c != "" {
			resolvedName = c
		}
	}
	dp := fields["description"]
	if dp == nil {
		return "", "", ErrInventoryInvalid
	}
	resolvedDesc := cleanWS(*dp)
	if resolvedName == "" || utf8.RuneCountInString(resolvedName) > 64 || resolvedDesc == "" {
		return "", "", ErrInventoryInvalid
	}
	return resolvedName, resolvedDesc, nil
}

func splitFrontmatterLines(s string) []string {
	raw := strings.Split(s, "\n")
	for i := range raw {
		raw[i] = strings.TrimSuffix(raw[i], "\r")
	}
	return raw
}

func validScalarFrontmatterKey(k string) bool {
	if k == "" {
		return false
	}
	first := k[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
