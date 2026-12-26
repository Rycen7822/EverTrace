package agy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/edge/jsonscan"
)

func (a *Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return SanitizeForSurface(protected, maxBytes)
}

// SanitizeForSurface strips thinking/media, normalizes USER_INPUT tags, and compacts to <= maxBytes.
// Returns (nil, false) on invalid/impossible input, (protected, false) if unchanged, or (sanitized, true).
func SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || !utf8.Valid(protected) {
		return nil, false
	}

	obj, ok := decodeJSONObjectStrict(protected)
	if !ok {
		return nil, false
	}

	changed := false
	if _, exists := obj["thinking"]; exists {
		delete(obj, "thinking")
		changed = true
	}
	if _, exists := obj["media"]; exists {
		delete(obj, "media")
		changed = true
	}

	recordType, hasRecordType := obj["type"].(string)
	if hasRecordType && recordType == "USER_INPUT" {
		if content, ok := obj["content"].(string); ok {
			if norm := NormalizeUserInput(content); norm != content {
				obj["content"] = norm
				changed = true
			}
		}
	}

	if !changed && len(protected) <= maxBytes {
		return protected, false
	}

	if compact, err := jsonscan.MarshalCompactNoEscape(obj); err == nil && len(compact) <= maxBytes && utf8.Valid(compact) {
		return compact, true
	}

	if !hasRecordType {
		return nil, false
	}
	compacted, ok := compactSurfaceObject(obj, recordType, maxBytes)
	if !ok {
		return nil, false
	}
	return compacted, true
}

func decodeJSONObjectStrict(raw []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return obj, true
}

func compactSurfaceObject(obj map[string]any, recordType string, maxBytes int) ([]byte, bool) {
	out := make(map[string]any, 8)
	out["type"] = recordType
	if num, ok := obj["step_index"].(json.Number); ok {
		out["step_index"] = num
	}
	for _, k := range []string{"source", "status", "created_at"} {
		if s, ok := obj[k].(string); ok && len(s) > 0 && len(s) <= 128 {
			out[k] = s
		}
	}

	baseBytes, err := jsonscan.MarshalCompactNoEscape(out)
	if err != nil || len(baseBytes) > maxBytes {
		return nil, false
	}
	baseLen := len(baseBytes)

	contentStr, _ := obj["content"].(string)
	errStr, _ := obj["error"].(string)
	rawToolCalls, _ := obj["tool_calls"].([]any)

	hasContent := strings.TrimSpace(contentStr) != ""
	hasError := strings.TrimSpace(errStr) != ""
	hasTools := len(rawToolCalls) > 0

	rem := maxBytes - baseLen
	errBudget := 0
	if hasError {
		if hasContent || hasTools {
			errBudget = min(rem, 1024)
		} else {
			errBudget = rem
		}
	}
	toolsBudget := 0
	if hasTools {
		avail := max(rem-errBudget, 0)
		if hasContent {
			toolsBudget = min(avail, 2048)
		} else {
			toolsBudget = avail
		}
	}

	curLen := baseLen
	if hasError {
		curLen = insertBoundedString(out, "error", errStr, baseLen+errBudget, curLen)
	}
	if hasTools {
		curLen = insertBoundedToolCalls(out, rawToolCalls, min(curLen+toolsBudget, maxBytes), curLen)
	}
	if hasContent {
		insertBoundedString(out, "content", contentStr, maxBytes, curLen)
	}

	finalBytes, err := jsonscan.MarshalCompactNoEscape(out)
	if err != nil || len(finalBytes) > maxBytes || !utf8.Valid(finalBytes) {
		return nil, false
	}
	return finalBytes, true
}

func insertBoundedString(out map[string]any, key, val string, maxTotalBytes, curLen int) int {
	out[key] = val
	if enc, err := jsonscan.MarshalCompactNoEscape(out); err == nil && len(enc) <= maxTotalBytes {
		return len(enc)
	}
	delete(out, key)

	lo, hi := 0, min(len(val), maxTotalBytes)
	best := ""
	bestLen := curLen
	for lo <= hi {
		mid := lo + (hi-lo)/2
		prefix := security.TruncatePreviewSafe(val, mid)
		if len(prefix) == 0 {
			lo = mid + 1
			continue
		}
		cand := prefix + "..."
		out[key] = cand
		enc, err := jsonscan.MarshalCompactNoEscape(out)
		if err == nil && len(enc) <= maxTotalBytes {
			best = cand
			bestLen = len(enc)
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best != "" {
		out[key] = best
		return bestLen
	}
	delete(out, key)
	return curLen
}

func insertBoundedToolCalls(out map[string]any, calls []any, maxTotalBytes, curLen int) int {
	limit := min(len(calls), 16)
	entries := make([]map[string]any, 0, min(limit, 4))

	for _, raw := range calls[:limit] {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := "tool"
		if s, ok := m["name"].(string); ok && strings.TrimSpace(s) != "" {
			name = strings.TrimSpace(s)
		}
		entry := map[string]any{
			"name": security.TruncatePreviewSafe(name, 128),
		}
		if args, hasArgs := m["args"]; hasArgs && args != nil {
			if enc, err := jsonscan.MarshalCompactNoEscape(args); err == nil && len(enc) <= 256 {
				entry["args"] = args
			}
		}

		entries = append(entries, entry)
		out["tool_calls"] = entries
		if enc, err := jsonscan.MarshalCompactNoEscape(out); err == nil && len(enc) <= maxTotalBytes {
			curLen = len(enc)
			continue
		}
		if _, hadArgs := entry["args"]; hadArgs {
			delete(entry, "args")
			if enc, err := jsonscan.MarshalCompactNoEscape(out); err == nil && len(enc) <= maxTotalBytes {
				curLen = len(enc)
				continue
			}
		}
		entries = entries[:len(entries)-1]
		break
	}

	if len(entries) > 0 {
		out["tool_calls"] = entries
	} else {
		delete(out, "tool_calls")
	}
	return curLen
}
