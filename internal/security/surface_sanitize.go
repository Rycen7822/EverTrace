package security

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SanitizePiSurface removes thinking/redacted_thinking blocks, thinking/thinkingSignature/
// signature fields, and image.data fields (regardless of key order) from a protected Pi
// JSONL record.
//
// Return contract (surface, changed):
//   - If maxBytes <= 0 or the input is not a valid JSON object: returns (nil, false).
//   - If sanitization changed the record: changed is true; callers MUST omit
//     protected_presentation whenever changed is true.
//   - If the resulting bytes still exceed maxBytes (typically 16 KiB): returns (nil, changed)
//     WITHOUT compacting (Pi records > 16 KiB are dropped rather than compacted).
//   - Otherwise returns (effectiveBytes, changed).
func SanitizePiSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || !isValidStrictJSON(protected) {
		return nil, false
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(protected, &root); err != nil || root == nil {
		return nil, false
	}

	changed := false
	if rawContent, ok := root["content"]; ok {
		if updated, c := sanitizePiContentArray(rawContent); c {
			root["content"] = updated
			changed = true
		}
	}
	if rawMsg, ok := root["message"]; ok {
		if updated, c := sanitizePiMessage(rawMsg); c {
			root["message"] = updated
			changed = true
		}
	}

	if !changed {
		if len(protected) > maxBytes {
			return nil, false
		}
		return protected, false
	}

	encoded, err := marshalJSONNoEscape(root)
	if err != nil {
		return nil, true
	}
	if len(encoded) > maxBytes {
		// Pi invariant: never compact > 16 KiB records; drop surface while keeping changed=true.
		return nil, true
	}
	return encoded, true
}

func sanitizePiMessage(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return raw, false
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil || msg == nil {
		return raw, false
	}
	changed := false
	for _, key := range []string{"thinking", "thinkingSignature", "signature"} {
		if _, ok := msg[key]; ok {
			delete(msg, key)
			changed = true
		}
	}
	if rawContent, ok := msg["content"]; ok {
		if updated, c := sanitizePiContentArray(rawContent); c {
			msg["content"] = updated
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	encoded, err := marshalJSONNoEscape(msg)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(encoded), true
}

func sanitizePiContentArray(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return raw, false
	}
	out := make([]json.RawMessage, 0, len(elems))
	changed := false
	for _, elem := range elems {
		et := bytes.TrimSpace(elem)
		if len(et) == 0 || et[0] != '{' {
			out = append(out, elem)
			continue
		}
		var blk map[string]json.RawMessage
		if err := json.Unmarshal(et, &blk); err != nil || blk == nil {
			out = append(out, elem)
			continue
		}
		var blkType string
		if rawType, ok := blk["type"]; ok {
			_ = json.Unmarshal(rawType, &blkType)
		}
		if blkType == "thinking" || blkType == "redacted_thinking" {
			changed = true
			continue
		}
		blkChanged := false
		for _, key := range []string{"thinking", "thinkingSignature", "signature"} {
			if _, ok := blk[key]; ok {
				delete(blk, key)
				blkChanged = true
			}
		}
		// Strip "data" on image blocks regardless of original JSON key ordering.
		if blkType == "image" {
			if _, ok := blk["data"]; ok {
				delete(blk, "data")
				blkChanged = true
			}
		}
		if blkChanged {
			changed = true
			encoded, err := marshalJSONNoEscape(blk)
			if err != nil {
				out = append(out, elem)
			} else {
				out = append(out, json.RawMessage(encoded))
			}
		} else {
			out = append(out, elem)
		}
	}
	if !changed {
		return raw, false
	}
	encoded, err := marshalJSONNoEscape(out)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(encoded), true
}

// ---- AGY USER_INPUT normalization & bounded surface sanitization ----

var agyHostMetadataTags = [2][2]string{
	{"<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"},
	{"<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"},
}

// NormalizeAGYUserInput strips AGY host wrapper tags (<ADDITIONAL_METADATA>,
// <USER_SETTINGS_CHANGE>, and outer <USER_REQUEST>) while preserving literal
// tags written by the user inside the outer <USER_REQUEST>...</USER_REQUEST>.
func NormalizeAGYUserInput(raw string) string {
	if open, closeIdx, ok := findOuterUserRequest(raw); ok {
		before := stripAGYHostMetadata(raw[:open])
		body := raw[open+len("<USER_REQUEST>") : closeIdx]
		after := stripAGYHostMetadata(raw[closeIdx+len("</USER_REQUEST>"):])
		return strings.TrimSpace(before + body + after)
	}
	text := stripAGYHostMetadata(raw)
	unwrapped := unwrapTagPair(text, "<USER_REQUEST>", "</USER_REQUEST>")
	if unwrapped == raw {
		return raw
	}
	return strings.TrimSpace(unwrapped)
}

func agyUserInputHasTags(s string) bool {
	return strings.Contains(s, "<ADDITIONAL_METADATA>") ||
		strings.Contains(s, "<USER_SETTINGS_CHANGE>") ||
		strings.Contains(s, "<USER_REQUEST>") ||
		strings.Contains(s, "</USER_REQUEST>")
}

func findOuterUserRequest(raw string) (int, int, bool) {
	pos := 0
	for {
		rest := raw[pos:]
		trimmed := strings.TrimLeftFunc(rest, unicode.IsSpace)
		pos += len(rest) - len(trimmed)
		rest = raw[pos:]
		advanced := false
		for _, pair := range agyHostMetadataTags {
			if strings.HasPrefix(rest, pair[0]) {
				after := rest[len(pair[0]):]
				end := strings.Index(after, pair[1])
				if end >= 0 {
					pos += len(pair[0]) + end + len(pair[1])
					advanced = true
					break
				}
			}
		}
		if !advanced {
			break
		}
	}
	openRel := strings.Index(raw[pos:], "<USER_REQUEST>")
	if openRel < 0 {
		return 0, 0, false
	}
	open := pos + openRel
	bodyStart := open + len("<USER_REQUEST>")
	closeRel := strings.LastIndex(raw[bodyStart:], "</USER_REQUEST>")
	if closeRel < 0 {
		return 0, 0, false
	}
	return open, bodyStart + closeRel, true
}

func stripAGYHostMetadata(input string) string {
	acc := input
	for _, pair := range agyHostMetadataTags {
		acc = stripXMLBlock(acc, pair[0], pair[1])
	}
	return acc
}

func stripXMLBlock(input, openTag, closeTag string) string {
	if !strings.Contains(input, openTag) {
		return input
	}
	var out strings.Builder
	out.Grow(len(input))
	rest := input
	for {
		start := strings.Index(rest, openTag)
		if start < 0 {
			out.WriteString(rest)
			return out.String()
		}
		out.WriteString(rest[:start])
		afterOpen := rest[start+len(openTag):]
		end := strings.Index(afterOpen, closeTag)
		if end >= 0 {
			rest = afterOpen[end+len(closeTag):]
		} else {
			// Unclosed truncated metadata block at tail.
			return out.String()
		}
	}
}

func unwrapTagPair(input, openTag, closeTag string) string {
	if !strings.Contains(input, openTag) && !strings.Contains(input, closeTag) {
		return input
	}
	s := strings.ReplaceAll(input, openTag, "")
	return strings.ReplaceAll(s, closeTag, "")
}

// SanitizeAGYSurfaceBounded strips "thinking" and "media" from a protected AGY
// transcript JSON object, normalizes USER_INPUT wrapper tags, and if the sanitized
// JSON still exceeds maxBytes (typically 16 KiB), compacts it into a strictly bounded
// JSON projection within maxBytes without splitting UTF-8 or [REDACTED] tokens.
//
// Deprecated: production AGY sanitization uses zero-DOM internal/adapter/agy.SanitizeForSurface.
// Retained temporarily only until tests/fuzz/security_protect_fuzz_test.go migrates in Wave 2/3.
//
// Return contract (surface, changed):
//   - On invalid JSON or impossible maxBytes budget: returns (nil, false).
//   - On clean records already within budget (with 1024B fast-path headroom): returns (protected, false).
//   - On sanitized, whitespace-shrunk, or compacted records: returns (sanitized, true).
func SanitizeAGYSurfaceBounded(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || !isValidStrictJSON(protected) {
		return nil, false
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(protected, &rawMap); err != nil || rawMap == nil {
		return nil, false
	}

	_, hasThinking := rawMap["thinking"]
	_, hasMedia := rawMap["media"]
	var recordType string
	if rawType, ok := rawMap["type"]; ok {
		_ = json.Unmarshal(rawType, &recordType)
	}
	var userContent string
	hasUserContent := false
	if recordType == "USER_INPUT" {
		if rawContent, ok := rawMap["content"]; ok {
			if err := json.Unmarshal(rawContent, &userContent); err == nil {
				hasUserContent = true
			}
		}
	}
	contentNeedsNorm := hasUserContent && agyUserInputHasTags(userContent)

	// Fast-path headroom check (1024B margin against re-serialization expansion).
	if len(protected) <= maxBytes-1024 && !hasThinking && !hasMedia && !contentNeedsNorm {
		return protected, false
	}

	changed := false
	if hasThinking {
		delete(rawMap, "thinking")
		changed = true
	}
	if hasMedia {
		delete(rawMap, "media")
		changed = true
	}
	if hasUserContent {
		normalized := NormalizeAGYUserInput(userContent)
		if normalized != userContent {
			encodedContent, err := marshalJSONNoEscape(normalized)
			if err != nil {
				return nil, false
			}
			rawMap["content"] = json.RawMessage(encodedContent)
			changed = true
		}
	}

	serialized, err := marshalJSONNoEscape(rawMap)
	if err != nil {
		return nil, false
	}
	if len(serialized) <= maxBytes {
		if changed || len(protected) > maxBytes {
			return serialized, true
		}
		return protected, false
	}

	compacted, ok := compactAGYSurfaceObject(rawMap, maxBytes)
	if !ok {
		return nil, false
	}
	return compacted, true
}

func compactAGYSurfaceObject(rawMap map[string]json.RawMessage, maxBytes int) ([]byte, bool) {
	var recordType string
	rawType, ok := rawMap["type"]
	if !ok || json.Unmarshal(rawType, &recordType) != nil {
		return nil, false
	}

	out := make(map[string]any, 8)
	out["type"] = recordType

	if rawStep, ok := rawMap["step_index"]; ok {
		var num json.Number
		dec := json.NewDecoder(bytes.NewReader(rawStep))
		dec.UseNumber()
		if err := dec.Decode(&num); err == nil && isJSONNumberToken(rawStep) {
			out["step_index"] = num
		}
	}
	for _, key := range []string{"source", "status", "created_at"} {
		if rawVal, ok := rawMap[key]; ok {
			var s string
			if json.Unmarshal(rawVal, &s) == nil && len(s) <= 128 {
				out[key] = s
			}
		}
	}

	baseBytes, err := marshalJSONNoEscape(out)
	if err != nil || len(baseBytes) > maxBytes {
		return nil, false
	}
	outLen := len(baseBytes)
	baseLen := outLen

	var contentStr string
	hasContent := false
	if rawVal, ok := rawMap["content"]; ok {
		var s string
		if json.Unmarshal(rawVal, &s) == nil && strings.TrimSpace(s) != "" {
			contentStr = s
			hasContent = true
		}
	}
	var errStr string
	hasError := false
	if rawVal, ok := rawMap["error"]; ok {
		var s string
		if json.Unmarshal(rawVal, &s) == nil && strings.TrimSpace(s) != "" {
			errStr = s
			hasError = true
		}
	}
	var toolCalls []json.RawMessage
	hasToolCalls := false
	if rawVal, ok := rawMap["tool_calls"]; ok {
		var arr []json.RawMessage
		if json.Unmarshal(rawVal, &arr) == nil && len(arr) > 0 {
			toolCalls = arr
			hasToolCalls = true
		}
	}

	remainingAfterBase := maxBytes - baseLen
	errorBudget := 0
	if hasError {
		if hasContent || hasToolCalls {
			errorBudget = min(remainingAfterBase, 1024)
		} else {
			errorBudget = remainingAfterBase
		}
	}
	toolsBudget := 0
	if hasToolCalls {
		rem := max(remainingAfterBase-errorBudget, 0)
		if hasContent {
			toolsBudget = min(rem, 2048)
		} else {
			toolsBudget = rem
		}
	}

	if hasError {
		insertBoundedJSONString(out, &outLen, "error", errStr, baseLen+errorBudget)
	}
	if hasToolCalls {
		toolsLimit := min(outLen+toolsBudget, maxBytes)
		insertBoundedToolCalls(out, &outLen, toolCalls, toolsLimit)
	}
	if hasContent {
		insertBoundedJSONString(out, &outLen, "content", contentStr, maxBytes)
	}

	finalBytes, err := marshalJSONNoEscape(out)
	if err != nil || len(finalBytes) > maxBytes {
		return nil, false
	}
	return finalBytes, true
}

func isJSONNumberToken(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	return trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')
}

func jsonEscapedRuneLen(r rune) int {
	switch r {
	case '"', '\\', '\n', '\r', '\t':
		return 2
	case '\u2028', '\u2029':
		// Go encoding/json escapes U+2028 and U+2029 as \u2028/\u2029.
		return 6
	default:
		if r < 0x20 {
			return 6
		}
		return utf8.RuneLen(r)
	}
}

func safePrefixEnd(text string, maxRaw int) int {
	if maxRaw <= 0 || len(text) == 0 {
		return 0
	}
	if maxRaw >= len(text) {
		return len(text)
	}
	end := maxRaw
	for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	return avoidSplitRedaction(text, end)
}

func fitJSONString(value string, maxJSONBytes int) (string, int, bool) {
	const quotesLen = 2
	if maxJSONBytes < quotesLen {
		return "", 0, false
	}
	totalEncoded := quotesLen
	truncEnd := 0
	truncEncoded := quotesLen
	fitsFull := true
	for idx := 0; idx < len(value); {
		r, rLen := utf8.DecodeRuneInString(value[idx:])
		nextTotal := totalEncoded + jsonEscapedRuneLen(r)
		if nextTotal+3 <= maxJSONBytes {
			truncEnd = idx + rLen
			truncEncoded = nextTotal
		}
		totalEncoded = nextTotal
		if totalEncoded > maxJSONBytes {
			fitsFull = false
			break
		}
		idx += rLen
	}
	if fitsFull {
		return value, totalEncoded, true
	}
	safeEnd := avoidSplitRedaction(value, truncEnd)
	if safeEnd == 0 {
		return "", 0, false
	}
	trimmedEncoded := 0
	for idx := safeEnd; idx < truncEnd; {
		r, rLen := utf8.DecodeRuneInString(value[idx:truncEnd])
		trimmedEncoded += jsonEscapedRuneLen(r)
		idx += rLen
	}
	return value[:safeEnd] + "...", truncEncoded - trimmedEncoded + 3, true
}

func insertBoundedJSONString(out map[string]any, outLen *int, key, value string, maxTotalBytes int) {
	// Overhead: ,"key":
	keyOverhead := len(key) + 4
	if *outLen+keyOverhead > maxTotalBytes {
		return
	}
	maxValJSON := maxTotalBytes - *outLen - keyOverhead
	fitted, encodedLen, ok := fitJSONString(value, maxValJSON)
	if !ok {
		return
	}
	out[key] = fitted
	*outLen += keyOverhead + encodedLen
}

func insertBoundedToolCalls(out map[string]any, outLen *int, calls []json.RawMessage, maxTotalBytes int) {
	const toolsOverhead = len(`,"tool_calls":[]`)
	if *outLen+toolsOverhead > maxTotalBytes {
		return
	}
	entries := make([]map[string]any, 0, min(len(calls), 16))
	used := *outLen + toolsOverhead
	limit := min(len(calls), 16)
	for _, rawCall := range calls[:limit] {
		var obj map[string]json.RawMessage
		if json.Unmarshal(rawCall, &obj) != nil || obj == nil {
			continue
		}
		rawName := "tool"
		if rawNameVal, ok := obj["name"]; ok {
			var s string
			if json.Unmarshal(rawNameVal, &s) == nil && strings.TrimSpace(s) != "" {
				rawName = strings.TrimSpace(s)
			}
		}
		nameEnd := safePrefixEnd(rawName, 128)
		entry := map[string]any{
			"name": rawName[:nameEnd],
		}
		if rawArgs, ok := obj["args"]; ok {
			var argsCompact bytes.Buffer
			if json.Compact(&argsCompact, rawArgs) == nil && argsCompact.Len() <= 256 {
				entry["args"] = json.RawMessage(argsCompact.Bytes())
			}
		}
		sep := 0
		if len(entries) > 0 {
			sep = 1
		}
		fitLen := -1
		if encoded, err := marshalJSONNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
			fitLen = len(encoded)
		} else if _, hadArgs := entry["args"]; hadArgs {
			delete(entry, "args")
			if encoded, err := marshalJSONNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
				fitLen = len(encoded)
			}
		}
		if fitLen < 0 {
			break
		}
		entries = append(entries, entry)
		used += sep + fitLen
	}
	if len(entries) > 0 {
		out["tool_calls"] = entries
		*outLen = used
	}
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}
