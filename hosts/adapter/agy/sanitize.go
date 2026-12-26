package agy

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/edge/jsonscan"
)

func (a *Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return SanitizeForSurface(protected, maxBytes)
}

type rawFieldEntry struct {
	key string
	val []byte
}

// SanitizeForSurface strips thinking/media and compacts to <= maxBytes.
// Returns (nil, false) on invalid/impossible input, (protected, false) if unchanged, or (sanitized, true).
func SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 {
		return nil, false
	}

	fastEligible := maxBytes >= SurfaceFastPathMargin && len(protected) <= maxBytes-SurfaceFastPathMargin
	if fastEligible {
		var (
			hasThinking bool
			hasMedia    bool
			recordType  string
			contentRaw  []byte
		)
		err := jsonscan.ScanRootFieldsStrict(protected, func(key jsonscan.RawStr, val []byte) error {
			switch matchRootFieldKey(protected, key) {
			case fieldThinking:
				hasThinking = true
			case fieldMedia:
				hasMedia = true
			case fieldType:
				recordType, _ = jsonscan.ParseLenientString(val)
			case fieldContent:
				contentRaw = val
			}
			return nil
		})
		if err != nil {
			return nil, false
		}
		if !hasThinking && !hasMedia && !(recordType == "USER_INPUT" && rawJSONStringHasAGYTags(contentRaw)) {
			return protected, false
		}
	}

	var (
		changed       bool
		keptByKey     = make(map[string]int, 8)
		kept          = make([]rawFieldEntry, 0, 8)
		recordType    string
		hasRecordType bool
		stepIndexRaw  []byte
		sourceRaw     []byte
		statusRaw     []byte
		createdAtRaw  []byte
		contentRaw    []byte
		errorRaw      []byte
		toolCallsRaw  []byte
	)

	err := jsonscan.ScanRootFieldsStrict(protected, func(key jsonscan.RawStr, val []byte) error {
		tag := matchRootFieldKey(protected, key)
		if tag == fieldThinking || tag == fieldMedia {
			changed = true
			return nil
		}
		kStr, ok := jsonscan.DecodeString(protected, key)
		if !ok {
			return jsonscan.ErrMalformedJSON
		}
		switch tag {
		case fieldType:
			recordType, hasRecordType = jsonscan.ParseLenientString(val)
		case fieldStepIndex:
			stepIndexRaw = val
		case fieldSource:
			sourceRaw = val
		case fieldStatus:
			statusRaw = val
		case fieldCreatedAt:
			createdAtRaw = val
		case fieldContent:
			contentRaw = val
		case fieldError:
			errorRaw = val
		case fieldToolCalls:
			toolCallsRaw = val
		}
		if idx, exists := keptByKey[kStr]; exists {
			kept[idx].val = val
		} else {
			keptByKey[kStr] = len(kept)
			kept = append(kept, rawFieldEntry{key: kStr, val: val})
		}
		return nil
	})
	if err != nil {
		return nil, false
	}

	var normalizedUserContent string
	hasNormalizedUserContent := false
	if hasRecordType && recordType == "USER_INPUT" && len(contentRaw) > 0 {
		if decoded, ok := jsonscan.ParseLenientString(contentRaw); ok {
			norm := NormalizeUserInput(decoded)
			if norm != decoded {
				normalizedUserContent = norm
				hasNormalizedUserContent = true
				changed = true
				if idx, ok := keptByKey["content"]; ok {
					encoded, encErr := jsonscan.MarshalCompactNoEscape(norm)
					if encErr != nil {
						return nil, false
					}
					kept[idx].val = encoded
					contentRaw = encoded
				}
			}
		}
	}

	sort.Slice(kept, func(i, j int) bool { return kept[i].key < kept[j].key })

	if serialized, fits := serializeKeptBounded(kept, maxBytes); fits {
		if changed || len(protected) > maxBytes {
			return serialized, true
		}
		return protected, false
	}

	if !hasRecordType {
		return nil, false
	}
	compacted, ok := compactSurfaceFields(compactInput{
		recordType:           recordType,
		stepIndexRaw:         stepIndexRaw,
		sourceRaw:            sourceRaw,
		statusRaw:            statusRaw,
		createdAtRaw:         createdAtRaw,
		contentRaw:           contentRaw,
		normalizedContent:    normalizedUserContent,
		hasNormalizedContent: hasNormalizedUserContent,
		errorRaw:             errorRaw,
		toolCallsRaw:         toolCallsRaw,
	}, maxBytes)
	if !ok {
		return nil, false
	}
	return compacted, true
}

func serializeKeptBounded(kept []rawFieldEntry, maxBytes int) ([]byte, bool) {
	bw := boundedBuf{limit: maxBytes}
	if !bw.writeByte('{') {
		return nil, false
	}
	for i, f := range kept {
		if i > 0 && !bw.writeByte(',') {
			return nil, false
		}
		if !bw.writeJSONString(f.key) || !bw.writeByte(':') {
			return nil, false
		}
		if !writeCompactJSONValue(&bw, f.val) {
			return nil, false
		}
	}
	if !bw.writeByte('}') {
		return nil, false
	}
	return bw.buf, true
}

type boundedBuf struct {
	buf   []byte
	limit int
}

func (b *boundedBuf) writeByte(c byte) bool {
	if len(b.buf)+1 > b.limit {
		return false
	}
	b.buf = append(b.buf, c)
	return true
}

func (b *boundedBuf) writeBytes(p []byte) bool {
	if len(b.buf)+len(p) > b.limit {
		return false
	}
	b.buf = append(b.buf, p...)
	return true
}

func (b *boundedBuf) writeJSONString(s string) bool {
	if !b.writeByte('"') {
		return false
	}
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			if i > start && !b.writeBytes([]byte(s[start:i])) {
				return false
			}
			var esc string
			switch c {
			case '"':
				esc = `\"`
			case '\\':
				esc = `\\`
			case '\b':
				esc = `\u0008`
			case '\f':
				esc = `\u000c`
			case '\n':
				esc = `\n`
			case '\r':
				esc = `\r`
			case '\t':
				esc = `\t`
			default:
				esc = `\u00` + string([]byte{hexDigits[c>>4], hexDigits[c&0x0f]})
			}
			if !b.writeBytes([]byte(esc)) {
				return false
			}
			i++
			start = i
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\u2028' || r == '\u2029' {
			if i > start && !b.writeBytes([]byte(s[start:i])) {
				return false
			}
			if r == '\u2028' {
				if !b.writeBytes([]byte(`\u2028`)) {
					return false
				}
			} else {
				if !b.writeBytes([]byte(`\u2029`)) {
					return false
				}
			}
			i += sz
			start = i
			continue
		}
		i += sz
	}
	if start < len(s) && !b.writeBytes([]byte(s[start:])) {
		return false
	}
	return b.writeByte('"')
}

const hexDigits = "0123456789abcdef"

func writeCompactJSONValue(bw *boundedBuf, raw []byte) bool {
	pos := 0
	return writeCompactValueAt(bw, raw, &pos)
}

func writeCompactValueAt(bw *boundedBuf, raw []byte, pos *int) bool {
	jsonscan.SkipWS(raw, pos)
	if *pos >= len(raw) {
		return false
	}
	switch raw[*pos] {
	case '"':
		span, ok := jsonscan.ScanJSONString(raw, pos)
		if !ok {
			return false
		}
		if !span.Escaped {
			slice := raw[span.Start:span.End]
			if bytes.Index(slice, []byte("\u2028")) < 0 && bytes.Index(slice, []byte("\u2029")) < 0 {
				return bw.writeByte('"') && bw.writeBytes(slice) && bw.writeByte('"')
			}
		}
		decoded, ok := jsonscan.DecodeStringBounded(raw, span, bw.limit-len(bw.buf)+2)
		if !ok {
			return false
		}
		return bw.writeJSONString(decoded)
	case '[':
		*pos++
		if !bw.writeByte('[') {
			return false
		}
		first := true
		for {
			jsonscan.SkipWS(raw, pos)
			if *pos >= len(raw) {
				return false
			}
			if raw[*pos] == ']' {
				*pos++
				return bw.writeByte(']')
			}
			if !first {
				if raw[*pos] != ',' {
					return false
				}
				*pos++
				if !bw.writeByte(',') {
					return false
				}
			}
			if !writeCompactValueAt(bw, raw, pos) {
				return false
			}
			first = false
		}
	case '{':
		*pos++
		if !bw.writeByte('{') {
			return false
		}
		first := true
		for {
			jsonscan.SkipWS(raw, pos)
			if *pos >= len(raw) {
				return false
			}
			if raw[*pos] == '}' {
				*pos++
				return bw.writeByte('}')
			}
			if !first {
				if raw[*pos] != ',' {
					return false
				}
				*pos++
				if !bw.writeByte(',') {
					return false
				}
			}
			kSpan, ok := jsonscan.ScanJSONString(raw, pos)
			if !ok {
				return false
			}
			kStr, ok := jsonscan.DecodeStringBounded(raw, kSpan, bw.limit-len(bw.buf)+2)
			if !ok || !bw.writeJSONString(kStr) {
				return false
			}
			jsonscan.SkipWS(raw, pos)
			if *pos >= len(raw) || raw[*pos] != ':' {
				return false
			}
			*pos++
			if !bw.writeByte(':') {
				return false
			}
			if !writeCompactValueAt(bw, raw, pos) {
				return false
			}
			first = false
		}
	default:
		start := *pos
		for *pos < len(raw) {
			b := raw[*pos]
			if b == ',' || b == '}' || b == ']' || b == ' ' || b == '\t' || b == '\n' || b == '\r' {
				break
			}
			*pos++
		}
		tok := raw[start:*pos]
		if len(tok) == 0 {
			return false
		}
		if (tok[0] == '-' || (tok[0] >= '0' && tok[0] <= '9')) && bytes.IndexAny(tok, "eE") >= 0 {
			if f, err := strconv.ParseFloat(string(tok), 64); err == nil {
				formatted := strconv.FormatFloat(f, 'f', -1, 64)
				if !strings.ContainsRune(formatted, '.') {
					formatted += ".0"
				}
				if len(formatted) <= len(tok)+32 {
					return bw.writeBytes([]byte(formatted))
				}
			}
		}
		return bw.writeBytes(tok)
	}
}

type compactInput struct {
	recordType           string
	stepIndexRaw         []byte
	sourceRaw            []byte
	statusRaw            []byte
	createdAtRaw         []byte
	contentRaw           []byte
	normalizedContent    string
	hasNormalizedContent bool
	errorRaw             []byte
	toolCallsRaw         []byte
}

func compactSurfaceFields(in compactInput, maxBytes int) ([]byte, bool) {
	source, _ := decodeShortJSONString(in.sourceRaw, 128)
	status, _ := decodeShortJSONString(in.statusRaw, 128)
	createdAt, _ := decodeShortJSONString(in.createdAtRaw, 128)

	var (
		contentStr   string
		contentTrunc bool
	)
	if in.hasNormalizedContent {
		contentStr = in.normalizedContent
	} else if len(in.contentRaw) > 0 && jsonscan.HasNonEmptyString(in.contentRaw) {
		if s, truncated, ok := jsonscan.DecodeStringPrefix(in.contentRaw, maxBytes+64); ok {
			contentStr = s
			contentTrunc = truncated
		}
	}

	var (
		errStr   string
		errTrunc bool
	)
	if len(in.errorRaw) > 0 && jsonscan.HasNonEmptyString(in.errorRaw) {
		if s, truncated, ok := jsonscan.DecodeStringPrefix(in.errorRaw, maxBytes+64); ok {
			errStr = s
			errTrunc = truncated
		}
	}

	return buildCompactFromStreamed(
		in.recordType,
		bytes.TrimSpace(in.stepIndexRaw),
		source,
		status,
		createdAt,
		contentStr,
		contentTrunc,
		errStr,
		errTrunc,
		extractFirstToolCalls(in.toolCallsRaw, 16),
		maxBytes,
	)
}

func isValidJSONNumberBytes(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	return trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9')
}

func decodeShortJSONString(raw []byte, maxLen int) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	pos := 0
	span, ok := jsonscan.ScanJSONString(raw, &pos)
	if !ok || pos != len(raw) {
		return "", false
	}
	return jsonscan.DecodeStringBounded(raw, span, maxLen)
}

func extractFirstToolCalls(raw []byte, maxCount int) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	pos := 0
	jsonscan.SkipWS(raw, &pos)
	if pos >= len(raw) || raw[pos] != '[' {
		return nil
	}
	pos++
	out := make([][]byte, 0, min(maxCount, 4))
	for len(out) < maxCount {
		jsonscan.SkipWS(raw, &pos)
		if pos >= len(raw) || raw[pos] == ']' {
			break
		}
		if len(out) > 0 {
			if raw[pos] != ',' {
				break
			}
			pos++
			jsonscan.SkipWS(raw, &pos)
		}
		start := pos
		if !jsonscan.SkipJSONValue(raw, &pos) {
			break
		}
		out = append(out, raw[start:pos])
	}
	return out
}

func jsonEscapedRuneLen(r rune) int {
	switch r {
	case '"', '\\', '\n', '\r', '\t':
		return 2
	case '\u2028', '\u2029':
		return 6
	default:
		if r < 0x20 {
			return 6
		}
		return utf8.RuneLen(r)
	}
}

func fitJSONString(value string, forceTruncated bool, maxJSONBytes int) (string, int, bool) {
	const quotesLen = 2
	if maxJSONBytes < quotesLen {
		return "", 0, false
	}
	totalEncoded := quotesLen
	truncEnd := 0
	truncEncoded := quotesLen
	fitsFull := !forceTruncated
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
	safePrefix := security.TruncatePreviewSafe(value, truncEnd)
	safeEnd := len(safePrefix)
	if safeEnd == 0 {
		return "", 0, false
	}
	trimmedEncoded := 0
	for idx := safeEnd; idx < truncEnd; {
		r, rLen := utf8.DecodeRuneInString(value[idx:truncEnd])
		trimmedEncoded += jsonEscapedRuneLen(r)
		idx += rLen
	}
	return safePrefix + "...", truncEncoded - trimmedEncoded + 3, true
}

func insertBoundedJSONString(
	out map[string]any,
	outLen *int,
	key, value string,
	forceTruncated bool,
	maxTotalBytes int,
) {
	keyOverhead := len(key) + 4
	if *outLen+keyOverhead > maxTotalBytes {
		return
	}
	maxValJSON := maxTotalBytes - *outLen - keyOverhead
	fitted, encodedLen, ok := fitJSONString(value, forceTruncated, maxValJSON)
	if !ok {
		return
	}
	out[key] = fitted
	*outLen += keyOverhead + encodedLen
}

func insertBoundedToolCalls(out map[string]any, outLen *int, calls [][]byte, maxTotalBytes int) {
	const toolsOverhead = len(`,"tool_calls":[]`)
	if *outLen+toolsOverhead > maxTotalBytes {
		return
	}
	entries := make([]map[string]any, 0, min(len(calls), 16))
	used := *outLen + toolsOverhead
	limit := min(len(calls), 16)

	for _, rawCall := range calls[:limit] {
		var (
			rawNameVal []byte
			rawArgsVal []byte
			isObj      = true
		)
		if err := jsonscan.ScanRootFieldsStrict(rawCall, func(key jsonscan.RawStr, val []byte) error {
			k, ok := jsonscan.DecodeStringBounded(rawCall, key, 16)
			if !ok {
				return nil
			}
			switch k {
			case "name":
				rawNameVal = val
			case "args":
				rawArgsVal = val
			}
			return nil
		}); err != nil {
			isObj = false
		}
		if !isObj {
			continue
		}

		rawName := "tool"
		if len(rawNameVal) > 0 {
			if s, _, ok := jsonscan.DecodeStringPrefix(rawNameVal, 256); ok && strings.TrimSpace(s) != "" {
				rawName = strings.TrimSpace(s)
			}
		}
		entry := map[string]any{
			"name": security.TruncatePreviewSafe(rawName, 128),
		}
		if len(rawArgsVal) > 0 {
			bw := boundedBuf{limit: 256}
			if writeCompactJSONValue(&bw, rawArgsVal) {
				entry["args"] = json.RawMessage(bw.buf)
			}
		}

		sep := 0
		if len(entries) > 0 {
			sep = 1
		}
		fitLen := -1
		if encoded, err := jsonscan.MarshalCompactNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
			fitLen = len(encoded)
		} else if _, hadArgs := entry["args"]; hadArgs {
			delete(entry, "args")
			if encoded, err := jsonscan.MarshalCompactNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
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

func buildCompactFromStreamed(
	recordType string,
	stepIndexRaw []byte,
	source, status, createdAt string,
	contentStr string,
	contentTruncated bool,
	errStr string,
	errTruncated bool,
	toolCalls [][]byte,
	maxBytes int,
) ([]byte, bool) {
	out := make(map[string]any, 8)
	out["type"] = recordType
	if isValidJSONNumberBytes(stepIndexRaw) {
		out["step_index"] = rawBytesJSON(stepIndexRaw)
	}
	if len(source) > 0 && len(source) <= 128 {
		out["source"] = source
	}
	if len(status) > 0 && len(status) <= 128 {
		out["status"] = status
	}
	if len(createdAt) > 0 && len(createdAt) <= 128 {
		out["created_at"] = createdAt
	}

	baseBytes, err := jsonscan.MarshalCompactNoEscape(out)
	if err != nil || len(baseBytes) > maxBytes {
		return nil, false
	}
	outLen := len(baseBytes)
	baseLen := outLen

	hasContent := strings.TrimSpace(contentStr) != ""
	hasError := strings.TrimSpace(errStr) != ""
	hasToolCalls := len(toolCalls) > 0

	remAfterBase := maxBytes - baseLen
	errorBudget := 0
	if hasError {
		if hasContent || hasToolCalls {
			errorBudget = min(remAfterBase, 1024)
		} else {
			errorBudget = remAfterBase
		}
	}
	toolsBudget := 0
	if hasToolCalls {
		rem := max(remAfterBase-errorBudget, 0)
		if hasContent {
			toolsBudget = min(rem, 2048)
		} else {
			toolsBudget = rem
		}
	}

	if hasError {
		insertBoundedJSONString(out, &outLen, "error", errStr, errTruncated, baseLen+errorBudget)
	}
	if hasToolCalls {
		insertBoundedToolCalls(out, &outLen, toolCalls, min(outLen+toolsBudget, maxBytes))
	}
	if hasContent {
		insertBoundedJSONString(out, &outLen, "content", contentStr, contentTruncated, maxBytes)
	}
	finalBytes, err := jsonscan.MarshalCompactNoEscape(out)
	if err != nil || len(finalBytes) > maxBytes {
		return nil, false
	}
	return finalBytes, true
}

type rawBytesJSON []byte

func (r rawBytesJSON) MarshalJSON() ([]byte, error) { return r, nil }
