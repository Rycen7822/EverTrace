package agy

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/model"
)

// ErrInvalidTranscriptRecord indicates a JSONL line is not a valid AGY
// transcript object (e.g. malformed JSON or missing string `type`).
var ErrInvalidTranscriptRecord = errors.New("agy: invalid transcript record")

const (
	// SurfaceFastPathMargin matches Rust's 1024-byte margin against
	// JSON float/escape re-serialization expansion near the 16 KiB cap.
	SurfaceFastPathMargin = 1024

	redactionToken = "[REDACTED]"
)

var agyHostMetadataTags = [2][2]string{
	{"<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"},
	{"<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"},
}

// NormalizeUserInput strips AGY host wrapper tags (`<ADDITIONAL_METADATA>`,
// `<USER_SETTINGS_CHANGE>`, and outer `<USER_REQUEST>`) while preserving
// literal tags written by the user inside the outer `<USER_REQUEST>...</USER_REQUEST>`.
func NormalizeUserInput(raw string) string {
	if open, closeIdx, ok := findOuterUserRequest(raw); ok {
		before := stripHostMetadata(raw[:open])
		body := raw[open+len("<USER_REQUEST>") : closeIdx]
		after := stripHostMetadata(raw[closeIdx+len("</USER_REQUEST>"):])
		return strings.TrimSpace(before + body + after)
	}
	text := stripHostMetadata(raw)
	unwrapped := unwrapTagPair(text, "<USER_REQUEST>", "</USER_REQUEST>")
	if unwrapped == raw {
		return raw
	}
	return strings.TrimSpace(unwrapped)
}

func agyUserInputHasTags(s string) bool {
	return strings.Contains(s, "<USER_REQUEST>") ||
		strings.Contains(s, "</USER_REQUEST>") ||
		strings.Contains(s, "<ADDITIONAL_METADATA>") ||
		strings.Contains(s, "<USER_SETTINGS_CHANGE>")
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

func stripHostMetadata(input string) string {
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
	return strings.ReplaceAll(strings.ReplaceAll(input, openTag, ""), closeTag, "")
}

// RecordSourceTimestamp reads the fixed top-level RFC3339 `"created_at"`
// timestamp from an AGY transcript record without allocating a DOM.
func RecordSourceTimestamp(line []byte) (codex.ParsedSourceTime, bool) {
	return codex.RecordSourceTimeField(line, "created_at")
}

// ClassifyRecord implements adapter.SessionAdapter using a single-pass zero-DOM
// byte scan. Handles \uXXXX-escaped keys, arbitrary field order, duplicate keys
// (last-value-wins), and append-only step_index rewinds cleanly without DOM
// allocation on large `thinking` or `media` fields.
func (a *Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

// ClassifyRecord classifies a single AGY `transcript.jsonl` JSON record with
// zero DOM allocation.
func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	var (
		recordType   string
		hasType      bool
		createdAt    string
		contentRaw   []byte
		hasContent   bool
		hasToolCalls bool
		hasThinking  bool
		hasError     bool
	)

	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch matchRootFieldKey(line, key) {
		case fieldType:
			s, ok := jsonscan.ParseLenientString(val)
			recordType = s
			hasType = ok
		case fieldCreatedAt:
			if s, ok := jsonscan.ParseLenientString(val); ok {
				createdAt = s
			} else {
				createdAt = ""
			}
		case fieldContent:
			contentRaw = val
			hasContent = true
		case fieldThinking:
			hasThinking = rawJSONStringHasNonSpace(val)
		case fieldError:
			hasError = rawJSONStringHasNonSpace(val)
		case fieldToolCalls:
			hasToolCalls = jsonscan.IsNonEmptyArray(val)
		}
		return nil
	})
	if err != nil || !hasType {
		return adapter.ClassifiedRecord{}, ErrInvalidTranscriptRecord
	}

	var (
		userContent    string
		hasUserContent bool
		contentNonWS   bool
	)
	if hasContent {
		if recordType == "USER_INPUT" {
			if s, ok := jsonscan.ParseLenientString(contentRaw); ok {
				userContent = s
				hasUserContent = true
			}
		} else if recordType == "PLANNER_RESPONSE" {
			contentNonWS = rawJSONStringHasNonSpace(contentRaw)
		}
	}

	var eventTimeUS *int64
	var eventTimeProv *model.EventTimeProvenance
	if createdAt != "" {
		if ts, ok := codex.ParseSourceTime(createdAt); ok {
			t := ts.TimestampUs
			eventTimeUS = &t
			prov := model.EventTimeProvenance{
				Kind:             model.EventTimeSourceTimestamp,
				UTCOffsetSeconds: ts.Provenance.UTCOffsetSeconds,
				PrecisionUS:      ts.Provenance.PrecisionUs,
			}
			eventTimeProv = &prov
		}
	}

	return classifyFields(recordType, eventTimeUS, eventTimeProv, userContent, hasUserContent, contentNonWS, hasToolCalls, hasThinking, hasError), nil
}

func classifyFields(
	recordType string,
	eventTimeUS *int64,
	eventTimeProv *model.EventTimeProvenance,
	userContent string,
	hasUserContent bool,
	hasPlannerContent bool,
	hasToolCalls bool,
	hasThinking bool,
	hasError bool,
) adapter.ClassifiedRecord {
	res := adapter.ClassifiedRecord{
		EventTimeUS:   eventTimeUS,
		EventTimeProv: eventTimeProv,
	}
	switch recordType {
	case "USER_INPUT":
		res.Role = model.ObservationRoleMessage
		res.SourceRole = model.SourceRoleUser
		res.SurfaceEligible = hasUserContent && strings.TrimSpace(NormalizeUserInput(userContent)) != ""
	case "PLANNER_RESPONSE":
		res.SourceRole = model.SourceRoleAssistant
		switch {
		case hasPlannerContent:
			res.Role = model.ObservationRoleMessage
			res.SurfaceEligible = true
		case hasToolCalls:
			res.Role = model.ObservationRoleIntent
			res.SurfaceEligible = true
		case hasThinking:
			res.Role = model.ObservationRoleOther
			res.Unsupported = true
			res.UnsupportedReason = adapter.UnsupportedReasoning
		case hasError:
			res.Role = model.ObservationRoleLifecycle
		default:
			res.Role = model.ObservationRoleOther
			res.Unsupported = true
			res.UnsupportedReason = adapter.UnsupportedUnknownRecordType
		}
	case "GENERIC":
		res.Role = model.ObservationRoleResult
		res.SourceRole = model.SourceRoleTool
		res.SurfaceEligible = true
	case "SYSTEM_MESSAGE", "CHECKPOINT":
		res.Role = model.ObservationRoleStateProbe
		res.SourceRole = model.SourceRoleHost
	case "ERROR_MESSAGE":
		res.Role = model.ObservationRoleLifecycle
		res.SourceRole = model.SourceRoleHost
	default:
		res.Role = model.ObservationRoleOther
		res.SourceRole = model.SourceRoleImported
		res.Unsupported = true
		res.UnsupportedReason = adapter.UnsupportedUnknownRecordType
	}
	return res
}

type rootFieldTag uint8

const (
	fieldOther rootFieldTag = iota
	fieldType
	fieldCreatedAt
	fieldContent
	fieldThinking
	fieldMedia
	fieldError
	fieldToolCalls
	fieldStepIndex
	fieldSource
	fieldStatus
)

func matchRootFieldKey(data []byte, key jsonscan.RawStr) rootFieldTag {
	if !key.Escaped {
		return classifyFieldName(string(data[key.Start:key.End]))
	}
	// Longest known field key is "created_at" / "step_index" / "tool_calls" (10 bytes).
	decoded, ok := jsonscan.DecodeStringBounded(data, key, 16)
	if !ok {
		return fieldOther
	}
	return classifyFieldName(decoded)
}

func classifyFieldName(name string) rootFieldTag {
	switch name {
	case "type":
		return fieldType
	case "created_at":
		return fieldCreatedAt
	case "content":
		return fieldContent
	case "thinking":
		return fieldThinking
	case "media":
		return fieldMedia
	case "error":
		return fieldError
	case "tool_calls":
		return fieldToolCalls
	case "step_index":
		return fieldStepIndex
	case "source":
		return fieldSource
	case "status":
		return fieldStatus
	default:
		return fieldOther
	}
}

// rawJSONStringHasNonSpace reports whether val is a JSON string literal
// containing at least one non-whitespace rune, without allocating.
func rawJSONStringHasNonSpace(val []byte) bool {
	if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
		return false
	}
	inner := val[1 : len(val)-1]
	i := 0
	for i < len(inner) {
		c := inner[i]
		if c == '\\' {
			if i+1 >= len(inner) {
				return false
			}
			switch inner[i+1] {
			case 't', 'n', 'r':
				i += 2
				continue
			case '"', '\\', '/', 'b', 'f':
				return true
			case 'u':
				if i+6 > len(inner) {
					return false
				}
				u1, ok := parseHex4Bytes(inner[i+2 : i+6])
				if !ok {
					return false
				}
				i += 6
				var r rune
				if utf16.IsSurrogate(rune(u1)) {
					if u1 >= 0xDC00 || i+6 > len(inner) || inner[i] != '\\' || inner[i+1] != 'u' {
						return false
					}
					u2, ok := parseHex4Bytes(inner[i+2 : i+6])
					if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
						return false
					}
					i += 6
					r = utf16.DecodeRune(rune(u1), rune(u2))
				} else {
					r = rune(u1)
				}
				if !unicode.IsSpace(r) {
					return true
				}
				continue
			default:
				return false
			}
		}
		if c < utf8.RuneSelf {
			if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\v' && c != '\f' {
				return true
			}
			i++
			continue
		}
		r, sz := utf8.DecodeRune(inner[i:])
		if r == utf8.RuneError && sz == 1 {
			return false
		}
		if !unicode.IsSpace(r) {
			return true
		}
		i += sz
	}
	return false
}

func parseHex4Bytes(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		n, ok := hexNibble(c)
		if !ok {
			return 0, false
		}
		v = (v << 4) | uint16(n)
	}
	return v, true
}

func rawJSONStringHasAGYTags(val []byte) bool {
	if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
		return false
	}
	inner := val[1 : len(val)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		return bytes.Contains(inner, []byte("<USER_REQUEST>")) ||
			bytes.Contains(inner, []byte("</USER_REQUEST>")) ||
			bytes.Contains(inner, []byte("<ADDITIONAL_METADATA>")) ||
			bytes.Contains(inner, []byte("<USER_SETTINGS_CHANGE>"))
	}
	s, ok := jsonscan.ParseLenientString(val)
	if !ok {
		return false
	}
	return agyUserInputHasTags(s)
}

// SanitizeForSurface implements adapter.SessionAdapter.
//
// Zero-DOM streaming sanitization & bounded compaction:
//   - Always strips `"thinking"` and `"media"` without ever building a DOM for them.
//   - Normalizes `"USER_INPUT"` wrapper tags while protecting literal tags inside
//     `<USER_REQUEST>`.
//   - Fast-paths clean records with 1024-byte headroom (`len(protected)+1024 <= maxBytes`).
//   - Re-serializes compactly (shrinking >maxBytes whitespace or `\u0061` escapes),
//     falling back to deterministic bounded compaction strictly `<= maxBytes` that
//     NEVER splits UTF-8 code points or `[REDACTED]` tokens.
func (a *Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return SanitizeForSurface(protected, maxBytes)
}

type rawFieldEntry struct {
	key string
	val []byte
}

// SanitizeForSurface sanitizes and bounds a protected AGY transcript JSON line.
//
// Return contract (surface, changed):
//   - Invalid JSON or impossible budget: `(nil, false)`.
//   - Clean record already within budget (no field changes, `len(protected) <= maxBytes`): `(protected, false)`.
//   - Stripped, normalized, shrunk, or compacted record strictly `<= maxBytes`: `(sanitized, true)`.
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

	// Single-pass zero-DOM field extraction skipping "thinking" and "media" completely.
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

	// Normalize USER_INPUT content (last-value-wins).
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
					encoded, encErr := marshalCompactJSONString(norm)
					if encErr != nil {
						return nil, false
					}
					kept[idx].val = encoded
					contentRaw = encoded
				}
			}
		}
	}

	// Sort kept keys deterministically before attempting bounded compact serialization.
	sort.Slice(kept, func(i, j int) bool { return kept[i].key < kept[j].key })

	if serialized, fits := serializeKeptBounded(kept, maxBytes); fits {
		if changed || len(protected) > maxBytes {
			return serialized, true
		}
		return protected, false
	}

	// Oversized after stripping thinking/media -> deterministic bounded compaction.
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

// serializeKeptBounded writes the kept top-level fields as compact valid JSON
// (normalizing string escapes like \u0061 -> a and stripping whitespace),
// aborting immediately if output exceeds maxBytes so multi-MB fields never
// allocate unbounded buffers.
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
			// Unescaped valid UTF-8 JSON string: check for U+2028/U+2029 only if multibyte.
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
		// Primitive: true, false, null, or number.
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
		// Normalize float scientific tokens (e.g. `1e1` -> `10.0` style expansion check):
		// preserve exact integers and booleans/null; format scientific floats via strconv
		// so float expansion is properly bounded by maxBytes.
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
	out := make(map[string]any, 8)
	out["type"] = in.recordType

	if isValidJSONNumberBytes(in.stepIndexRaw) {
		out["step_index"] = json.RawMessage(bytes.TrimSpace(in.stepIndexRaw))
	}
	for _, pair := range [3]struct {
		key string
		raw []byte
	}{
		{"source", in.sourceRaw},
		{"status", in.statusRaw},
		{"created_at", in.createdAtRaw},
	} {
		if s, ok := decodeShortJSONString(pair.raw, 128); ok {
			out[pair.key] = s
		}
	}

	baseBytes, err := marshalCompactNoEscape(out)
	if err != nil || len(baseBytes) > maxBytes {
		return nil, false
	}
	outLen := len(baseBytes)
	baseLen := outLen

	var (
		contentStr   string
		contentTrunc bool
		hasContent   bool
	)
	if in.hasNormalizedContent {
		if strings.TrimSpace(in.normalizedContent) != "" {
			contentStr = in.normalizedContent
			hasContent = true
		}
	} else if len(in.contentRaw) > 0 && rawJSONStringHasNonSpace(in.contentRaw) {
		// Decode at most maxBytes+64 bytes so even a 10 MiB content string
		// allocates only ~16 KiB during compaction!
		s, truncated, ok := decodeJSONStringPrefix(in.contentRaw, maxBytes+64)
		if ok {
			contentStr = s
			contentTrunc = truncated
			hasContent = true
		}
	}

	var (
		errStr   string
		errTrunc bool
		hasError bool
	)
	if len(in.errorRaw) > 0 && rawJSONStringHasNonSpace(in.errorRaw) {
		s, truncated, ok := decodeJSONStringPrefix(in.errorRaw, maxBytes+64)
		if ok {
			errStr = s
			errTrunc = truncated
			hasError = true
		}
	}

	toolCalls := extractFirstToolCalls(in.toolCallsRaw, 16)
	hasToolCalls := len(toolCalls) > 0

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
		insertBoundedJSONString(out, &outLen, "error", errStr, errTrunc, baseLen+errorBudget)
	}
	if hasToolCalls {
		toolsLimit := min(outLen+toolsBudget, maxBytes)
		insertBoundedToolCalls(out, &outLen, toolCalls, toolsLimit)
	}
	if hasContent {
		insertBoundedJSONString(out, &outLen, "content", contentStr, contentTrunc, maxBytes)
	}

	finalBytes, err := marshalCompactNoEscape(out)
	if err != nil || len(finalBytes) > maxBytes {
		return nil, false
	}
	return finalBytes, true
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

// decodeJSONStringPrefix decodes up to maxDecoded bytes of a valid JSON string
// literal without copying the full multi-MB input. Returns (prefix, truncated, ok).
func decodeJSONStringPrefix(raw []byte, maxDecoded int) (string, bool, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false, false
	}
	inner := raw[1 : len(raw)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		if len(inner) <= maxDecoded {
			return string(inner), false, true
		}
		end := maxDecoded
		for end > 0 && end < len(inner) && !utf8.RuneStart(inner[end]) {
			end--
		}
		return string(inner[:end]), true, true
	}

	var b strings.Builder
	b.Grow(min(len(inner), maxDecoded))
	i := 0
	for i < len(inner) {
		c := inner[i]
		if c != '\\' {
			if c < utf8.RuneSelf {
				if b.Len()+1 > maxDecoded {
					return b.String(), true, true
				}
				b.WriteByte(c)
				i++
				continue
			}
			r, sz := utf8.DecodeRune(inner[i:])
			if r == utf8.RuneError && sz == 1 {
				return "", false, false
			}
			if b.Len()+sz > maxDecoded {
				return b.String(), true, true
			}
			b.Write(inner[i : i+sz])
			i += sz
			continue
		}
		if i+1 >= len(inner) {
			return "", false, false
		}
		var outByte byte
		switch inner[i+1] {
		case '"':
			outByte = '"'
		case '\\':
			outByte = '\\'
		case '/':
			outByte = '/'
		case 'b':
			outByte = '\b'
		case 'f':
			outByte = '\f'
		case 'n':
			outByte = '\n'
		case 'r':
			outByte = '\r'
		case 't':
			outByte = '\t'
		case 'u':
			if i+6 > len(inner) {
				return "", false, false
			}
			u1, ok := parseHex4Bytes(inner[i+2 : i+6])
			if !ok {
				return "", false, false
			}
			i += 6
			var r rune
			if utf16.IsSurrogate(rune(u1)) {
				if u1 >= 0xDC00 || i+6 > len(inner) || inner[i] != '\\' || inner[i+1] != 'u' {
					return "", false, false
				}
				u2, ok := parseHex4Bytes(inner[i+2 : i+6])
				if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
					return "", false, false
				}
				i += 6
				r = utf16.DecodeRune(rune(u1), rune(u2))
			} else {
				r = rune(u1)
			}
			n := utf8.RuneLen(r)
			if n < 0 {
				return "", false, false
			}
			if b.Len()+n > maxDecoded {
				return b.String(), true, true
			}
			b.WriteRune(r)
			continue
		default:
			return "", false, false
		}
		if b.Len()+1 > maxDecoded {
			return b.String(), true, true
		}
		b.WriteByte(outByte)
		i += 2
	}
	return b.String(), false, true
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

// avoidSplitRedaction backs end up before any `[REDACTED]` marker it would
// bisect, guaranteeing compacted surfaces never emit partial `[REDACT` tokens.
func avoidSplitRedaction(text string, end int) int {
	if end <= 0 {
		return 0
	}
	if end > len(text) {
		end = len(text)
	}
	offset := 0
	for {
		idx := strings.Index(text[offset:], redactionToken)
		if idx < 0 {
			return end
		}
		start := offset + idx
		if start >= end {
			return end
		}
		if start+len(redactionToken) > end {
			return start
		}
		offset = start + len(redactionToken)
	}
}

func safePrefixEnd(text string, maxRaw int) int {
	end := min(len(text), maxRaw)
	for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	return avoidSplitRedaction(text, end)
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
	for idx, r := range value {
		rLen := utf8.RuneLen(r)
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
	}
	if fitsFull {
		return value, totalEncoded, true
	}
	safeEnd := avoidSplitRedaction(value, truncEnd)
	if safeEnd == 0 {
		return "", 0, false
	}
	trimmedEncoded := 0
	for _, r := range value[safeEnd:truncEnd] {
		trimmedEncoded += jsonEscapedRuneLen(r)
	}
	return value[:safeEnd] + "...", truncEncoded - trimmedEncoded + 3, true
}

func insertBoundedJSONString(
	out map[string]any,
	outLen *int,
	key, value string,
	forceTruncated bool,
	maxTotalBytes int,
) {
	keyOverhead := len(key) + 4 // ,"key":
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
			if s, _, ok := decodeJSONStringPrefix(rawNameVal, 256); ok && strings.TrimSpace(s) != "" {
				rawName = strings.TrimSpace(s)
			}
		}
		nameEnd := safePrefixEnd(rawName, 128)
		entry := map[string]any{
			"name": rawName[:nameEnd],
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
		if encoded, err := marshalCompactNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
			fitLen = len(encoded)
		} else if _, hadArgs := entry["args"]; hadArgs {
			delete(entry, "args")
			if encoded, err := marshalCompactNoEscape(entry); err == nil && used+sep+len(encoded) <= maxTotalBytes {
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

func marshalCompactJSONString(s string) ([]byte, error) {
	return marshalCompactNoEscape(s)
}

func marshalCompactNoEscape(v any) ([]byte, error) {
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
