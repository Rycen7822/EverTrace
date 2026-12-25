// Package jsonscan provides zero-DOM streaming JSON and JSONL byte-level
// scanning and lenient typed field extractors with bounded allocation.
package jsonscan

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxNestingDepth caps recursive JSON validation depth to prevent stack
// exhaustion on adversarially nested inputs.
const MaxNestingDepth = 256

// ErrLineTooLong is returned by ScanJSONL when a line exceeds maxLineBytes.
var ErrLineTooLong = errors.New("jsonscan: line exceeds max length")

// ErrMalformedJSON is returned by strict top-level scans on invalid JSON.
var ErrMalformedJSON = errors.New("jsonscan: malformed JSON")

// RawStr identifies the inner byte span [Start:End] of a JSON string literal
// (excluding surrounding double quotes).
type RawStr struct {
	Start   int
	End     int
	Escaped bool
}

// RawSlice returns the unquoted raw bytes of the string literal without copying.
func (s RawStr) RawSlice(data []byte) []byte {
	return data[s.Start:s.End]
}

// ScanOutcome reports how ScanTopLevelObject terminated.
type ScanOutcome uint8

const (
	ScanClosed ScanOutcome = iota
	ScanStopped
	ScanTruncated
	ScanMalformed
)

// FieldStep controls how ScanTopLevelObject proceeds after visiting a field.
type FieldStep uint8

const (
	StepContinue FieldStep = iota
	StepStop
	StepAbort
)

// SkipWS advances pos past ASCII JSON whitespace (' ', '\t', '\n', '\r').
func SkipWS(data []byte, pos *int) {
	i := *pos
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			*pos = i
			return
		}
	}
	*pos = i
}

// ScanJSONString scans a JSON string literal starting at data[*pos] == '"'.
// On success it advances *pos past the closing '"' and returns (span, true).
// On failure or truncation it returns (RawStr{}, false) and advances *pos to
// the point of failure (len(data) if truncated).
func ScanJSONString(data []byte, pos *int) (RawStr, bool) {
	i := *pos
	if i >= len(data) || data[i] != '"' {
		return RawStr{}, false
	}
	start := i + 1
	i = start
	escaped := false
	for i < len(data) {
		b := data[i]
		if b == '"' {
			*pos = i + 1
			return RawStr{Start: start, End: i, Escaped: escaped}, true
		}
		if b == '\\' {
			escaped = true
			i += 2
			if i > len(data) {
				*pos = len(data)
				return RawStr{}, false
			}
			continue
		}
		i++
	}
	*pos = len(data)
	return RawStr{}, false
}

// DecodeString decodes a scanned RawStr into a Go string with strict RFC 8259
// escape, UTF-8, and UTF-16 surrogate-pair validation.
func DecodeString(data []byte, span RawStr) (string, bool) {
	return DecodeStringBounded(data, span, 0)
}

// DecodeStringBounded decodes a scanned RawStr enforcing a maximum decoded byte
// budget when maxBytes > 0.
func DecodeStringBounded(data []byte, span RawStr, maxBytes int) (string, bool) {
	if span.Start < 0 || span.End < span.Start || span.End > len(data) {
		return "", false
	}
	raw := data[span.Start:span.End]
	if !span.Escaped {
		if maxBytes > 0 && len(raw) > maxBytes {
			return "", false
		}
		if !validUnescapedJSONString(raw) {
			return "", false
		}
		return string(raw), true
	}
	s, _, ok := unescapeJSONString(raw, maxBytes, false)
	return s, ok
}

// DecodeStringPrefix decodes up to maxDecoded bytes of a quoted JSON string
// literal without copying multi-MB inputs. Returns (prefix, truncated, ok).
func DecodeStringPrefix(raw []byte, maxDecoded int) (string, bool, bool) {
	if maxDecoded < 0 {
		return "", false, false
	}
	pos := 0
	span, ok := ScanJSONString(raw, &pos)
	if !ok || pos != len(raw) || !validateScannedString(raw, span) {
		return "", false, false
	}
	inner := raw[span.Start:span.End]
	if !span.Escaped {
		if len(inner) <= maxDecoded {
			return string(inner), false, true
		}
		end := maxDecoded
		for end > 0 && end < len(inner) && !utf8.RuneStart(inner[end]) {
			end--
		}
		return string(inner[:end]), true, true
	}
	if maxDecoded == 0 {
		return "", len(inner) > 0, true
	}
	return unescapeJSONString(inner, maxDecoded, true)
}

func validUnescapedJSONString(raw []byte) bool {
	valid, _ := scanUnescapedJSONString(raw)
	return valid
}

func scanUnescapedJSONString(raw []byte) (valid, hasNonSpace bool) {
	for i := 0; i < len(raw); {
		c := raw[i]
		if c < 0x20 || c == '"' || c == '\\' {
			return false, false
		}
		if c < utf8.RuneSelf {
			if c != ' ' {
				hasNonSpace = true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size == 1 {
			return false, false
		}
		if !unicode.IsSpace(r) {
			hasNonSpace = true
		}
		i += size
	}
	return true, hasNonSpace
}

func unescapeJSONString(raw []byte, maxBytes int, truncate bool) (string, bool, bool) {
	var b strings.Builder
	if maxBytes > 0 && len(raw) > maxBytes {
		b.Grow(maxBytes)
	} else {
		b.Grow(len(raw))
	}
	i := 0
	for i < len(raw) {
		c := raw[i]
		if c < 0x20 || c == '"' {
			return "", false, false
		}
		if c != '\\' {
			if c < utf8.RuneSelf {
				if maxBytes > 0 && b.Len()+1 > maxBytes {
					if truncate {
						return b.String(), true, true
					}
					return "", false, false
				}
				b.WriteByte(c)
				i++
				continue
			}
			r, size := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && size == 1 {
				return "", false, false
			}
			if maxBytes > 0 && b.Len()+size > maxBytes {
				if truncate {
					return b.String(), true, true
				}
				return "", false, false
			}
			b.Write(raw[i : i+size])
			i += size
			continue
		}
		i++
		if i >= len(raw) {
			return "", false, false
		}
		var outByte byte
		switch raw[i] {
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
			if i+5 > len(raw) {
				return "", false, false
			}
			u1, ok := parseHex4(raw[i+1 : i+5])
			if !ok {
				return "", false, false
			}
			i += 5
			var r rune
			if utf16.IsSurrogate(rune(u1)) {
				if u1 >= 0xDC00 {
					return "", false, false
				}
				if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
					return "", false, false
				}
				u2, ok := parseHex4(raw[i+2 : i+6])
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
			if maxBytes > 0 && b.Len()+n > maxBytes {
				if truncate {
					return b.String(), true, true
				}
				return "", false, false
			}
			b.WriteRune(r)
			continue
		default:
			return "", false, false
		}
		if maxBytes > 0 && b.Len()+1 > maxBytes {
			if truncate {
				return b.String(), true, true
			}
			return "", false, false
		}
		b.WriteByte(outByte)
		i++
	}
	return b.String(), false, true
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

// SkipJSONValue skips one JSON value (string, object, array, or primitive) in
// bounded O(MaxNestingDepth) stack space without building a DOM.
func SkipJSONValue(data []byte, pos *int) bool {
	if *pos >= len(data) {
		return false
	}
	switch data[*pos] {
	case '"':
		_, ok := ScanJSONString(data, pos)
		return ok
	case '{', '[':
		var stack [MaxNestingDepth]byte
		top := 0
		for *pos < len(data) {
			switch data[*pos] {
			case '"':
				if _, ok := ScanJSONString(data, pos); !ok {
					return false
				}
			case '{':
				if top >= len(stack) {
					return false
				}
				stack[top] = '}'
				top++
				*pos++
			case '[':
				if top >= len(stack) {
					return false
				}
				stack[top] = ']'
				top++
				*pos++
			case '}', ']':
				if top == 0 || stack[top-1] != data[*pos] {
					return false
				}
				top--
				*pos++
				if top == 0 {
					return true
				}
			default:
				*pos++
			}
		}
		return false
	default:
		start := *pos
		for *pos < len(data) {
			b := data[*pos]
			if b == ',' || b == '}' || b == ']' || b == ' ' || b == '\t' || b == '\n' || b == '\r' {
				break
			}
			*pos++
		}
		return *pos > start
	}
}

// SkipFieldValue skips the value at *pos and converts the result to a FieldStep
// suitable for ScanTopLevelObject callbacks.
func SkipFieldValue(data []byte, pos *int) FieldStep {
	if SkipJSONValue(data, pos) {
		return StepContinue
	}
	if *pos >= len(data) {
		return StepStop
	}
	return StepAbort
}

// ScanOptStringField scans an optional JSON string or null literal at *pos.
// Returns (value, isNull, ok).
func ScanOptStringField(data []byte, pos *int) (string, bool, bool) {
	if *pos >= len(data) {
		return "", false, false
	}
	if data[*pos] == '"' {
		span, ok := ScanJSONString(data, pos)
		if !ok {
			return "", false, false
		}
		decoded, ok := DecodeString(data, span)
		if !ok {
			return "", false, false
		}
		return decoded, false, true
	}
	if *pos+4 <= len(data) && string(data[*pos:*pos+4]) == "null" {
		*pos += 4
		return "", true, true
	}
	return "", false, false
}

// ScanTopLevelObject scans top-level `"key": value` entries of a JSON object
// with strict comma, colon, and trailing-byte enforcement while remaining safe
// on truncated or oversized inputs.
func ScanTopLevelObject(data []byte, onField func(key RawStr, data []byte, pos *int) FieldStep) ScanOutcome {
	pos := 0
	SkipWS(data, &pos)
	if pos >= len(data) || data[pos] != '{' {
		return ScanMalformed
	}
	pos++
	expectComma := false
	for {
		SkipWS(data, &pos)
		if pos >= len(data) {
			return ScanTruncated
		}
		switch data[pos] {
		case '}':
			pos++
			SkipWS(data, &pos)
			if pos == len(data) {
				return ScanClosed
			}
			return ScanMalformed
		case ',':
			if !expectComma {
				return ScanMalformed
			}
			pos++
			SkipWS(data, &pos)
			if pos >= len(data) {
				return ScanTruncated
			}
			if data[pos] == '}' {
				return ScanMalformed
			}
		default:
			if expectComma {
				return ScanMalformed
			}
		}
		keySpan, ok := ScanJSONString(data, &pos)
		if !ok {
			if pos >= len(data) {
				return ScanTruncated
			}
			return ScanMalformed
		}
		SkipWS(data, &pos)
		if pos >= len(data) {
			return ScanTruncated
		}
		if data[pos] != ':' {
			return ScanMalformed
		}
		pos++
		SkipWS(data, &pos)
		if pos >= len(data) {
			return ScanTruncated
		}
		switch onField(keySpan, data, &pos) {
		case StepContinue:
		case StepStop:
			return ScanStopped
		case StepAbort:
			return ScanMalformed
		}
		expectComma = true
	}
}

// ExtractRootStringField extracts a single top-level string field from a strict
// JSON object without allocating a DOM tree. Supports \uXXXX-escaped keys,
// duplicate keys (last-value-wins, including non-string overriding an earlier
// string), and rejects malformed JSON or trailing garbage.
func ExtractRootStringField(data []byte, field string) (string, bool) {
	var (
		foundVal []byte
		found    bool
	)
	err := ScanRootFieldsStrict(data, func(key RawStr, val []byte) error {
		if matchRawKey(data, key, field) {
			if len(val) >= 2 && val[0] == '"' {
				foundVal = val
				found = true
			} else {
				found = false
			}
		}
		return nil
	})
	if err != nil || !found {
		return "", false
	}
	return ParseLenientString(foundVal)
}

// ScanRootFieldsStrict strictly validates a complete JSON object (including
// nested values and trailing EOF) and invokes onField for each top-level
// key-value pair with zero DOM allocation.
func ScanRootFieldsStrict(data []byte, onField func(key RawStr, val []byte) error) error {
	pos := 0
	SkipWS(data, &pos)
	if pos >= len(data) || data[pos] != '{' {
		return ErrMalformedJSON
	}
	pos++
	expectComma := false
	for {
		SkipWS(data, &pos)
		if pos >= len(data) {
			return ErrMalformedJSON
		}
		if data[pos] == '}' {
			pos++
			SkipWS(data, &pos)
			if pos != len(data) {
				return ErrMalformedJSON
			}
			return nil
		}
		if expectComma {
			if data[pos] != ',' {
				return ErrMalformedJSON
			}
			pos++
			SkipWS(data, &pos)
			if pos >= len(data) || data[pos] == '}' {
				return ErrMalformedJSON
			}
		}
		keySpan, ok := ScanJSONString(data, &pos)
		if !ok || !validateScannedString(data, keySpan) {
			return ErrMalformedJSON
		}
		SkipWS(data, &pos)
		if pos >= len(data) || data[pos] != ':' {
			return ErrMalformedJSON
		}
		pos++
		SkipWS(data, &pos)
		if pos >= len(data) {
			return ErrMalformedJSON
		}
		valStart := pos
		if !validateJSONValue(data, &pos, 0) {
			return ErrMalformedJSON
		}
		if err := onField(keySpan, data[valStart:pos]); err != nil {
			return err
		}
		expectComma = true
	}
}

func matchRawKey(data []byte, key RawStr, target string) bool {
	if !key.Escaped {
		return string(data[key.Start:key.End]) == target
	}
	decoded, ok := DecodeStringBounded(data, key, len(target)+4)
	return ok && decoded == target
}

func validateScannedString(data []byte, span RawStr) bool {
	raw := data[span.Start:span.End]
	if !span.Escaped {
		return validUnescapedJSONString(raw)
	}
	return validateEscapedJSONString(raw)
}

func validateEscapedJSONString(raw []byte) bool {
	valid, _ := scanEscapedJSONString(raw)
	return valid
}

func scanEscapedJSONString(raw []byte) (valid, hasNonSpace bool) {
	i := 0
	for i < len(raw) {
		c := raw[i]
		if c < 0x20 || c == '"' {
			return false, false
		}
		if c != '\\' {
			if c < utf8.RuneSelf {
				if c != ' ' {
					hasNonSpace = true
				}
				i++
				continue
			}
			r, size := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && size == 1 {
				return false, false
			}
			if !unicode.IsSpace(r) {
				hasNonSpace = true
			}
			i += size
			continue
		}
		i++
		if i >= len(raw) {
			return false, false
		}
		switch raw[i] {
		case '"', '\\', '/', 'b':
			hasNonSpace = true
			i++
		case 'f', 'n', 'r', 't':
			i++
		case 'u':
			if i+5 > len(raw) {
				return false, false
			}
			u1, ok := parseHex4(raw[i+1 : i+5])
			if !ok {
				return false, false
			}
			i += 5
			var r rune
			if utf16.IsSurrogate(rune(u1)) {
				if u1 >= 0xDC00 {
					return false, false
				}
				if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
					return false, false
				}
				u2, ok := parseHex4(raw[i+2 : i+6])
				if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
					return false, false
				}
				i += 6
				r = utf16.DecodeRune(rune(u1), rune(u2))
			} else {
				r = rune(u1)
			}
			if !unicode.IsSpace(r) {
				hasNonSpace = true
			}
		default:
			return false, false
		}
	}
	return true, hasNonSpace
}

func validateJSONValue(data []byte, pos *int, depth int) bool {
	if depth > MaxNestingDepth || *pos >= len(data) {
		return false
	}
	switch data[*pos] {
	case '"':
		span, ok := ScanJSONString(data, pos)
		return ok && validateScannedString(data, span)
	case '{':
		*pos++
		expectComma := false
		for {
			SkipWS(data, pos)
			if *pos >= len(data) {
				return false
			}
			if data[*pos] == '}' {
				*pos++
				return true
			}
			if expectComma {
				if data[*pos] != ',' {
					return false
				}
				*pos++
				SkipWS(data, pos)
				if *pos >= len(data) || data[*pos] == '}' {
					return false
				}
			}
			span, ok := ScanJSONString(data, pos)
			if !ok || !validateScannedString(data, span) {
				return false
			}
			SkipWS(data, pos)
			if *pos >= len(data) || data[*pos] != ':' {
				return false
			}
			*pos++
			SkipWS(data, pos)
			if !validateJSONValue(data, pos, depth+1) {
				return false
			}
			expectComma = true
		}
	case '[':
		*pos++
		expectComma := false
		for {
			SkipWS(data, pos)
			if *pos >= len(data) {
				return false
			}
			if data[*pos] == ']' {
				*pos++
				return true
			}
			if expectComma {
				if data[*pos] != ',' {
					return false
				}
				*pos++
				SkipWS(data, pos)
				if *pos >= len(data) || data[*pos] == ']' {
					return false
				}
			}
			if !validateJSONValue(data, pos, depth+1) {
				return false
			}
			expectComma = true
		}
	case 't':
		if *pos+4 <= len(data) && string(data[*pos:*pos+4]) == "true" {
			*pos += 4
			return true
		}
		return false
	case 'f':
		if *pos+5 <= len(data) && string(data[*pos:*pos+5]) == "false" {
			*pos += 5
			return true
		}
		return false
	case 'n':
		if *pos+4 <= len(data) && string(data[*pos:*pos+4]) == "null" {
			*pos += 4
			return true
		}
		return false
	default:
		return validateJSONNumber(data, pos)
	}
}

func validateJSONNumber(data []byte, pos *int) bool {
	i := *pos
	if i >= len(data) {
		return false
	}
	if data[i] == '-' {
		i++
		if i >= len(data) {
			return false
		}
	}
	switch {
	case data[i] == '0':
		i++
	case data[i] >= '1' && data[i] <= '9':
		i++
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(data) && data[i] == '.' {
		i++
		if i >= len(data) || data[i] < '0' || data[i] > '9' {
			return false
		}
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	if i < len(data) && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < len(data) && (data[i] == '+' || data[i] == '-') {
			i++
		}
		if i >= len(data) || data[i] < '0' || data[i] > '9' {
			return false
		}
		for i < len(data) && data[i] >= '0' && data[i] <= '9' {
			i++
		}
	}
	*pos = i
	return true
}

// ParseLenientString decodes val if it is a single valid JSON string literal;
// returns ("", false) for any non-string or malformed value.
func ParseLenientString(val []byte) (string, bool) {
	pos := 0
	SkipWS(val, &pos)
	if pos >= len(val) || val[pos] != '"' {
		return "", false
	}
	span, ok := ScanJSONString(val, &pos)
	if !ok {
		return "", false
	}
	SkipWS(val, &pos)
	if pos != len(val) {
		return "", false
	}
	return DecodeString(val, span)
}

// HasNonEmptyString reports whether val is a JSON string containing at least
// one non-whitespace rune, without allocating.
func HasNonEmptyString(val []byte) bool {
	pos := 0
	SkipWS(val, &pos)
	if pos >= len(val) || val[pos] != '"' {
		return false
	}
	span, ok := ScanJSONString(val, &pos)
	if !ok {
		return false
	}
	SkipWS(val, &pos)
	if pos != len(val) {
		return false
	}
	raw := val[span.Start:span.End]
	var valid, hasNonSpace bool
	if !span.Escaped {
		valid, hasNonSpace = scanUnescapedJSONString(raw)
	} else {
		valid, hasNonSpace = scanEscapedJSONString(raw)
	}
	return valid && hasNonSpace
}

// IsNonEmptyArray reports whether val is a valid JSON array with at least one
// element, without allocating a DOM.
func IsNonEmptyArray(val []byte) bool {
	pos := 0
	SkipWS(val, &pos)
	if pos >= len(val) || val[pos] != '[' {
		return false
	}
	start := pos
	if !validateJSONValue(val, &pos, 0) {
		return false
	}
	SkipWS(val, &pos)
	if pos != len(val) {
		return false
	}
	inner := start + 1
	SkipWS(val, &inner)
	return inner < len(val) && val[inner] != ']'
}

// ParseLenientBool parses a JSON boolean literal, returning (false, false) for
// non-booleans.
func ParseLenientBool(val []byte) (bool, bool) {
	trimmed := bytes.TrimSpace(val)
	switch string(trimmed) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

// ParseLenientInt64 parses an exact JSON integer within int64 range, returning
// (0, false) for floats, strings, booleans, null, or out-of-range numbers.
func ParseLenientInt64(val []byte) (int64, bool) {
	trimmed := bytes.TrimSpace(val)
	if len(trimmed) == 0 {
		return 0, false
	}
	pos := 0
	if !validateJSONNumber(trimmed, &pos) || pos != len(trimmed) {
		return 0, false
	}
	if bytes.IndexAny(trimmed, ".eE") >= 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// ScanJSONL streams lines from r with bounded memory (maxLineBytes per line,
// excluding trailing \r\n). If a line exceeds maxLineBytes, it returns
// ErrLineTooLong without unbounded allocation. Blank/whitespace-only lines are
// skipped only if the caller skips them; every physical line is delivered to fn.
func ScanJSONL(r io.Reader, maxLineBytes int, fn func(line []byte) error) error {
	if maxLineBytes <= 0 {
		return ErrLineTooLong
	}
	br := bufio.NewReaderSize(r, min(maxLineBytes, 64*1024))
	var lineBuf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err == io.EOF {
			if len(lineBuf) > 0 {
				if cbErr := fn(lineBuf); cbErr != nil {
					return cbErr
				}
			}
			return nil
		}
		if err != nil {
			return err
		}
		if len(lineBuf)+len(frag) > maxLineBytes {
			return ErrLineTooLong
		}
		if !isPrefix && len(lineBuf) == 0 {
			if cbErr := fn(frag); cbErr != nil {
				return cbErr
			}
			continue
		}
		lineBuf = append(lineBuf, frag...)
		if !isPrefix {
			if cbErr := fn(lineBuf); cbErr != nil {
				return cbErr
			}
			lineBuf = lineBuf[:0]
		}
	}
}

// DecodeExactJSONObject decodes a single valid-UTF-8 top-level JSON object
// with no trailing tokens (duplicate keys follow last-value-wins).
func DecodeExactJSONObject(data []byte) (map[string]json.RawMessage, error) {
	return decodeJSONObject(data, false)
}

// DecodeUniqueJSONObject decodes a single valid-UTF-8 top-level JSON object
// with no trailing tokens, rejecting duplicate keys.
func DecodeUniqueJSONObject(data []byte) (map[string]json.RawMessage, error) {
	return decodeJSONObject(data, true)
}

func decodeJSONObject(data []byte, rejectDups bool) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, ErrMalformedJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, ErrMalformedJSON
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrMalformedJSON
		}
		if rejectDups {
			if _, dup := fields[key]; dup {
				return nil, ErrMalformedJSON
			}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrMalformedJSON
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrMalformedJSON
	}
	return fields, nil
}

// DecodeJSONStringExact strictly decodes a valid-UTF-8 JSON string literal
// (rejecting null, non-strings, and invalid UTF-8).
func DecodeJSONStringExact(raw json.RawMessage) (string, bool) {
	if !utf8.Valid(raw) {
		return "", false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// DecodeJSONOptStringExact decodes an optional JSON string or null literal.
func DecodeJSONOptStringExact(raw json.RawMessage) (*string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	s, ok := DecodeJSONStringExact(trimmed)
	if !ok {
		return nil, false
	}
	return &s, true
}

// DecodeJSONStringSliceExact strictly decodes a valid-UTF-8 JSON array of strings.
func DecodeJSONStringSliceExact(raw json.RawMessage) ([]string, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, false
	}
	out := make([]string, len(rawItems))
	for i, item := range rawItems {
		s, ok := DecodeJSONStringExact(item)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

// MarshalCompactNoEscape encodes v as compact JSON without HTML escaping or trailing newline.
func MarshalCompactNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}
