package jsonscan

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxNestingDepth = 256

var ErrMalformedJSON = errors.New("jsonscan: malformed JSON")

type RawStr struct {
	Start   int
	End     int
	Escaped bool
}

func (s RawStr) RawSlice(data []byte) []byte { return data[s.Start:s.End] }

type ScanOutcome uint8

const (
	ScanClosed ScanOutcome = iota
	ScanStopped
	ScanTruncated
	ScanMalformed
)

type FieldStep uint8

const (
	StepContinue FieldStep = iota
	StepStop
	StepAbort
)

func trimJSONWS(b []byte) []byte { return bytes.Trim(b, " \t\n\r") }

func isJSONWS(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

func SkipWS(data []byte, pos *int) {
	i := *pos
	for i < len(data) && isJSONWS(data[i]) {
		i++
	}
	*pos = i
}

// ScanJSONString scans a quoted JSON string at data[*pos]=='"', advancing *pos past '"' on success
// or to the failure offset (len(data) if truncated).
func ScanJSONString(data []byte, pos *int) (RawStr, bool) {
	i := *pos
	if i < 0 || i >= len(data) || data[i] != '"' {
		return RawStr{}, false
	}
	start := i + 1
	i = start
	escaped := false
	for i < len(data) {
		switch data[i] {
		case '"':
			*pos = i + 1
			return RawStr{Start: start, End: i, Escaped: escaped}, true
		case '\\':
			escaped = true
			i += 2
			if i > len(data) {
				*pos = len(data)
				return RawStr{}, false
			}
		default:
			i++
		}
	}
	*pos = len(data)
	return RawStr{}, false
}

func DecodeString(data []byte, span RawStr) (string, bool) {
	return DecodeStringBounded(data, span, 0)
}

func DecodeStringBounded(data []byte, span RawStr, maxBytes int) (string, bool) {
	if span.Start < 0 || span.End < span.Start || span.End > len(data) {
		return "", false
	}
	var quoted []byte
	if span.Start > 0 && span.End < len(data) && data[span.Start-1] == '"' && data[span.End] == '"' {
		quoted = data[span.Start-1 : span.End+1]
	} else {
		inner := data[span.Start:span.End]
		quoted = make([]byte, len(inner)+2)
		quoted[0], quoted[len(quoted)-1] = '"', '"'
		copy(quoted[1:], inner)
	}
	out, err := jsontext.AppendUnquote(nil, quoted)
	if err != nil || (maxBytes > 0 && len(out) > maxBytes) {
		return "", false
	}
	return string(out), true
}

func DecodeStringPrefix(raw []byte, maxDecoded int) (string, bool, bool) {
	if maxDecoded < 0 {
		return "", false, false
	}
	out, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return "", false, false
	}
	if len(out) <= maxDecoded {
		return string(out), false, true
	}
	end := maxDecoded
	for end > 0 && !utf8.RuneStart(out[end]) {
		end--
	}
	return string(out[:end]), true, true
}

func SkipJSONValue(data []byte, pos *int) bool {
	if *pos < 0 || *pos >= len(data) || isJSONWS(data[*pos]) {
		return false
	}
	base := *pos
	dec := jsontext.NewDecoder(bytes.NewReader(data[base:]), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
	for {
		if _, err := dec.ReadToken(); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				*pos = len(data)
			}
			return false
		}
		if dec.StackDepth() > MaxNestingDepth {
			return false
		}
		if dec.StackDepth() == 0 {
			*pos = base + int(dec.InputOffset())
			return true
		}
	}
}

func SkipFieldValue(data []byte, pos *int) FieldStep {
	if SkipJSONValue(data, pos) {
		return StepContinue
	}
	if *pos >= len(data) {
		return StepStop
	}
	return StepAbort
}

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

// ExtractRootStringField extracts a top-level string field strictly
// (last duplicate key wins, including non-string overriding earlier string).
func ExtractRootStringField(data []byte, field string) (string, bool) {
	var (
		foundVal []byte
		found    bool
	)
	err := ScanRootFieldsStrict(data, func(key RawStr, val []byte) error {
		matched := false
		if !key.Escaped {
			matched = string(data[key.Start:key.End]) == field
		} else if decoded, ok := DecodeStringBounded(data, key, len(field)+4); ok {
			matched = decoded == field
		}
		if matched {
			foundVal = val
			found = len(val) >= 2 && val[0] == '"'
		}
		return nil
	})
	if err != nil || !found {
		return "", false
	}
	return ParseLenientString(foundVal)
}

func ScanRootFieldsStrict(data []byte, onField func(key RawStr, val []byte) error) error {
	if !utf8.Valid(data) {
		return ErrMalformedJSON
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return ErrMalformedJSON
	}
	for dec.PeekKind() != '}' {
		keyRaw, err := dec.ReadValue()
		if err != nil || keyRaw.Kind() != '"' {
			return ErrMalformedJSON
		}
		keyEnd := int(dec.InputOffset())
		keyStart := keyEnd - len(keyRaw)
		keySpan := RawStr{
			Start:   keyStart + 1,
			End:     keyEnd - 1,
			Escaped: bytes.IndexByte(keyRaw, '\\') >= 0,
		}
		valRaw, err := dec.ReadValue()
		if err != nil {
			return ErrMalformedJSON
		}
		valEnd := int(dec.InputOffset())
		valStart := valEnd - len(valRaw)
		if err := onField(keySpan, data[valStart:valEnd]); err != nil {
			return err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return ErrMalformedJSON
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return ErrMalformedJSON
	}
	return nil
}

func ParseLenientString(val []byte) (string, bool) {
	trimmed := trimJSONWS(val)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	out, err := jsontext.AppendUnquote(nil, trimmed)
	if err != nil {
		return "", false
	}
	return string(out), true
}

func HasNonEmptyString(val []byte) bool {
	s, ok := ParseLenientString(val)
	return ok && strings.TrimSpace(s) != ""
}

func IsNonEmptyArray(val []byte) bool {
	if !utf8.Valid(val) {
		return false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(val), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '[' || dec.PeekKind() == ']' {
		return false
	}
	for dec.PeekKind() != ']' {
		if err := dec.SkipValue(); err != nil {
			return false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	_, err = dec.ReadToken()
	return errors.Is(err, io.EOF)
}

func ParseLenientBool(val []byte) (bool, bool) {
	switch string(trimJSONWS(val)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func ParseLenientInt64(val []byte) (int64, bool) {
	trimmed := trimJSONWS(val)
	if len(trimmed) == 0 || bytes.IndexAny(trimmed, ".eE") >= 0 {
		return 0, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '0' {
		return 0, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return 0, false
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	return n, err == nil
}

func DecodeExactJSONObject(data []byte) (map[string]json.RawMessage, error) {
	return decodeJSONObject(data, false)
}

func DecodeUniqueJSONObject(data []byte) (map[string]json.RawMessage, error) {
	return decodeJSONObject(data, true)
}

func decodeJSONObject(data []byte, rejectDups bool) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, ErrMalformedJSON
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(!rejectDups), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return nil, ErrMalformedJSON
	}
	fields := make(map[string]json.RawMessage)
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return nil, ErrMalformedJSON
		}
		key := keyTok.String()
		rawVal, err := dec.ReadValue()
		if err != nil {
			return nil, ErrMalformedJSON
		}
		fields[key] = append(json.RawMessage(nil), rawVal...)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, ErrMalformedJSON
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, ErrMalformedJSON
	}
	return fields, nil
}

func DecodeJSONStringExact(raw json.RawMessage) (string, bool) {
	return ParseLenientString(raw)
}

func DecodeJSONOptStringExact(raw json.RawMessage) (*string, bool) {
	trimmed := trimJSONWS(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	s, ok := ParseLenientString(trimmed)
	if !ok {
		return nil, false
	}
	return &s, true
}

func DecodeJSONStringSliceExact(raw json.RawMessage) ([]string, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowInvalidUTF8(false))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '[' {
		return nil, false
	}
	out := make([]string, 0)
	for dec.PeekKind() != ']' {
		item, err := dec.ReadToken()
		if err != nil || item.Kind() != '"' {
			return nil, false
		}
		out = append(out, item.String())
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return out, true
}

func MarshalCompactNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}
