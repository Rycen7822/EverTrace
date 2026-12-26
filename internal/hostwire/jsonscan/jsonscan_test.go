package jsonscan_test

import (
	"errors"
	"io"
	"strings"
	"testing"

	"evertrace/internal/hostwire/jsonscan"
)

func TestCursorScanStringsValuesAndTopLevelObject(t *testing.T) {
	raw := []byte(` { "a" : "plain" , "b" : "esc\n\"x\uD83D\uDE00" , "c" : {"k":[1,true,"z"]} , "d" : 42 } `)
	pos := 0
	jsonscan.SkipWS(raw, &pos)
	if raw[pos] != '{' {
		t.Fatalf("expected '{', got %q", raw[pos])
	}
	pos++
	jsonscan.SkipWS(raw, &pos)
	keyA, ok := jsonscan.ScanJSONString(raw, &pos)
	if !ok || keyA.Escaped || string(keyA.RawSlice(raw)) != "a" {
		t.Fatalf("unexpected keyA: %+v ok=%v", keyA, ok)
	}
	jsonscan.SkipWS(raw, &pos)
	pos++ // ':'
	jsonscan.SkipWS(raw, &pos)
	valA, ok := jsonscan.ScanJSONString(raw, &pos)
	if !ok || valA.Escaped {
		t.Fatalf("unexpected valA: %+v ok=%v", valA, ok)
	}
	sA, ok := jsonscan.DecodeString(raw, valA)
	if !ok || sA != "plain" {
		t.Fatalf("DecodeString valA = (%q, %v)", sA, ok)
	}

	jsonscan.SkipWS(raw, &pos)
	pos++ // ','
	jsonscan.SkipWS(raw, &pos)
	if _, ok := jsonscan.ScanJSONString(raw, &pos); !ok {
		t.Fatal("scan key b failed")
	}
	jsonscan.SkipWS(raw, &pos)
	pos++ // ':'
	jsonscan.SkipWS(raw, &pos)
	valB, ok := jsonscan.ScanJSONString(raw, &pos)
	if !ok || !valB.Escaped {
		t.Fatalf("unexpected valB: %+v ok=%v", valB, ok)
	}
	sB, ok := jsonscan.DecodeString(raw, valB)
	if !ok || sB != "esc\n\"x😀" {
		t.Fatalf("DecodeString valB = (%q, %v), want surrogate pair decoded", sB, ok)
	}
	if _, ok := jsonscan.DecodeStringBounded(raw, valB, 4); ok {
		t.Fatal("expected bounded decode to fail when exceeding maxBytes")
	}

	// Lone surrogates and unescaped control chars rejected.
	for _, bad := range [][]byte{
		[]byte(`"\uD800"`),
		[]byte(`"\uDC00"`),
		[]byte(`"\uD800\u0041"`),
		[]byte("\"a\x01b\""),
		[]byte(`"\x20"`),
	} {
		p := 0
		span, ok := jsonscan.ScanJSONString(bad, &p)
		if ok {
			if _, decOK := jsonscan.DecodeString(bad, span); decOK {
				t.Fatalf("expected invalid string %q to fail DecodeString", bad)
			}
		}
	}

	countKeys := func(in []byte) (jsonscan.ScanOutcome, int) {
		count := 0
		outcome := jsonscan.ScanTopLevelObject(in, func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			count++
			return jsonscan.SkipFieldValue(b, p)
		})
		return outcome, count
	}
	if o, n := countKeys([]byte(`{"a":1,"b":"x"}`)); o != jsonscan.ScanClosed || n != 2 {
		t.Fatalf("closed = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{}`)); o != jsonscan.ScanClosed || n != 0 {
		t.Fatalf("empty = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{"a":1,"b":"unterminated`)); o != jsonscan.ScanStopped || n != 2 {
		t.Fatalf("unterminated str = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{"a":1,`)); o != jsonscan.ScanTruncated || n != 1 {
		t.Fatalf("truncated comma = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{"a":1 "b":2}`)); o != jsonscan.ScanMalformed || n != 1 {
		t.Fatalf("missing comma = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{"a":1,}`)); o != jsonscan.ScanMalformed || n != 1 {
		t.Fatalf("trailing comma = (%v, %d)", o, n)
	}
	if o, n := countKeys([]byte(`{"a":1} extra`)); o != jsonscan.ScanMalformed || n != 1 {
		t.Fatalf("trailing garbage = (%v, %d)", o, n)
	}
}

func TestExtractRootStringFieldAndLenientParsers(t *testing.T) {
	raw := []byte(`{"skip":{"big":[1,2,3]},"created_at":"2026-12-08T09:00:00Z"}`)
	if got, ok := jsonscan.ExtractRootStringField(raw, "created_at"); !ok || got != "2026-12-08T09:00:00Z" {
		t.Fatalf("ExtractRootStringField = (%q, %v)", got, ok)
	}
	// Escaped key name (\u0074ype == "type") and duplicate keys (last-value-wins).
	escaped := []byte(`{"type":"first","\u0074ype":"second"}`)
	if got, ok := jsonscan.ExtractRootStringField(escaped, "type"); !ok || got != "second" {
		t.Fatalf("escaped/duplicate key = (%q, %v), want second", got, ok)
	}
	// Duplicate key overwritten by non-string becomes absent.
	if _, ok := jsonscan.ExtractRootStringField([]byte(`{"type":"first","type":123}`), "type"); ok {
		t.Fatal("expected non-string duplicate override to clear string value")
	}
	// Trailing garbage & BOM & malformed nested values rejected.
	for _, bad := range [][]byte{
		[]byte(`{"created_at":"2026-12-08T09:00:00Z"} extra`),
		[]byte("\xef\xbb\xbf" + `{"created_at":"2026-12-08T09:00:00Z"}`),
		[]byte(`{"bad":[1,],"created_at":"2026-12-08T09:00:00Z"}`),
		[]byte(`{"created_at":123}`),
		[]byte(`{"created_at":"truncated`),
	} {
		if _, ok := jsonscan.ExtractRootStringField(bad, "created_at"); ok {
			t.Fatalf("expected failure for %q", bad)
		}
	}

	// Lenient typed parsers.
	if !jsonscan.HasNonEmptyString([]byte(`"  ok  "`)) {
		t.Fatal("expected HasNonEmptyString true")
	}
	if jsonscan.HasNonEmptyString([]byte(`"   \t\n"`)) || jsonscan.HasNonEmptyString([]byte(`123`)) {
		t.Fatal("expected HasNonEmptyString false")
	}
	if !jsonscan.IsNonEmptyArray([]byte(`[1, 2]`)) {
		t.Fatal("expected IsNonEmptyArray true")
	}
	if jsonscan.IsNonEmptyArray([]byte(`[]`)) || jsonscan.IsNonEmptyArray([]byte(`{}`)) {
		t.Fatal("expected IsNonEmptyArray false")
	}
	if v, ok := jsonscan.ParseLenientBool([]byte(`true`)); !ok || !v {
		t.Fatalf("ParseLenientBool = (%v, %v)", v, ok)
	}
	if _, ok := jsonscan.ParseLenientBool([]byte(`"true"`)); ok {
		t.Fatal("expected string bool rejected")
	}
	if v, ok := jsonscan.ParseLenientInt64([]byte(`1765184400000`)); !ok || v != 1765184400000 {
		t.Fatalf("ParseLenientInt64 = (%d, %v)", v, ok)
	}
	if v, ok := jsonscan.ParseLenientInt64([]byte(`-42`)); !ok || v != -42 {
		t.Fatalf("ParseLenientInt64 neg = (%d, %v)", v, ok)
	}
	if _, ok := jsonscan.ParseLenientInt64([]byte(`1.5`)); ok {
		t.Fatal("expected float rejected by ParseLenientInt64")
	}
}

func TestScanJSONLBoundedLines(t *testing.T) {
	input := "{\"a\":1}\n{\"b\":2}\r\n{\"truncated\":"
	var lines []string
	err := jsonscan.ScanJSONL(strings.NewReader(input), 64, func(line []byte) error {
		lines = append(lines, string(line))
		return nil
	})
	if err != nil {
		t.Fatalf("ScanJSONL failed: %v", err)
	}
	if len(lines) != 3 || lines[0] != `{"a":1}` || lines[1] != `{"b":2}` || lines[2] != `{"truncated":` {
		t.Fatalf("unexpected lines: %#v", lines)
	}

	oversized := strings.Repeat("x", 100) + "\n"
	err = jsonscan.ScanJSONL(strings.NewReader(oversized), 64, func([]byte) error { return nil })
	if !errors.Is(err, jsonscan.ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got %v", err)
	}
}

func TestExactJSONObjectPrefixAndMarshalHelpers(t *testing.T) {
	// Duplicate keys: DecodeExactJSONObject uses last-value-wins, DecodeUniqueJSONObject rejects.
	dup := []byte(`{"k":"first","k":"second"}`)
	if fields, err := jsonscan.DecodeExactJSONObject(dup); err != nil {
		t.Fatalf("DecodeExactJSONObject(dup) failed: %v", err)
	} else if s, ok := jsonscan.DecodeJSONStringExact(fields["k"]); !ok || s != "second" {
		t.Fatalf("DecodeJSONStringExact = (%q, %v), want second", s, ok)
	}
	if _, err := jsonscan.DecodeUniqueJSONObject(dup); err == nil {
		t.Fatal("DecodeUniqueJSONObject must reject duplicate keys")
	}
	if _, err := jsonscan.DecodeUniqueJSONObject([]byte("{\"k\":\"\xff\"}")); err == nil {
		t.Fatal("DecodeUniqueJSONObject must reject invalid UTF-8")
	}
	if _, err := jsonscan.DecodeExactJSONObject([]byte(`{"k":"v"} trailing`)); err == nil {
		t.Fatal("DecodeExactJSONObject must reject trailing tokens")
	}

	if opt, ok := jsonscan.DecodeJSONOptStringExact([]byte(` null `)); !ok || opt != nil {
		t.Fatalf("DecodeJSONOptStringExact(null) = (%v, %v)", opt, ok)
	}
	if opt, ok := jsonscan.DecodeJSONOptStringExact([]byte(`"ok"`)); !ok || opt == nil || *opt != "ok" {
		t.Fatalf("DecodeJSONOptStringExact(\"ok\") = (%v, %v)", opt, ok)
	}
	if _, ok := jsonscan.DecodeJSONOptStringExact([]byte(`123`)); ok {
		t.Fatal("DecodeJSONOptStringExact(123) must fail")
	}
	if xs, ok := jsonscan.DecodeJSONStringSliceExact([]byte(`["a","b"]`)); !ok || len(xs) != 2 || xs[0] != "a" || xs[1] != "b" {
		t.Fatalf("DecodeJSONStringSliceExact = (%#v, %v)", xs, ok)
	}
	if _, ok := jsonscan.DecodeJSONStringSliceExact([]byte(`["a",1]`)); ok {
		t.Fatal("DecodeJSONStringSliceExact non-string element must fail")
	}

	// DecodeStringPrefix: UTF-8 rune boundary + escape truncation without copying full input.
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`"ab中cd"`), 4); !ok || !trunc || s != "ab" {
		t.Fatalf("DecodeStringPrefix unescaped UTF-8 = (%q, %v, %v), want (\"ab\", true, true)", s, trunc, ok)
	}
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`"a\nb\uD83D\uDE00z"`), 4); !ok || !trunc || s != "a\nb" {
		t.Fatalf("DecodeStringPrefix escaped surrogate = (%q, %v, %v), want (\"a\\nb\", true, true)", s, trunc, ok)
	}
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`"ok"`), 10); !ok || trunc || s != "ok" {
		t.Fatalf("DecodeStringPrefix full = (%q, %v, %v), want (\"ok\", false, true)", s, trunc, ok)
	}

	// MarshalCompactNoEscape preserves '<', '>', '&' without HTML escaping or trailing newline.
	enc, err := jsonscan.MarshalCompactNoEscape(map[string]string{"expr": "a < b && c > d"})
	if err != nil || string(enc) != `{"expr":"a < b && c > d"}` {
		t.Fatalf("MarshalCompactNoEscape = (%q, %v)", enc, err)
	}
}

type repeatByteReader struct {
	b         byte
	remaining int64
	readTotal int64
}

func (r *repeatByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = r.b
	}
	r.remaining -= int64(n)
	r.readTotal += int64(n)
	return n, nil
}

func TestScanTopLevelObjectStreamLargeSkipBoundariesAndCap(t *testing.T) {
	// Place an escaped quote right across the 32 KiB stream buffer boundary inside a large skipped value.
	pad := strings.Repeat("a", 32*1024-30)
	payload := `{"big":{"nested":"` + pad + `\"still_in_string\":\"fake\",\"tool_name\":\"read\"}"},"long_key_` +
		strings.Repeat("k", 300) + `":[1,2,3],"oversized_str":"` + strings.Repeat("x", 500) +
		`","opt_null":null,"\u0074ool_name":"mcp__evertrace__evertrace"}`

	var (
		gotTool     string
		gotNull     bool
		gotTooLong  bool
		sawLongKey  bool
		fieldsCount int
	)
	outcome := jsonscan.ScanTopLevelObjectStream(
		strings.NewReader(payload), 0,
		func(key string, keyTooLong bool, s *jsonscan.TopLevelStream) jsonscan.FieldStep {
		fieldsCount++
		if keyTooLong {
			sawLongKey = true
			return s.SkipFieldValue()
		}
		switch key {
		case "oversized_str":
			_, st := s.ReadOptString(64)
			if st != jsonscan.StreamFieldTooLong {
				t.Errorf("oversized_str status = %v, want StreamFieldTooLong", st)
				return jsonscan.StepAbort
			}
			gotTooLong = true
			return jsonscan.StepContinue
		case "opt_null":
			_, st := s.ReadOptString(64)
			if st != jsonscan.StreamFieldNull {
				t.Errorf("opt_null status = %v, want StreamFieldNull", st)
				return jsonscan.StepAbort
			}
			gotNull = true
			return jsonscan.StepContinue
		case "tool_name":
			val, st := s.ReadOptString(256)
			if st != jsonscan.StreamFieldString {
				t.Errorf("tool_name status = %v, want StreamFieldString", st)
				return jsonscan.StepAbort
			}
			gotTool = val
			return jsonscan.StepContinue
		default:
			return s.SkipFieldValue()
		}
	})
	if outcome != jsonscan.ScanClosed || fieldsCount != 5 || !sawLongKey || !gotTooLong || !gotNull || gotTool != "mcp__evertrace__evertrace" {
		t.Fatalf("stream scan = (outcome=%v count=%d longKey=%v tooLong=%v null=%v tool=%q)",
			outcome, fieldsCount, sawLongKey, gotTooLong, gotNull, gotTool)
	}

	// Hard byte cap prevents unbounded reads on a 100 MiB stream.
	huge := &repeatByteReader{b: 'A', remaining: 100 << 20}
	r := io.MultiReader(
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_input":{"x":"`),
		huge,
		strings.NewReader(`"},"tool_name":"mcp__evertrace__evertrace"}`),
	)
	const capBytes int64 = 128 * 1024
	var seenEvent string
	cappedOutcome := jsonscan.ScanTopLevelObjectStream(r, capBytes, func(key string, keyTooLong bool, s *jsonscan.TopLevelStream) jsonscan.FieldStep {
		if !keyTooLong && key == "hook_event_name" {
			val, st := s.ReadOptString(64)
			if st == jsonscan.StreamFieldString {
				seenEvent = val
				return jsonscan.StepContinue
			}
			return jsonscan.StepAbort
		}
		return s.SkipFieldValue()
	})
	if cappedOutcome != jsonscan.ScanStopped || seenEvent != "PreToolUse" {
		t.Fatalf("capped stream = (%v, %q)", cappedOutcome, seenEvent)
	}
	if huge.readTotal > capBytes {
		t.Fatalf("stream read %d bytes from 100 MiB body, exceeding cap %d", huge.readTotal, capBytes)
	}

	// Malformed syntax (BOM, missing comma, trailing comma, trailing garbage) -> ScanMalformed.
	for _, bad := range []string{
		"\xef\xbb\xbf" + `{"a":1}`,
		`{"a":1 "b":2}`,
		`{"a":1,}`,
		`{"a":1} extra`,
		`[1,2]`,
	} {
		o := jsonscan.ScanTopLevelObjectStream(strings.NewReader(bad), 0, func(_ string, _ bool, s *jsonscan.TopLevelStream) jsonscan.FieldStep {
			return s.SkipFieldValue()
		})
		if o != jsonscan.ScanMalformed {
			t.Errorf("bad input %q outcome = %v, want ScanMalformed", bad, o)
		}
	}
}

func TestDecodeStringPrefixStrictValidation(t *testing.T) {
	// Valid zero-cap cases: empty string is not truncated; non-empty (escaped or not) is truncated.
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`""`), 0); !ok || trunc || s != "" {
		t.Fatalf(`DecodeStringPrefix("", 0) = (%q, %v, %v), want ("", false, true)`, s, trunc, ok)
	}
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`"abc"`), 0); !ok || !trunc || s != "" {
		t.Fatalf(`DecodeStringPrefix("abc", 0) = (%q, %v, %v), want ("", true, true)`, s, trunc, ok)
	}
	if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(`"\n\uD83D\uDE00"`), 0); !ok || !trunc || s != "" {
		t.Fatalf(`DecodeStringPrefix escaped zero-cap = (%q, %v, %v), want ("", true, true)`, s, trunc, ok)
	}

	// Reject invalid UTF-8, unescaped control bytes, interior quotes, and malformed escapes
	// regardless of whether maxDecoded is 0, smaller than the bad byte offset, or larger.
	invalidInputs := [][]byte{
		[]byte("\"hello\xffworld\""),
		[]byte("\"a\x00b\""),
		[]byte("\"a\x1fb\""),
		[]byte("\"a\nb\""),
		[]byte(`"foo"bar"`),
		[]byte(`"foo\n"bar"`),
		[]byte(`"foo\"bar""`),
		[]byte(`"foo\"`),
		[]byte(`"\qinvalid"`),
		[]byte(`"abc\qdef"`),
		[]byte(`"\uD800"`),
		[]byte(`"\uDC00"`),
		[]byte(`"\uD800\u0041"`),
		[]byte(`"ok" `),
	}
	for _, raw := range invalidInputs {
		for _, capBytes := range []int{0, 2, 16} {
			if s, trunc, ok := jsonscan.DecodeStringPrefix(raw, capBytes); ok {
				t.Errorf("DecodeStringPrefix(%q, %d) = (%q, %v, true), want ok=false", raw, capBytes, s, trunc)
			}
		}
	}
	if _, _, ok := jsonscan.DecodeStringPrefix([]byte(`"ok"`), -1); ok {
		t.Fatal("DecodeStringPrefix with negative maxDecoded must fail")
	}
}

func TestDecodeExactRejectsInvalidUTF8(t *testing.T) {
	for _, rawObj := range [][]byte{
		[]byte("{\"k\":\"bad\xffbyte\"}"),
		[]byte("{\"bad\xffkey\":\"v\"}"),
		[]byte("{\"k\":\"ok\"}\xff"),
	} {
		if _, err := jsonscan.DecodeExactJSONObject(rawObj); err == nil {
			t.Errorf("DecodeExactJSONObject(%q) succeeded, want error", rawObj)
		}
		if _, err := jsonscan.DecodeUniqueJSONObject(rawObj); err == nil {
			t.Errorf("DecodeUniqueJSONObject(%q) succeeded, want error", rawObj)
		}
	}

	badStr := []byte("\"bad\xffbyte\"")
	if s, ok := jsonscan.DecodeJSONStringExact(badStr); ok {
		t.Fatalf("DecodeJSONStringExact(%q) = (%q, true), want false", badStr, s)
	}
	if opt, ok := jsonscan.DecodeJSONOptStringExact(badStr); ok {
		t.Fatalf("DecodeJSONOptStringExact(%q) = (%v, true), want false", badStr, opt)
	}
	badSlice := []byte("[\"ok\",\"bad\xffbyte\"]")
	if xs, ok := jsonscan.DecodeJSONStringSliceExact(badSlice); ok {
		t.Fatalf("DecodeJSONStringSliceExact(%q) = (%#v, true), want false", badSlice, xs)
	}

	// Valid multi-byte UTF-8 still decodes cleanly.
	validObj := []byte(`{"k":"ok中😀"}`)
	fields, err := jsonscan.DecodeExactJSONObject(validObj)
	if err != nil {
		t.Fatalf("DecodeExactJSONObject(valid) failed: %v", err)
	}
	if s, ok := jsonscan.DecodeJSONStringExact(fields["k"]); !ok || s != "ok中😀" {
		t.Fatalf("DecodeJSONStringExact(valid) = (%q, %v), want ok中😀", s, ok)
	}
}

func TestSkipJSONValueBracketMatchingAndDepthBound(t *testing.T) {
	// Mismatched brackets must fail and leave pos < len(data) so ScanTopLevelObject reports ScanMalformed.
	for _, bad := range [][]byte{
		[]byte(`[1,2}`),
		[]byte(`{"a":1]`),
		[]byte(`{[}]`),
		[]byte(`[{"a":[1,2}}]`),
	} {
		pos := 0
		if jsonscan.SkipJSONValue(bad, &pos) {
			t.Errorf("SkipJSONValue(%q) succeeded, want false", bad)
		}
		if pos >= len(bad) {
			t.Errorf("SkipJSONValue(%q) advanced pos=%d to EOF; want pos < %d for malformed mismatch", bad, pos, len(bad))
		}
	}

	for _, malformedObj := range [][]byte{
		[]byte(`{"x":[1,2},"hook_event_name":"PreToolUse"}`),
		[]byte(`{"x":[1,2}`),
		[]byte(`{"x":{[}]}`),
	} {
		outcome := jsonscan.ScanTopLevelObject(malformedObj, func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			return jsonscan.SkipFieldValue(b, p)
		})
		if outcome != jsonscan.ScanMalformed {
			t.Errorf("ScanTopLevelObject(%q) = %v, want ScanMalformed", malformedObj, outcome)
		}
	}

	// Brackets inside strings do not confuse the delimiter stack.
	quotedBrackets := []byte(`{"a":"[not}mismatched]","b":[1,{"c":"{["}]}`)
	pos := 0
	if !jsonscan.SkipJSONValue(quotedBrackets, &pos) || pos != len(quotedBrackets) {
		t.Fatalf("SkipJSONValue(quotedBrackets) = pos %d/%d, want full match", pos, len(quotedBrackets))
	}

	// Bounded max nesting depth: MaxNestingDepth succeeds, MaxNestingDepth+1 fails closed.
	atLimit := []byte(strings.Repeat("[", jsonscan.MaxNestingDepth) + "1" + strings.Repeat("]", jsonscan.MaxNestingDepth))
	pos = 0
	if !jsonscan.SkipJSONValue(atLimit, &pos) || pos != len(atLimit) {
		t.Fatalf("SkipJSONValue at MaxNestingDepth failed: pos=%d/%d", pos, len(atLimit))
	}
	overLimit := []byte(strings.Repeat("[", jsonscan.MaxNestingDepth+1) + "1" + strings.Repeat("]", jsonscan.MaxNestingDepth+1))
	pos = 0
	if jsonscan.SkipJSONValue(overLimit, &pos) {
		t.Fatal("SkipJSONValue over MaxNestingDepth must fail")
	}
	if pos >= len(overLimit) {
		t.Fatalf("SkipJSONValue over MaxNestingDepth advanced to EOF (%d/%d)", pos, len(overLimit))
	}
	overObj := append(append([]byte(`{"x":`), overLimit...), '}')
	if outcome := jsonscan.ScanTopLevelObject(overObj, func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
		return jsonscan.SkipFieldValue(b, p)
	}); outcome != jsonscan.ScanMalformed {
		t.Fatalf("ScanTopLevelObject over MaxNestingDepth = %v, want ScanMalformed", outcome)
	}

	// Truncated containers still advance to EOF so ScanTopLevelObject returns ScanStopped.
	truncObj := []byte(`{"x":[1,2`)
	if outcome := jsonscan.ScanTopLevelObject(truncObj, func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
		return jsonscan.SkipFieldValue(b, p)
	}); outcome != jsonscan.ScanStopped {
		t.Fatalf("ScanTopLevelObject(truncated) = %v, want ScanStopped", outcome)
	}
}
