package jsonscan_test

import (
	"errors"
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
