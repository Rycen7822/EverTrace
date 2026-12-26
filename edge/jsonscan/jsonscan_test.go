package jsonscan_test

import (
	"strings"
	"testing"

	"evertrace/edge/jsonscan"
)

func TestCursorScanStringsValuesAndTopLevelObject(t *testing.T) {
	raw := []byte(` { "a" : "plain" , "b" : "esc\n\"x\uD83D\uDE00" , "c" : {"k":[1,true,"z"]} , "d" : 42 } `)
	pos := 0
	jsonscan.SkipWS(raw, &pos)
	if raw[pos] != '{' {
		t.Fatalf("expected '{', got %q", raw[pos])
	}
	pos++
	nextStr := func() jsonscan.RawStr {
		t.Helper()
		jsonscan.SkipWS(raw, &pos)
		sp, ok := jsonscan.ScanJSONString(raw, &pos)
		if !ok {
			t.Fatalf("ScanJSONString failed at %d", pos)
		}
		return sp
	}
	skipSep := func() { jsonscan.SkipWS(raw, &pos); pos++ }

	keyA := nextStr()
	skipSep()
	valA := nextStr()
	if keyA.Escaped || string(keyA.RawSlice(raw)) != "a" || valA.Escaped {
		t.Fatalf("unexpected keyA/valA: %+v %+v", keyA, valA)
	}
	if sA, ok := jsonscan.DecodeString(raw, valA); !ok || sA != "plain" {
		t.Fatalf("DecodeString valA = (%q, %v)", sA, ok)
	}
	skipSep()
	_ = nextStr()
	skipSep()
	valB := nextStr()
	if !valB.Escaped {
		t.Fatalf("expected escaped valB: %+v", valB)
	}
	if sB, ok := jsonscan.DecodeString(raw, valB); !ok || sB != "esc\n\"x😀" {
		t.Fatalf("DecodeString valB = (%q, %v)", sB, ok)
	}
	if _, ok := jsonscan.DecodeStringBounded(raw, valB, 4); ok {
		t.Fatal("expected bounded decode to fail when exceeding maxBytes")
	}

	for _, bad := range [][]byte{[]byte(`"\uD800"`), []byte(`"\uDC00"`), []byte(`"\uD800\u0041"`), []byte("\"a\x01b\""), []byte(`"\x20"`)} {
		p := 0
		if span, ok := jsonscan.ScanJSONString(bad, &p); ok {
			if _, decOK := jsonscan.DecodeString(bad, span); decOK {
				t.Fatalf("expected invalid string %q to fail DecodeString", bad)
			}
		}
	}

	for _, tc := range []struct {
		in   string
		want jsonscan.ScanOutcome
		n    int
	}{
		{`{"a":1,"b":"x"}`, jsonscan.ScanClosed, 2},
		{`{}`, jsonscan.ScanClosed, 0},
		{`{"a":1,"b":"unterminated`, jsonscan.ScanStopped, 2},
		{`{"a":1,`, jsonscan.ScanTruncated, 1},
		{`{"a":1 "b":2}`, jsonscan.ScanMalformed, 1},
		{`{"a":1,}`, jsonscan.ScanMalformed, 1},
		{`{"a":1} extra`, jsonscan.ScanMalformed, 1},
	} {
		count := 0
		got := jsonscan.ScanTopLevelObject([]byte(tc.in), func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			count++
			return jsonscan.SkipFieldValue(b, p)
		})
		if got != tc.want || count != tc.n {
			t.Fatalf("ScanTopLevelObject(%q) = (%v, %d), want (%v, %d)", tc.in, got, count, tc.want, tc.n)
		}
	}
}

func TestExtractRootStringFieldAndLenientParsers(t *testing.T) {
	if got, ok := jsonscan.ExtractRootStringField([]byte(`{"skip":{"big":[1,2,3]},"created_at":"2026-12-08T09:00:00Z"}`), "created_at"); !ok || got != "2026-12-08T09:00:00Z" {
		t.Fatalf("ExtractRootStringField = (%q, %v)", got, ok)
	}
	if got, ok := jsonscan.ExtractRootStringField([]byte(`{"type":"first","\u0074ype":"second"}`), "type"); !ok || got != "second" {
		t.Fatalf("escaped/duplicate key = (%q, %v)", got, ok)
	}
	for _, tc := range []struct{ raw, key string }{
		{`{"type":"first","type":123}`, "type"},
		{`{"created_at":"2026-12-08T09:00:00Z"} extra`, "created_at"},
		{"\xef\xbb\xbf" + `{"created_at":"2026-12-08T09:00:00Z"}`, "created_at"},
		{`{"bad":[1,],"created_at":"2026-12-08T09:00:00Z"}`, "created_at"},
		{`{"created_at":123}`, "created_at"},
		{`{"created_at":"truncated`, "created_at"},
	} {
		if _, ok := jsonscan.ExtractRootStringField([]byte(tc.raw), tc.key); ok {
			t.Fatalf("expected failure for %q", tc.raw)
		}
	}

	if !jsonscan.HasNonEmptyString([]byte(`"  ok  "`)) || jsonscan.HasNonEmptyString([]byte(`"   \t\n"`)) || jsonscan.HasNonEmptyString([]byte(`123`)) ||
		!jsonscan.IsNonEmptyArray([]byte(`[1, 2]`)) || jsonscan.IsNonEmptyArray([]byte(`[]`)) || jsonscan.IsNonEmptyArray([]byte(`{}`)) {
		t.Fatal("HasNonEmptyString / IsNonEmptyArray check failed")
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

func TestExactJSONObjectPrefixAndMarshalHelpers(t *testing.T) {
	dup := []byte(`{"k":"first","k":"second"}`)
	if fields, err := jsonscan.DecodeExactJSONObject(dup); err != nil {
		t.Fatalf("DecodeExactJSONObject(dup) failed: %v", err)
	} else if s, ok := jsonscan.DecodeJSONStringExact(fields["k"]); !ok || s != "second" {
		t.Fatalf("DecodeJSONStringExact = (%q, %v)", s, ok)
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

	for _, tc := range []struct {
		raw   string
		cap   int
		want  string
		trunc bool
	}{
		{`"ab中cd"`, 4, "ab", true},
		{`"a\nb\uD83D\uDE00z"`, 4, "a\nb", true},
		{`"ok"`, 10, "ok", false},
		{`""`, 0, "", false},
		{`"abc"`, 0, "", true},
		{`"\n\uD83D\uDE00"`, 0, "", true},
	} {
		if s, trunc, ok := jsonscan.DecodeStringPrefix([]byte(tc.raw), tc.cap); !ok || trunc != tc.trunc || s != tc.want {
			t.Fatalf("DecodeStringPrefix(%s, %d) = (%q, %v, %v), want (%q, %v, true)", tc.raw, tc.cap, s, trunc, ok, tc.want, tc.trunc)
		}
	}

	if enc, err := jsonscan.MarshalCompactNoEscape(map[string]string{"expr": "a < b && c > d"}); err != nil || string(enc) != `{"expr":"a < b && c > d"}` {
		t.Fatalf("MarshalCompactNoEscape = (%q, %v)", enc, err)
	}
}

func TestDecodeStringPrefixAndExactRejectInvalidInputs(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("\"hello\xffworld\""), []byte("\"a\x00b\""), []byte("\"a\x1fb\""), []byte("\"a\nb\""),
		[]byte(`"foo"bar"`), []byte(`"foo\n"bar"`), []byte(`"foo\"bar""`), []byte(`"foo\"`),
		[]byte(`"\qinvalid"`), []byte(`"abc\qdef"`), []byte(`"\uD800"`), []byte(`"\uDC00"`),
		[]byte(`"\uD800\u0041"`), []byte(`"ok" `),
	} {
		for _, capBytes := range []int{0, 2, 16} {
			if s, trunc, ok := jsonscan.DecodeStringPrefix(raw, capBytes); ok {
				t.Errorf("DecodeStringPrefix(%q, %d) = (%q, %v, true), want ok=false", raw, capBytes, s, trunc)
			}
		}
	}
	if _, _, ok := jsonscan.DecodeStringPrefix([]byte(`"ok"`), -1); ok {
		t.Fatal("DecodeStringPrefix with negative maxDecoded must fail")
	}

	for _, rawObj := range [][]byte{
		[]byte("{\"k\":\"bad\xffbyte\"}"), []byte("{\"bad\xffkey\":\"v\"}"), []byte("{\"k\":\"ok\"}\xff"),
	} {
		if _, err := jsonscan.DecodeExactJSONObject(rawObj); err == nil {
			t.Errorf("DecodeExactJSONObject(%q) succeeded", rawObj)
		}
		if _, err := jsonscan.DecodeUniqueJSONObject(rawObj); err == nil {
			t.Errorf("DecodeUniqueJSONObject(%q) succeeded", rawObj)
		}
	}
	badStr := []byte("\"bad\xffbyte\"")
	if _, ok := jsonscan.DecodeJSONStringExact(badStr); ok {
		t.Fatal("DecodeJSONStringExact accepted invalid UTF-8")
	}
	if _, ok := jsonscan.DecodeJSONOptStringExact(badStr); ok {
		t.Fatal("DecodeJSONOptStringExact accepted invalid UTF-8")
	}
	if _, ok := jsonscan.DecodeJSONStringSliceExact([]byte("[\"ok\",\"bad\xffbyte\"]")); ok {
		t.Fatal("DecodeJSONStringSliceExact accepted invalid UTF-8")
	}
	fields, err := jsonscan.DecodeExactJSONObject([]byte(`{"k":"ok中😀"}`))
	if err != nil {
		t.Fatalf("DecodeExactJSONObject(valid): %v", err)
	}
	if s, ok := jsonscan.DecodeJSONStringExact(fields["k"]); !ok || s != "ok中😀" {
		t.Fatalf("DecodeJSONStringExact(valid) = (%q, %v)", s, ok)
	}
}

func TestSkipJSONValueBracketMatchingAndDepthBound(t *testing.T) {
	skipAll := func(in []byte) jsonscan.ScanOutcome {
		return jsonscan.ScanTopLevelObject(in, func(_ jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			return jsonscan.SkipFieldValue(b, p)
		})
	}
	for _, bad := range [][]byte{[]byte(`[1,2}`), []byte(`{"a":1]`), []byte(`{[}]`), []byte(`[{"a":[1,2}}]`)} {
		pos := 0
		if jsonscan.SkipJSONValue(bad, &pos) || pos >= len(bad) {
			t.Errorf("SkipJSONValue(%q) bad result pos=%d/%d", bad, pos, len(bad))
		}
	}
	for _, malformedObj := range [][]byte{[]byte(`{"x":[1,2},"hook_event_name":"PreToolUse"}`), []byte(`{"x":[1,2}`), []byte(`{"x":{[}]}`)} {
		if got := skipAll(malformedObj); got != jsonscan.ScanMalformed {
			t.Errorf("ScanTopLevelObject(%q) = %v, want ScanMalformed", malformedObj, got)
		}
	}

	for _, valid := range [][]byte{
		[]byte(`{"a":"[not}mismatched]","b":[1,{"c":"{["}]}`),
		[]byte(strings.Repeat("[", jsonscan.MaxNestingDepth) + "1" + strings.Repeat("]", jsonscan.MaxNestingDepth)),
	} {
		pos := 0
		if !jsonscan.SkipJSONValue(valid, &pos) || pos != len(valid) {
			t.Fatalf("SkipJSONValue(%d bytes) failed at pos=%d", len(valid), pos)
		}
	}
	overLimit := []byte(strings.Repeat("[", jsonscan.MaxNestingDepth+1) + "1" + strings.Repeat("]", jsonscan.MaxNestingDepth+1))
	pos := 0
	if jsonscan.SkipJSONValue(overLimit, &pos) || pos >= len(overLimit) {
		t.Fatalf("SkipJSONValue over MaxNestingDepth bad result pos=%d/%d", pos, len(overLimit))
	}
	if got := skipAll(append(append([]byte(`{"x":`), overLimit...), '}')); got != jsonscan.ScanMalformed {
		t.Fatalf("ScanTopLevelObject over MaxNestingDepth = %v, want ScanMalformed", got)
	}
	if got := skipAll([]byte(`{"x":[1,2`)); got != jsonscan.ScanStopped {
		t.Fatalf("ScanTopLevelObject(truncated) = %v, want ScanStopped", got)
	}
}
