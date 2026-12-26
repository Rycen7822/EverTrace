package fuzz_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/edge/jsonscan"
)

func FuzzHostwireJsonscan(f *testing.F) {
	bs40k := strings.Repeat(`\`, 40000)
	deepObj := strings.Repeat(`{"a":`, 300) + `1` + strings.Repeat(`}`, 300)
	for _, s := range []struct {
		data  []byte
		field string
		bound int
	}{
		{[]byte(``), "k", 0},
		{[]byte(`{"k":"plain","n":42,"b":true,"z":null,"arr":[1,2]}`), "k", 16},
		{[]byte(`{"type":"first","\u0074ype":"second"}`), "type", 16},
		{[]byte(`{"k":"\uD83D\uDE00"}`), "k", 4},
		{[]byte(`{"k":"\uD800"}`), "k", 16},
		{[]byte("{\"k\":\"\xff\xfe\x80\"}"), "k", 16},
		{[]byte(`{"k":"` + bs40k + `"}`), "k", 64},
		{[]byte(deepObj), "a", 64},
		{[]byte(`{"k":"unterminated`), "k", 16},
		{[]byte(`9223372036854775808`), "", 64},
		{[]byte(`true`), "k", math.MaxInt},
	} {
		f.Add(s.data, s.field, s.bound)
	}

	f.Fuzz(func(t *testing.T, data []byte, field string, maxBytes int) {
		pos := 0
		jsonscan.SkipWS(data, &pos)
		if pos < 0 || pos > len(data) {
			t.Fatalf("SkipWS out of bounds: pos=%d len=%d", pos, len(data))
		}

		strPos := pos
		if span, ok := jsonscan.ScanJSONString(data, &strPos); ok {
			if span.Start < 0 || span.End < span.Start || span.End > len(data) || strPos <= pos || strPos > len(data) {
				t.Fatalf("ScanJSONString invalid span=%+v", span)
			}
			if dec, ok := jsonscan.DecodeString(data, span); ok {
				if !utf8.ValidString(dec) {
					t.Fatalf("DecodeString produced invalid UTF-8")
				}
				if maxBytes > 0 {
					if bdec, ok := jsonscan.DecodeStringBounded(data, span, maxBytes); ok && (len(bdec) > maxBytes || bdec != dec) {
						t.Fatalf("DecodeStringBounded mismatch: len=%d max=%d", len(bdec), maxBytes)
					}
				}
			}
		}

		skipPos := pos
		_ = jsonscan.SkipJSONValue(data, &skipPos)
		if skipPos < pos || skipPos > len(data) {
			t.Fatalf("SkipJSONValue out of bounds: %d->%d len=%d", pos, skipPos, len(data))
		}

		_ = jsonscan.ScanTopLevelObject(data, func(key jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			if key.Start < 0 || key.End < key.Start || key.End > len(b) {
				t.Fatalf("ScanTopLevelObject invalid key span %+v", key)
			}
			_, _ = jsonscan.DecodeStringBounded(b, key, 64)
			return jsonscan.SkipFieldValue(b, p)
		})

		if err := jsonscan.ScanRootFieldsStrict(data, func(key jsonscan.RawStr, val []byte) error {
			if len(val) == 0 {
				t.Fatalf("ScanRootFieldsStrict empty value")
			}
			return nil
		}); err == nil && (!utf8.Valid(data) || !json.Valid(data)) {
			t.Fatalf("ScanRootFieldsStrict accepted invalid JSON/UTF-8")
		}

		if extracted, ok := jsonscan.ExtractRootStringField(data, field); ok && !utf8.ValidString(extracted) {
			t.Fatalf("ExtractRootStringField invalid UTF-8")
		}
		if s, ok := jsonscan.ParseLenientString(data); ok && !utf8.ValidString(s) {
			t.Fatalf("ParseLenientString invalid UTF-8")
		}
		_ = jsonscan.HasNonEmptyString(data)
		_ = jsonscan.IsNonEmptyArray(data)
		_, _ = jsonscan.ParseLenientBool(data)
		_, _ = jsonscan.ParseLenientInt64(data)
	})
}
