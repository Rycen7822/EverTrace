package fuzz_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/hostwire/jsonscan"
)

func FuzzHostwireJsonscan(f *testing.F) {
	// Seed from parity and capture fixtures.
	_, udsRaw := loadUDSGoldenVectors(f)
	for _, raw := range udsRaw {
		f.Add(raw, "kind", 256)
		f.Add(raw, "body", 64)
	}
	for _, s := range loadS04Inputs(f) {
		f.Add([]byte(s), "api_key", 128)
	}
	protectInputs, _, _ := loadProtectGoldenInputs(f)
	for _, raw := range protectInputs {
		f.Add(raw, "api_key", 128)
	}
	for _, snap := range loadPiSnapshotJSONSeeds(f) {
		f.Add(snap, "recovery_socket_path", 256)
	}

	// Hostile & boundary seeds.
	bs40k := repeatBackslashes(40000)
	bs40kOdd := repeatBackslashes(40001)
	deepObj := strings.Repeat(`{"a":`, 300) + `1` + strings.Repeat(`}`, 300)
	deepArr := strings.Repeat(`[`, 300) + `1` + strings.Repeat(`]`, 300)

	hostileSeeds := []struct {
		data  []byte
		field string
		bound int
	}{
		{[]byte(``), "k", 0},
		{[]byte(`{}`), "", 0},
		{[]byte(`{"k":"plain","n":42,"b":true,"z":null,"arr":[1,2,3]}`), "k", 16},
		{[]byte(`{"type":"first","\u0074ype":"second"}`), "type", 16},
		{[]byte(`{"type":"first","type":123}`), "type", 16},
		{[]byte(`{"k":"\uD83D\uDE00"}`), "k", 4},
		{[]byte(`{"k":"\uD800"}`), "k", 16},
		{[]byte(`{"k":"\uDC00"}`), "k", 16},
		{[]byte(`{"k":"\uD800\u0041"}`), "k", 16},
		{[]byte(`{"k":"\uD800\uD800"}`), "k", 16},
		{[]byte(`{"k":"\u0000"}`), "k", 16},
		{[]byte("{\"k\":\"\x00\x01\x1f\"}"), "k", 16},
		{[]byte("{\"k\":\"\xff\xfe\x80\"}"), "k", 16},
		{[]byte("\xef\xbb\xbf" + `{"k":"bom"}`), "k", 16},
		{[]byte(`{"k":"` + bs40k + `"}`), "k", 64},
		{[]byte(`{"k":"` + bs40kOdd + `"}`), "k", 64},
		{[]byte(`"` + bs40k + `"`), "k", 64},
		{[]byte(`{"a":"\"\\\"\\\\\"","\"k\"":"v"}`), `"k"`, 32},
		{[]byte(deepObj), "a", 64},
		{[]byte(deepArr), "a", 64},
		{[]byte(`{"k":"v"} extra`), "k", 16},
		{[]byte(`{"k":"v",}`), "k", 16},
		{[]byte(`{"k":1 "b":2}`), "k", 16},
		{[]byte(`{"k":"unterminated`), "k", 16},
		{[]byte(`9223372036854775807`), "", 64},
		{[]byte(`-9223372036854775808`), "", 64},
		{[]byte(`9223372036854775808`), "", 64},
		{[]byte(`-9223372036854775809`), "", 64},
		{[]byte(`-0`), "", 64},
		{[]byte(`00`), "", 64},
		{[]byte(`1e309`), "", 64},
		{[]byte(`1.0`), "", 64},
		{[]byte("{\"a\":1}\n{\"b\":2}\r\n{\"c\":\"x\"}"), "a", 16},
		{[]byte(strings.Repeat("x", 1024) + "\n{\"a\":\"ok\"}"), "a", 32},
		{[]byte(`null`), "k", -1},
		{[]byte(`true`), "k", math.MaxInt},
		{[]byte(`false`), "k", 1},
	}
	for _, s := range hostileSeeds {
		f.Add(s.data, s.field, s.bound)
	}

	f.Fuzz(func(t *testing.T, data []byte, field string, maxBytes int) {
		// 1. Cursor helpers: SkipWS, ScanJSONString, DecodeString, DecodeStringBounded, SkipJSONValue, ScanOptStringField.
		pos := 0
		jsonscan.SkipWS(data, &pos)
		if pos < 0 || pos > len(data) {
			t.Fatalf("SkipWS out of bounds: pos=%d len=%d", pos, len(data))
		}

		strPos := pos
		if span, ok := jsonscan.ScanJSONString(data, &strPos); ok {
			if span.Start < 0 || span.End < span.Start || span.End > len(data) || strPos <= pos || strPos > len(data) {
				t.Fatalf("ScanJSONString invalid span=%+v pos=%d->%d len=%d", span, pos, strPos, len(data))
			}
			_ = span.RawSlice(data)
			if dec, decOK := jsonscan.DecodeString(data, span); decOK {
				if !utf8.ValidString(dec) {
					t.Fatalf("DecodeString produced invalid UTF-8: %x", dec)
				}
				if maxBytes > 0 {
					if bdec, bOK := jsonscan.DecodeStringBounded(data, span, maxBytes); bOK {
						if len(bdec) > maxBytes {
							t.Fatalf("DecodeStringBounded exceeded budget: len=%d max=%d", len(bdec), maxBytes)
						}
						if bdec != dec {
							t.Fatalf("DecodeStringBounded mismatch: got %q want %q", bdec, dec)
						}
					} else if len(dec) <= maxBytes {
						t.Fatalf("DecodeStringBounded rejected valid string within budget: len=%d max=%d", len(dec), maxBytes)
					}
				} else {
					bdec, bOK := jsonscan.DecodeStringBounded(data, span, maxBytes)
					if !bOK || bdec != dec {
						t.Fatalf("DecodeStringBounded(max<=0) mismatch: ok=%v got=%q want=%q", bOK, bdec, dec)
					}
				}
			}
		} else if strPos < pos || strPos > len(data) {
			t.Fatalf("ScanJSONString failure pos out of bounds: %d->%d len=%d", pos, strPos, len(data))
		}

		skipPos := pos
		_ = jsonscan.SkipJSONValue(data, &skipPos)
		if skipPos < pos || skipPos > len(data) {
			t.Fatalf("SkipJSONValue pos out of bounds: %d->%d len=%d", pos, skipPos, len(data))
		}

		optPos := pos
		if optVal, isNull, ok := jsonscan.ScanOptStringField(data, &optPos); ok {
			if optPos <= pos || optPos > len(data) {
				t.Fatalf("ScanOptStringField pos out of bounds: %d->%d len=%d", pos, optPos, len(data))
			}
			if !isNull && !utf8.ValidString(optVal) {
				t.Fatalf("ScanOptStringField produced invalid UTF-8: %x", optVal)
			}
		} else if optPos < pos || optPos > len(data) {
			t.Fatalf("ScanOptStringField failure pos out of bounds: %d->%d len=%d", pos, optPos, len(data))
		}

		// 2. ScanTopLevelObject structural scan.
		outcome := jsonscan.ScanTopLevelObject(data, func(key jsonscan.RawStr, b []byte, p *int) jsonscan.FieldStep {
			if key.Start < 0 || key.End < key.Start || key.End > len(b) {
				t.Fatalf("ScanTopLevelObject invalid key span %+v for len %d", key, len(b))
			}
			_, _ = jsonscan.DecodeStringBounded(b, key, 64)
			return jsonscan.SkipFieldValue(b, p)
		})
		switch outcome {
		case jsonscan.ScanClosed, jsonscan.ScanStopped, jsonscan.ScanTruncated, jsonscan.ScanMalformed:
		default:
			t.Fatalf("unexpected ScanOutcome: %v", outcome)
		}

		// 3. ScanRootFieldsStrict differential check against encoding/json.Valid.
		strictErr := jsonscan.ScanRootFieldsStrict(data, func(key jsonscan.RawStr, val []byte) error {
			if key.Start < 0 || key.End < key.Start || key.End > len(data) {
				t.Fatalf("ScanRootFieldsStrict invalid key span %+v", key)
			}
			kStr, ok := jsonscan.DecodeString(data, key)
			if !ok || !utf8.ValidString(kStr) {
				t.Fatalf("ScanRootFieldsStrict accepted undecodable key: span=%+v", key)
			}
			if len(val) == 0 {
				t.Fatalf("ScanRootFieldsStrict delivered empty value slice for key %q", kStr)
			}
			return nil
		})
		if strictErr == nil {
			if !utf8.Valid(data) {
				t.Fatalf("ScanRootFieldsStrict accepted invalid UTF-8")
			}
			if !json.Valid(data) {
				t.Fatalf("ScanRootFieldsStrict accepted input rejected by encoding/json.Valid: %q", data)
			}
		}

		// 4. ExtractRootStringField consistency with ScanRootFieldsStrict.
		if extracted, ok := jsonscan.ExtractRootStringField(data, field); ok {
			if !utf8.ValidString(extracted) {
				t.Fatalf("ExtractRootStringField produced invalid UTF-8: %x", extracted)
			}
			if strictErr != nil {
				t.Fatalf("ExtractRootStringField succeeded while ScanRootFieldsStrict failed: %v", strictErr)
			}
		}

		// 5. Lenient typed parsers.
		if s, ok := jsonscan.ParseLenientString(data); ok {
			if !utf8.ValidString(s) {
				t.Fatalf("ParseLenientString produced invalid UTF-8")
			}
			wantNonEmpty := strings.TrimSpace(s) != ""
			if got := jsonscan.HasNonEmptyString(data); got != wantNonEmpty {
				t.Fatalf("HasNonEmptyString=%v != want %v for %q", got, wantNonEmpty, s)
			}
		} else if jsonscan.HasNonEmptyString(data) {
			t.Fatalf("HasNonEmptyString true when ParseLenientString false")
		}

		if jsonscan.IsNonEmptyArray(data) {
			if !json.Valid(data) {
				t.Fatalf("IsNonEmptyArray accepted invalid JSON: %q", data)
			}
		}

		if bVal, ok := jsonscan.ParseLenientBool(data); ok {
			trimmed := strings.TrimSpace(string(data))
			if (bVal && trimmed != "true") || (!bVal && trimmed != "false") {
				t.Fatalf("ParseLenientBool(%q) = %v", data, bVal)
			}
		}

		if n, ok := jsonscan.ParseLenientInt64(data); ok {
			trimmed := strings.TrimSpace(string(data))
			if strings.ContainsAny(trimmed, ".eE") {
				t.Fatalf("ParseLenientInt64 accepted float/exp %q", trimmed)
			}
			parsed, err := strconv.ParseInt(trimmed, 10, 64)
			if err != nil || parsed != n {
				t.Fatalf("ParseLenientInt64(%q)=%d disagrees with strconv (%d, %v)", trimmed, n, parsed, err)
			}
		}

		// 6. ScanJSONL bounded line reader.
		if err := jsonscan.ScanJSONL(bytes.NewReader(data), 0, func([]byte) error { return nil }); !errors.Is(err, jsonscan.ErrLineTooLong) {
			t.Fatalf("ScanJSONL(max=0) = %v, want ErrLineTooLong", err)
		}
		lineLimit := maxBytes
		if lineLimit <= 0 {
			lineLimit = 64
		} else if lineLimit > 8192 {
			lineLimit = (lineLimit % 8192) + 1
		}
		_ = jsonscan.ScanJSONL(bytes.NewReader(data), lineLimit, func(line []byte) error {
			if len(line) > lineLimit {
				t.Fatalf("ScanJSONL delivered line len=%d > limit=%d", len(line), lineLimit)
			}
			return nil
		})
	})
}
