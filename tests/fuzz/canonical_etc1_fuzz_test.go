package fuzz_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/core/canonical"
	"evertrace/core/codec"
)

type strictFuzzPayload struct {
	Kind   string                    `json:"kind"`
	Name   string                    `json:"name"`
	Count  int64                     `json:"count"`
	Flags  uint64                    `json:"flags"`
	Active bool                      `json:"active"`
	Opt    codec.Opt[string]         `json:"opt,omitzero"`
	Items  codec.NonNilSlice[string] `json:"items"`
}

func FuzzCanonicalETC1(f *testing.F) {
	bs40k := strings.Repeat(`\`, 40000)
	for _, s := range []struct {
		tag     string
		ver     uint32
		payload []byte
		rawJSON []byte
	}{
		{"", 0, nil, []byte(`{}`)},
		{"test.primitive", 1, []byte{}, []byte(`{"kind":"k","name":"ok","count":-1,"flags":1,"active":true,"items":[]}`)},
		{
			"source_payload", math.MaxUint32, []byte("中文记忆检索\x00\xff"),
			[]byte(`{"kind":"k","name":"中文<>&","count":9223372036854775807,"flags":18446744073709551615,"active":false,"opt":null,"items":["a"]}`),
		},
		{"nested.schema", 2, []byte(bs40k), []byte(`{"name":"` + bs40k + `"}`)},
		{"utf8.invalid", 1, []byte{0xff, 0xfe, 0x80}, []byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}},
		{"adjacent.ok", 1, []byte("x"), []byte(`{"kind":"text","body":"\"quoted\" \uD83D\uDE00"}`)},
	} {
		f.Add(s.tag, s.ver, s.payload, s.rawJSON)
	}

	f.Fuzz(func(t *testing.T, schemaTag string, schemaVersion uint32, payload []byte, rawJSON []byte) {
		treeVal := buildFuzzCanonicalValue(payload, 0)
		if schemaTag != "" {
			enc1, err := canonical.Encode(schemaTag, schemaVersion, treeVal)
			if err != nil {
				t.Fatalf("canonical.Encode: %v", err)
			}
			enc2, err := canonical.Encode(schemaTag, schemaVersion, treeVal)
			if err != nil || !bytes.Equal(enc1, enc2) {
				t.Fatalf("canonical.Encode nondeterministic: err=%v", err)
			}
			gotSHA, err := canonical.SHA256(schemaTag, schemaVersion, treeVal)
			if err != nil || gotSHA != sha256.Sum256(enc1) {
				t.Fatalf("canonical.SHA256 mismatch: err=%v", err)
			}

			entries := []canonical.MapEntry{
				canonical.Entry("aaa", canonical.Int(canonical.FromInt64(int64(schemaVersion)))),
				canonical.Entry("protected_payload", canonical.Bytes(payload)),
				canonical.Entry("tree", treeVal),
			}
			directDigest, err := canonical.SHA256(schemaTag, schemaVersion, canonical.Map(entries...))
			if err != nil {
				t.Fatalf("one-shot SHA256: %v", err)
			}
			streamEntries := slices.Clone(entries)
			streamEntries[1] = canonical.Entry("protected_payload", canonical.Bytes(nil))
			h, err := canonical.NewBytesHasher(schemaTag, schemaVersion, streamEntries, "protected_payload", uint64(len(payload)))
			if err != nil {
				t.Fatalf("NewBytesHasher: %v", err)
			}
			mid := len(payload) / 2
			if err := h.Update(payload[:mid]); err != nil {
				t.Fatalf("Update(1): %v", err)
			}
			if err := h.Update(payload[mid:]); err != nil {
				t.Fatalf("Update(2): %v", err)
			}
			if streamDigest, err := h.Finish(); err != nil || streamDigest != directDigest {
				t.Fatalf("BytesHasher streaming != one-shot: err=%v", err)
			}
		} else {
			_, _ = canonical.Encode(schemaTag, schemaVersion, treeVal)
		}

		var typed strictFuzzPayload
		if err := codec.UnmarshalStrict(rawJSON, &typed); err == nil {
			if !utf8.Valid(rawJSON) || !json.Valid(rawJSON) {
				t.Fatalf("UnmarshalStrict accepted invalid UTF-8 or JSON")
			}
			canon, err := codec.MarshalCanonical(typed)
			if err != nil {
				t.Fatalf("MarshalCanonical: %v", err)
			}
			var rt strictFuzzPayload
			if err := codec.UnmarshalStrict(canon, &rt); err != nil {
				t.Fatalf("UnmarshalStrict round-trip: %v", err)
			}
			want := typed
			if want.Items == nil {
				want.Items = codec.NonNilSlice[string]{}
			}
			if !reflect.DeepEqual(want, rt) {
				t.Fatalf("typed round-trip mismatch")
			}
		}

		if tag, body, hasBody, err := codec.UnmarshalAdjacent(rawJSON, "kind", "body"); err == nil {
			reAdj, err := codec.MarshalAdjacent("kind", tag, "body", body, hasBody)
			if err != nil {
				t.Fatalf("MarshalAdjacent: %v", err)
			}
			tag2, _, has2, err := codec.UnmarshalAdjacent(reAdj, "kind", "body")
			if err != nil || tag2 != tag || has2 != hasBody {
				t.Fatalf("UnmarshalAdjacent round-trip failed: err=%v", err)
			}
		}
	})
}

func buildFuzzCanonicalValue(src []byte, depth int) canonical.Value {
	if len(src) == 0 || depth >= 4 {
		return canonical.Bytes(src)
	}
	b, rest := src[0], src[1:]
	switch b % 6 {
	case 0:
		return canonical.Null()
	case 1:
		return canonical.Bool(b&0x08 != 0)
	case 2:
		var hi int64
		var lo uint64
		if len(rest) >= 16 {
			hi = int64(binary.BigEndian.Uint64(rest[:8]))
			lo = binary.BigEndian.Uint64(rest[8:16])
		}
		return canonical.Int(canonical.Int128{Hi: hi, Lo: lo})
	case 3:
		return canonical.String(string(rest))
	case 4:
		n := min(len(rest), 3)
		items := make([]canonical.Value, n)
		for i := range n {
			items[i] = buildFuzzCanonicalValue(rest[i:], depth+1)
		}
		return canonical.Seq(items...)
	default:
		n := min(len(rest), 3)
		entries := make([]canonical.MapEntry, 0, n)
		seen := make(map[string]struct{}, n)
		for i := range n {
			k := strings.Repeat("k", i+1) + string([]byte{rest[i]})
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				entries = append(entries, canonical.Entry(k, buildFuzzCanonicalValue(rest[i:], depth+1)))
			}
		}
		return canonical.Map(entries...)
	}
}
