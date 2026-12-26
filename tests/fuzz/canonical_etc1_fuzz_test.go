package fuzz_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

type strictFuzzInner struct {
	Code  int64  `json:"code"`
	Label string `json:"label"`
}

type strictFuzzPayload struct {
	Kind   string                    `json:"kind"`
	Name   string                    `json:"name"`
	Count  int64                     `json:"count"`
	Flags  uint64                    `json:"flags"`
	Active bool                      `json:"active"`
	Digest [4]byte                   `json:"digest"`
	Opt    codec.Opt[string]         `json:"opt,omitzero"`
	Items  codec.NonNilSlice[string] `json:"items"`
	Inner  *strictFuzzInner          `json:"inner,omitempty"`
}

func FuzzCanonicalETC1(f *testing.F) {
	// Seed from fixtures/parity/etc1_canonical_vectors.json & uds_wire_golden.json & s04.
	tags, versions, payloads, jsonValues := loadETC1Seeds(f)
	for i := range tags {
		var p []byte
		if i < len(payloads) {
			p = payloads[i]
		}
		var jv []byte
		if i < len(jsonValues) {
			jv = jsonValues[i]
		}
		f.Add(tags[i], versions[i], p, jv, "170141183460469231731687303715884105727")
	}
	_, udsRaw := loadUDSGoldenVectors(f)
	for _, raw := range udsRaw {
		f.Add("uds.vector", uint32(1), raw, raw, "-170141183460469231731687303715884105728")
	}
	for _, s := range loadS04Inputs(f) {
		f.Add("s04.case", uint32(2), []byte(s), []byte(s), "0")
	}

	bs40k := repeatBackslashes(40000)
	seeds := []struct {
		tag     string
		ver     uint32
		payload []byte
		rawJSON []byte
		intStr  string
	}{
		{"", 0, nil, []byte(`{}`), ""},
		{"test.primitive", 1, []byte{}, []byte(`{"kind":"k","name":"ok","count":-1,"flags":1,"active":true,"digest":[1,2,3,4],"items":[]}`), "0"},
		{"test.primitive", 2, []byte{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff}, []byte(`{"kind":"k","name":"中文<>&","count":9223372036854775807,"flags":18446744073709551615,"active":false,"digest":[0,1,2,255],"opt":null,"items":["a","b"],"inner":{"code":-9223372036854775808,"label":"x"}}`), "-1"},
		{"source_payload_fingerprint", math.MaxUint32, []byte("EverTrace streaming payload: 中文记忆检索 0123456789"), []byte(`{"name":"a","name":"b"}`), "4294967295"},
		{"evertrace.protected_secret", 2, []byte("api_key=[REDACTED]\x00\xff"), []byte(`{"name":"\uD800"}`), "9223372036854775807"},
		{"nested.schema", 42, []byte(bs40k), []byte(`{"name":"` + bs40k + `"}`), "-9223372036854775808"},
		{"utf8.invalid", 1, []byte{0xff, 0xfe, 0x80}, []byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}, "170141183460469231731687303715884105727"},
		{"int128.overflow", 1, []byte("x"), []byte(`{"kind":"a","body":{"nested":1}} extra`), "170141183460469231731687303715884105728"},
		{"int128.underflow", 1, []byte("x"), []byte(`{"Name":"case_mismatch"}`), "-170141183460469231731687303715884105729"},
		{"nested.dup", 1, []byte("x"), []byte(`{"inner":{"code":1,"code":2}}`), "18446744073709551615"},
		{"adjacent.ok", 1, []byte("x"), []byte(`{"kind":"text","body":"\"quoted\" \uD83D\uDE00"}`), "-0"},
	}
	for _, s := range seeds {
		f.Add(s.tag, s.ver, s.payload, s.rawJSON, s.intStr)
	}

	hmacKey := []byte("evertrace-fuzz-etc1-hmac-key-0123")
	twoPow128 := new(big.Int).Lsh(big.NewInt(1), 128)
	twoPow127 := new(big.Int).Lsh(big.NewInt(1), 127)

	f.Fuzz(func(t *testing.T, schemaTag string, schemaVersion uint32, payload []byte, rawJSON []byte, intStr string) {
		// 1. ParseInt128 + two's-complement round-trip against math/big.
		if parsed, err := canonical.ParseInt128(intStr); err == nil {
			b := parsed.Bytes()
			gotBig := new(big.Int).SetBytes(b[:])
			if b[0]&0x80 != 0 {
				gotBig.Sub(gotBig, twoPow128)
			}
			wantBig, ok := new(big.Int).SetString(intStr, 10)
			if !ok || gotBig.Cmp(wantBig) != 0 {
				t.Fatalf("ParseInt128(%q) mismatch: got %s want %s", intStr, gotBig, wantBig)
			}
			if gotBig.Cmp(twoPow127) >= 0 {
				t.Fatalf("ParseInt128(%q) out of signed i128 range", intStr)
			}
		}

		// 2. ETC1 encode determinism, header framing, map key ordering invariance, SHA256 & HMAC parity.
		treeVal := buildFuzzCanonicalValue(payload, 0)
		if schemaTag == "" {
			if _, err := canonical.Encode(schemaTag, schemaVersion, treeVal); !errors.Is(err, canonical.ErrEmptySchemaTag) {
				t.Fatalf("empty schemaTag got %v, want ErrEmptySchemaTag", err)
			}
		} else {
			enc1, err := canonical.Encode(schemaTag, schemaVersion, treeVal)
			if err != nil {
				t.Fatalf("canonical.Encode failed: %v", err)
			}
			enc2, err := canonical.Encode(schemaTag, schemaVersion, treeVal)
			if err != nil || !bytes.Equal(enc1, enc2) {
				t.Fatalf("canonical.Encode nondeterministic: err=%v", err)
			}
			// Verify ETC1 header prefix: "ETC1" || u64be(len(tag)) || tag || u32be(ver).
			hdrLen := 4 + 8 + len(schemaTag) + 4
			if len(enc1) < hdrLen || string(enc1[:4]) != "ETC1" {
				t.Fatalf("invalid ETC1 header len=%d", len(enc1))
			}
			if gotTagLen := binary.BigEndian.Uint64(enc1[4:12]); gotTagLen != uint64(len(schemaTag)) {
				t.Fatalf("header tag len=%d want %d", gotTagLen, len(schemaTag))
			}
			if string(enc1[12:12+len(schemaTag)]) != schemaTag {
				t.Fatalf("header tag mismatch")
			}
			if gotVer := binary.BigEndian.Uint32(enc1[12+len(schemaTag) : hdrLen]); gotVer != schemaVersion {
				t.Fatalf("header version=%d want %d", gotVer, schemaVersion)
			}

			// SHA256 and HMACSHA256 parity.
			gotSHA, err := canonical.SHA256(schemaTag, schemaVersion, treeVal)
			if err != nil {
				t.Fatalf("canonical.SHA256 failed: %v", err)
			}
			if wantSHA := sha256.Sum256(enc1); gotSHA != wantSHA {
				t.Fatalf("SHA256 mismatch: got %x want %x", gotSHA, wantSHA)
			}
			gotHMAC, err := canonical.HMACSHA256(hmacKey, schemaTag, schemaVersion, treeVal)
			if err != nil {
				t.Fatalf("canonical.HMACSHA256 failed: %v", err)
			}
			mac := hmac.New(sha256.New, hmacKey)
			mac.Write(enc1)
			var wantHMAC [32]byte
			mac.Sum(wantHMAC[:0])
			if gotHMAC != wantHMAC {
				t.Fatalf("HMACSHA256 mismatch: got %x want %x", gotHMAC, wantHMAC)
			}

			// Duplicate map key rejection and invalid ValueKind rejection.
			dupMap := canonical.Map(canonical.Entry(schemaTag, canonical.Null()), canonical.Entry(schemaTag, canonical.Bool(true)))
			if _, err := canonical.Encode(schemaTag, schemaVersion, dupMap); !errors.Is(err, canonical.ErrDuplicateMapKey) {
				t.Fatalf("duplicate map key got %v, want ErrDuplicateMapKey", err)
			}
			if _, err := canonical.Encode(schemaTag, schemaVersion, canonical.Value{Kind: canonical.ValueKind(99)}); !errors.Is(err, canonical.ErrInvalidValue) {
				t.Fatalf("invalid ValueKind got %v, want ErrInvalidValue", err)
			}

			// 3. BytesHasher streaming vs one-shot parity AND map entry permutation invariance.
			i128Val, err := canonical.ParseInt128(intStr)
			if err != nil {
				i128Val = canonical.FromInt64(int64(schemaVersion))
			}
			streamEntries := []canonical.MapEntry{
				canonical.Entry("zzz_tail", canonical.String(intStr)),
				canonical.Entry("protected_payload", canonical.Bytes(nil)),
				canonical.Entry("aaa_head", canonical.Int(i128Val)),
				canonical.Entry("nested_tree", treeVal),
				canonical.Entry("中文_key", canonical.Bool(schemaVersion%2 == 1)),
			}
			oneShotEntries := []canonical.MapEntry{
				canonical.Entry("中文_key", canonical.Bool(schemaVersion%2 == 1)),
				canonical.Entry("nested_tree", treeVal),
				canonical.Entry("aaa_head", canonical.Int(i128Val)),
				canonical.Entry("protected_payload", canonical.Bytes(payload)),
				canonical.Entry("zzz_tail", canonical.String(intStr)),
			}
			directDigest, err := canonical.SHA256(schemaTag, schemaVersion, canonical.Map(oneShotEntries...))
			if err != nil {
				t.Fatalf("one-shot SHA256 failed: %v", err)
			}
			// Reversed map order MUST produce identical bytes and digest.
			revEntries := slices.Clone(oneShotEntries)
			slices.Reverse(revEntries)
			revDigest, err := canonical.SHA256(schemaTag, schemaVersion, canonical.Map(revEntries...))
			if err != nil || revDigest != directDigest {
				t.Fatalf("map key permutation changed digest: err=%v %x vs %x", err, revDigest, directDigest)
			}

			// Stream payload in fuzzed variable chunk sizes (including 0-byte chunks).
			h, err := canonical.NewBytesHasher(schemaTag, schemaVersion, streamEntries, "protected_payload", uint64(len(payload)))
			if err != nil {
				t.Fatalf("NewBytesHasher failed: %v", err)
			}
			// Always exercise a zero-length update before/between chunks.
			if err := h.Update(nil); err != nil {
				t.Fatalf("Update(nil) failed: %v", err)
			}
			rem := payload
			chunkStep := 0
			for len(rem) > 0 {
				var n int
				if chunkStep < len(rawJSON) {
					n = int(rawJSON[chunkStep] % 19)
				} else {
					n = len(rem)
				}
				chunkStep++
				if n > len(rem) {
					n = len(rem)
				}
				if err := h.Update(rem[:n]); err != nil {
					t.Fatalf("Update(len=%d) failed: %v", n, err)
				}
				rem = rem[n:]
				if chunkStep > 64 {
					// Drain remainder in one chunk to keep fuzz iterations O(n).
					if err := h.Update(rem); err != nil {
						t.Fatalf("Update(drain=%d) failed: %v", len(rem), err)
					}
					rem = nil
				}
			}
			streamDigest, err := h.Finish()
			if err != nil {
				t.Fatalf("BytesHasher.Finish failed: %v", err)
			}
			if streamDigest != directDigest {
				t.Fatalf("BytesHasher streaming != one-shot:\nstream: %x\ndirect: %x", streamDigest, directDigest)
			}
			// Post-finish misuse MUST fail closed.
			if err := h.Update([]byte{0}); !errors.Is(err, canonical.ErrInvalidByteStream) {
				t.Fatalf("post-finish Update got %v, want ErrInvalidByteStream", err)
			}
			if _, err := h.Finish(); !errors.Is(err, canonical.ErrInvalidByteStream) {
				t.Fatalf("second Finish got %v, want ErrInvalidByteStream", err)
			}
			// Excess byte overflow MUST fail closed.
			hOver, err := canonical.NewBytesHasher(schemaTag, schemaVersion, streamEntries, "protected_payload", uint64(len(payload)))
			if err != nil {
				t.Fatalf("NewBytesHasher(over) failed: %v", err)
			}
			if err := hOver.Update(append(slices.Clone(payload), 0xaa)); !errors.Is(err, canonical.ErrInvalidByteStream) {
				t.Fatalf("excess Update got %v, want ErrInvalidByteStream", err)
			}
			// Incomplete stream MUST fail closed when length > 0.
			if len(payload) > 0 {
				hShort, err := canonical.NewBytesHasher(schemaTag, schemaVersion, streamEntries, "protected_payload", uint64(len(payload)))
				if err != nil {
					t.Fatalf("NewBytesHasher(short) failed: %v", err)
				}
				if err := hShort.Update(payload[:len(payload)-1]); err != nil {
					t.Fatalf("short Update failed: %v", err)
				}
				if _, err := hShort.Finish(); !errors.Is(err, canonical.ErrInvalidByteStream) {
					t.Fatalf("incomplete Finish got %v, want ErrInvalidByteStream", err)
				}
			}
		}

		// 4. codec.UnmarshalStrict + MarshalCanonical + PeekTag + UnmarshalAdjacent invariants.
		var typed strictFuzzPayload
		typedErr := codec.UnmarshalStrict(rawJSON, &typed)
		var generic any
		anyErr := codec.UnmarshalStrict(rawJSON, &generic)
		_, peekErr := codec.PeekTag(rawJSON, "kind")
		adjTag, adjBody, hasAdjBody, adjErr := codec.UnmarshalAdjacent(rawJSON, "kind", "body")

		if !utf8.Valid(rawJSON) {
			if !errors.Is(typedErr, codec.ErrInvalidUTF8) {
				t.Fatalf("UnmarshalStrict(typed) on invalid UTF-8 got %v, want ErrInvalidUTF8", typedErr)
			}
			if !errors.Is(anyErr, codec.ErrInvalidUTF8) {
				t.Fatalf("UnmarshalStrict(any) on invalid UTF-8 got %v, want ErrInvalidUTF8", anyErr)
			}
			if !errors.Is(peekErr, codec.ErrInvalidUTF8) {
				t.Fatalf("PeekTag on invalid UTF-8 got %v, want ErrInvalidUTF8", peekErr)
			}
			if !errors.Is(adjErr, codec.ErrInvalidUTF8) {
				t.Fatalf("UnmarshalAdjacent on invalid UTF-8 got %v, want ErrInvalidUTF8", adjErr)
			}
		}

		if typedErr == nil {
			if !utf8.Valid(rawJSON) || !json.Valid(rawJSON) {
				t.Fatalf("UnmarshalStrict(typed) accepted invalid UTF-8 or JSON")
			}
			canon, err := codec.MarshalCanonical(typed)
			if err != nil {
				t.Fatalf("MarshalCanonical(typed) failed: %v", err)
			}
			if bytes.HasSuffix(canon, []byte{'\n'}) {
				t.Fatalf("MarshalCanonical appended trailing newline")
			}
			var roundTripped strictFuzzPayload
			if err := codec.UnmarshalStrict(canon, &roundTripped); err != nil {
				t.Fatalf("UnmarshalStrict failed on MarshalCanonical output %s: %v", canon, err)
			}
			// Normalize nil vs empty NonNilSlice (omitted slice unmarshals nil, canonicalizes to []).
			wantTyped := typed
			if wantTyped.Items == nil {
				wantTyped.Items = codec.NonNilSlice[string]{}
			}
			if !reflect.DeepEqual(wantTyped, roundTripped) {
				t.Fatalf("typed round-trip mismatch:\ngot:  %#v\nwant: %#v", roundTripped, wantTyped)
			}
			canon2, err := codec.MarshalCanonical(roundTripped)
			if err != nil || !bytes.Equal(canon, canon2) {
				t.Fatalf("non-idempotent MarshalCanonical: err=%v %s vs %s", err, canon, canon2)
			}
			// Appending a trailing token MUST be rejected by UnmarshalStrict.
			withTrail := append(append([]byte(nil), rawJSON...), ' ', '1')
			var trailDst strictFuzzPayload
			if err := codec.UnmarshalStrict(withTrail, &trailDst); !errors.Is(err, codec.ErrTrailingData) {
				t.Fatalf("UnmarshalStrict accepted trailing token: err=%v", err)
			}
		}

		if anyErr == nil {
			if !utf8.Valid(rawJSON) || !json.Valid(rawJSON) {
				t.Fatalf("UnmarshalStrict(any) accepted invalid UTF-8 or JSON")
			}
			m1, err1 := codec.MarshalCanonical(generic)
			m2, err2 := codec.MarshalCanonical(generic)
			if err1 != nil || err2 != nil || !bytes.Equal(m1, m2) {
				t.Fatalf("MarshalCanonical(any) failed or nondeterministic: %v / %v", err1, err2)
			}
			if bytes.HasSuffix(m1, []byte{'\n'}) {
				t.Fatalf("MarshalCanonical(any) appended trailing newline")
			}
		}

		if adjErr == nil {
			reAdj, err := codec.MarshalAdjacent("kind", adjTag, "body", adjBody, hasAdjBody)
			if err != nil {
				t.Fatalf("MarshalAdjacent failed: %v", err)
			}
			tag2, body2, has2, err := codec.UnmarshalAdjacent(reAdj, "kind", "body")
			if err != nil || tag2 != adjTag || has2 != hasAdjBody || (hasAdjBody && len(body2) == 0) {
				t.Fatalf("UnmarshalAdjacent round-trip failed: err=%v tag=%q/%q has=%v/%v", err, tag2, adjTag, has2, hasAdjBody)
			}
		}
	})
}

// buildFuzzCanonicalValue constructs a bounded canonical.Value tree driven by fuzz bytes
// to cover all 7 ETC1 kinds (Null, Bool, Int128, String, Bytes, Seq, Map) without unbounded recursion.
func buildFuzzCanonicalValue(src []byte, depth int) canonical.Value {
	if len(src) == 0 || depth >= 4 {
		return canonical.Bytes(src)
	}
	b := src[0]
	rest := src[1:]
	switch b % 7 {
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
		} else if len(rest) > 0 {
			hi = -int64(rest[0])
			lo = uint64(len(rest))
		}
		return canonical.Int(canonical.Int128{Hi: hi, Lo: lo})
	case 3:
		return canonical.String(string(rest))
	case 4:
		return canonical.Bytes(rest)
	case 5:
		n := min(len(rest), 4)
		items := make([]canonical.Value, n)
		for i := range n {
			items[i] = buildFuzzCanonicalValue(rest[i:], depth+1)
		}
		return canonical.Seq(items...)
	default:
		n := min(len(rest), 4)
		entries := make([]canonical.MapEntry, 0, n)
		seen := make(map[string]struct{}, n)
		for i := range n {
			k := strings.Repeat("k", i+1) + string([]byte{rest[i]})
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			entries = append(entries, canonical.Entry(k, buildFuzzCanonicalValue(rest[i:], depth+1)))
		}
		return canonical.Map(entries...)
	}
}
