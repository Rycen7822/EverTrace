package canonical

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"testing"
)

func TestInt128Encoding(t *testing.T) {
	cases := []struct {
		name    string
		val     Int128
		wantHex string
		wantDec string
	}{
		{"zero", FromInt64(0), "00000000000000000000000000000000", "0"},
		{"one", FromInt64(1), "00000000000000000000000000000001", "1"},
		{"neg_one", FromInt64(-1), "ffffffffffffffffffffffffffffffff", "-1"},
		{"u32_max", FromUint64(math.MaxUint32), "000000000000000000000000ffffffff", "4294967295"},
		{"i64_max", FromInt64(math.MaxInt64), "00000000000000007fffffffffffffff", "9223372036854775807"},
		{"i64_min", FromInt64(math.MinInt64), "ffffffffffffffff8000000000000000", "-9223372036854775808"},
		{"u64_max", FromUint64(math.MaxUint64), "0000000000000000ffffffffffffffff", "18446744073709551615"},
		{"i128_max", Int128{Hi: math.MaxInt64, Lo: math.MaxUint64}, "7fffffffffffffffffffffffffffffff", "170141183460469231731687303715884105727"},
		{"i128_min", Int128{Hi: math.MinInt64, Lo: 0}, "80000000000000000000000000000000", "-170141183460469231731687303715884105728"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.val.Bytes()
			if got := hex.EncodeToString(b[:]); got != tc.wantHex {
				t.Fatalf("bytes: got %s, want %s", got, tc.wantHex)
			}
			if got := tc.val.decimal(); got != tc.wantDec {
				t.Fatalf("decimal: got %s, want %s", got, tc.wantDec)
			}
		})
	}
}

func TestEncodeHashAndErrors(t *testing.T) {
	if _, err := Encode("", 1, Null()); !errors.Is(err, ErrEmptySchemaTag) {
		t.Fatalf("empty tag got %v, want ErrEmptySchemaTag", err)
	}
	dup := Map(Entry("a", Int64(1)), Entry("a", Int64(2)))
	if _, err := Encode("test", 1, dup); !errors.Is(err, ErrDuplicateMapKey) {
		t.Fatalf("dup map got %v, want ErrDuplicateMapKey", err)
	}
	if _, err := Encode("test", 1, Value{Kind: 99}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("bad kind got %v, want ErrInvalidValue", err)
	}

	val := Map(
		Entry("z", Int64(1)),
		Entry("a", Int64(2)),
		Entry("B", Int64(3)),
		Entry("中文", String("utf8<&>")),
		Entry("aa", Bool(false)),
		Entry("", Null()),
		Entry("raw", Bytes([]byte{0xde, 0xad})),
	)
	got, err := Encode("test.primitive", 2, val)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	want := `{"schema_tag":"test.primitive","schema_version":2,"value":{"":null,"B":3,"a":2,"aa":false,"raw":{"$b":"dead"},"z":1,"中文":"utf8<&>"}}`
	if string(got) != want {
		t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", got, want)
	}

	got2, err := Encode("test.primitive", 2, val)
	if err != nil || !bytes.Equal(got, got2) {
		t.Fatalf("Encode nondeterministic: err=%v", err)
	}

	sum, err := SHA256("test.primitive", 2, val)
	if err != nil || sum != sha256.Sum256(got) {
		t.Fatalf("SHA256 mismatch: err=%v", err)
	}

	key := []byte("secret-key")
	gotMac, err := HMACSHA256(key, "test.primitive", 2, val)
	if err != nil {
		t.Fatalf("HMACSHA256: %v", err)
	}
	m := hmac.New(sha256.New, key)
	m.Write(got)
	var wantMac [32]byte
	m.Sum(wantMac[:0])
	if gotMac != wantMac {
		t.Fatalf("HMACSHA256 mismatch: got %x want %x", gotMac, wantMac)
	}
}

func TestBytesHasherErrorsAndParity(t *testing.T) {
	payload := []byte("EverTrace streaming payload: 中文记忆检索 0123456789\x00\xff")
	entries := []MapEntry{
		Entry("canonicalization_version", Int64(1)),
		Entry("protected_payload", Bytes(nil)),
		Entry("protected_secret_digest", Null()),
	}
	direct, err := SHA256("source_payload_fingerprint", 1, Map(
		Entry("canonicalization_version", Int64(1)),
		Entry("protected_payload", Bytes(payload)),
		Entry("protected_secret_digest", Null()),
	))
	if err != nil {
		t.Fatalf("direct SHA256: %v", err)
	}

	h, err := NewBytesHasher("source_payload_fingerprint", 1, entries, "protected_payload", uint64(len(payload)))
	if err != nil {
		t.Fatalf("NewBytesHasher: %v", err)
	}
	rem := payload
	for _, n := range []int{1, 0, 5, 13, 7, 32, len(payload)} {
		end := min(n, len(rem))
		if err := h.Update(rem[:end]); err != nil {
			t.Fatalf("Update: %v", err)
		}
		rem = rem[end:]
	}
	got, err := h.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got != direct {
		t.Fatalf("streaming mismatch: got %x want %x", got, direct)
	}

	if _, err := NewBytesHasher("tag", 1, entries, "missing", 1); !errors.Is(err, ErrInvalidByteStream) {
		t.Fatalf("missing field got %v", err)
	}
	badEntries := []MapEntry{Entry("f", Bytes([]byte{1}))}
	if _, err := NewBytesHasher("tag", 1, badEntries, "f", 1); !errors.Is(err, ErrInvalidByteStream) {
		t.Fatalf("non-empty bytes got %v", err)
	}
	h2, err := NewBytesHasher("tag", 1, []MapEntry{Entry("f", Bytes(nil))}, "f", 4)
	if err != nil {
		t.Fatalf("NewBytesHasher: %v", err)
	}
	if err := h2.Update([]byte("ab")); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, err := h2.Finish(); !errors.Is(err, ErrInvalidByteStream) {
		t.Fatalf("incomplete Finish got %v", err)
	}
	if err := h2.Update([]byte("cde")); !errors.Is(err, ErrInvalidByteStream) {
		t.Fatalf("excess Update got %v", err)
	}
}
