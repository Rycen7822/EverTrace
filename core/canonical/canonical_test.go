package canonical

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

var (
	minInt128Big = new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 127))
	maxInt128Big = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	twoPow128Big = new(big.Int).Lsh(big.NewInt(1), 128)
)

func parseInt128(s string) (Int128, error) {
	if s == "" {
		return Int128{}, ErrInvalidValue
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Cmp(minInt128Big) < 0 || n.Cmp(maxInt128Big) > 0 {
		return Int128{}, ErrInvalidValue
	}
	if n.Sign() < 0 {
		n.Add(n, twoPow128Big)
	}
	var buf [16]byte
	n.FillBytes(buf[:])
	return Int128{
		Hi: int64(binary.BigEndian.Uint64(buf[0:8])),
		Lo: binary.BigEndian.Uint64(buf[8:16]),
	}, nil
}

func TestInt128Encoding(t *testing.T) {
	cases := []struct {
		name string
		val  Int128
		want string
	}{
		{"zero", FromInt64(0), "00000000000000000000000000000000"},
		{"one", FromInt64(1), "00000000000000000000000000000001"},
		{"neg_one", FromInt64(-1), "ffffffffffffffffffffffffffffffff"},
		{"u32_max", FromUint64(math.MaxUint32), "000000000000000000000000ffffffff"},
		{"i64_max", FromInt64(math.MaxInt64), "00000000000000007fffffffffffffff"},
		{"i64_min", FromInt64(math.MinInt64), "ffffffffffffffff8000000000000000"},
		{"i128_max", Int128{Hi: math.MaxInt64, Lo: math.MaxUint64}, "7fffffffffffffffffffffffffffffff"},
		{"i128_min", Int128{Hi: math.MinInt64, Lo: 0}, "80000000000000000000000000000000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.val.Bytes()
			if got := hex.EncodeToString(b[:]); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEncodeAndErrors(t *testing.T) {
	if _, err := Encode("", 1, Null()); !errors.Is(err, ErrEmptySchemaTag) {
		t.Fatalf("empty tag got %v, want ErrEmptySchemaTag", err)
	}
	dup := Map(Entry("a", Int64(1)), Entry("a", Int64(2)))
	if _, err := Encode("test", 1, dup); !errors.Is(err, ErrDuplicateMapKey) {
		t.Fatalf("dup map got %v, want ErrDuplicateMapKey", err)
	}

	val := Map(
		Entry("z", Int64(1)),
		Entry("a", Int64(2)),
		Entry("B", Int64(3)),
		Entry("中文", String("utf8-after-ascii")),
		Entry("aa", Bool(false)),
		Entry("", Null()),
	)
	got, err := Encode("test.primitive", 2, val)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	wantHex := "45544331000000000000000e746573742e7072696d6974697665000000024d000000000000000600000000000000004e0000000000000001424900000000000000000000000000000003000000000000000161490000000000000000000000000000000200000000000000026161420000000000000000017a49000000000000000000000000000000010000000000000006e4b8ade69687530000000000000010757466382d61667465722d6173636969"
	if hex.EncodeToString(got) != wantHex {
		t.Fatalf("map encoding mismatch:\n got: %s\nwant: %s", hex.EncodeToString(got), wantHex)
	}
}

func TestBytesHasherErrorsAndParity(t *testing.T) {
	payload := []byte("EverTrace streaming payload: 中文记忆检索 0123456789")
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
	for _, n := range []int{1, 0, 5, 13, 7, 32} {
		end := min(n, len(payload))
		if err := h.Update(payload[:end]); err != nil {
			t.Fatalf("Update: %v", err)
		}
		payload = payload[end:]
	}
	got, err := h.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got != direct {
		t.Fatalf("streaming mismatch: got %x want %x", got, direct)
	}
	if hex.EncodeToString(got[:]) != "f25f75ebc05f39b4e9f4445671b703a6a16742f9a78bef06e69e7701a01cbe27" {
		t.Fatalf("Rust parity mismatch: got %x", got)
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

type parityFile struct {
	Primitives []struct {
		Name          string          `json:"name"`
		SchemaTag     string          `json:"schema_tag"`
		SchemaVersion uint32          `json:"schema_version"`
		Value         json.RawMessage `json:"value"`
		EncodedHex    string          `json:"encoded_hex"`
		EncodedLen    int             `json:"encoded_len"`
		SHA256Hex     string          `json:"sha256_hex"`
	} `json:"primitives"`
	HMACVectors []struct {
		Name          string          `json:"name"`
		KeyHex        string          `json:"key_hex"`
		SchemaTag     string          `json:"schema_tag"`
		SchemaVersion uint32          `json:"schema_version"`
		Value         json.RawMessage `json:"value"`
		EncodedHex    string          `json:"encoded_hex"`
		HMACSHA256Hex string          `json:"hmac_sha256_hex"`
	} `json:"hmac_sha256_vectors"`
	BytesHasherParity []struct {
		Name                    string  `json:"name"`
		SchemaTag               string  `json:"schema_tag"`
		SchemaVersion           uint32  `json:"schema_version"`
		CanonicalizationVersion int64   `json:"canonicalization_version"`
		ProtectedPayloadHex     string  `json:"protected_payload_hex"`
		ProtectedSecretDigest   *string `json:"protected_secret_digest_hex"`
		ChunkSizes              []int   `json:"chunk_sizes"`
		EncodedHex              string  `json:"encoded_hex"`
		DirectSHA256Hex         string  `json:"direct_sha256_hex"`
		OneShotSHA256Hex        string  `json:"one_shot_sha256_hex"`
		ChunkedSHA256Hex        string  `json:"chunked_sha256_hex"`
	} `json:"canonical_bytes_hasher_parity"`
}

func decodeFixtureValue(t *testing.T, raw json.RawMessage) Value {
	t.Helper()
	var probe struct {
		Type    string              `json:"type"`
		Value   json.RawMessage     `json:"value"`
		Hex     string              `json:"hex"`
		Items   []json.RawMessage   `json:"items"`
		Entries [][]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("unmarshal fixture value: %v", err)
	}
	switch probe.Type {
	case "null":
		return Null()
	case "bool":
		var b bool
		if err := json.Unmarshal(probe.Value, &b); err != nil {
			t.Fatal(err)
		}
		return Bool(b)
	case "integer":
		var s string
		if err := json.Unmarshal(probe.Value, &s); err != nil {
			t.Fatal(err)
		}
		n, err := parseInt128(s)
		if err != nil {
			t.Fatalf("parseInt128(%q): %v", s, err)
		}
		return Int(n)
	case "string":
		var s string
		if err := json.Unmarshal(probe.Value, &s); err != nil {
			t.Fatal(err)
		}
		return String(s)
	case "bytes":
		b, err := hex.DecodeString(probe.Hex)
		if err != nil {
			t.Fatal(err)
		}
		return Bytes(b)
	case "sequence":
		items := make([]Value, len(probe.Items))
		for i, item := range probe.Items {
			items[i] = decodeFixtureValue(t, item)
		}
		return Seq(items...)
	case "map":
		entries := make([]MapEntry, len(probe.Entries))
		for i, pair := range probe.Entries {
			var key string
			if err := json.Unmarshal(pair[0], &key); err != nil {
				t.Fatal(err)
			}
			entries[i] = Entry(key, decodeFixtureValue(t, pair[1]))
		}
		return Map(entries...)
	default:
		t.Fatalf("unknown fixture value type %q", probe.Type)
		return Null()
	}
}

func findParityVectorsPath() string {
	if env := os.Getenv("EVERTRACE_PARITY_VECTORS"); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env
		}
	}
	candidates := []string{
		filepath.Join("..", "..", "fixtures", "golden", "etc1_canonical_vectors.json"),
		filepath.Join("fixtures", "golden", "etc1_canonical_vectors.json"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func TestCanonicalGoldenVectors(t *testing.T) {
	path := findParityVectorsPath()
	if path == "" {
		t.Skip("fixtures/golden/etc1_canonical_vectors.json not present in workspace")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var pf parityFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}

	for _, tc := range pf.Primitives {
		t.Run("primitive/"+tc.Name, func(t *testing.T) {
			val := decodeFixtureValue(t, tc.Value)
			enc, err := Encode(tc.SchemaTag, tc.SchemaVersion, val)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if len(enc) != tc.EncodedLen {
				t.Fatalf("len=%d want %d", len(enc), tc.EncodedLen)
			}
			if got := hex.EncodeToString(enc); got != tc.EncodedHex {
				t.Fatalf("encoded mismatch:\n got: %s\nwant: %s", got, tc.EncodedHex)
			}
			sum, err := SHA256(tc.SchemaTag, tc.SchemaVersion, val)
			if err != nil {
				t.Fatalf("SHA256: %v", err)
			}
			if got := hex.EncodeToString(sum[:]); got != tc.SHA256Hex {
				t.Fatalf("sha256 mismatch: got %s want %s", got, tc.SHA256Hex)
			}
		})
	}

	for _, tc := range pf.HMACVectors {
		t.Run("hmac/"+tc.Name, func(t *testing.T) {
			key, err := hex.DecodeString(tc.KeyHex)
			if err != nil {
				t.Fatal(err)
			}
			val := decodeFixtureValue(t, tc.Value)
			enc, err := Encode(tc.SchemaTag, tc.SchemaVersion, val)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(enc); got != tc.EncodedHex {
				t.Fatalf("encoded mismatch: got %s want %s", got, tc.EncodedHex)
			}
			mac, err := HMACSHA256(key, tc.SchemaTag, tc.SchemaVersion, val)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(mac[:]); got != tc.HMACSHA256Hex {
				t.Fatalf("hmac mismatch: got %s want %s", got, tc.HMACSHA256Hex)
			}
		})
	}

	for _, tc := range pf.BytesHasherParity {
		t.Run("bytes_hasher/"+tc.Name, func(t *testing.T) {
			payload, err := hex.DecodeString(tc.ProtectedPayloadHex)
			if err != nil {
				t.Fatal(err)
			}
			secretVal := Null()
			if tc.ProtectedSecretDigest != nil {
				sb, err := hex.DecodeString(*tc.ProtectedSecretDigest)
				if err != nil {
					t.Fatal(err)
				}
				secretVal = Bytes(sb)
			}
			directMap := Map(
				Entry("canonicalization_version", Int64(tc.CanonicalizationVersion)),
				Entry("protected_payload", Bytes(payload)),
				Entry("protected_secret_digest", secretVal),
			)
			enc, err := Encode(tc.SchemaTag, tc.SchemaVersion, directMap)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(enc); got != tc.EncodedHex {
				t.Fatalf("encoded mismatch: got %s want %s", got, tc.EncodedHex)
			}
			sum, err := SHA256(tc.SchemaTag, tc.SchemaVersion, directMap)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(sum[:]); got != tc.DirectSHA256Hex || got != tc.OneShotSHA256Hex {
				t.Fatalf("direct sha256 mismatch: got %s", got)
			}

			entries := []MapEntry{
				Entry("canonicalization_version", Int64(tc.CanonicalizationVersion)),
				Entry("protected_payload", Bytes(nil)),
				Entry("protected_secret_digest", secretVal),
			}
			h, err := NewBytesHasher(tc.SchemaTag, tc.SchemaVersion, entries, "protected_payload", uint64(len(payload)))
			if err != nil {
				t.Fatal(err)
			}
			rem := payload
			for _, sz := range tc.ChunkSizes {
				n := min(sz, len(rem))
				if err := h.Update(rem[:n]); err != nil {
					t.Fatal(err)
				}
				rem = rem[n:]
			}
			if len(rem) > 0 {
				if err := h.Update(rem); err != nil {
					t.Fatal(err)
				}
			}
			chunked, err := h.Finish()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(chunked[:]); got != tc.ChunkedSHA256Hex {
				t.Fatalf("chunked sha256 mismatch: got %s want %s", got, tc.ChunkedSHA256Hex)
			}
		})
	}
}
