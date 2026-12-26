package migrate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type zstdVectorSample struct {
	Name              string `json:"name"`
	CodecTag          byte   `json:"codec_tag"`
	CodecName         string `json:"codec_name"`
	BlobHex           string `json:"blob_hex"`
	BlobBase64        string `json:"blob_base64"`
	BlobLen           int    `json:"blob_len"`
	BlobSHA256Hex     string `json:"blob_sha256_hex"`
	RawLen            uint32 `json:"raw_len"`
	ExpectedUTF8      string `json:"expected_utf8"`
	ExpectedSHA256Hex string `json:"expected_sha256_hex"`
}

type zstdTextFallbackCase struct {
	ByteLen   int    `json:"byte_len"`
	InputUTF8 string `json:"input_utf8"`
	StoredAs  string `json:"stored_as"`
}

type zstdParityFixture struct {
	SchemaVersion int `json:"schema_version"`
	SchemaDictV1  struct {
		ByteLen   int    `json:"byte_len"`
		SHA256Hex string `json:"sha256_hex"`
		UTF8      string `json:"utf8"`
	} `json:"schema_dict_v1"`
	SampleBinFile      string                 `json:"sample_bin_file"`
	SampleBin          zstdVectorSample       `json:"sample_bin"`
	TagZstdPlainSample zstdVectorSample       `json:"tag_zstd_plain_sample"`
	AdditionalSamples  []zstdVectorSample     `json:"additional_samples"`
	TextFallbackCases  []zstdTextFallbackCase `json:"text_fallback_cases"`
}

func TestMigrateV1RawDictDecodeAll10GoldenVectors(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "fixtures", "parity")
	fixtureBytes, err := os.ReadFile(filepath.Join(fixtureDir, "legacy_zstd_dict_v1_expected.json"))
	if err != nil {
		t.Fatalf("read golden fixture json: %v", err)
	}
	var fix zstdParityFixture
	if err := json.Unmarshal(fixtureBytes, &fix); err != nil {
		t.Fatalf("unmarshal golden fixture json: %v", err)
	}

	// Verify embedded SCHEMA_DICT_V1 matches fixture byte-for-byte (3,809 B + exact SHA-256).
	if len(SchemaDictV1) != 3809 || len(SchemaDictV1) != fix.SchemaDictV1.ByteLen {
		t.Fatalf("SchemaDictV1 len=%d want 3809 / fixture %d", len(SchemaDictV1), fix.SchemaDictV1.ByteLen)
	}
	dictSum := sha256.Sum256(SchemaDictV1)
	if got := hex.EncodeToString(dictSum[:]); got != SchemaDictV1SHA256 || got != fix.SchemaDictV1.SHA256Hex {
		t.Fatalf("SchemaDictV1 sha256=%s want %s", got, fix.SchemaDictV1.SHA256Hex)
	}
	if string(SchemaDictV1) != fix.SchemaDictV1.UTF8 {
		t.Fatal("SchemaDictV1 bytes differ from fixture utf8")
	}

	dec, err := NewLegacyPayloadDecoder()
	if err != nil {
		t.Fatalf("NewLegacyPayloadDecoder: %v", err)
	}
	defer dec.Close()

	// Vector 1: legacy_zstd_dict_v1_sample.bin from disk AND fixture sample_bin.
	binPath := filepath.Join(fixtureDir, fix.SampleBinFile)
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read sample bin %q: %v", binPath, err)
	}
	sampleHexBytes, err := hex.DecodeString(fix.SampleBin.BlobHex)
	if err != nil {
		t.Fatalf("decode sample_bin hex: %v", err)
	}
	if !bytes.Equal(binBytes, sampleHexBytes) {
		t.Fatalf("legacy_zstd_dict_v1_sample.bin (%d B) != fixture sample_bin.blob_hex (%d B)", len(binBytes), len(sampleHexBytes))
	}

	blobVectors := make([]zstdVectorSample, 0, 2+len(fix.AdditionalSamples))
	blobVectors = append(blobVectors, fix.SampleBin, fix.TagZstdPlainSample)
	blobVectors = append(blobVectors, fix.AdditionalSamples...)

	totalVectors := 0
	for _, v := range blobVectors {
		t.Run("blob_"+v.Name, func(t *testing.T) {
			rawHex, err := hex.DecodeString(v.BlobHex)
			if err != nil {
				t.Fatalf("decode hex: %v", err)
			}
			rawB64, err := base64.StdEncoding.DecodeString(v.BlobBase64)
			if err != nil {
				t.Fatalf("decode base64: %v", err)
			}
			if !bytes.Equal(rawHex, rawB64) || len(rawHex) != v.BlobLen {
				t.Fatalf("vector %s blob encoding mismatch (len=%d want %d)", v.Name, len(rawHex), v.BlobLen)
			}
			bSum := sha256.Sum256(rawHex)
			if hex.EncodeToString(bSum[:]) != v.BlobSHA256Hex {
				t.Fatalf("vector %s blob sha256 mismatch", v.Name)
			}
			if rawHex[0] != v.CodecTag {
				t.Fatalf("vector %s codec tag=0x%02x want 0x%02x", v.Name, rawHex[0], v.CodecTag)
			}

			got, err := dec.Decode("blob", rawHex)
			if err != nil {
				t.Fatalf("Decode(blob) failed for %s: %v", v.Name, err)
			}
			if uint32(len(got)) != v.RawLen {
				t.Fatalf("vector %s decoded len=%d want %d", v.Name, len(got), v.RawLen)
			}
			if string(got) != v.ExpectedUTF8 {
				t.Fatalf("vector %s decoded text mismatch:\ngot:  %s\nwant: %s", v.Name, string(got), v.ExpectedUTF8)
			}
			outSum := sha256.Sum256(got)
			if hex.EncodeToString(outSum[:]) != v.ExpectedSHA256Hex {
				t.Fatalf("vector %s output sha256=%x want %s", v.Name, outSum, v.ExpectedSHA256Hex)
			}
		})
		totalVectors++
	}

	// Vectors 6..10: all 5 SQLite TEXT fallback cases.
	for _, tc := range fix.TextFallbackCases {
		t.Run("text_fallback_"+tc.InputUTF8, func(t *testing.T) {
			if tc.StoredAs != "sqlite_text" {
				t.Fatalf("unexpected stored_as=%q", tc.StoredAs)
			}
			got, err := dec.Decode("text", []byte(tc.InputUTF8))
			if err != nil {
				t.Fatalf("Decode(text) failed for %q: %v", tc.InputUTF8, err)
			}
			if len(got) != tc.ByteLen || string(got) != tc.InputUTF8 {
				t.Fatalf("Decode(text) = %q (%d B), want %q (%d B)", string(got), len(got), tc.InputUTF8, tc.ByteLen)
			}
		})
		totalVectors++
	}

	if totalVectors != 10 {
		t.Fatalf("expected exactly 10 golden vectors, tested %d", totalVectors)
	}
}

func TestPayloadCodecFailClosedSeqAndConcurrentDecode(t *testing.T) {
	dec, err := NewLegacyPayloadDecoder()
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	// NULL passes through as nil, nil.
	if out, err := dec.Decode("null", nil); err != nil || out != nil {
		t.Fatalf("Decode(null) = (%v, %v), want (nil, nil)", out, err)
	}

	// Invalid SQLite typeof fails closed.
	if _, err := dec.Decode("integer", []byte("123")); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("expected ErrCorruptPayload for integer typeof, got %v", err)
	}

	// Invalid UTF-8 in text fails closed.
	if _, err := dec.Decode("text", []byte{0xff, 0xfe}); !errors.Is(err, ErrCorruptPayload) {
		t.Fatalf("expected ErrCorruptPayload for non-UTF8 text, got %v", err)
	}

	// Truncated header, unknown codec tag, oversized > 32 MiB, corrupt frame, and length mismatch all fail closed.
	oversized := make([]byte, 10)
	oversized[0] = TagZstdDictV1
	binary.LittleEndian.PutUint32(oversized[1:5], MaxDecompressedBytes+1)

	validPlain, err := EncodePayloadBlob(TagZstdPlain, []byte(`{"hello":"中文测试"}`))
	if err != nil {
		t.Fatal(err)
	}
	wrongLen := append([]byte(nil), validPlain...)
	binary.LittleEndian.PutUint32(wrongLen[1:5], 999)

	badBlobs := [][]byte{
		{},
		{TagZstdDictV1, 1, 2, 3},
		{0x99, 0, 0, 0, 0},
		{0x00, 1, 0, 0, 0, 0x28},
		oversized,
		{TagZstdPlain, 5, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef},
		{TagZstdDictV1, 5, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef},
		wrongLen,
	}
	for i, bad := range badBlobs {
		if _, err := dec.Decode("blob", bad); !errors.Is(err, ErrCorruptPayload) {
			t.Fatalf("badBlobs[%d]: expected ErrCorruptPayload, got %v", i, err)
		}
	}

	// Round-trip both tags (0x01 and 0x02) + concurrent decode safety under -race.
	payload := []byte(`{"kind":"atom_recorded","value":{"text":"中文记忆检索 Go v2 并发解码验证","subject":"migrate"}}`)
	plainBlob, err := EncodePayloadBlob(TagZstdPlain, payload)
	if err != nil {
		t.Fatal(err)
	}
	dictBlob, err := EncodePayloadBlob(TagZstdDictV1, payload)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				blob := dictBlob
				if (id+i)%2 == 0 {
					blob = plainBlob
				}
				got, err := dec.Decode("blob", blob)
				if err != nil || !bytes.Equal(got, payload) {
					t.Errorf("concurrent decode failed: err=%v got=%q", err, got)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	// 8-byte BE seq blob decoding.
	for _, seq := range []uint64{0, 1, 315968, math.MaxInt64} {
		b := EncodeSeqBlob(seq)
		got, err := DecodeSeqBlob(b[:])
		if err != nil || uint64(got) != seq {
			t.Fatalf("DecodeSeqBlob(%d) = (%d, %v)", seq, got, err)
		}
	}
	over := EncodeSeqBlob(uint64(math.MaxInt64) + 1)
	if _, err := DecodeSeqBlob(over[:]); !errors.Is(err, ErrSeqOverflow) {
		t.Fatalf("expected ErrSeqOverflow, got %v", err)
	}
	if _, err := DecodeSeqBlob([]byte{1, 2, 3}); !errors.Is(err, ErrCorruptSeq) {
		t.Fatalf("expected ErrCorruptSeq for 3-byte slice, got %v", err)
	}
}
