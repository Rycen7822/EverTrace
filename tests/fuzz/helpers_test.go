package fuzz_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/security"
)

func fixturePath(relParts ...string) string {
	parts := append([]string{"..", "..", "fixtures"}, relParts...)
	return filepath.Join(parts...)
}

func readFixtureOptional(t testing.TB, relParts ...string) []byte {
	t.Helper()
	p := fixturePath(relParts...)
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return data
}

func mustTestDeviceKey(t testing.TB) (*security.DeviceKey, string) {
	t.Helper()
	var raw [security.DeviceKeyLength]byte
	for i := range raw {
		raw[i] = byte(i)
	}
	key, err := security.DeviceKeyFromBytes(1, raw)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	return key, hex.EncodeToString(raw[:])
}

type detectorCase struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Redacted bool   `json:"redacted"`
}

func loadDetectorCaseInputs(t testing.TB) []string {
	t.Helper()
	raw := readFixtureOptional(t, "security", "detector_cases.json")
	if len(raw) == 0 {
		return nil
	}
	var cases []detectorCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse detector_cases.json: %v", err)
	}
	out := make([]string, 0, len(cases))
	for _, tc := range cases {
		out = append(out, tc.Input)
	}
	return out
}

type udsGoldenFile struct {
	Vectors []struct {
		Name         string `json:"name"`
		EnvelopeType string `json:"envelope_type"`
		FramedHex    string `json:"framed_hex"`
		RawJSON      string `json:"raw_json"`
	} `json:"vectors"`
}

func loadUDSGoldenVectors(t testing.TB) (framed [][]byte, rawJSON [][]byte) {
	t.Helper()
	raw := readFixtureOptional(t, "golden", "uds_wire_golden.json")
	if len(raw) == 0 {
		return nil, nil
	}
	var fx udsGoldenFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse uds_wire_golden.json: %v", err)
	}
	for _, vec := range fx.Vectors {
		if b, err := hex.DecodeString(vec.FramedHex); err == nil {
			framed = append(framed, b)
		}
		if vec.RawJSON != "" {
			rawJSON = append(rawJSON, []byte(vec.RawJSON))
		}
	}
	return framed, rawJSON
}

type protectAndFTSGoldenFile struct {
	FTS5 struct {
		Cases []struct {
			Input string `json:"input"`
		} `json:"cases"`
	} `json:"fts5"`
	Protect struct {
		DetectorCases []struct {
			InputHex string `json:"input_hex"`
		} `json:"detector_cases_from_s04_fixture"`
		ExtendedCases []struct {
			InputHex string `json:"input_hex"`
		} `json:"extended_protect_cases"`
		NonUTF8Cases []struct {
			InputHex string `json:"input_hex"`
		} `json:"non_utf8_protect_cases"`
		TitleCases []struct {
			Input string `json:"input"`
		} `json:"sanitize_metadata_title_cases"`
	} `json:"protect"`
}

func loadProtectGoldenInputs(t testing.TB) (protectInputs [][]byte, titleInputs []string, ftsInputs []string) {
	t.Helper()
	raw := readFixtureOptional(t, "golden", "fts5_cjk_and_protect_golden.json")
	if len(raw) == 0 {
		return nil, nil, nil
	}
	var fx protectAndFTSGoldenFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fts5_cjk_and_protect_golden.json: %v", err)
	}
	appendHex := func(h string) {
		if b, err := hex.DecodeString(h); err == nil {
			protectInputs = append(protectInputs, b)
		}
	}
	for _, tc := range fx.Protect.DetectorCases {
		appendHex(tc.InputHex)
	}
	for _, tc := range fx.Protect.ExtendedCases {
		appendHex(tc.InputHex)
	}
	for _, tc := range fx.Protect.NonUTF8Cases {
		appendHex(tc.InputHex)
	}
	for _, tc := range fx.Protect.TitleCases {
		titleInputs = append(titleInputs, tc.Input)
	}
	for _, tc := range fx.FTS5.Cases {
		ftsInputs = append(ftsInputs, tc.Input)
	}
	return protectInputs, titleInputs, ftsInputs
}

type etc1VectorsFile struct {
	BytesHasherParity []struct {
		SchemaTag           string `json:"schema_tag"`
		SchemaVersion       uint32 `json:"schema_version"`
		ProtectedPayloadHex string `json:"protected_payload_hex"`
		ChunkSizes          []int  `json:"chunk_sizes"`
	} `json:"canonical_bytes_hasher_parity"`
	Primitives []struct {
		SchemaTag     string          `json:"schema_tag"`
		SchemaVersion uint32          `json:"schema_version"`
		Value         json.RawMessage `json:"value"`
	} `json:"primitives"`
}

func loadETC1Seeds(t testing.TB) (tags []string, versions []uint32, payloads [][]byte, jsonValues [][]byte) {
	t.Helper()
	raw := readFixtureOptional(t, "golden", "etc1_canonical_vectors.json")
	if len(raw) == 0 {
		return nil, nil, nil, nil
	}
	var fx etc1VectorsFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse etc1_canonical_vectors.json: %v", err)
	}
	for _, tc := range fx.BytesHasherParity {
		tags = append(tags, tc.SchemaTag)
		versions = append(versions, tc.SchemaVersion)
		if b, err := hex.DecodeString(tc.ProtectedPayloadHex); err == nil {
			payloads = append(payloads, b)
		}
	}
	for _, p := range fx.Primitives {
		tags = append(tags, p.SchemaTag)
		versions = append(versions, p.SchemaVersion)
		if len(p.Value) > 0 {
			jsonValues = append(jsonValues, p.Value)
		}
	}
	return tags, versions, payloads, jsonValues
}

type piExtensionFile struct {
	Snapshots []struct {
		EncodedHex string          `json:"encoded_hex"`
		Snapshot   json.RawMessage `json:"snapshot"`
	} `json:"snapshots"`
}

func loadPiSnapshotJSONSeeds(t testing.TB) [][]byte {
	t.Helper()
	raw := readFixtureOptional(t, "golden", "pi_extension_contract_vectors.json")
	if len(raw) == 0 {
		return nil
	}
	var fx piExtensionFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse pi_extension_contract_vectors.json: %v", err)
	}
	var out [][]byte
	for _, snap := range fx.Snapshots {
		if len(snap.Snapshot) > 0 {
			out = append(out, snap.Snapshot)
		}
	}
	return out
}

func repeatBackslashes(n int) string {
	return strings.Repeat(`\`, n)
}

func endsMidRedactionToken(full string, cut int) bool {
	if cut <= 0 || cut >= len(full) {
		return false
	}
	tokLen := len(security.RedactionToken)
	startMin := max(0, cut-tokLen+1)
	for s := startMin; s < cut; s++ {
		if strings.HasPrefix(full[s:], security.RedactionToken) && s+tokLen > cut {
			return true
		}
	}
	return false
}
