package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEmbeddedPromptsMatchManifestSHA256AndETC1Hashes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		content     string
		wantBytes   int
		wantRawHex  string
		wantETC1Hex string
	}{
		{
			name:        "episode_summary.txt",
			content:     PromptEpisodeSummary,
			wantBytes:   5798,
			wantRawHex:  "c71d096290830fe47f7f45a63d53a52dbb90ce41d93ef561d7453bb55c4f09f9",
			wantETC1Hex: "b8724bd464127a23bfda85a5ac0fa345c91e2cea6c198d156a21525ff26ee9f8",
		},
		{
			name:        "tool_pre_compress.txt",
			content:     PromptToolPreCompress,
			wantBytes:   823,
			wantRawHex:  "07503a8087e14fb5493551d09502f12b540d2d738b287de9d0790acf35d2e428",
			wantETC1Hex: "d97634be73749341248b597eb89bd5eb192efe7000b23391ea415bbc41c9b28c",
		},
		{
			name:        "asset_reconcile.txt",
			content:     PromptAssetReconcile,
			wantBytes:   2652,
			wantRawHex:  "a28760671e1fb2874dfdc8e649d87a2a788572b45fbf53ba305d00eaf791f17b",
			wantETC1Hex: "3515480a5f709cd92e97c7f0c1e446afecd4b98f6d88a1d71a8a6b4da00f805b",
		},
		{
			name:        "procedure_distillation.txt",
			content:     PromptProcedureDistillation,
			wantBytes:   6667,
			wantRawHex:  "19cc52fda6d90fe5b7f92d0b4a4d73ac4dd500f159e870c9d5395e220844f166",
			wantETC1Hex: "c586f7b2d81ad6edf15ecb33ecd1739a8b11ff2507b60452231113f09abaa4c6",
		},
		{
			name:        "deep_dream_cleanup.txt",
			content:     PromptDeepDreamCleanup,
			wantBytes:   5743,
			wantRawHex:  "166f4d421a63f7e45af07a4f5cc1e106dc73956b505727404aba754af9806af7",
			wantETC1Hex: "a14be4881a3795da82321a8cae82dbdd2d0ef65301eb24ca79e83a00b2aab5f3",
		},
		{
			name:        "deep_dream_active_inspect.txt",
			content:     PromptDeepDreamActiveInspect,
			wantBytes:   4423,
			wantRawHex:  "3947d1d85a2accd99c817dd9170ca787379fba00a41af3d9d4b094cf6e2eb4fa",
			wantETC1Hex: "8d431def2dbd30d4cf0a8b8498169ea77acafcf87dd84523e6a310598642c438",
		},
		{
			name:        "deep_search.txt",
			content:     PromptDeepSearch,
			wantBytes:   550,
			wantRawHex:  "e893ab08da1272c328cb2c2a3bc6b5f4a5f1901295f0f7939db8ed9103301214",
			wantETC1Hex: "48d80cf59a72c1dfc60e6c33de3d40b7334c22143eee432287fee9330173ab4a",
		},
		{
			name:        "session_boundary.txt",
			content:     PromptSessionBoundary,
			wantBytes:   1942,
			wantRawHex:  "966e1a9b080a1926459ada8e93305ce563adbe7a8db2e5148255c954083ddec9",
			wantETC1Hex: "2ed954c961ee4e8318f0515357c3db21279d8fb56fe66548955d386a5cfed81e",
		},
	}

	totalBytes := 0
	for _, tc := range cases {
		totalBytes += len(tc.content)
		if len(tc.content) != tc.wantBytes {
			t.Errorf("%s: len=%d, want %d", tc.name, len(tc.content), tc.wantBytes)
		}
		if strings.HasSuffix(tc.content, "\n") {
			t.Errorf("%s: must not have trailing newline", tc.name)
		}
		if strings.Contains(tc.content, WireJSONSuffix) {
			t.Errorf("%s: must not embed WireJSONSuffix", tc.name)
		}
		rawSum := sha256.Sum256([]byte(tc.content))
		if got := hex.EncodeToString(rawSum[:]); got != tc.wantRawHex {
			t.Errorf("%s: raw sha256=%s, want %s", tc.name, got, tc.wantRawHex)
		}
		etc1Sum := PromptHash(tc.content)
		if got := hex.EncodeToString(etc1Sum[:]); got != tc.wantETC1Hex {
			t.Errorf("%s: ETC1 hash=%s, want %s", tc.name, got, tc.wantETC1Hex)
		}
	}
	if totalBytes != 28598 {
		t.Errorf("total embedded prompt bytes=%d, want 28598", totalBytes)
	}

	epHash := EpisodeSummaryPromptHash()
	const wantEpHash = "b8724bd464127a23bfda85a5ac0fa345c91e2cea6c198d156a21525ff26ee9f8"
	if got := hex.EncodeToString(epHash[:]); got != wantEpHash {
		t.Fatalf("EpisodeSummaryPromptHash()=%s, want %s", got, wantEpHash)
	}
}

func TestFormatPromptTimestampHinnant(t *testing.T) {
	t.Parallel()

	cases := []struct {
		tsUS int64
		want string
	}{
		{0, "1970-01-01 00:00 UTC (Thursday)"},
		{-1, "1969-12-31 23:59 UTC (Wednesday)"},
		{-86_400_000_000, "1969-12-31 00:00 UTC (Wednesday)"},
		{951_782_400_000_000, "2000-02-29 00:00 UTC (Tuesday)"},
		{1_709_210_040_000_000, "2024-02-29 12:34 UTC (Thursday)"},
		{1_796_469_600_000_000, "2026-12-05 11:20 UTC (Saturday)"},
	}
	for _, tc := range cases {
		if got := FormatPromptTimestamp(tc.tsUS); got != tc.want {
			t.Errorf("FormatPromptTimestamp(%d) = %q, want %q", tc.tsUS, got, tc.want)
		}
	}
}
