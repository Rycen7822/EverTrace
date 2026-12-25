package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEmbeddedPromptsMatchManifestSHA256AndETC1Hashes(t *testing.T) {
	t.Parallel()

	// Exact values from .work/go-v2/staging/prompts/MANIFEST.md (9/9 Rust provider.rs byte-verified).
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
			name:        "asset_extraction.txt",
			content:     PromptAssetExtraction,
			wantBytes:   6416,
			wantRawHex:  "efade328840207ae0058a3c032fd76c895d60c962bcdc598b780501d99d15c27",
			wantETC1Hex: "0d3e28b10e9ddc04ddc735618a7cfee6fa85dc12d9dbd09903d77b105fc293e3",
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
			wantBytes:   7146,
			wantRawHex:  "087354dff3b9f1f52c033c10b388e961152c36fcbda04bd63ccaa9c22e57ec78",
			wantETC1Hex: "c24374aa32bf56a5a2b4350259603821b38b74bd13c0b89f702d6f90f692a51f",
		},
		{
			name:        "deep_dream_cleanup.txt",
			content:     PromptDeepDreamCleanup,
			wantBytes:   5960,
			wantRawHex:  "9043aab6170c1b9c0cb2768e703d3846c795c934de79fcc304298f1036baecdc",
			wantETC1Hex: "d6330c583a49c5e16e3066e8963975ad5c7e58a45002d3e0e7079d93686e96f1",
		},
		{
			name:        "deep_dream_active_inspect.txt",
			content:     PromptDeepDreamActiveInspect,
			wantBytes:   4922,
			wantRawHex:  "6553b19c268441e8e001436cd63442189c2f7ab8f1675d8fda7ebafc935d12e4",
			wantETC1Hex: "6962fedee2c440a6605da9d5fa9f570144d20aaefc09b46d9e3a9583e54f3f7a",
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
	if totalBytes != 36209 {
		t.Errorf("total embedded prompt bytes=%d, want 36209", totalBytes)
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
		// 2000-02-29 00:00:00 UTC = 951_782_400 s
		{951_782_400_000_000, "2000-02-29 00:00 UTC (Tuesday)"},
		// 2024-02-29 12:34:00 UTC = 1_709_210_040 s
		{1_709_210_040_000_000, "2024-02-29 12:34 UTC (Thursday)"},
		// 2026-12-05 11:20:00 UTC = 1_796_469_600 s
		{1_796_469_600_000_000, "2026-12-05 11:20 UTC (Saturday)"},
	}
	for _, tc := range cases {
		if got := FormatPromptTimestamp(tc.tsUS); got != tc.want {
			t.Errorf("FormatPromptTimestamp(%d) = %q, want %q", tc.tsUS, got, tc.want)
		}
	}
}
