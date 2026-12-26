package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEmbeddedPromptsMatchManifestSHA256AndCanonicalHashes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		content      string
		wantBytes    int
		wantRawHex   string
		wantCanonHex string
	}{
		{
			name:         "episode_summary.txt",
			content:      PromptEpisodeSummary,
			wantBytes:    5788,
			wantRawHex:   "57623f41947d0d8df40d6da9a4f5d017da5c5ab8d26aee2d92419b0d0c56da33",
			wantCanonHex: "aa4c4657194074b892de4d2873c7efc8060bf31c2ae3f1e0cce780c38b09b622",
		},
		{
			name:         "tool_pre_compress.txt",
			content:      PromptToolPreCompress,
			wantBytes:    823,
			wantRawHex:   "07503a8087e14fb5493551d09502f12b540d2d738b287de9d0790acf35d2e428",
			wantCanonHex: "5641595cf2ae6cb505e909af10d571ab8ece92df0931f15a027fdbae05012419",
		},
		{
			name:         "asset_reconcile.txt",
			content:      PromptAssetReconcile,
			wantBytes:    2652,
			wantRawHex:   "a28760671e1fb2874dfdc8e649d87a2a788572b45fbf53ba305d00eaf791f17b",
			wantCanonHex: "f164efe565915c4c28bd38f5509d91361c40b81ca55ef48897fd8e895b3c5fa1",
		},
		{
			name:         "procedure_distillation.txt",
			content:      PromptProcedureDistillation,
			wantBytes:    6203,
			wantRawHex:   "567add5c27cd9d59b6a4bb4855210da20c30781d53502224e7107152a4ab4729",
			wantCanonHex: "5c0f9f07f30b917d2229b92b0af0c47613506a3fd2a1a5c66d2b1f26a86dae4d",
		},
		{
			name:         "deep_dream_cleanup.txt",
			content:      PromptDeepDreamCleanup,
			wantBytes:    5699,
			wantRawHex:   "5b9c313772cba85ebeab5ed8ee8a1362ecccf6d839f4007ef3e16be20bc6ad36",
			wantCanonHex: "fbafb13031ce052d19aef338637bf4337626725d39d663e3a68dc3c4fac50cf6",
		},
		{
			name:         "deep_dream_active_inspect.txt",
			content:      PromptDeepDreamActiveInspect,
			wantBytes:    4424,
			wantRawHex:   "4879f3569bf15401cbeb4de068f7b289d55c995ba11853e6cdd18de69b10d9c5",
			wantCanonHex: "32ac52943eb3f8e9e4630afc8e59a19af23097f9b66892287d8f08a9e785a656",
		},
		{
			name:         "deep_search.txt",
			content:      PromptDeepSearch,
			wantBytes:    550,
			wantRawHex:   "e893ab08da1272c328cb2c2a3bc6b5f4a5f1901295f0f7939db8ed9103301214",
			wantCanonHex: "fd6af4874ec5fc5b5b0e504f7a1e4f8913636cc9868f2374900dc6b0bb923e78",
		},
		{
			name:         "session_boundary.txt",
			content:      PromptSessionBoundary,
			wantBytes:    1942,
			wantRawHex:   "966e1a9b080a1926459ada8e93305ce563adbe7a8db2e5148255c954083ddec9",
			wantCanonHex: "68d7dc78b46794865e8ca574727fcb604763470f442fcdf66901cf22a9789674",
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
		canonSum := PromptHash(tc.content)
		if got := hex.EncodeToString(canonSum[:]); got != tc.wantCanonHex {
			t.Errorf("%s: canonical hash=%s, want %s", tc.name, got, tc.wantCanonHex)
		}
	}
	if totalBytes != 28081 {
		t.Errorf("total embedded prompt bytes=%d, want 28081", totalBytes)
	}

	epHash := EpisodeSummaryPromptHash()
	const wantEpHash = "aa4c4657194074b892de4d2873c7efc8060bf31c2ae3f1e0cce780c38b09b622"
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
