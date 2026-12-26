package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type etc1VectorsFile struct {
	DomainHashes struct {
		EffectiveConfig []struct {
			Name          string `json:"name"`
			SchemaTag     string `json:"schema_tag"`
			SchemaVersion uint32 `json:"schema_version"`
			InputTOML     string `json:"input_toml"`
			CanonicalTOML string `json:"canonical_toml"`
			EncodedHex    string `json:"encoded_hex"`
			EncodedLen    int    `json:"encoded_len"`
			HashHex       string `json:"hash_hex"`
		} `json:"effective_config"`
	} `json:"domain_hashes"`
}

func loadExampleTOML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "evertrace.example.toml"))
	if err != nil {
		t.Fatalf("read evertrace.example.toml: %v", err)
	}
	return string(b)
}

func parsedExampleWith(t *testing.T, from, to string) (*EffectiveConfig, error) {
	t.Helper()
	example := loadExampleTOML(t)
	quotedFrom := fmt.Sprintf("%q", from)
	quotedTo := fmt.Sprintf("%q", to)
	needle, replacement := from, to
	if strings.Contains(example, quotedFrom) {
		needle, replacement = quotedFrom, quotedTo
	}
	if !strings.Contains(example, needle) {
		t.Fatalf("missing replacement source %q in example config", from)
	}
	return ParseTOML(strings.Replace(example, needle, replacement, 1))
}

func parsedExampleWithMany(t *testing.T, replacements [][2]string) (*EffectiveConfig, error) {
	t.Helper()
	cfg := loadExampleTOML(t)
	for _, r := range replacements {
		if !strings.Contains(cfg, r[0]) {
			t.Fatalf("missing replacement source %q in example config", r[0])
		}
		cfg = strings.Replace(cfg, r[0], r[1], 1)
	}
	return ParseTOML(cfg)
}

func TestETC1EffectiveConfigGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "parity", "etc1_canonical_vectors.json"))
	if err != nil {
		t.Fatalf("read etc1_canonical_vectors.json: %v", err)
	}
	var vecs etc1VectorsFile
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(vecs.DomainHashes.EffectiveConfig) != 3 {
		t.Fatalf("expected 3 effective_config golden vectors, got %d", len(vecs.DomainHashes.EffectiveConfig))
	}

	for _, v := range vecs.DomainHashes.EffectiveConfig {
		t.Run(v.Name, func(t *testing.T) {
			eff, err := ParseTOML(v.InputTOML)
			if err != nil {
				t.Fatalf("ParseTOML(input_toml) failed: %v", err)
			}
			encoded, err := eff.CanonicalEncode()
			if err != nil {
				t.Fatalf("CanonicalEncode failed: %v", err)
			}
			if len(encoded) != v.EncodedLen {
				t.Fatalf("encoded length mismatch: got %d, want %d", len(encoded), v.EncodedLen)
			}
			if gotHex := hex.EncodeToString(encoded); gotHex != v.EncodedHex {
				t.Fatalf("encoded hex mismatch:\n got: %s\nwant: %s", gotHex, v.EncodedHex)
			}
			if gotHash := eff.HashHex(); gotHash != v.HashHex {
				t.Fatalf("hash mismatch:\n got: %s\nwant: %s", gotHash, v.HashHex)
			}

			// Canonical TOML must yield the exact same hash.
			fromCanon, err := ParseTOML(v.CanonicalTOML)
			if err != nil {
				t.Fatalf("ParseTOML(canonical_toml) failed: %v", err)
			}
			if fromCanon.HashHex() != v.HashHex {
				t.Fatalf("canonical_toml hash mismatch: got %s, want %s", fromCanon.HashHex(), v.HashHex)
			}

			// Go ToTOML() round-trip must preserve the exact same hash.
			rendered, err := eff.ToTOML()
			if err != nil {
				t.Fatalf("ToTOML failed: %v", err)
			}
			roundTripped, err := ParseTOML(rendered)
			if err != nil {
				t.Fatalf("ParseTOML(ToTOML) failed: %v\nrendered:\n%s", err, rendered)
			}
			if roundTripped.HashHex() != v.HashHex {
				t.Fatalf("ToTOML round-trip hash mismatch: got %s, want %s", roundTripped.HashHex(), v.HashHex)
			}
		})
	}
}

func TestExampleRoundTripAndDefaultsParity(t *testing.T) {
	example := loadExampleTOML(t)
	parsed, err := ParseTOML(example)
	if err != nil {
		t.Fatalf("parse evertrace.example.toml: %v", err)
	}
	def := DefaultEffectiveConfig()
	if !parsed.Equal(def) {
		t.Fatalf("example hash %s != default hash %s", parsed.HashHex(), def.HashHex())
	}

	// Minimal config must equal default and match all config.rs defaults omitted in example.toml.
	minimal, err := ParseTOML("config_version = 1\n")
	if err != nil {
		t.Fatalf("parse minimal config: %v", err)
	}
	if !minimal.Equal(def) {
		t.Fatalf("minimal hash %s != default hash %s", minimal.HashHex(), def.HashHex())
	}
	cfg := minimal.Config()
	if cfg.Segmentation.BatchMessages != 8 || cfg.Segmentation.QuietWindow.Seconds() != 180 || cfg.Segmentation.MaxBufferMessages != 32 {
		t.Fatalf("unexpected segmentation defaults: %+v", cfg.Segmentation)
	}
	if cfg.Embedding.Enabled || cfg.Embedding.Dimensions != 1536 || !cfg.Embedding.SendDimensions || cfg.Embedding.DailyCallBudget != 1000 {
		t.Fatalf("unexpected embedding defaults: %+v", cfg.Embedding)
	}
	if cfg.Rerank.Enabled || cfg.Rerank.TopN != 10 || cfg.Rerank.Timeout.Seconds() != 5 {
		t.Fatalf("unexpected rerank defaults: %+v", cfg.Rerank)
	}
	if !cfg.Dreaming.DeepEnabled || cfg.Dreaming.DeepInterval.Seconds() != 86400 || cfg.Dreaming.ProcedureDistillationMode != ProcedureDistillationClusteredAuto {
		t.Fatalf("unexpected dreaming defaults: %+v", cfg.Dreaming)
	}
	if !cfg.Dreaming.ForgettingEnabled || cfg.Dreaming.ForgettingAtomFadeAfter.Seconds() != 7*86400 || cfg.Dreaming.ForgettingAtomDormantAfter.Seconds() != 30*86400 || cfg.Dreaming.ForgettingAtomExtendedDormantAfter.Seconds() != 60*86400 {
		t.Fatalf("unexpected forgetting defaults: %+v", cfg.Dreaming)
	}
	if cfg.Search.DefaultMode != SearchModeFast || cfg.Search.FastCandidateLimit != 3 || cfg.Search.DeepCandidateLimit != 6 || cfg.Search.DeepMaxRounds != 2 {
		t.Fatalf("unexpected search defaults: %+v", cfg.Search)
	}
	if !cfg.SessionImport.AutoTrackActive || cfg.SessionImport.OptInOnly || len(cfg.SessionImport.IncludePaths) != 0 || len(cfg.SessionImport.ExcludePaths) != 0 {
		t.Fatalf("unexpected session_import defaults: %+v", cfg.SessionImport)
	}

	// Partial sections preserve all other defaults.
	partialRuntime, err := ParseTOML("config_version = 1\n[runtime]\nlog_level = \"debug\"\n")
	if err != nil {
		t.Fatalf("parse partial runtime: %v", err)
	}
	fullRuntime, err := parsedExampleWith(t, `log_level = "info"`, `log_level = "debug"`)
	if err != nil {
		t.Fatalf("parse full runtime: %v", err)
	}
	if !partialRuntime.Equal(fullRuntime) {
		t.Fatalf("partial runtime hash mismatch")
	}

	// ToTOML round-trip.
	rendered, err := parsed.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	roundTrip, err := ParseTOML(rendered)
	if err != nil {
		t.Fatalf("ParseTOML(rendered): %v", err)
	}
	if !roundTrip.Equal(parsed) {
		t.Fatalf("round-trip hash mismatch: got %s want %s", roundTrip.HashHex(), parsed.HashHex())
	}

	// Semantic mutation changes hash.
	changed, err := parsedExampleWith(t, "search_token_budget = 600", "search_token_budget = 601")
	if err != nil {
		t.Fatalf("parse changed: %v", err)
	}
	if changed.Equal(parsed) {
		t.Fatalf("expected different hash after semantic change")
	}

	// Mandatory config_version = 1 and invalid TOML rejections.
	for _, bad := range []string{
		"",
		"[runtime]\nlog_level = \"debug\"\n",
		"config_version = 0\n",
		"config_version = 2\n",
		"config_version = -1\n",
		"config_version = 1\nunknown = true\n",
		"CONFIG_VERSION = 1\n",
		"config_version = 1\n[RUNTIME]\nlog_level = \"info\"\n",
		"config_version = 1\n[runtime]\nLog_Level = \"info\"\n",
		"config_version = 1\n[unknown_section]\nfoo = 1\n",
		"config_version = 1\n[llm]\nEXTRA_HEADERS = { \"x-a\" = \"1\" }\n",
		string([]byte{0xff, 0xfe}),
	} {
		if _, err := ParseTOML(bad); err == nil {
			t.Fatalf("expected error for invalid TOML %q", bad)
		}
	}
}

func TestConfigLiveU32MaxStrictBoundsAndPathBoundary(t *testing.T) {
	// Decision D13: live ~/.evertrace/config.toml sets daily_call_budget = 4294967295 (u32::MAX).
	liveTOML := `config_version = 1

[embedding]
daily_call_budget = 4294967295
dimensions = 4096

[llm]
daily_call_budget = 4294967295
daily_input_token_budget = 9223372036854775807
daily_output_token_budget = 9223372036854775807
`
	eff, err := ParseTOML(liveTOML)
	if err != nil {
		t.Fatalf("live u32::MAX config must parse cleanly: %v", err)
	}
	cfg := eff.Config()
	if cfg.Llm.DailyCallBudget != math.MaxUint32 {
		t.Fatalf("llm.daily_call_budget = %d, want %d", cfg.Llm.DailyCallBudget, uint32(math.MaxUint32))
	}
	if cfg.Embedding.DailyCallBudget != math.MaxUint32 {
		t.Fatalf("embedding.daily_call_budget = %d, want %d", cfg.Embedding.DailyCallBudget, uint32(math.MaxUint32))
	}
	if cfg.Llm.DailyInputTokenBudget != math.MaxInt64 || cfg.Llm.DailyOutputTokenBudget != math.MaxInt64 {
		t.Fatalf("unexpected u64 token budgets: in=%d out=%d", cfg.Llm.DailyInputTokenBudget, cfg.Llm.DailyOutputTokenBudget)
	}
	if cfg.Embedding.Dimensions != 4096 {
		t.Fatalf("embedding.dimensions = %d, want 4096", cfg.Embedding.Dimensions)
	}

	// Overflow u32::MAX + 1 and negative values must fail cleanly.
	for _, bad := range []string{
		"config_version = 1\n[llm]\ndaily_call_budget = 4294967296\n",
		"config_version = 1\n[llm]\ndaily_call_budget = -1\n",
		"config_version = 1\n[llm]\ndaily_call_budget = 0\n",
		"config_version = 1\n[embedding]\ndaily_call_budget = 4294967296\n",
		"config_version = 1\n[embedding]\ndaily_call_budget = 0\n",
		"config_version = 1\n[llm]\ndaily_input_token_budget = 0\n",
		"config_version = 1\n[llm]\ndaily_input_token_budget = -1\n",
		"config_version = 1\n[llm]\ndaily_output_token_budget = 0\n",
		"config_version = 1\n[llm]\ndaily_input_token_budget = 0\nunlimited_token_budget = true\n",
	} {
		if _, err := ParseTOML(bad); err == nil {
			t.Fatalf("expected error for overflow/zero budget: %s", bad)
		}
	}

	// Path-segment boundary matching (NOT naive string prefix!).
	home := "/home/tester"
	excluded := SessionImportConfig{
		AutoTrackActive: true,
		ExcludePaths:    []string{"~/.orca/bots", "/home/tester/proj"},
	}
	if excluded.AllowsWorkspacePathWithHome("/home/tester/.orca/bots/wikibot", home) {
		t.Fatal("expected ~/.orca/bots/wikibot to be excluded")
	}
	if excluded.AllowsWorkspacePathWithHome("/home/tester/proj", home) {
		t.Fatal("expected /home/tester/proj to be excluded")
	}
	if excluded.AllowsWorkspacePathWithHome("/home/tester/proj/sub", home) {
		t.Fatal("expected /home/tester/proj/sub to be excluded")
	}
	if !excluded.AllowsWorkspacePathWithHome("/home/tester/project", home) {
		t.Fatal("expected /home/tester/project NOT to be excluded by /home/tester/proj")
	}
	if !excluded.AllowsWorkspacePathWithHome("/home/tester/proj-v2/src", home) {
		t.Fatal("expected /home/tester/proj-v2/src NOT to be excluded by /home/tester/proj")
	}

	// Fail-closed when ANY exclude rule is invalid (relative, .., $VAR, or ~ without HOME).
	for _, badExclude := range [][]string{
		{"relative/path"},
		{"~/../escape"},
		{"/home/tester/../escape"},
		{"$HOME/proj"},
		{"/home/tester/ok", "bad/relative"},
	} {
		p := SessionImportConfig{ExcludePaths: badExclude}
		if p.AllowsWorkspacePathWithHome("/home/tester/any", home) {
			t.Fatalf("expected fail-closed false for invalid exclude_paths=%v", badExclude)
		}
	}
	if (SessionImportConfig{ExcludePaths: []string{"~/secret"}}).AllowsWorkspacePathWithHome("/home/tester/any", "") {
		t.Fatal("expected fail-closed false when exclude uses ~ and HOME is unavailable")
	}
}

func TestAll12SectionBoundariesAndCrossFieldRelations(t *testing.T) {
	// Every min-1 / min / max / max+1 boundary across all 12 sections.
	cases := []struct {
		name  string
		toml  string
		valid bool
	}{
		// [dreaming]
		{"idle_after min-1", "config_version = 1\n[dreaming]\nidle_after = \"299s\"\n", false},
		{"idle_after min", "config_version = 1\n[dreaming]\nidle_after = \"5m\"\n", true},
		{"idle_after max", "config_version = 1\n[dreaming]\nidle_after = \"1d\"\n", true},
		{"idle_after max+1", "config_version = 1\n[dreaming]\nidle_after = \"86401s\"\n", false},

		{"integrity_sweep min-1", "config_version = 1\n[dreaming]\nintegrity_sweep_interval = \"3599s\"\n", false},
		{"integrity_sweep min", "config_version = 1\n[dreaming]\nintegrity_sweep_interval = \"1h\"\n", true},
		{"integrity_sweep max", "config_version = 1\n[dreaming]\nintegrity_sweep_interval = \"7d\"\n", true},
		{"integrity_sweep max+1", "config_version = 1\n[dreaming]\nintegrity_sweep_interval = \"604801s\"\n", false},

		{"max_llm_tasks min", "config_version = 1\n[dreaming]\nmax_llm_tasks_per_run = 0\n", true},
		{"max_llm_tasks max", "config_version = 1\n[dreaming]\nmax_llm_tasks_per_run = 16\n", true},
		{"max_llm_tasks max+1", "config_version = 1\n[dreaming]\nmax_llm_tasks_per_run = 17\n", false},

		{"max_wall_time min-1", "config_version = 1\n[dreaming]\nmax_wall_time = \"59s\"\n", false},
		{"max_wall_time min", "config_version = 1\n[dreaming]\nmax_wall_time = \"60s\"\n", true},
		{"max_wall_time max", "config_version = 1\n[dreaming]\nmax_wall_time = \"24h\"\n", true},
		{"max_wall_time max+1", "config_version = 1\n[dreaming]\nmax_wall_time = \"25h\"\n", false},

		{"deep_interval min-1", "config_version = 1\n[dreaming]\ndeep_interval = \"59s\"\n", false},
		{"deep_interval min", "config_version = 1\n[dreaming]\ndeep_interval = \"60s\"\n", true},
		{"deep_interval max", "config_version = 1\n[dreaming]\ndeep_interval = \"30d\"\n", true},
		{"deep_interval max+1", "config_version = 1\n[dreaming]\ndeep_interval = \"31d\"\n", false},

		{"deep_min_delta min-1", "config_version = 1\n[dreaming]\ndeep_min_delta = 0\n", false},
		{"deep_min_delta min", "config_version = 1\n[dreaming]\ndeep_min_delta = 1\n", true},
		{"deep_min_delta max", "config_version = 1\n[dreaming]\ndeep_min_delta = 10000\n", true},
		{"deep_min_delta max+1", "config_version = 1\n[dreaming]\ndeep_min_delta = 10001\n", false},

		{"deep_max_clusters min-1", "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 0\n", false},
		{"deep_max_clusters min", "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 1\n", true},
		{"deep_max_clusters max", "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 32\n", true},
		{"deep_max_clusters max+1", "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 33\n", false},

		{"procedure_distillation off", "config_version = 1\n[dreaming]\nprocedure_distillation_mode = \"off\"\n", true},
		{"procedure_distillation seeded", "config_version = 1\n[dreaming]\nprocedure_distillation_mode = \"seeded_only\"\n", true},
		{"procedure_distillation invalid", "config_version = 1\n[dreaming]\nprocedure_distillation_mode = \"auto\"\n", false},

		{"forgetting_sweep min-1", "config_version = 1\n[dreaming]\nforgetting_sweep_interval = \"59s\"\n", false},
		{"forgetting_sweep min", "config_version = 1\n[dreaming]\nforgetting_sweep_interval = \"60s\"\n", true},
		{"forgetting_sweep max", "config_version = 1\n[dreaming]\nforgetting_sweep_interval = \"30d\"\n", true},
		{"forgetting_sweep max+1", "config_version = 1\n[dreaming]\nforgetting_sweep_interval = \"31d\"\n", false},

		{"forgetting_proposal_expire min-1", "config_version = 1\n[dreaming]\nforgetting_proposal_expire_after = \"3599s\"\n", false},
		{"forgetting_proposal_expire min", "config_version = 1\n[dreaming]\nforgetting_proposal_expire_after = \"1h\"\n", true},
		{"forgetting_proposal_expire max", "config_version = 1\n[dreaming]\nforgetting_proposal_expire_after = \"365d\"\n", true},
		{"forgetting_proposal_expire max+1", "config_version = 1\n[dreaming]\nforgetting_proposal_expire_after = \"366d\"\n", false},

		{"forgetting_proposal_max_defers min-1", "config_version = 1\n[dreaming]\nforgetting_proposal_max_defers = 0\n", false},
		{"forgetting_proposal_max_defers min", "config_version = 1\n[dreaming]\nforgetting_proposal_max_defers = 1\n", true},
		{"forgetting_proposal_max_defers max", "config_version = 1\n[dreaming]\nforgetting_proposal_max_defers = 32\n", true},
		{"forgetting_proposal_max_defers max+1", "config_version = 1\n[dreaming]\nforgetting_proposal_max_defers = 33\n", false},

		{"forgetting_ephemeral min-1", "config_version = 1\n[dreaming]\nforgetting_ephemeral_dormant_after = \"3599s\"\n", false},
		{"forgetting_ephemeral min", "config_version = 1\n[dreaming]\nforgetting_ephemeral_dormant_after = \"1h\"\n", true},
		{"forgetting_ephemeral max", "config_version = 1\n[dreaming]\nforgetting_ephemeral_dormant_after = \"365d\"\n", true},
		{"forgetting_ephemeral max+1", "config_version = 1\n[dreaming]\nforgetting_ephemeral_dormant_after = \"366d\"\n", false},

		{"forgetting_probationary min-1", "config_version = 1\n[dreaming]\nforgetting_probationary_dormant_after = \"3599s\"\n", false},
		{"forgetting_probationary min", "config_version = 1\n[dreaming]\nforgetting_probationary_dormant_after = \"1h\"\n", true},
		{"forgetting_probationary max", "config_version = 1\n[dreaming]\nforgetting_probationary_dormant_after = \"365d\"\n", true},
		{"forgetting_probationary max+1", "config_version = 1\n[dreaming]\nforgetting_probationary_dormant_after = \"366d\"\n", false},

		{"forgetting_prob_min_usages min-1", "config_version = 1\n[dreaming]\nforgetting_probationary_min_usages_no_positive = 0\n", false},
		{"forgetting_prob_min_usages min", "config_version = 1\n[dreaming]\nforgetting_probationary_min_usages_no_positive = 1\n", true},
		{"forgetting_prob_min_usages max", "config_version = 1\n[dreaming]\nforgetting_probationary_min_usages_no_positive = 64\n", true},
		{"forgetting_prob_min_usages max+1", "config_version = 1\n[dreaming]\nforgetting_probationary_min_usages_no_positive = 65\n", false},

		{"forgetting_fade_penalty min", "config_version = 1\n[dreaming]\nforgetting_fade_max_penalty_pct = 0\n", true},
		{"forgetting_fade_penalty max", "config_version = 1\n[dreaming]\nforgetting_fade_max_penalty_pct = 50\n", true},
		{"forgetting_fade_penalty max+1", "config_version = 1\n[dreaming]\nforgetting_fade_max_penalty_pct = 51\n", false},

		{"forgetting_ext_min_strong min-1", "config_version = 1\n[dreaming]\nforgetting_atom_extension_min_strong_uses = 0\n", false},
		{"forgetting_ext_min_strong min", "config_version = 1\n[dreaming]\nforgetting_atom_extension_min_strong_uses = 1\n", true},
		{"forgetting_ext_min_strong max", "config_version = 1\n[dreaming]\nforgetting_atom_extension_min_strong_uses = 1000\n", true},
		{"forgetting_ext_min_strong max+1", "config_version = 1\n[dreaming]\nforgetting_atom_extension_min_strong_uses = 1001\n", false},

		{"forgetting_weak_bonus min-1", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_bonus = \"59s\"\n", false},
		{"forgetting_weak_bonus min", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_bonus = \"60s\"\n", true},
		{"forgetting_weak_bonus max", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_bonus = \"30d\"\n", true},
		{"forgetting_weak_bonus max+1", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_bonus = \"31d\"\n", false},

		{"forgetting_weak_streak min", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_max_streak = 0\n", true},
		{"forgetting_weak_streak max", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_max_streak = 32\n", true},
		{"forgetting_weak_streak max+1", "config_version = 1\n[dreaming]\nforgetting_weak_refresh_max_streak = 33\n", false},

		// [procedure]
		{"procedure stable_min min-1", "config_version = 1\n[procedure]\nstable_min_outcome_supported = 2\n", false},
		{"procedure stable_min min", "config_version = 1\n[procedure]\nstable_min_outcome_supported = 3\n", true},
		{"procedure stable_min max", "config_version = 1\n[procedure]\nstable_min_outcome_supported = 256\n", true},
		{"procedure stable_min max+1", "config_version = 1\n[procedure]\nstable_min_outcome_supported = 257\n", false},

		// [global_promotion]
		{"promotion valid", "config_version = 1\n[global_promotion]\natom = \"full_auto\"\nprocedure = \"manual\"\ncore_membership = \"semi_auto\"\n", true},
		{"promotion invalid", "config_version = 1\n[global_promotion]\natom = \"automatic\"\n", false},

		// [search]
		{"search_token min", "config_version = 1\n[search]\nsearch_token_budget = 0\n", true},
		{"search_token max", "config_version = 1\n[search]\nsearch_token_budget = 1200\n", true},
		{"search_token max+1", "config_version = 1\n[search]\nsearch_token_budget = 1201\n", false},
		{"get_token min", "config_version = 1\n[search]\nget_token_budget = 0\n", true},
		{"get_token max", "config_version = 1\n[search]\nget_token_budget = 2400\n", true},
		{"get_token max+1", "config_version = 1\n[search]\nget_token_budget = 2401\n", false},
		{"default_mode deep", "config_version = 1\n[search]\ndefault_mode = \"deep\"\n", true},
		{"default_mode invalid", "config_version = 1\n[search]\ndefault_mode = \"turbo\"\n", false},
		{"fast_limit min-1", "config_version = 1\n[search]\nfast_candidate_limit = 0\n", false},
		{"fast_limit min", "config_version = 1\n[search]\nfast_candidate_limit = 1\n", true},
		{"fast_limit max", "config_version = 1\n[search]\nfast_candidate_limit = 10\n", true},
		{"fast_limit max+1", "config_version = 1\n[search]\nfast_candidate_limit = 11\n", false},
		{"deep_limit min-1", "config_version = 1\n[search]\ndeep_candidate_limit = 0\n", false},
		{"deep_limit min", "config_version = 1\n[search]\ndeep_candidate_limit = 1\n", true},
		{"deep_limit max", "config_version = 1\n[search]\ndeep_candidate_limit = 16\n", true},
		{"deep_limit max+1", "config_version = 1\n[search]\ndeep_candidate_limit = 17\n", false},
		{"deep_rounds min-1", "config_version = 1\n[search]\ndeep_max_rounds = 0\n", false},
		{"deep_rounds min", "config_version = 1\n[search]\ndeep_max_rounds = 1\n", true},
		{"deep_rounds max", "config_version = 1\n[search]\ndeep_max_rounds = 2\n", true},
		{"deep_rounds max+1", "config_version = 1\n[search]\ndeep_max_rounds = 3\n", false},

		// [session_import]
		{"max_body_import min-1", "config_version = 1\n[session_import]\nmax_body_import_mib_per_run = 15\n", false},
		{"max_body_import min", "config_version = 1\n[session_import]\nmax_body_import_mib_per_run = 16\n", true},
		{"max_body_import max", "config_version = 1\n[session_import]\nmax_body_import_mib_per_run = 2048\n", true},
		{"max_body_import max+1", "config_version = 1\n[session_import]\nmax_body_import_mib_per_run = 2049\n", false},
		{"include_paths relative", "config_version = 1\n[session_import]\ninclude_paths = [\"rel/path\"]\n", false},
		{"include_paths parent_dir", "config_version = 1\n[session_import]\ninclude_paths = [\"~/../escape\"]\n", false},
		{"exclude_paths var", "config_version = 1\n[session_import]\nexclude_paths = [\"$HOME/bad\"]\n", false},
		{"exclude_paths control", "config_version = 1\n[session_import]\nexclude_paths = [\"/tmp/a\\nb\"]\n", false},

		// [capture]
		{"preview min-1", "config_version = 1\n[capture]\npreview_bytes = 255\n", false},
		{"preview min", "config_version = 1\n[capture]\npreview_bytes = 256\n", true},
		{"preview max+1", "config_version = 1\n[capture]\npreview_bytes = 65537\ninline_payload_bytes = 65537\n", false},
		{"inline min-1", "config_version = 1\n[capture]\npreview_bytes = 256\ninline_payload_bytes = 1023\n", false},
		{"inline min", "config_version = 1\n[capture]\npreview_bytes = 256\ninline_payload_bytes = 1024\n", true},
		{"inline max", "config_version = 1\n[capture]\ninline_payload_bytes = 1048576\n", true},
		{"inline max+1", "config_version = 1\n[capture]\ninline_payload_bytes = 1048577\n", false},

		// [recovery]
		{"capture_timeout min", "config_version = 1\n[recovery]\ncapture_timeout = \"1s\"\n", true},
		{"capture_timeout max", "config_version = 1\n[recovery]\ncapture_timeout = \"2m\"\n", true},
		{"capture_timeout max+1", "config_version = 1\n[recovery]\ncapture_timeout = \"121s\"\n", false},
		{"max_bundle min-1", "config_version = 1\n[recovery]\nmax_bundle_mib = 15\nmax_untracked_total_mib = 15\n", false},
		{"max_bundle min", "config_version = 1\n[recovery]\nmax_bundle_mib = 16\nmax_untracked_total_mib = 16\n", true},
		{"max_bundle max", "config_version = 1\n[recovery]\nmax_bundle_mib = 4096\nmax_untracked_total_mib = 4096\n", true},
		{"max_bundle max+1", "config_version = 1\n[recovery]\nmax_bundle_mib = 4097\n", false},
		{"max_untracked_file min-1", "config_version = 1\n[recovery]\nmax_untracked_file_mib = 0\n", false},
		{"max_untracked_file min", "config_version = 1\n[recovery]\nmax_untracked_file_mib = 1\n", true},
		{"max_untracked_file max", "config_version = 1\n[recovery]\nmax_untracked_file_mib = 1024\n", true},
		{"max_untracked_file max+1", "config_version = 1\n[recovery]\nmax_untracked_file_mib = 1025\n", false},
		{"max_untracked_total min-1", "config_version = 1\n[recovery]\nmax_untracked_total_mib = 0\n", false},
		{"max_untracked_total min", "config_version = 1\n[recovery]\nmax_untracked_total_mib = 1\n", true},
		{"max_untracked_total max+1", "config_version = 1\n[recovery]\nmax_bundle_mib = 4096\nmax_untracked_total_mib = 4097\n", false},

		// [segmentation]
		{"batch_messages min-1", "config_version = 1\n[segmentation]\nbatch_messages = 1\n", false},
		{"batch_messages min", "config_version = 1\n[segmentation]\nbatch_messages = 2\n", true},
		{"batch_messages max", "config_version = 1\n[segmentation]\nbatch_messages = 64\nmax_buffer_messages = 64\n", true},
		{"batch_messages max+1", "config_version = 1\n[segmentation]\nbatch_messages = 65\nmax_buffer_messages = 65\n", false},
		{"quiet_window min-1", "config_version = 1\n[segmentation]\nquiet_window = \"29s\"\n", false},
		{"quiet_window min", "config_version = 1\n[segmentation]\nquiet_window = \"30s\"\n", true},
		{"quiet_window max", "config_version = 1\n[segmentation]\nquiet_window = \"1h\"\n", true},
		{"quiet_window max+1", "config_version = 1\n[segmentation]\nquiet_window = \"3601s\"\n", false},
		{"max_buffer min-1", "config_version = 1\n[segmentation]\nbatch_messages = 2\nmax_buffer_messages = 7\n", false},
		{"max_buffer min", "config_version = 1\n[segmentation]\nbatch_messages = 2\nmax_buffer_messages = 8\n", true},
		{"max_buffer max", "config_version = 1\n[segmentation]\nmax_buffer_messages = 128\n", true},
		{"max_buffer max+1", "config_version = 1\n[segmentation]\nmax_buffer_messages = 129\n", false},

		// [embedding]
		{"embedding dim min-1", "config_version = 1\n[embedding]\ndimensions = 63\n", false},
		{"embedding dim min", "config_version = 1\n[embedding]\ndimensions = 64\n", true},
		{"embedding dim max", "config_version = 1\n[embedding]\ndimensions = 4096\n", true},
		{"embedding dim max+1", "config_version = 1\n[embedding]\ndimensions = 4097\n", false},
		{"embedding timeout min", "config_version = 1\n[embedding]\ntimeout = \"1s\"\n", true},
		{"embedding timeout max", "config_version = 1\n[embedding]\ntimeout = \"120s\"\n", true},
		{"embedding timeout max+1", "config_version = 1\n[embedding]\ntimeout = \"121s\"\n", false},
		{"embedding batch min-1", "config_version = 1\n[embedding]\nbatch_size = 0\n", false},
		{"embedding batch min", "config_version = 1\n[embedding]\nbatch_size = 1\n", true},
		{"embedding batch max", "config_version = 1\n[embedding]\nbatch_size = 64\n", true},
		{"embedding batch max+1", "config_version = 1\n[embedding]\nbatch_size = 65\n", false},
		{"embedding empty api_key_env ok", "config_version = 1\n[embedding]\napi_key_env = \"\"\n", true},
		{"embedding bad api_key_env", "config_version = 1\n[embedding]\napi_key_env = \"9BAD\"\n", false},

		// [rerank]
		{"rerank timeout min", "config_version = 1\n[rerank]\ntimeout = \"1s\"\n", true},
		{"rerank timeout max", "config_version = 1\n[rerank]\ntimeout = \"30s\"\n", true},
		{"rerank timeout max+1", "config_version = 1\n[rerank]\ntimeout = \"31s\"\n", false},
		{"rerank top_n min-1", "config_version = 1\n[rerank]\ntop_n = 0\n", false},
		{"rerank top_n min", "config_version = 1\n[rerank]\ntop_n = 1\n", true},
		{"rerank top_n max", "config_version = 1\n[rerank]\ntop_n = 32\n", true},
		{"rerank top_n max+1", "config_version = 1\n[rerank]\ntop_n = 33\n", false},
		{"rerank empty api_key_env ok", "config_version = 1\n[rerank]\napi_key_env = \"\"\n", true},
		{"rerank bad api_key_env", "config_version = 1\n[rerank]\napi_key_env = \"bad-name\"\n", false},

		// [llm]
		{"llm empty api_key_env rejected", "config_version = 1\n[llm]\napi_key_env = \"\"\n", false},
		{"llm timeout min", "config_version = 1\n[llm]\ntimeout = \"1s\"\n", true},
		{"llm timeout max", "config_version = 1\n[llm]\ntimeout = \"10m\"\n", true},
		{"llm timeout max+1", "config_version = 1\n[llm]\ntimeout = \"601s\"\n", false},
		{"llm max_concurrency min-1", "config_version = 1\n[llm]\nmax_concurrency = 0\n", false},
		{"llm max_concurrency min", "config_version = 1\n[llm]\nmax_concurrency = 1\n", true},
		{"llm max_concurrency max", "config_version = 1\n[llm]\nmax_concurrency = 8\n", true},
		{"llm max_concurrency max+1", "config_version = 1\n[llm]\nmax_concurrency = 9\n", false},
		{"llm wall_time min-1", "config_version = 1\n[llm]\ndaily_wall_time_budget = \"59s\"\n", false},
		{"llm wall_time min", "config_version = 1\n[llm]\ndaily_wall_time_budget = \"1m\"\n", true},
		{"llm wall_time max", "config_version = 1\n[llm]\ndaily_wall_time_budget = \"24h\"\n", true},
		{"llm wall_time max+1", "config_version = 1\n[llm]\ndaily_wall_time_budget = \"25h\"\n", false},
		{"llm reasoning invalid", "config_version = 1\n[llm]\nreasoning_effort = \"turbo\"\n", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTOML(tc.toml)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, got err=%v for:\n%s", tc.valid, err, tc.toml)
			}
		})
	}

	// All 7 reasoning_effort values.
	for _, r := range []ReasoningEffort{
		ReasoningEffortNone, ReasoningEffortMinimal, ReasoningEffortLow,
		ReasoningEffortMedium, ReasoningEffortHigh, ReasoningEffortXhigh, ReasoningEffortMax,
	} {
		eff, err := ParseTOML(fmt.Sprintf("config_version = 1\n[llm]\nreasoning_effort = %q\n", r))
		if err != nil {
			t.Fatalf("reasoning_effort %q failed: %v", r, err)
		}
		got := eff.Config().Llm.ReasoningEffort
		if got == nil || *got != r {
			t.Fatalf("reasoning_effort got %v, want %q", got, r)
		}
	}

	// All 5 cross-field relations.
	t.Run("cross_field_1_capture", func(t *testing.T) {
		if _, err := ParseTOML("config_version = 1\n[capture]\npreview_bytes = 65536\ninline_payload_bytes = 65536\n"); err != nil {
			t.Fatalf("equal preview/inline should pass: %v", err)
		}
		_, err := ParseTOML("config_version = 1\n[capture]\npreview_bytes = 8192\ninline_payload_bytes = 8191\n")
		if !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("expected ErrInvalidRelation, got %v", err)
		}
	})

	t.Run("cross_field_2_recovery", func(t *testing.T) {
		if _, err := ParseTOML("config_version = 1\n[recovery]\nmax_bundle_mib = 128\nmax_untracked_total_mib = 128\n"); err != nil {
			t.Fatalf("equal untracked_total/bundle should pass: %v", err)
		}
		// max_untracked_file_mib > max_untracked_total_mib is explicitly allowed per Rust domain_config.rs.
		if _, err := parsedExampleWith(t, "max_untracked_file_mib = 16", "max_untracked_file_mib = 129"); err != nil {
			t.Fatalf("max_untracked_file_mib=129 should pass: %v", err)
		}
		_, err := ParseTOML("config_version = 1\n[recovery]\nmax_bundle_mib = 256\nmax_untracked_total_mib = 257\n")
		if !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("expected ErrInvalidRelation, got %v", err)
		}
	})

	t.Run("cross_field_3_segmentation", func(t *testing.T) {
		if _, err := ParseTOML("config_version = 1\n[segmentation]\nbatch_messages = 16\nmax_buffer_messages = 16\n"); err != nil {
			t.Fatalf("equal batch/max_buffer should pass: %v", err)
		}
		_, err := ParseTOML("config_version = 1\n[segmentation]\nbatch_messages = 24\nmax_buffer_messages = 16\n")
		if !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("expected ErrInvalidRelation, got %v", err)
		}
	})

	t.Run("cross_field_4_forgetting_order", func(t *testing.T) {
		if _, err := ParseTOML("config_version = 1\n[dreaming]\nforgetting_atom_fade_after = \"29d\"\nforgetting_atom_dormant_after = \"30d\"\nforgetting_atom_extended_dormant_after = \"30d\"\n"); err != nil {
			t.Fatalf("fade < dormant == extended should pass: %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[dreaming]\nforgetting_atom_fade_after = \"30d\"\nforgetting_atom_dormant_after = \"30d\"\n"); !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("fade == dormant should fail with ErrInvalidRelation, got %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[dreaming]\nforgetting_atom_dormant_after = \"61d\"\nforgetting_atom_extended_dormant_after = \"60d\"\n"); !errors.Is(err, ErrInvalidRelation) {
			t.Fatalf("dormant > extended should fail with ErrInvalidRelation, got %v", err)
		}
	})

	t.Run("cross_field_5_episode_enrichment", func(t *testing.T) {
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 0\n"); err != nil {
			t.Fatalf("off with 0 should pass: %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 4\n"); err != nil {
			t.Fatalf("off with 4 should pass: %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 5\n"); err == nil {
			t.Fatal("off with 5 should fail")
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 0\n"); err == nil {
			t.Fatal("adaptive with 0 should fail")
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 1\n"); err != nil {
			t.Fatalf("adaptive with 1 should pass: %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 4\n"); err != nil {
			t.Fatalf("adaptive with 4 should pass: %v", err)
		}
		if _, err := ParseTOML("config_version = 1\n[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 5\n"); err == nil {
			t.Fatal("adaptive with 5 should fail")
		}
	})

	// Combined recovery/capture valid pairs.
	if _, err := parsedExampleWithMany(t, [][2]string{
		{"preview_bytes = 8192", "preview_bytes = 65536"},
		{"inline_payload_bytes = 32768", "inline_payload_bytes = 65536"},
	}); err != nil {
		t.Fatalf("equal max preview/inline failed: %v", err)
	}
}

func TestDurationValueParsingAndCanonicalization(t *testing.T) {
	valid := []struct {
		in   string
		secs uint64
		lit  string
	}{
		{"1s", 1, "1s"},
		{"90s", 90, "90s"},
		{"60s", 60, "1m"},
		{"3m", 180, "3m"},
		{"120m", 7200, "2h"},
		{"24h", 86400, "1d"},
		{"7d", 604800, "7d"},
	}
	for _, tc := range valid {
		d, err := ParseDuration(tc.in)
		if err != nil {
			t.Fatalf("ParseDuration(%q) failed: %v", tc.in, err)
		}
		if d.Seconds() != tc.secs || d.CanonicalLiteral() != tc.lit {
			t.Fatalf("ParseDuration(%q) = (%d, %q), want (%d, %q)", tc.in, d.Seconds(), d.CanonicalLiteral(), tc.secs, tc.lit)
		}
	}
	for _, bad := range []string{
		"", "0s", "0m", "0h", "0d", "-1s", "+1s", "1.5s", "100ms", "1h30m", "10", "1w", "18446744073709551615d", "s",
	} {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("expected ParseDuration(%q) to fail", bad)
		}
	}
}

func TestValidatedBaseURLAndDataDirAndEnvNames(t *testing.T) {
	for _, good := range []string{
		"https://example.com/v1",
		"https://provider.example:443/v1",
		"http://localhost:8080/v1",
		"http://LOCALHOST/v1",
		"http://127.0.0.1/v1",
		"http://127.1.2.3:11434/v1",
		"http://[::1]/v1",
		"http://[::1]:8080/v1",
		"http://[0:0:0:0:0:0:0:1]/v1",
		"https://example.com",
		"https://example.com/v1@literal",
	} {
		if _, err := ParseBaseURL(good); err != nil {
			t.Fatalf("ParseBaseURL(%q) failed: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"http://example.com/v1",
		"http://localhost.evil.com/v1",
		"http://127.0.0.1.evil.com/v1",
		"http://[::ffff:127.0.0.1]/v1",
		"http://[::2]/v1",
		"http://[::1%25lo]/v1",
		"ftp://example.com/v1",
		"/relative",
		"https://user@example.com/v1",
		"https://user:pass@example.com/v1",
		"https://@example.com/v1",
		"https://example.com/v1#fragment",
		"https://example.com/v1#",
		"https://",
		"https://example.com:99999/v1",
		"https://example.com/v1\n",
	} {
		if _, err := ParseBaseURL(bad); err == nil {
			t.Fatalf("expected ParseBaseURL(%q) to fail", bad)
		}
	}

	// data_dir rules.
	for _, good := range []string{
		"/var/lib/evertrace",
		"~",
		"~/.evertrace/data",
		"$HOME",
		"$HOME/evertrace",
		"$A_0/data",
		"${XDG_DATA_HOME}",
		"${XDG_DATA_HOME}/evertrace",
	} {
		if _, err := parsedExampleWith(t, "~/.evertrace/data", good); err != nil {
			t.Fatalf("data_dir %q should pass: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "$", "${}", "$0BAD", "$BAD-NAME/path", "${NAME", "${BAD-NAME}", "${NAME}suffix", "~user", "relative/path",
	} {
		if _, err := parsedExampleWith(t, "~/.evertrace/data", bad); err == nil {
			t.Fatalf("data_dir %q should fail", bad)
		}
	}
	if _, err := parsedExampleWith(t, `data_dir = "~/.evertrace/data"`, `data_dir = "\u0000"`); err == nil {
		t.Fatal("data_dir with NUL byte should fail")
	}

	// Env name & short text bounds.
	for _, good := range []string{"A", "_A", "A0_B", strings.Repeat("A", 128)} {
		if _, err := parsedExampleWith(t, "EVERTRACE_LLM_API_KEY", good); err != nil {
			t.Fatalf("env name %q should pass: %v", good, err)
		}
	}
	for _, bad := range []string{"", "0A", "A-B", "A B", strings.Repeat("A", 129)} {
		if _, err := parsedExampleWith(t, "EVERTRACE_LLM_API_KEY", bad); err == nil {
			t.Fatalf("env name %q should fail", bad)
		}
	}
	if _, err := parsedExampleWith(t, "openai_compatible", strings.Repeat("x", 256)); err != nil {
		t.Fatalf("256B provider should pass: %v", err)
	}
	if _, err := parsedExampleWith(t, "openai_compatible", strings.Repeat("x", 257)); err == nil {
		t.Fatal("257B provider should fail")
	}
	if _, err := parsedExampleWith(t, "provider-model-name", "   "); err == nil {
		t.Fatal("whitespace model should fail")
	}
}

func TestExtraHeadersForbiddenCapAndValidation(t *testing.T) {
	forbidden := []string{
		"authorization",
		"proxy-authorization",
		"x-api-key",
		"api-key",
		"cookie",
		"host",
		"content-type",
		"content-length",
		"transfer-encoding",
		"connection",
		"anthropic-version",
	}
	sections := []string{"llm", "embedding", "rerank"}
	for _, sec := range sections {
		for _, hdr := range forbidden {
			for _, variant := range []string{hdr, strings.ToUpper(hdr), strings.ToUpper(hdr[:1]) + hdr[1:]} {
				doc := fmt.Sprintf("config_version = 1\n[%s.extra_headers]\n%q = \"v\"\n", sec, variant)
				if _, err := ParseTOML(doc); err == nil {
					t.Fatalf("expected forbidden header %q in [%s] to be rejected", variant, sec)
				}
			}
		}
	}

	// Cap 16 allowed, 17 rejected.
	var sb strings.Builder
	sb.WriteString("config_version = 1\n[llm.extra_headers]\n")
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&sb, "x-hdr-%02d = \"val-%02d\"\n", i, i)
	}
	if _, err := ParseTOML(sb.String()); err != nil {
		t.Fatalf("16 extra_headers should pass: %v", err)
	}
	sb.WriteString("x-hdr-16 = \"val-16\"\n")
	if _, err := ParseTOML(sb.String()); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("17 extra_headers should fail with ErrOutOfRange, got %v", err)
	}

	// Invalid header tokens, case-insensitive duplicates, untrimmed / non-ASCII / oversized values.
	badDocs := []string{
		"config_version = 1\n[llm.extra_headers]\n\"bad header\" = \"v\"\n",
		"config_version = 1\n[llm.extra_headers]\n\"\" = \"v\"\n",
		fmt.Sprintf("config_version = 1\n[llm.extra_headers]\n%q = \"v\"\n", strings.Repeat("a", 65)),
		"config_version = 1\n[llm.extra_headers]\nx-dup = \"1\"\nX-Dup = \"2\"\n",
		"config_version = 1\n[llm.extra_headers]\nx-a = \"\"\n",
		"config_version = 1\n[llm.extra_headers]\nx-a = \" leading\"\n",
		"config_version = 1\n[llm.extra_headers]\nx-a = \"trailing \"\n",
		"config_version = 1\n[llm.extra_headers]\nx-a = \"line1\\nline2\"\n",
		"config_version = 1\n[llm.extra_headers]\nx-a = \"中文\"\n",
		fmt.Sprintf("config_version = 1\n[llm.extra_headers]\nx-a = %q\n", strings.Repeat("v", 257)),
	}
	for _, doc := range badDocs {
		if _, err := ParseTOML(doc); err == nil {
			t.Fatalf("expected invalid extra_headers to fail:\n%s", doc)
		}
	}

	// Boundary 64B key and 256B value with internal space are valid.
	okDoc := fmt.Sprintf("config_version = 1\n[llm.extra_headers]\n%q = %q\n",
		strings.Repeat("a", 64), "a "+strings.Repeat("b", 254))
	if _, err := ParseTOML(okDoc); err != nil {
		t.Fatalf("max-length valid extra_header failed: %v", err)
	}
}

func TestSessionImportPathLimitsAndOptInPolicy(t *testing.T) {
	// 128 entries ok, 129 rejected.
	paths := make([]string, 128)
	for i := range paths {
		paths[i] = fmt.Sprintf("/tmp/p%d", i)
	}
	cfg := DefaultConfig()
	cfg.SessionImport.IncludePaths = paths
	if _, err := NewEffectiveConfig(cfg); err != nil {
		t.Fatalf("128 include_paths should pass: %v", err)
	}
	cfg.SessionImport.IncludePaths = append(paths, "/tmp/p128")
	if _, err := NewEffectiveConfig(cfg); err == nil {
		t.Fatal("129 include_paths should fail")
	}

	// 4096B path ok, 4097B rejected.
	cfg = DefaultConfig()
	cfg.SessionImport.ExcludePaths = []string{"/" + strings.Repeat("a", 4095)}
	if _, err := NewEffectiveConfig(cfg); err != nil {
		t.Fatalf("4096B exclude path should pass: %v", err)
	}
	cfg.SessionImport.ExcludePaths = []string{"/" + strings.Repeat("a", 4096)}
	if _, err := NewEffectiveConfig(cfg); err == nil {
		t.Fatal("4097B exclude path should fail")
	}

	// Opt-in policy + optional nil workspace + AutoTrack.
	home := "/home/tester"
	optIn := SessionImportConfig{
		AutoTrackActive: true,
		OptInOnly:       true,
		IncludePaths:    []string{"~/work"},
		ExcludePaths:    []string{"~/work/secret"},
	}
	if !optIn.AllowsWorkspacePathWithHome("/home/tester/work/app", home) {
		t.Fatal("expected ~/work/app allowed")
	}
	if optIn.AllowsWorkspacePathWithHome("/home/tester/work/secret/sub", home) {
		t.Fatal("expected ~/work/secret/sub excluded")
	}
	if optIn.AllowsWorkspacePathWithHome("/home/tester/other", home) {
		t.Fatal("expected /home/tester/other disallowed under opt_in_only")
	}
	if optIn.AllowsOptionalWorkspacePathWithHome(nil, home) {
		t.Fatal("expected nil workspace disallowed under opt_in_only")
	}
	if !(SessionImportConfig{OptInOnly: false}).AllowsOptionalWorkspacePathWithHome(nil, home) {
		t.Fatal("expected nil workspace allowed when opt_in_only=false")
	}
	ws := "/home/tester/work/app"
	optInDisabled := optIn
	optInDisabled.AutoTrackActive = false
	if optInDisabled.AllowsAutoTrack(&ws) {
		t.Fatal("expected AllowsAutoTrack false when AutoTrackActive=false")
	}
}

func TestConfigDiscoveryPrecedenceAndResolveDataDir(t *testing.T) {
	env := map[string]string{
		"HOME":            "/home/alice",
		"XDG_CONFIG_HOME": "/home/alice/.config-xdg-ignored",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	// Default ignores XDG_CONFIG_HOME and uses $HOME/.evertrace/config.toml.
	got, err := DiscoverPathWithEnv("", lookup)
	if err != nil {
		t.Fatalf("DiscoverPathWithEnv default: %v", err)
	}
	if got != "/home/alice/.evertrace/config.toml" {
		t.Fatalf("got %q, want /home/alice/.evertrace/config.toml", got)
	}

	// EVERTRACE_CONFIG overrides $HOME.
	env["EVERTRACE_CONFIG"] = "/etc/evertrace/custom.toml"
	got, err = DiscoverPathWithEnv("", lookup)
	if err != nil || got != "/etc/evertrace/custom.toml" {
		t.Fatalf("EVERTRACE_CONFIG got (%q, %v)", got, err)
	}

	// Explicit --config overrides EVERTRACE_CONFIG.
	got, err = DiscoverPathWithEnv("/tmp/explicit.toml", lookup)
	if err != nil || got != "/tmp/explicit.toml" {
		t.Fatalf("explicit got (%q, %v)", got, err)
	}

	// Empty EVERTRACE_CONFIG fails closed instead of falling back to $HOME.
	env["EVERTRACE_CONFIG"] = ""
	if _, err := DiscoverPathWithEnv("", lookup); !errors.Is(err, ErrConfigEnvEmpty) {
		t.Fatalf("empty EVERTRACE_CONFIG got %v, want ErrConfigEnvEmpty", err)
	}

	// Missing HOME fails when neither explicit nor EVERTRACE_CONFIG is set.
	delete(env, "EVERTRACE_CONFIG")
	delete(env, "HOME")
	if _, err := DiscoverPathWithEnv("", lookup); !errors.Is(err, ErrHomeUnavailable) {
		t.Fatalf("missing HOME got %v, want ErrHomeUnavailable", err)
	}

	// ResolveDataDirWithEnv parity.
	envVars := map[string]string{"ROOT": "/var/evertrace", "REL": "relative/dir"}
	envLookup := func(k string) (string, bool) { v, ok := envVars[k]; return v, ok }
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"/abs/data", "/abs/data"},
		{"~", "/home/alice"},
		{"~/data", "/home/alice/data"},
		{"$ROOT", "/var/evertrace"},
		{"$ROOT/data", "/var/evertrace/data"},
		{"$ROOT//data", "/var/evertrace/data"},
		{"${ROOT}/data", "/var/evertrace/data"},
	} {
		got, err := ResolveDataDirWithEnv(tc.raw, "/home/alice", envLookup)
		if err != nil || got != tc.want {
			t.Fatalf("ResolveDataDirWithEnv(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"", "relative", "$REL/data", "$MISSING/data", "${ROOT}bad", "${1BAD}/data",
		"~/data\x00", "/abs/\nbad", "/abs/\x7fbad",
	} {
		if _, err := ResolveDataDirWithEnv(bad, "/home/alice", envLookup); !errors.Is(err, ErrUnresolvedDataDir) {
			t.Fatalf("ResolveDataDirWithEnv(%q) got %v, want ErrUnresolvedDataDir", bad, err)
		}
	}
	// Stricter ipc.ResolveDataDir parity: relative/control home, control env, nil lookupEnv.
	if _, err := ResolveDataDirWithEnv("~/data", "relative/home", envLookup); !errors.Is(err, ErrUnresolvedDataDir) {
		t.Fatalf("relative home got %v, want ErrUnresolvedDataDir", err)
	}
	if _, err := ResolveDataDirWithEnv("~", "/home/ali\nce", envLookup); !errors.Is(err, ErrUnresolvedDataDir) {
		t.Fatalf("control home got %v, want ErrUnresolvedDataDir", err)
	}
	envVars["CTRL"] = "/var/\tevertrace"
	if _, err := ResolveDataDirWithEnv("$CTRL/data", "/home/alice", envLookup); !errors.Is(err, ErrUnresolvedDataDir) {
		t.Fatalf("control env got %v, want ErrUnresolvedDataDir", err)
	}
	if _, err := ResolveDataDirWithEnv("$ROOT/data", "/home/alice", nil); !errors.Is(err, ErrUnresolvedDataDir) {
		t.Fatalf("nil lookupEnv got %v, want ErrUnresolvedDataDir", err)
	}
}

func TestEffectiveConfigImmutabilityAndLoadFile(t *testing.T) {
	raw := `config_version = 1
[session_import]
include_paths = ["/tmp/a"]
exclude_paths = ["/tmp/b"]
[llm]
reasoning_effort = "high"
[llm.extra_headers]
x-client = "evertrace"
`
	eff, err := ParseTOML(raw)
	if err != nil {
		t.Fatalf("ParseTOML: %v", err)
	}
	origHash := eff.Hash()

	// Mutating returned Config() copy must NOT affect EffectiveConfig.
	mut := eff.Config()
	mut.SessionImport.IncludePaths[0] = "/tmp/mutated"
	mut.SessionImport.ExcludePaths[0] = "/tmp/mutated"
	mut.Llm.ExtraHeaders["x-client"] = "mutated"
	*mut.Llm.ReasoningEffort = ReasoningEffortNone

	clean := eff.Config()
	if clean.SessionImport.IncludePaths[0] != "/tmp/a" ||
		clean.SessionImport.ExcludePaths[0] != "/tmp/b" ||
		clean.Llm.ExtraHeaders["x-client"] != "evertrace" ||
		*clean.Llm.ReasoningEffort != ReasoningEffortHigh {
		t.Fatalf("EffectiveConfig was mutated through Config() copy: %+v", clean)
	}
	if eff.Hash() != origHash {
		t.Fatal("EffectiveConfig hash changed")
	}

	// LoadFile works on valid files and rejects >1 MiB files.
	dir := t.TempDir()
	okPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(okPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	loaded, err := LoadFile(okPath)
	if err != nil || loaded.Hash() != origHash {
		t.Fatalf("LoadFile valid = (%v, %v)", loaded, err)
	}
	hugePath := filepath.Join(dir, "huge.toml")
	if err := os.WriteFile(hugePath, append([]byte("config_version = 1\n# "), make([]byte, MaxConfinedConfigBytes)...), 0o600); err != nil {
		t.Fatalf("WriteFile huge: %v", err)
	}
	if _, err := LoadFile(hugePath); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("LoadFile huge got %v, want ErrInvalidToml", err)
	}
}

func TestReadConfinedFileAndLoadFileAdversarial(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.toml")
	if err := os.WriteFile(validPath, []byte("config_version = 1\n"), 0o600); err != nil {
		t.Fatalf("WriteFile valid: %v", err)
	}

	// 1. Symlink to valid config must be rejected without following (ELOOP).
	symPath := filepath.Join(dir, "symlink.toml")
	if err := os.Symlink(validPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := ReadConfinedFile(symPath, MaxConfinedConfigBytes); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("ReadConfinedFile(symlink) got %v, want ELOOP", err)
	}
	if _, err := LoadFile(symPath); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("LoadFile(symlink) got %v, want ELOOP", err)
	}

	// 2. Dangling symlink must also be rejected with ELOOP (not ENOENT).
	danglingPath := filepath.Join(dir, "dangling.toml")
	if err := os.Symlink(filepath.Join(dir, "missing-target.toml"), danglingPath); err != nil {
		t.Fatalf("Symlink dangling: %v", err)
	}
	if _, err := LoadFile(danglingPath); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("LoadFile(dangling) got %v, want ELOOP", err)
	}

	// 3. Oversized (>1 MiB) regular file must be rejected with ErrInvalidToml.
	oversizedPath := filepath.Join(dir, "oversized.toml")
	prefix := []byte("config_version = 1\n# ")
	oversized := make([]byte, MaxConfinedConfigBytes+1)
	copy(oversized, prefix)
	for i := len(prefix); i < len(oversized); i++ {
		oversized[i] = 'a'
	}
	if err := os.WriteFile(oversizedPath, oversized, 0o600); err != nil {
		t.Fatalf("WriteFile oversized: %v", err)
	}
	if _, err := ReadConfinedFile(oversizedPath, MaxConfinedConfigBytes); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("ReadConfinedFile(oversized) got %v, want ErrInvalidToml", err)
	}
	if _, err := LoadFile(oversizedPath); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("LoadFile(oversized) got %v, want ErrInvalidToml", err)
	}

	// 4. Exact 1 MiB valid UTF-8 regular file is accepted.
	exactPath := filepath.Join(dir, "exact.toml")
	if err := os.WriteFile(exactPath, oversized[:MaxConfinedConfigBytes], 0o600); err != nil {
		t.Fatalf("WriteFile exact: %v", err)
	}
	if _, err := LoadFile(exactPath); err != nil {
		t.Fatalf("LoadFile(exact 1 MiB) failed: %v", err)
	}

	// 5. Invalid UTF-8 regular file must be rejected with ErrInvalidToml.
	badUTF8Path := filepath.Join(dir, "bad-utf8.toml")
	if err := os.WriteFile(badUTF8Path, []byte("config_version = 1\n# \xff\xfe\n"), 0o600); err != nil {
		t.Fatalf("WriteFile bad UTF-8: %v", err)
	}
	if _, err := ReadConfinedFile(badUTF8Path, MaxConfinedConfigBytes); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("ReadConfinedFile(bad-utf8) got %v, want ErrInvalidToml", err)
	}

	// 6. Directory must be rejected without hanging.
	subDir := filepath.Join(dir, "config-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := LoadFile(subDir); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("LoadFile(dir) got %v, want ErrInvalidToml", err)
	}

	// 7. FIFO must fail immediately (<50ms) without blocking for a writer.
	fifoPath := filepath.Join(dir, "config.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	type fifoResult struct {
		err     error
		elapsed time.Duration
	}
	done := make(chan fifoResult, 1)
	go func() {
		start := time.Now()
		_, err := LoadFile(fifoPath)
		done <- fifoResult{err: err, elapsed: time.Since(start)}
	}()
	select {
	case res := <-done:
		if !errors.Is(res.err, ErrInvalidToml) {
			t.Fatalf("LoadFile(fifo) got %v, want ErrInvalidToml", res.err)
		}
		if res.elapsed >= 50*time.Millisecond {
			t.Fatalf("LoadFile(fifo) took %v, want <50ms", res.elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadFile(fifo) hung waiting for writer")
	}

	// 8. Missing file preserves os.ErrNotExist.
	if _, err := LoadFile(filepath.Join(dir, "does-not-exist.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadFile(missing) got %v, want os.ErrNotExist", err)
	}
}
