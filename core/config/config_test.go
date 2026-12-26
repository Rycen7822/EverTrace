package config

import (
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
	needle, replacement := from, to
	if q := fmt.Sprintf("%q", from); strings.Contains(example, q) {
		needle, replacement = q, fmt.Sprintf("%q", to)
	}
	if !strings.Contains(example, needle) {
		t.Fatalf("missing replacement source %q in example config", from)
	}
	return ParseTOML(strings.Replace(example, needle, replacement, 1))
}

func mustParseTOML(t *testing.T, raw string) *EffectiveConfig {
	t.Helper()
	eff, err := ParseTOML(raw)
	if err != nil {
		t.Fatalf("ParseTOML failed: %v\n%s", err, raw)
	}
	return eff
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

func TestETC1EffectiveConfigRoundTripAndDeterminism(t *testing.T) {
	def := DefaultEffectiveConfig()
	rawTOML, err := def.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	if reparsed := mustParseTOML(t, rawTOML); def.HashHex() != reparsed.HashHex() {
		t.Fatalf("canonical config hash mismatch across round-trip")
	}
}

func TestExampleRoundTripAndDefaultsParity(t *testing.T) {
	def := DefaultEffectiveConfig()
	parsed := mustParseTOML(t, loadExampleTOML(t))
	if !parsed.Equal(def) {
		t.Fatalf("example hash %s != default hash %s", parsed.HashHex(), def.HashHex())
	}

	minimal := mustParseTOML(t, "config_version = 1\n")
	if !minimal.Equal(def) {
		t.Fatalf("minimal hash %s != default hash %s", minimal.HashHex(), def.HashHex())
	}
	cfg := minimal.Config()
	if cfg.Segmentation.BatchMessages != 8 || cfg.Segmentation.QuietWindow.Seconds() != 180 || cfg.Segmentation.MaxBufferMessages != 32 ||
		cfg.Embedding.Enabled || cfg.Embedding.Dimensions != 1536 || !cfg.Embedding.SendDimensions || cfg.Embedding.DailyCallBudget != 1000 ||
		cfg.Rerank.Enabled || cfg.Rerank.TopN != 10 || cfg.Rerank.Timeout.Seconds() != 5 ||
		!cfg.Dreaming.DeepEnabled || cfg.Dreaming.DeepInterval.Seconds() != 86400 || cfg.Dreaming.ProcedureDistillationMode != ProcedureDistillationClusteredAuto ||
		!cfg.Dreaming.ForgettingEnabled || cfg.Dreaming.ForgettingAtomFadeAfter.Seconds() != 7*86400 ||
		cfg.Dreaming.ForgettingAtomDormantAfter.Seconds() != 30*86400 || cfg.Dreaming.ForgettingAtomExtendedDormantAfter.Seconds() != 60*86400 ||
		cfg.Search.DefaultMode != SearchModeFast || cfg.Search.FastCandidateLimit != 3 || cfg.Search.DeepCandidateLimit != 6 || cfg.Search.DeepMaxRounds != 2 ||
		!cfg.SessionImport.AutoTrackActive || cfg.SessionImport.OptInOnly || len(cfg.SessionImport.IncludePaths) != 0 || len(cfg.SessionImport.ExcludePaths) != 0 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	partialRuntime := mustParseTOML(t, "config_version = 1\n[runtime]\nlog_level = \"debug\"\n")
	if fullRuntime, err := parsedExampleWith(t, `log_level = "info"`, `log_level = "debug"`); err != nil || !partialRuntime.Equal(fullRuntime) {
		t.Fatalf("partial runtime parity failed: err=%v", err)
	}

	rendered, err := parsed.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	if rt := mustParseTOML(t, rendered); !rt.Equal(parsed) {
		t.Fatalf("round-trip hash mismatch: got %s want %s", rt.HashHex(), parsed.HashHex())
	}
	if changed, err := parsedExampleWith(t, "search_token_budget = 600", "search_token_budget = 601"); err != nil || changed.Equal(parsed) {
		t.Fatalf("expected different hash after semantic change (err=%v)", err)
	}

	for _, bad := range []string{
		"", "[runtime]\nlog_level = \"debug\"\n", "config_version = 0\n", "config_version = 2\n",
		"config_version = -1\n", "config_version = 1\nunknown = true\n",
		"config_version = 1\n[unknown_section]\nfoo = 1\n", string([]byte{0xff, 0xfe}),
	} {
		if _, err := ParseTOML(bad); err == nil {
			t.Fatalf("expected error for invalid TOML %q", bad)
		}
	}
}

func TestConfigLiveU32MaxStrictBoundsAndPathBoundary(t *testing.T) {
	eff := mustParseTOML(t, `config_version = 1
[embedding]
daily_call_budget = 4294967295
dimensions = 4096
[llm]
daily_call_budget = 4294967295
daily_input_token_budget = 9223372036854775807
daily_output_token_budget = 9223372036854775807
`)
	cfg := eff.Config()
	if cfg.Llm.DailyCallBudget != math.MaxUint32 || cfg.Embedding.DailyCallBudget != math.MaxUint32 ||
		cfg.Llm.DailyInputTokenBudget != math.MaxInt64 || cfg.Llm.DailyOutputTokenBudget != math.MaxInt64 ||
		cfg.Embedding.Dimensions != 4096 {
		t.Fatalf("unexpected max budgets: llm=%+v emb=%+v", cfg.Llm, cfg.Embedding)
	}

	for _, bad := range []string{
		"[llm]\ndaily_call_budget = 4294967296", "[llm]\ndaily_call_budget = -1", "[llm]\ndaily_call_budget = 0",
		"[embedding]\ndaily_call_budget = 4294967296", "[embedding]\ndaily_call_budget = 0",
		"[llm]\ndaily_input_token_budget = 0", "[llm]\ndaily_input_token_budget = -1",
		"[llm]\ndaily_output_token_budget = 0", "[llm]\ndaily_input_token_budget = 0\nunlimited_token_budget = true",
	} {
		if _, err := ParseTOML("config_version = 1\n" + bad + "\n"); err == nil {
			t.Fatalf("expected error for overflow/zero budget: %s", bad)
		}
	}

	home := "/home/tester"
	excluded := SessionImportConfig{AutoTrackActive: true, ExcludePaths: []string{"~/.orca/bots", "/home/tester/proj"}}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/home/tester/.orca/bots/wikibot", false},
		{"/home/tester/proj", false},
		{"/home/tester/proj/sub", false},
		{"/home/tester/project", true},
		{"/home/tester/proj-v2/src", true},
	} {
		if got := excluded.AllowsWorkspacePathWithHome(tc.path, home); got != tc.want {
			t.Fatalf("AllowsWorkspacePathWithHome(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	for _, badExclude := range [][]string{
		{"relative/path"}, {"~/../escape"}, {"/home/tester/../escape"}, {"$HOME/proj"}, {"/home/tester/ok", "bad/relative"},
	} {
		if (SessionImportConfig{ExcludePaths: badExclude}).AllowsWorkspacePathWithHome("/home/tester/any", home) {
			t.Fatalf("expected fail-closed false for invalid exclude_paths=%v", badExclude)
		}
	}
	if (SessionImportConfig{ExcludePaths: []string{"~/secret"}}).AllowsWorkspacePathWithHome("/home/tester/any", "") {
		t.Fatal("expected fail-closed false when exclude uses ~ and HOME is unavailable")
	}
}

func TestAll12SectionBoundariesAndCrossFieldRelations(t *testing.T) {
	checkDoc := func(name, body string, valid bool) {
		t.Helper()
		_, err := ParseTOML("config_version = 1\n" + body + "\n")
		if (err == nil) != valid {
			t.Fatalf("%s: valid=%v, got err=%v for:\n%s", name, valid, err, body)
		}
	}

	// Numeric/duration range checks: below (optional), min, max, above.
	for _, r := range []struct{ sec, key, below, minV, maxV, above, extra string }{
		{"dreaming", "idle_after", `"299s"`, `"5m"`, `"1d"`, `"86401s"`, ""},
		{"dreaming", "integrity_sweep_interval", `"3599s"`, `"1h"`, `"7d"`, `"604801s"`, ""},
		{"dreaming", "max_llm_tasks_per_run", "", "0", "16", "17", ""},
		{"dreaming", "max_wall_time", `"59s"`, `"60s"`, `"24h"`, `"25h"`, ""},
		{"dreaming", "deep_interval", `"59s"`, `"60s"`, `"30d"`, `"31d"`, ""},
		{"dreaming", "deep_min_delta", "0", "1", "10000", "10001", ""},
		{"dreaming", "deep_max_clusters_per_run", "0", "1", "32", "33", ""},
		{"dreaming", "forgetting_sweep_interval", `"59s"`, `"60s"`, `"30d"`, `"31d"`, ""},
		{"dreaming", "forgetting_proposal_expire_after", `"3599s"`, `"1h"`, `"365d"`, `"366d"`, ""},
		{"dreaming", "forgetting_proposal_max_defers", "0", "1", "32", "33", ""},
		{"dreaming", "forgetting_ephemeral_dormant_after", `"3599s"`, `"1h"`, `"365d"`, `"366d"`, ""},
		{"dreaming", "forgetting_probationary_dormant_after", `"3599s"`, `"1h"`, `"365d"`, `"366d"`, ""},
		{"dreaming", "forgetting_fade_max_penalty_pct", "", "0", "50", "51", ""},
		{"dreaming", "forgetting_atom_extension_min_strong_uses", "0", "1", "1000", "1001", ""},
		{"dreaming", "forgetting_weak_refresh_bonus", `"59s"`, `"60s"`, `"30d"`, `"31d"`, ""},
		{"dreaming", "forgetting_weak_refresh_max_streak", "", "0", "32", "33", ""},
		{"search", "search_token_budget", "", "0", "1200", "1201", ""},
		{"search", "get_token_budget", "", "0", "2400", "2401", ""},
		{"search", "fast_candidate_limit", "0", "1", "10", "11", ""},
		{"search", "deep_candidate_limit", "0", "1", "16", "17", ""},
		{"search", "deep_max_rounds", "0", "1", "2", "3", ""},
		{"session_import", "max_body_import_mib_per_run", "15", "16", "2048", "2049", ""},
		{"recovery", "capture_timeout", "", `"1s"`, `"2m"`, `"121s"`, ""},
		{"recovery", "max_untracked_file_mib", "0", "1", "1024", "1025", ""},
		{"segmentation", "quiet_window", `"29s"`, `"30s"`, `"1h"`, `"3601s"`, ""},
		{"embedding", "dimensions", "63", "64", "4096", "4097", ""},
		{"embedding", "timeout", "", `"1s"`, `"120s"`, `"121s"`, ""},
		{"embedding", "batch_size", "0", "1", "64", "65", ""},
		{"rerank", "timeout", "", `"1s"`, `"30s"`, `"31s"`, ""},
		{"rerank", "top_n", "0", "1", "32", "33", ""},
		{"llm", "timeout", "", `"1s"`, `"10m"`, `"601s"`, ""},
		{"llm", "max_concurrency", "0", "1", "8", "9", ""},
		{"llm", "daily_wall_time_budget", `"59s"`, `"1m"`, `"24h"`, `"25h"`, ""},
	} {
		mk := func(v string) string { return fmt.Sprintf("[%s]\n%s = %s%s", r.sec, r.key, v, r.extra) }
		if r.below != "" {
			checkDoc(r.sec+"."+r.key+"/min-1", mk(r.below), false)
		}
		checkDoc(r.sec+"."+r.key+"/min", mk(r.minV), true)
		checkDoc(r.sec+"."+r.key+"/max", mk(r.maxV), true)
		checkDoc(r.sec+"."+r.key+"/max+1", mk(r.above), false)
	}

	// Enum, path, and coupled boundary checks.
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"distill off", "[dreaming]\nprocedure_distillation_mode = \"off\"", true},
		{"distill seeded", "[dreaming]\nprocedure_distillation_mode = \"seeded_only\"", true},
		{"distill invalid", "[dreaming]\nprocedure_distillation_mode = \"auto\"", false},
		{"promotion valid", "[global_promotion]\ncore_membership = \"semi_auto\"", true},
		{"promotion invalid", "[global_promotion]\ncore_membership = \"automatic\"", false},
		{"default_mode deep", "[search]\ndefault_mode = \"deep\"", true},
		{"default_mode invalid", "[search]\ndefault_mode = \"turbo\"", false},
		{"include_paths rel", "[session_import]\ninclude_paths = [\"rel/path\"]", false},
		{"include_paths parent", "[session_import]\ninclude_paths = [\"~/../escape\"]", false},
		{"exclude_paths var", "[session_import]\nexclude_paths = [\"$HOME/bad\"]", false},
		{"exclude_paths ctrl", "[session_import]\nexclude_paths = [\"/tmp/a\\nb\"]", false},
		{"max_bundle min-1", "[recovery]\nmax_bundle_mib = 15\nmax_untracked_total_mib = 15", false},
		{"max_bundle min", "[recovery]\nmax_bundle_mib = 16\nmax_untracked_total_mib = 16", true},
		{"max_bundle max", "[recovery]\nmax_bundle_mib = 4096\nmax_untracked_total_mib = 4096", true},
		{"max_bundle max+1", "[recovery]\nmax_bundle_mib = 4097", false},
		{"untracked_total min-1", "[recovery]\nmax_untracked_total_mib = 0", false},
		{"untracked_total min", "[recovery]\nmax_untracked_total_mib = 1", true},
		{"untracked_total max+1", "[recovery]\nmax_bundle_mib = 4096\nmax_untracked_total_mib = 4097", false},
		{"batch_messages min-1", "[segmentation]\nbatch_messages = 1", false},
		{"batch_messages min", "[segmentation]\nbatch_messages = 2", true},
		{"batch_messages max", "[segmentation]\nbatch_messages = 64\nmax_buffer_messages = 64", true},
		{"batch_messages max+1", "[segmentation]\nbatch_messages = 65\nmax_buffer_messages = 65", false},
		{"max_buffer min-1", "[segmentation]\nbatch_messages = 2\nmax_buffer_messages = 7", false},
		{"max_buffer min", "[segmentation]\nbatch_messages = 2\nmax_buffer_messages = 8", true},
		{"max_buffer max", "[segmentation]\nmax_buffer_messages = 128", true},
		{"max_buffer max+1", "[segmentation]\nmax_buffer_messages = 129", false},
		{"emb empty env", "[embedding]\napi_key_env = \"\"", true},
		{"emb bad env", "[embedding]\napi_key_env = \"9BAD\"", false},
		{"rerank empty env", "[rerank]\napi_key_env = \"\"", true},
		{"rerank bad env", "[rerank]\napi_key_env = \"bad-name\"", false},
		{"llm empty env", "[llm]\napi_key_env = \"\"", false},
		{"llm bad reasoning", "[llm]\nreasoning_effort = \"turbo\"", false},
		{"ep_enrich off 0", "[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 0", true},
		{"ep_enrich off 4", "[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 4", true},
		{"ep_enrich off 5", "[llm]\nepisode_enrichment = \"off\"\nmax_episode_enrichments = 5", false},
		{"ep_enrich adaptive 0", "[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 0", false},
		{"ep_enrich adaptive 1", "[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 1", true},
		{"ep_enrich adaptive 4", "[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 4", true},
		{"ep_enrich adaptive 5", "[llm]\nepisode_enrichment = \"adaptive\"\nmax_episode_enrichments = 5", false},
	} {
		checkDoc(tc.name, tc.body, tc.valid)
	}

	for _, r := range []ReasoningEffort{
		ReasoningEffortNone, ReasoningEffortMinimal, ReasoningEffortLow,
		ReasoningEffortMedium, ReasoningEffortHigh, ReasoningEffortXhigh, ReasoningEffortMax,
	} {
		eff := mustParseTOML(t, fmt.Sprintf("config_version = 1\n[llm]\nreasoning_effort = %q\n", r))
		if got := eff.Config().Llm.ReasoningEffort; got == nil || *got != r {
			t.Fatalf("reasoning_effort got %v, want %q", got, r)
		}
	}

	// Cross-field relations.
	if _, err := parsedExampleWith(t, "max_untracked_file_mib = 16", "max_untracked_file_mib = 129"); err != nil {
		t.Fatalf("max_untracked_file_mib=129 should pass: %v", err)
	}
	for _, tc := range []struct {
		name, body string
		wantErr    error
	}{
		{"recovery eq", "[recovery]\nmax_bundle_mib = 128\nmax_untracked_total_mib = 128", nil},
		{"recovery gt", "[recovery]\nmax_bundle_mib = 256\nmax_untracked_total_mib = 257", ErrInvalidRelation},
		{"seg eq", "[segmentation]\nbatch_messages = 16\nmax_buffer_messages = 16", nil},
		{"seg gt", "[segmentation]\nbatch_messages = 24\nmax_buffer_messages = 16", ErrInvalidRelation},
		{"forgetting valid", "[dreaming]\nforgetting_atom_fade_after = \"29d\"\nforgetting_atom_dormant_after = \"30d\"\nforgetting_atom_extended_dormant_after = \"30d\"", nil},
		{"forgetting fade==dormant", "[dreaming]\nforgetting_atom_fade_after = \"30d\"\nforgetting_atom_dormant_after = \"30d\"", ErrInvalidRelation},
		{"forgetting dormant>ext", "[dreaming]\nforgetting_atom_dormant_after = \"61d\"\nforgetting_atom_extended_dormant_after = \"60d\"", ErrInvalidRelation},
	} {
		_, err := ParseTOML("config_version = 1\n" + tc.body + "\n")
		if (tc.wantErr == nil && err != nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
			t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestDurationValueParsingAndCanonicalization(t *testing.T) {
	for _, tc := range []struct {
		in   string
		secs uint64
		lit  string
	}{
		{"1s", 1, "1s"}, {"90s", 90, "90s"}, {"60s", 60, "1m"},
		{"3m", 180, "3m"}, {"120m", 7200, "2h"}, {"24h", 86400, "1d"}, {"7d", 604800, "7d"},
	} {
		d, err := ParseDuration(tc.in)
		if err != nil || d.Seconds() != tc.secs || d.CanonicalLiteral() != tc.lit {
			t.Fatalf("ParseDuration(%q) = (%v, %v), want (%d, %q)", tc.in, d, err, tc.secs, tc.lit)
		}
	}
	for _, bad := range []string{"", "0s", "0m", "0h", "0d", "-1s", "+1s", "1.5s", "100ms", "1h30m", "10", "1w", "18446744073709551615d", "s"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("expected ParseDuration(%q) to fail", bad)
		}
	}
}

func TestValidatedBaseURLAndDataDirAndEnvNames(t *testing.T) {
	for _, good := range []string{
		"https://example.com/v1", "https://provider.example:443/v1", "http://localhost:8080/v1",
		"http://LOCALHOST/v1", "http://127.0.0.1/v1", "http://127.1.2.3:11434/v1",
		"http://[::1]/v1", "http://[::1]:8080/v1", "http://[0:0:0:0:0:0:0:1]/v1",
		"https://example.com", "https://example.com/v1@literal",
	} {
		if _, err := ParseBaseURL(good); err != nil {
			t.Fatalf("ParseBaseURL(%q) failed: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "http://example.com/v1", "http://localhost.evil.com/v1", "http://127.0.0.1.evil.com/v1",
		"http://[::ffff:127.0.0.1]/v1", "http://[::2]/v1", "http://[::1%25lo]/v1", "ftp://example.com/v1",
		"/relative", "https://user@example.com/v1", "https://user:pass@example.com/v1", "https://@example.com/v1",
		"https://example.com/v1#fragment", "https://example.com/v1#", "https://", "https://example.com:99999/v1",
		"https://example.com/v1\n",
	} {
		if _, err := ParseBaseURL(bad); err == nil {
			t.Fatalf("expected ParseBaseURL(%q) to fail", bad)
		}
	}

	for _, good := range []string{"/var/lib/evertrace", "~", "~/.evertrace/data", "$HOME", "$HOME/evertrace", "$A_0/data", "${XDG_DATA_HOME}", "${XDG_DATA_HOME}/evertrace"} {
		if _, err := parsedExampleWith(t, "~/.evertrace/data", good); err != nil {
			t.Fatalf("data_dir %q should pass: %v", good, err)
		}
	}
	for _, bad := range []string{"", "$", "${}", "$0BAD", "$BAD-NAME/path", "${NAME", "${BAD-NAME}", "${NAME}suffix", "~user", "relative/path"} {
		if _, err := parsedExampleWith(t, "~/.evertrace/data", bad); err == nil {
			t.Fatalf("data_dir %q should fail", bad)
		}
	}
	if _, err := parsedExampleWith(t, `data_dir = "~/.evertrace/data"`, `data_dir = "\u0000"`); err == nil {
		t.Fatal("data_dir with NUL byte should fail")
	}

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
		"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie",
		"host", "content-type", "content-length", "transfer-encoding", "connection", "anthropic-version",
	}
	for _, sec := range []string{"llm", "embedding", "rerank"} {
		for _, hdr := range forbidden {
			for _, variant := range []string{hdr, strings.ToUpper(hdr), strings.ToUpper(hdr[:1]) + hdr[1:]} {
				if _, err := ParseTOML(fmt.Sprintf("config_version = 1\n[%s.extra_headers]\n%q = \"v\"\n", sec, variant)); err == nil {
					t.Fatalf("expected forbidden header %q in [%s] to be rejected", variant, sec)
				}
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("config_version = 1\n[llm.extra_headers]\n")
	for i := range 16 {
		fmt.Fprintf(&sb, "x-hdr-%02d = \"val-%02d\"\n", i, i)
	}
	mustParseTOML(t, sb.String())
	sb.WriteString("x-hdr-16 = \"val-16\"\n")
	if _, err := ParseTOML(sb.String()); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("17 extra_headers got %v, want ErrOutOfRange", err)
	}

	for _, body := range []string{
		"\"bad header\" = \"v\"", "\"\" = \"v\"", fmt.Sprintf("%q = \"v\"", strings.Repeat("a", 65)),
		"x-dup = \"1\"\nX-Dup = \"2\"", "x-a = \"\"", "x-a = \" leading\"", "x-a = \"trailing \"",
		"x-a = \"line1\\nline2\"", "x-a = \"中文\"", fmt.Sprintf("x-a = %q", strings.Repeat("v", 257)),
	} {
		if _, err := ParseTOML("config_version = 1\n[llm.extra_headers]\n" + body + "\n"); err == nil {
			t.Fatalf("expected invalid extra_headers to fail:\n%s", body)
		}
	}
	mustParseTOML(t, fmt.Sprintf("config_version = 1\n[llm.extra_headers]\n%q = %q\n",
		strings.Repeat("a", 64), "a "+strings.Repeat("b", 254)))
}

func TestSessionImportPathLimitsAndOptInPolicy(t *testing.T) {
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

	cfg = DefaultConfig()
	cfg.SessionImport.ExcludePaths = []string{"/" + strings.Repeat("a", 4095)}
	if _, err := NewEffectiveConfig(cfg); err != nil {
		t.Fatalf("4096B exclude path should pass: %v", err)
	}
	cfg.SessionImport.ExcludePaths = []string{"/" + strings.Repeat("a", 4096)}
	if _, err := NewEffectiveConfig(cfg); err == nil {
		t.Fatal("4097B exclude path should fail")
	}

	home := "/home/tester"
	optIn := SessionImportConfig{
		AutoTrackActive: true, OptInOnly: true,
		IncludePaths: []string{"~/work"}, ExcludePaths: []string{"~/work/secret"},
	}
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"/home/tester/work/app", true}, {"/home/tester/work/secret/sub", false}, {"/home/tester/other", false},
	} {
		if got := optIn.AllowsWorkspacePathWithHome(tc.p, home); got != tc.want {
			t.Fatalf("optIn(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
	if optIn.AllowsOptionalWorkspacePathWithHome(nil, home) || !(SessionImportConfig{}).AllowsOptionalWorkspacePathWithHome(nil, home) {
		t.Fatal("unexpected AllowsOptionalWorkspacePathWithHome(nil) result")
	}
}

func TestConfigDiscoveryPrecedenceAndResolveDataDir(t *testing.T) {
	for _, tc := range []struct {
		name, explicit, want string
		env                  map[string]string
		wantErr              error
	}{
		{"default", "", "/home/alice/.evertrace/config.toml", map[string]string{"HOME": "/home/alice", "XDG_CONFIG_HOME": "/home/alice/.config-xdg-ignored"}, nil},
		{"env", "", "/etc/evertrace/custom.toml", map[string]string{"HOME": "/home/alice", "EVERTRACE_CONFIG": "/etc/evertrace/custom.toml"}, nil},
		{"explicit", "/tmp/explicit.toml", "/tmp/explicit.toml", map[string]string{"HOME": "/home/alice", "EVERTRACE_CONFIG": "/etc/evertrace/custom.toml"}, nil},
		{"empty_env", "", "", map[string]string{"HOME": "/home/alice", "EVERTRACE_CONFIG": ""}, ErrConfigEnvEmpty},
		{"missing_home", "", "", map[string]string{}, ErrHomeUnavailable},
	} {
		got, err := DiscoverPathWithEnv(tc.explicit, func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok })
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
		} else if err != nil || got != tc.want {
			t.Fatalf("%s: got (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}

	envVars := map[string]string{"ROOT": "/var/evertrace", "REL": "relative/dir", "CTRL": "/var/\tevertrace"}
	envLookup := func(k string) (string, bool) { v, ok := envVars[k]; return v, ok }
	for _, tc := range []struct{ raw, want string }{
		{"/abs/data", "/abs/data"}, {"~", "/home/alice"}, {"~/data", "/home/alice/data"},
		{"$ROOT", "/var/evertrace"}, {"$ROOT/data", "/var/evertrace/data"},
		{"$ROOT//data", "/var/evertrace/data"}, {"${ROOT}/data", "/var/evertrace/data"},
	} {
		if got, err := ResolveDataDirWithEnv(tc.raw, "/home/alice", envLookup); err != nil || got != tc.want {
			t.Fatalf("ResolveDataDirWithEnv(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		raw, home string
		lookup    func(string) (string, bool)
	}{
		{"", "/home/alice", envLookup}, {"relative", "/home/alice", envLookup},
		{"$REL/data", "/home/alice", envLookup}, {"$MISSING/data", "/home/alice", envLookup},
		{"${ROOT}bad", "/home/alice", envLookup}, {"${1BAD}/data", "/home/alice", envLookup},
		{"~/data\x00", "/home/alice", envLookup}, {"/abs/\nbad", "/home/alice", envLookup},
		{"/abs/\x7fbad", "/home/alice", envLookup}, {"~/data", "relative/home", envLookup},
		{"~", "/home/ali\nce", envLookup}, {"$CTRL/data", "/home/alice", envLookup},
		{"$ROOT/data", "/home/alice", nil},
	} {
		if _, err := ResolveDataDirWithEnv(tc.raw, tc.home, tc.lookup); !errors.Is(err, ErrUnresolvedDataDir) {
			t.Fatalf("ResolveDataDirWithEnv(%q, %q) got %v, want ErrUnresolvedDataDir", tc.raw, tc.home, err)
		}
	}
}

func TestEffectiveConfigImmutabilityAndLoadFile(t *testing.T) {
	raw := "config_version = 1\n[session_import]\ninclude_paths = [\"/tmp/a\"]\nexclude_paths = [\"/tmp/b\"]\n[llm]\nreasoning_effort = \"high\"\n[llm.extra_headers]\nx-client = \"evertrace\"\n"
	eff := mustParseTOML(t, raw)
	origHash := eff.Hash()

	mut := eff.Config()
	mut.SessionImport.IncludePaths[0] = "/tmp/mutated"
	mut.SessionImport.ExcludePaths[0] = "/tmp/mutated"
	mut.Llm.ExtraHeaders["x-client"] = "mutated"
	*mut.Llm.ReasoningEffort = ReasoningEffortNone

	clean := eff.Config()
	if clean.SessionImport.IncludePaths[0] != "/tmp/a" || clean.SessionImport.ExcludePaths[0] != "/tmp/b" ||
		clean.Llm.ExtraHeaders["x-client"] != "evertrace" || *clean.Llm.ReasoningEffort != ReasoningEffortHigh || eff.Hash() != origHash {
		t.Fatalf("EffectiveConfig was mutated through Config() copy: %+v", clean)
	}

	dir := t.TempDir()
	okPath := filepath.Join(dir, "config.toml")
	mustWriteFile(t, okPath, []byte(raw))
	if loaded, err := LoadFile(okPath); err != nil || loaded.Hash() != origHash {
		t.Fatalf("LoadFile valid = (%v, %v)", loaded, err)
	}
	hugePath := filepath.Join(dir, "huge.toml")
	mustWriteFile(t, hugePath, append([]byte("config_version = 1\n# "), make([]byte, MaxConfinedConfigBytes)...))
	if _, err := LoadFile(hugePath); !errors.Is(err, ErrInvalidToml) {
		t.Fatalf("LoadFile huge got %v, want ErrInvalidToml", err)
	}
}

func TestReadConfinedFileAndLoadFileAdversarial(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.toml")
	mustWriteFile(t, validPath, []byte("config_version = 1\n"))

	symPath := filepath.Join(dir, "symlink.toml")
	if err := os.Symlink(validPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	danglingPath := filepath.Join(dir, "dangling.toml")
	if err := os.Symlink(filepath.Join(dir, "missing-target.toml"), danglingPath); err != nil {
		t.Fatalf("Symlink dangling: %v", err)
	}

	prefix := []byte("config_version = 1\n# ")
	oversized := make([]byte, MaxConfinedConfigBytes+1)
	copy(oversized, prefix)
	for i := len(prefix); i < len(oversized); i++ {
		oversized[i] = 'a'
	}
	oversizedPath := filepath.Join(dir, "oversized.toml")
	mustWriteFile(t, oversizedPath, oversized)
	exactPath := filepath.Join(dir, "exact.toml")
	mustWriteFile(t, exactPath, oversized[:MaxConfinedConfigBytes])
	badUTF8Path := filepath.Join(dir, "bad-utf8.toml")
	mustWriteFile(t, badUTF8Path, []byte("config_version = 1\n# \xff\xfe\n"))
	subDir := filepath.Join(dir, "config-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	if _, err := LoadFile(exactPath); err != nil {
		t.Fatalf("LoadFile(exact 1 MiB) failed: %v", err)
	}
	for _, tc := range []struct {
		name, path  string
		wantErr     error
		checkReader bool
	}{
		{"symlink", symPath, syscall.ELOOP, true},
		{"dangling", danglingPath, syscall.ELOOP, false},
		{"oversized", oversizedPath, ErrInvalidToml, true},
		{"bad-utf8", badUTF8Path, ErrInvalidToml, true},
		{"dir", subDir, ErrInvalidToml, false},
		{"missing", filepath.Join(dir, "does-not-exist.toml"), os.ErrNotExist, false},
	} {
		if tc.checkReader {
			if _, err := ReadConfinedFile(tc.path, MaxConfinedConfigBytes); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadConfinedFile(%s) got %v, want %v", tc.name, err, tc.wantErr)
			}
		}
		if _, err := LoadFile(tc.path); !errors.Is(err, tc.wantErr) {
			t.Fatalf("LoadFile(%s) got %v, want %v", tc.name, err, tc.wantErr)
		}
	}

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
		if !errors.Is(res.err, ErrInvalidToml) || res.elapsed >= 50*time.Millisecond {
			t.Fatalf("LoadFile(fifo) = (%v, %v), want (ErrInvalidToml, <50ms)", res.err, res.elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadFile(fifo) hung waiting for writer")
	}
}
