package config

import (
	"errors"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalidToml              = errors.New("configuration TOML is invalid")
	ErrSerialization            = errors.New("configuration cannot be serialized")
	ErrInvalidField             = errors.New("configuration field is invalid")
	ErrOutOfRange               = errors.New("configuration field is outside its allowed range")
	ErrInvalidRelation          = errors.New("configuration fields violate a required relation")
	ErrUnsupportedCanonicalType = errors.New("configuration contains an unsupported canonical value")
)

// Validate enforces all 12-section bounds, enum values, URL/header/path rules, and 5 cross-field relations.
func Validate(cfg *ConfigFile) error {
	if cfg == nil {
		return fieldError(ErrInvalidField, "config")
	}
	if cfg.ConfigVersion != ConfigVersionV1 {
		return fieldError(ErrInvalidField, "config_version")
	}

	// [runtime]
	if err := validateDataDir(cfg.Runtime.DataDir); err != nil {
		return err
	}
	if !cfg.Runtime.LogLevel.Valid() {
		return fieldError(ErrInvalidField, "runtime.log_level")
	}

	// [dreaming]
	if err := rangeDuration(cfg.Dreaming.IdleAfter, 300, 86_400, "dreaming.idle_after"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Dreaming.IntegritySweepInterval, 3_600, 604_800, "dreaming.integrity_sweep_interval"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Dreaming.MaxLlmTasksPerRun), 0, 16, "dreaming.max_llm_tasks_per_run"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Dreaming.MaxWallTime, 60, 86_400, "dreaming.max_wall_time"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Dreaming.DeepInterval, 60, 2_592_000, "dreaming.deep_interval"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Dreaming.DeepMinDelta), 1, 10_000, "dreaming.deep_min_delta"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Dreaming.DeepMaxClustersPerRun), 1, 32, "dreaming.deep_max_clusters_per_run"); err != nil {
		return err
	}
	if !cfg.Dreaming.ProcedureDistillationMode.Valid() {
		return fieldError(ErrInvalidField, "dreaming.procedure_distillation_mode")
	}
	if err := validateForgettingConfig(&cfg.Dreaming); err != nil {
		return err
	}

	// [procedure]
	if err := rangeU64(uint64(cfg.Procedure.StableMinOutcomeSupported), 3, 256, "procedure.stable_min_outcome_supported"); err != nil {
		return err
	}

	// [global_promotion]
	if !cfg.GlobalPromotion.Atom.Valid() {
		return fieldError(ErrInvalidField, "global_promotion.atom")
	}
	if !cfg.GlobalPromotion.Procedure.Valid() {
		return fieldError(ErrInvalidField, "global_promotion.procedure")
	}
	if !cfg.GlobalPromotion.CoreMembership.Valid() {
		return fieldError(ErrInvalidField, "global_promotion.core_membership")
	}

	// [search]
	if err := rangeU64(uint64(cfg.Search.SearchTokenBudget), 0, 1_200, "search.search_token_budget"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Search.GetTokenBudget), 0, 2_400, "search.get_token_budget"); err != nil {
		return err
	}
	if !cfg.Search.DefaultMode.Valid() {
		return fieldError(ErrInvalidField, "search.default_mode")
	}
	if err := rangeU64(uint64(cfg.Search.FastCandidateLimit), 1, 10, "search.fast_candidate_limit"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Search.DeepCandidateLimit), 1, 16, "search.deep_candidate_limit"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Search.DeepMaxRounds), 1, 2, "search.deep_max_rounds"); err != nil {
		return err
	}

	// [session_import]
	if err := rangeU64(uint64(cfg.SessionImport.MaxBodyImportMiBPerRun), 16, 2_048, "session_import.max_body_import_mib_per_run"); err != nil {
		return err
	}
	if err := validateSessionImportPaths(cfg.SessionImport.IncludePaths, "session_import.include_paths"); err != nil {
		return err
	}
	if err := validateSessionImportPaths(cfg.SessionImport.ExcludePaths, "session_import.exclude_paths"); err != nil {
		return err
	}

	// [capture]
	if err := rangeU64(uint64(cfg.Capture.PreviewBytes), 256, 65_536, "capture.preview_bytes"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Capture.InlinePayloadBytes), 1_024, 1_048_576, "capture.inline_payload_bytes"); err != nil {
		return err
	}
	if cfg.Capture.InlinePayloadBytes < cfg.Capture.PreviewBytes {
		return fieldError(ErrInvalidRelation, "capture.inline_payload_bytes >= capture.preview_bytes")
	}

	// [recovery]
	if err := rangeDuration(cfg.Recovery.CaptureTimeout, 1, 120, "recovery.capture_timeout"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Recovery.MaxBundleMiB), 16, 4_096, "recovery.max_bundle_mib"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Recovery.MaxUntrackedFileMiB), 1, 1_024, "recovery.max_untracked_file_mib"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Recovery.MaxUntrackedTotalMiB), 1, 4_096, "recovery.max_untracked_total_mib"); err != nil {
		return err
	}
	if cfg.Recovery.MaxUntrackedTotalMiB > cfg.Recovery.MaxBundleMiB {
		return fieldError(ErrInvalidRelation, "recovery.max_untracked_total_mib <= recovery.max_bundle_mib")
	}

	// [segmentation]
	if err := rangeU64(uint64(cfg.Segmentation.BatchMessages), 2, 64, "segmentation.batch_messages"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Segmentation.QuietWindow, 30, 3_600, "segmentation.quiet_window"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Segmentation.MaxBufferMessages), 8, 128, "segmentation.max_buffer_messages"); err != nil {
		return err
	}
	if cfg.Segmentation.MaxBufferMessages < cfg.Segmentation.BatchMessages {
		return fieldError(ErrInvalidRelation, "segmentation.max_buffer_messages >= segmentation.batch_messages")
	}

	// [embedding]
	if err := cfg.Embedding.BaseURL.Validate(); err != nil {
		return fieldError(ErrInvalidField, "embedding.base_url")
	}
	if err := validateShortText(cfg.Embedding.Model, "embedding.model"); err != nil {
		return err
	}
	if cfg.Embedding.APIKeyEnv != "" {
		if err := validateEnvName(cfg.Embedding.APIKeyEnv, "embedding.api_key_env"); err != nil {
			return err
		}
	}
	if err := validateExtraHeaders(cfg.Embedding.ExtraHeaders, "embedding.extra_headers"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Embedding.Dimensions), 64, 4_096, "embedding.dimensions"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Embedding.Timeout, 1, 120, "embedding.timeout"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Embedding.BatchSize), 1, 64, "embedding.batch_size"); err != nil {
		return err
	}
	if err := positiveU64(uint64(cfg.Embedding.DailyCallBudget), "embedding.daily_call_budget"); err != nil {
		return err
	}

	// [rerank]
	if err := cfg.Rerank.BaseURL.Validate(); err != nil {
		return fieldError(ErrInvalidField, "rerank.base_url")
	}
	if err := validateShortText(cfg.Rerank.Model, "rerank.model"); err != nil {
		return err
	}
	if cfg.Rerank.APIKeyEnv != "" {
		if err := validateEnvName(cfg.Rerank.APIKeyEnv, "rerank.api_key_env"); err != nil {
			return err
		}
	}
	if err := validateExtraHeaders(cfg.Rerank.ExtraHeaders, "rerank.extra_headers"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Rerank.Timeout, 1, 30, "rerank.timeout"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Rerank.TopN), 1, 32, "rerank.top_n"); err != nil {
		return err
	}

	// [llm]
	if err := validateShortText(cfg.Llm.Provider, "llm.provider"); err != nil {
		return err
	}
	if err := cfg.Llm.BaseURL.Validate(); err != nil {
		return fieldError(ErrInvalidField, "llm.base_url")
	}
	if err := validateShortText(cfg.Llm.Model, "llm.model"); err != nil {
		return err
	}
	if cfg.Llm.ReasoningEffort != nil && !cfg.Llm.ReasoningEffort.Valid() {
		return fieldError(ErrInvalidField, "llm.reasoning_effort")
	}
	if err := validateExtraHeaders(cfg.Llm.ExtraHeaders, "llm.extra_headers"); err != nil {
		return err
	}
	if err := validateEnvName(cfg.Llm.APIKeyEnv, "llm.api_key_env"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Llm.Timeout, 1, 600, "llm.timeout"); err != nil {
		return err
	}
	if err := rangeU64(uint64(cfg.Llm.MaxConcurrency), 1, 8, "llm.max_concurrency"); err != nil {
		return err
	}
	if !cfg.Llm.EpisodeEnrichment.Valid() {
		return fieldError(ErrInvalidField, "llm.episode_enrichment")
	}
	enrichmentMin := uint64(0)
	if cfg.Llm.EpisodeEnrichment == EpisodeEnrichmentAdaptive {
		enrichmentMin = 1
	}
	if err := rangeU64(uint64(cfg.Llm.MaxEpisodeEnrichments), enrichmentMin, 4, "llm.max_episode_enrichments"); err != nil {
		return err
	}
	if err := positiveU64(cfg.Llm.DailyInputTokenBudget, "llm.daily_input_token_budget"); err != nil {
		return err
	}
	if err := positiveU64(cfg.Llm.DailyOutputTokenBudget, "llm.daily_output_token_budget"); err != nil {
		return err
	}
	if err := positiveU64(uint64(cfg.Llm.DailyCallBudget), "llm.daily_call_budget"); err != nil {
		return err
	}
	if err := rangeDuration(cfg.Llm.DailyWallTimeBudget, 60, 86_400, "llm.daily_wall_time_budget"); err != nil {
		return err
	}

	return nil
}

func validateForgettingConfig(d *DreamingConfig) error {
	if err := rangeDuration(d.ForgettingSweepInterval, 60, 2_592_000, "dreaming.forgetting_sweep_interval"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingProposalExpireAfter, 3_600, 31_536_000, "dreaming.forgetting_proposal_expire_after"); err != nil {
		return err
	}
	if err := rangeU64(uint64(d.ForgettingProposalMaxDefers), 1, 32, "dreaming.forgetting_proposal_max_defers"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingEphemeralDormantAfter, 3_600, 31_536_000, "dreaming.forgetting_ephemeral_dormant_after"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingProbationaryDormantAfter, 3_600, 31_536_000, "dreaming.forgetting_probationary_dormant_after"); err != nil {
		return err
	}
	if err := rangeU64(uint64(d.ForgettingProbationaryMinUsagesNoPos), 1, 64, "dreaming.forgetting_probationary_min_usages_no_positive"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingAtomFadeAfter, 3_600, 31_536_000, "dreaming.forgetting_atom_fade_after"); err != nil {
		return err
	}
	if err := rangeU64(uint64(d.ForgettingFadeMaxPenaltyPct), 0, 50, "dreaming.forgetting_fade_max_penalty_pct"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingAtomDormantAfter, 3_600, 31_536_000, "dreaming.forgetting_atom_dormant_after"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingAtomExtendedDormantAfter, 3_600, 31_536_000, "dreaming.forgetting_atom_extended_dormant_after"); err != nil {
		return err
	}
	if err := rangeU64(uint64(d.ForgettingAtomExtensionMinStrongUses), 1, 1_000, "dreaming.forgetting_atom_extension_min_strong_uses"); err != nil {
		return err
	}
	if err := rangeDuration(d.ForgettingWeakRefreshBonus, 60, 2_592_000, "dreaming.forgetting_weak_refresh_bonus"); err != nil {
		return err
	}
	if err := rangeU64(uint64(d.ForgettingWeakRefreshMaxStreak), 0, 32, "dreaming.forgetting_weak_refresh_max_streak"); err != nil {
		return err
	}
	if d.ForgettingAtomFadeAfter.Seconds() >= d.ForgettingAtomDormantAfter.Seconds() {
		return fieldError(ErrInvalidRelation, "dreaming.forgetting_atom_fade_after < dreaming.forgetting_atom_dormant_after")
	}
	if d.ForgettingAtomDormantAfter.Seconds() > d.ForgettingAtomExtendedDormantAfter.Seconds() {
		return fieldError(ErrInvalidRelation, "dreaming.forgetting_atom_dormant_after <= dreaming.forgetting_atom_extended_dormant_after")
	}
	return nil
}

func validateDataDir(value string) error {
	valid := value != "" &&
		strings.IndexByte(value, 0) < 0 &&
		(strings.HasPrefix(value, "/") ||
			value == "~" ||
			strings.HasPrefix(value, "~/") ||
			validVariablePath(value))
	if !valid {
		return fieldError(ErrInvalidField, "runtime.data_dir")
	}
	return nil
}

func validVariablePath(value string) bool {
	if rest, ok := strings.CutPrefix(value, "${"); ok {
		closing := strings.IndexByte(rest, '}')
		if closing < 0 {
			return false
		}
		name := rest[:closing]
		suffix := rest[closing+1:]
		return isValidEnvName(name) && (suffix == "" || strings.HasPrefix(suffix, "/"))
	}
	rest, ok := strings.CutPrefix(value, "$")
	if !ok {
		return false
	}
	name, _, _ := strings.Cut(rest, "/")
	return isValidEnvName(name)
}

func validateSessionImportPaths(values []string, field string) error {
	if len(values) > 128 {
		return fieldError(ErrInvalidField, field)
	}
	for _, value := range values {
		validPrefix := strings.HasPrefix(value, "/") || value == "~" || strings.HasPrefix(value, "~/")
		if value == "" ||
			len(value) > 4096 ||
			hasControlRune(value) ||
			!validPrefix ||
			hasParentDirSegment(value) {
			return fieldError(ErrInvalidField, field)
		}
	}
	return nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasParentDirSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// AllowsWorkspacePath evaluates include/exclude/opt-in path-segment policy using $HOME.
// Empty or invalid workspace paths, or any invalid exclude rule, fail closed (false).
func (c SessionImportConfig) AllowsWorkspacePath(workspace string) bool {
	home, _ := os.LookupEnv("HOME")
	return c.AllowsWorkspacePathWithHome(workspace, home)
}

// AllowsWorkspacePathWithHome evaluates path-segment workspace policy against an explicit home directory.
// Segment matching ensures /home/u/proj excludes /home/u/proj/a but does NOT exclude /home/u/project.
// Any invalid exclude rule fails closed and returns false.
func (c SessionImportConfig) AllowsWorkspacePathWithHome(workspace, home string) bool {
	wsSegs, ok := normalizePolicyPath(workspace, home)
	if !ok {
		return false
	}
	for _, pattern := range c.ExcludePaths {
		patSegs, ok := normalizePolicyPath(pattern, home)
		if !ok {
			return false
		}
		if hasPathSegmentPrefix(wsSegs, patSegs) {
			return false
		}
	}
	if !c.OptInOnly {
		return true
	}
	for _, pattern := range c.IncludePaths {
		patSegs, ok := normalizePolicyPath(pattern, home)
		if ok && hasPathSegmentPrefix(wsSegs, patSegs) {
			return true
		}
	}
	return false
}

// AllowsOptionalWorkspacePath mirrors Rust Option<&str> semantics: nil workspace is allowed iff !OptInOnly.
func (c SessionImportConfig) AllowsOptionalWorkspacePath(workspace *string) bool {
	home, _ := os.LookupEnv("HOME")
	return c.AllowsOptionalWorkspacePathWithHome(workspace, home)
}

// AllowsOptionalWorkspacePathWithHome evaluates optional workspace policy against an explicit home directory.
func (c SessionImportConfig) AllowsOptionalWorkspacePathWithHome(workspace *string, home string) bool {
	if workspace == nil {
		return !c.OptInOnly
	}
	return c.AllowsWorkspacePathWithHome(*workspace, home)
}

// AllowsAutoTrack reports whether active session auto-tracking is permitted for the optional workspace.
func (c SessionImportConfig) AllowsAutoTrack(workspace *string) bool {
	return c.AutoTrackActive && c.AllowsOptionalWorkspacePath(workspace)
}

func normalizePolicyPath(value, home string) ([]string, bool) {
	if value == "" || !utf8.ValidString(value) || hasControlRune(value) {
		return nil, false
	}
	var expanded string
	switch {
	case value == "~":
		if home == "" {
			return nil, false
		}
		expanded = home
	case strings.HasPrefix(value, "~/"):
		if home == "" {
			return nil, false
		}
		expanded = home + "/" + value[2:]
	case strings.HasPrefix(value, "/"):
		expanded = value
	default:
		return nil, false
	}
	if !strings.HasPrefix(expanded, "/") || hasControlRune(expanded) {
		return nil, false
	}
	var segs []string
	for _, part := range strings.Split(expanded, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return nil, false
		default:
			segs = append(segs, part)
		}
	}
	return segs, true
}

func hasPathSegmentPrefix(pathSegs, prefixSegs []string) bool {
	if len(prefixSegs) > len(pathSegs) {
		return false
	}
	for i := range prefixSegs {
		if pathSegs[i] != prefixSegs[i] {
			return false
		}
	}
	return true
}

func validateShortText(value, field string) error {
	if strings.TrimSpace(value) == "" || len(value) > 256 {
		return fieldError(ErrInvalidField, field)
	}
	return nil
}

func validateEnvName(value, field string) error {
	if !isValidEnvName(value) {
		return fieldError(ErrInvalidField, field)
	}
	return nil
}

func isValidEnvName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	first := value[0]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_') {
		return false
	}
	for i := 1; i < len(value); i++ {
		b := value[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_') {
			return false
		}
	}
	return true
}

func validateExtraHeaders(headers map[string]string, field string) error {
	if len(headers) > 16 {
		return fieldError(ErrOutOfRange, field)
	}
	seen := make(map[string]struct{}, len(headers))
	for name, value := range headers {
		if len(name) == 0 || len(name) > 64 || !allHTTPHeaderTokens(name) {
			return fieldError(ErrInvalidField, field)
		}
		if len(value) == 0 || len(value) > 256 || strings.TrimSpace(value) != value || !allPrintableASCII(value) {
			return fieldError(ErrInvalidField, field)
		}
		lower := strings.ToLower(name)
		if isForbiddenExtraHeader(lower) {
			return fieldError(ErrInvalidField, field)
		}
		if _, dup := seen[lower]; dup {
			return fieldError(ErrInvalidField, field)
		}
		seen[lower] = struct{}{}
	}
	return nil
}

func isForbiddenExtraHeader(lower string) bool {
	switch lower {
	case "authorization",
		"proxy-authorization",
		"x-api-key",
		"api-key",
		"cookie",
		"host",
		"content-type",
		"content-length",
		"transfer-encoding",
		"connection",
		"anthropic-version":
		return true
	default:
		return false
	}
}

func allHTTPHeaderTokens(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHTTPHeaderToken(s[i]) {
			return false
		}
	}
	return true
}

func isHTTPHeaderToken(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func allPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func rangeDuration(v DurationValue, minSec, maxSec uint64, field string) error {
	return rangeU64(v.Seconds(), minSec, maxSec, field)
}

func rangeU64(v, minVal, maxVal uint64, field string) error {
	if v < minVal || v > maxVal {
		return fieldError(ErrOutOfRange, field)
	}
	return nil
}

func positiveU64(v uint64, field string) error {
	if v == 0 {
		return fieldError(ErrOutOfRange, field)
	}
	return nil
}
