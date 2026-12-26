package config

import (
	"errors"
	"math"
	"os"
	"strings"
	"unicode/utf8"

	"evertrace/core/codec"
)

var (
	ErrInvalidToml              = errors.New("configuration TOML is invalid")
	ErrSerialization            = errors.New("configuration cannot be serialized")
	ErrInvalidField             = errors.New("configuration field is invalid")
	ErrOutOfRange               = errors.New("configuration field is outside its allowed range")
	ErrInvalidRelation          = errors.New("configuration fields violate a required relation")
	ErrUnsupportedCanonicalType = errors.New("configuration contains an unsupported canonical value")
)

type u64Bound struct {
	val, min, max uint64
	field         string
}

func Validate(cfg *ConfigFile) error {
	if cfg == nil {
		return fieldError(ErrInvalidField, "config")
	}
	if cfg.ConfigVersion != ConfigVersionV1 {
		return fieldError(ErrInvalidField, "config_version")
	}
	if err := validateDataDir(cfg.Runtime.DataDir); err != nil {
		return err
	}
	for _, e := range []struct {
		ok    bool
		field string
	}{
		{cfg.Runtime.LogLevel.Valid(), "runtime.log_level"},
		{cfg.Dreaming.ProcedureDistillationMode.Valid(), "dreaming.procedure_distillation_mode"},
		{cfg.GlobalPromotion.CoreMembership.Valid(), "global_promotion.core_membership"},
		{cfg.Search.DefaultMode.Valid(), "search.default_mode"},
		{cfg.Llm.ReasoningEffort == nil || cfg.Llm.ReasoningEffort.Valid(), "llm.reasoning_effort"},
		{cfg.Llm.EpisodeEnrichment.Valid(), "llm.episode_enrichment"},
	} {
		if !e.ok {
			return fieldError(ErrInvalidField, e.field)
		}
	}

	d := &cfg.Dreaming
	enrichmentMin := uint64(0)
	if cfg.Llm.EpisodeEnrichment == EpisodeEnrichmentAdaptive {
		enrichmentMin = 1
	}
	bounds := []u64Bound{
		{d.IdleAfter.Seconds(), 300, 86_400, "dreaming.idle_after"},
		{d.IntegritySweepInterval.Seconds(), 3_600, 604_800, "dreaming.integrity_sweep_interval"},
		{uint64(d.MaxLlmTasksPerRun), 0, 16, "dreaming.max_llm_tasks_per_run"},
		{d.MaxWallTime.Seconds(), 60, 86_400, "dreaming.max_wall_time"},
		{d.DeepInterval.Seconds(), 60, 2_592_000, "dreaming.deep_interval"},
		{uint64(d.DeepMinDelta), 1, 10_000, "dreaming.deep_min_delta"},
		{uint64(d.DeepMaxClustersPerRun), 1, 32, "dreaming.deep_max_clusters_per_run"},
		{d.ForgettingSweepInterval.Seconds(), 60, 2_592_000, "dreaming.forgetting_sweep_interval"},
		{d.ForgettingProposalExpireAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_proposal_expire_after"},
		{uint64(d.ForgettingProposalMaxDefers), 1, 32, "dreaming.forgetting_proposal_max_defers"},
		{d.ForgettingEphemeralDormantAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_ephemeral_dormant_after"},
		{d.ForgettingProbationaryDormantAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_probationary_dormant_after"},
		{d.ForgettingAtomFadeAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_atom_fade_after"},
		{uint64(d.ForgettingFadeMaxPenaltyPct), 0, 50, "dreaming.forgetting_fade_max_penalty_pct"},
		{d.ForgettingAtomDormantAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_atom_dormant_after"},
		{d.ForgettingAtomExtendedDormantAfter.Seconds(), 3_600, 31_536_000, "dreaming.forgetting_atom_extended_dormant_after"},
		{uint64(d.ForgettingAtomExtensionMinStrongUses), 1, 1_000, "dreaming.forgetting_atom_extension_min_strong_uses"},
		{d.ForgettingWeakRefreshBonus.Seconds(), 60, 2_592_000, "dreaming.forgetting_weak_refresh_bonus"},
		{uint64(d.ForgettingWeakRefreshMaxStreak), 0, 32, "dreaming.forgetting_weak_refresh_max_streak"},
		{uint64(cfg.Search.SearchTokenBudget), 0, 1_200, "search.search_token_budget"},
		{uint64(cfg.Search.GetTokenBudget), 0, 2_400, "search.get_token_budget"},
		{uint64(cfg.Search.FastCandidateLimit), 1, 10, "search.fast_candidate_limit"},
		{uint64(cfg.Search.DeepCandidateLimit), 1, 16, "search.deep_candidate_limit"},
		{uint64(cfg.Search.DeepMaxRounds), 1, 2, "search.deep_max_rounds"},
		{uint64(cfg.SessionImport.MaxBodyImportMiBPerRun), 16, 2_048, "session_import.max_body_import_mib_per_run"},
		{cfg.Recovery.CaptureTimeout.Seconds(), 1, 120, "recovery.capture_timeout"},
		{uint64(cfg.Recovery.MaxBundleMiB), 16, 4_096, "recovery.max_bundle_mib"},
		{uint64(cfg.Recovery.MaxUntrackedFileMiB), 1, 1_024, "recovery.max_untracked_file_mib"},
		{uint64(cfg.Recovery.MaxUntrackedTotalMiB), 1, 4_096, "recovery.max_untracked_total_mib"},
		{uint64(cfg.Segmentation.BatchMessages), 2, 64, "segmentation.batch_messages"},
		{cfg.Segmentation.QuietWindow.Seconds(), 30, 3_600, "segmentation.quiet_window"},
		{uint64(cfg.Segmentation.MaxBufferMessages), 8, 128, "segmentation.max_buffer_messages"},
		{uint64(cfg.Embedding.Dimensions), 64, 4_096, "embedding.dimensions"},
		{cfg.Embedding.Timeout.Seconds(), 1, 120, "embedding.timeout"},
		{uint64(cfg.Embedding.BatchSize), 1, 64, "embedding.batch_size"},
		{uint64(cfg.Embedding.DailyCallBudget), 1, math.MaxUint64, "embedding.daily_call_budget"},
		{cfg.Rerank.Timeout.Seconds(), 1, 30, "rerank.timeout"},
		{uint64(cfg.Rerank.TopN), 1, 32, "rerank.top_n"},
		{cfg.Llm.Timeout.Seconds(), 1, 600, "llm.timeout"},
		{uint64(cfg.Llm.MaxConcurrency), 1, 8, "llm.max_concurrency"},
		{uint64(cfg.Llm.MaxEpisodeEnrichments), enrichmentMin, 4, "llm.max_episode_enrichments"},
		{cfg.Llm.DailyInputTokenBudget, 1, math.MaxUint64, "llm.daily_input_token_budget"},
		{cfg.Llm.DailyOutputTokenBudget, 1, math.MaxUint64, "llm.daily_output_token_budget"},
		{uint64(cfg.Llm.DailyCallBudget), 1, math.MaxUint64, "llm.daily_call_budget"},
		{cfg.Llm.DailyWallTimeBudget.Seconds(), 60, 86_400, "llm.daily_wall_time_budget"},
	}
	for _, b := range bounds {
		if b.val < b.min || b.val > b.max {
			return fieldError(ErrOutOfRange, b.field)
		}
	}

	if d.ForgettingAtomFadeAfter.Seconds() >= d.ForgettingAtomDormantAfter.Seconds() {
		return fieldError(ErrInvalidRelation, "dreaming.forgetting_atom_fade_after < dreaming.forgetting_atom_dormant_after")
	}
	if d.ForgettingAtomDormantAfter.Seconds() > d.ForgettingAtomExtendedDormantAfter.Seconds() {
		return fieldError(ErrInvalidRelation, "dreaming.forgetting_atom_dormant_after <= dreaming.forgetting_atom_extended_dormant_after")
	}
	if cfg.Recovery.MaxUntrackedTotalMiB > cfg.Recovery.MaxBundleMiB {
		return fieldError(ErrInvalidRelation, "recovery.max_untracked_total_mib <= recovery.max_bundle_mib")
	}
	if cfg.Segmentation.MaxBufferMessages < cfg.Segmentation.BatchMessages {
		return fieldError(ErrInvalidRelation, "segmentation.max_buffer_messages >= segmentation.batch_messages")
	}

	if err := validateSessionImportPaths(cfg.SessionImport.IncludePaths, "session_import.include_paths"); err != nil {
		return err
	}
	if err := validateSessionImportPaths(cfg.SessionImport.ExcludePaths, "session_import.exclude_paths"); err != nil {
		return err
	}
	if err := validateShortText(cfg.Llm.Provider, "llm.provider"); err != nil {
		return err
	}
	if err := validateEndpoint(
		cfg.Embedding.BaseURL, cfg.Embedding.Model, cfg.Embedding.APIKeyEnv, true, cfg.Embedding.ExtraHeaders, "embedding",
	); err != nil {
		return err
	}
	if err := validateEndpoint(cfg.Rerank.BaseURL, cfg.Rerank.Model, cfg.Rerank.APIKeyEnv, true, cfg.Rerank.ExtraHeaders, "rerank"); err != nil {
		return err
	}
	return validateEndpoint(cfg.Llm.BaseURL, cfg.Llm.Model, cfg.Llm.APIKeyEnv, false, cfg.Llm.ExtraHeaders, "llm")
}

func validateEndpoint(baseURL ValidatedBaseUrl, model, apiKeyEnv string, allowEmptyKey bool, headers map[string]string, prefix string) error {
	if err := baseURL.Validate(); err != nil {
		return fieldError(ErrInvalidField, prefix+".base_url")
	}
	if err := validateShortText(model, prefix+".model"); err != nil {
		return err
	}
	if !allowEmptyKey || apiKeyEnv != "" {
		if !isValidEnvName(apiKeyEnv) {
			return fieldError(ErrInvalidField, prefix+".api_key_env")
		}
	}
	return ValidateExtraHeaders(headers, prefix+".extra_headers")
}

func validateDataDir(value string) error {
	valid := value != "" &&
		strings.IndexByte(value, 0) < 0 &&
		(strings.HasPrefix(value, "/") || value == "~" || strings.HasPrefix(value, "~/") || validVariablePath(value))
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
		name, suffix := rest[:closing], rest[closing+1:]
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
		if value == "" || len(value) > 4096 || codec.HasControlRune(value) || !validPrefix || hasParentDirSegment(value) {
			return fieldError(ErrInvalidField, field)
		}
	}
	return nil
}

func hasParentDirSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (c SessionImportConfig) AllowsWorkspacePathWithHome(workspace, home string) bool {
	wsSegs, ok := normalizePolicyPath(workspace, home)
	if !ok {
		return false
	}
	for _, pattern := range c.ExcludePaths {
		patSegs, ok := normalizePolicyPath(pattern, home)
		if !ok || hasPathSegmentPrefix(wsSegs, patSegs) {
			return false
		}
	}
	if !c.OptInOnly {
		return true
	}
	for _, pattern := range c.IncludePaths {
		if patSegs, ok := normalizePolicyPath(pattern, home); ok && hasPathSegmentPrefix(wsSegs, patSegs) {
			return true
		}
	}
	return false
}

func (c SessionImportConfig) AllowsOptionalWorkspacePath(workspace *string) bool {
	home, _ := os.LookupEnv("HOME")
	return c.AllowsOptionalWorkspacePathWithHome(workspace, home)
}

func (c SessionImportConfig) AllowsOptionalWorkspacePathWithHome(workspace *string, home string) bool {
	if workspace == nil {
		return !c.OptInOnly
	}
	return c.AllowsWorkspacePathWithHome(*workspace, home)
}

func normalizePolicyPath(value, home string) ([]string, bool) {
	if value == "" || !utf8.ValidString(value) || codec.HasControlRune(value) {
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
	if !strings.HasPrefix(expanded, "/") || codec.HasControlRune(expanded) {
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

func isValidEnvName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		letter := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
		digit := b >= '0' && b <= '9'
		if !letter && (i == 0 || !digit) {
			return false
		}
	}
	return true
}

func ValidateExtraHeaders(headers map[string]string, field string) error {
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
	case "authorization", "proxy-authorization", "x-api-key", "api-key", "cookie",
		"host", "content-type", "content-length", "transfer-encoding", "connection", "anthropic-version":
		return true
	default:
		return false
	}
}

func allHTTPHeaderTokens(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
		if !ok {
			return false
		}
	}
	return true
}

func allPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
