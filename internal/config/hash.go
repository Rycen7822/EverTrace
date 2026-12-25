package config

import (
	"encoding/hex"
	"math"

	"evertrace/internal/canonical"
	toml "github.com/pelletier/go-toml/v2"
)

const effectiveConfigSchemaTag = "evertrace.effective_config"

// EffectiveConfig is a validated, immutable configuration snapshot paired with its ETC1 SHA-256 hash.
type EffectiveConfig struct {
	config ConfigFile
	hash   [32]byte
}

// ParseTOML strictly decodes, validates, and hashes a TOML configuration document.
func ParseTOML(input string) (*EffectiveConfig, error) {
	cfg, err := decodeStrictTOML(input)
	if err != nil {
		return nil, err
	}
	return NewEffectiveConfig(cfg)
}

// NewEffectiveConfig validates cfg, defensively clones mutable fields, and computes its ETC1 SHA-256 hash.
func NewEffectiveConfig(cfg ConfigFile) (*EffectiveConfig, error) {
	cloned := cloneConfig(cfg)
	if err := Validate(&cloned); err != nil {
		return nil, err
	}
	h, err := effectiveHash(&cloned)
	if err != nil {
		return nil, err
	}
	return &EffectiveConfig{
		config: cloned,
		hash:   h,
	}, nil
}

// DefaultEffectiveConfig returns the validated default EffectiveConfig.
func DefaultEffectiveConfig() *EffectiveConfig {
	eff, err := NewEffectiveConfig(DefaultConfig())
	if err != nil {
		panic("config: built-in default config is invalid: " + err.Error())
	}
	return eff
}

// Config returns a defensive copy of the validated ConfigFile.
func (e *EffectiveConfig) Config() ConfigFile {
	return cloneConfig(e.config)
}

// Hash returns the 32-byte ETC1 SHA-256 digest of the canonical effective configuration.
func (e *EffectiveConfig) Hash() [32]byte { return e.hash }

// HashHex returns the 64-character lowercase hexadecimal digest of the effective configuration.
func (e *EffectiveConfig) HashHex() string { return hex.EncodeToString(e.hash[:]) }

// Equal reports whether two EffectiveConfig values represent identical configuration snapshots.
func (e *EffectiveConfig) Equal(other *EffectiveConfig) bool {
	if e == nil || other == nil {
		return e == other
	}
	return e.hash == other.hash
}

// ToTOML renders the effective configuration as deterministic TOML.
func (e *EffectiveConfig) ToTOML() (string, error) {
	if e == nil {
		return "", ErrSerialization
	}
	b, err := toml.Marshal(&e.config)
	if err != nil {
		return "", ErrSerialization
	}
	return string(b), nil
}

// CanonicalEncode returns the exact ETC1 canonical bytes hashed by EffectiveConfig.Hash().
func (e *EffectiveConfig) CanonicalEncode() ([]byte, error) {
	if e == nil {
		return nil, ErrSerialization
	}
	val, err := canonicalValue(&e.config)
	if err != nil {
		return nil, err
	}
	out, err := canonical.Encode(effectiveConfigSchemaTag, e.config.ConfigVersion, val)
	if err != nil {
		return nil, ErrUnsupportedCanonicalType
	}
	return out, nil
}

func effectiveHash(cfg *ConfigFile) ([32]byte, error) {
	val, err := canonicalValue(cfg)
	if err != nil {
		return [32]byte{}, err
	}
	h, err := canonical.SHA256(effectiveConfigSchemaTag, cfg.ConfigVersion, val)
	if err != nil {
		return [32]byte{}, ErrUnsupportedCanonicalType
	}
	return h, nil
}

func canonicalValue(cfg *ConfigFile) (canonical.Value, error) {
	if cfg.Llm.DailyInputTokenBudget > math.MaxInt64 || cfg.Llm.DailyOutputTokenBudget > math.MaxInt64 {
		return canonical.Value{}, ErrSerialization
	}

	embeddingEntries := []canonical.MapEntry{
		canonical.Entry("enabled", canonical.Bool(cfg.Embedding.Enabled)),
		canonical.Entry("base_url", canonical.String(cfg.Embedding.BaseURL.String())),
		canonical.Entry("model", canonical.String(cfg.Embedding.Model)),
		canonical.Entry("api_key_env", canonical.String(cfg.Embedding.APIKeyEnv)),
		canonical.Entry("dimensions", canonical.Uint64(uint64(cfg.Embedding.Dimensions))),
		canonical.Entry("send_dimensions", canonical.Bool(cfg.Embedding.SendDimensions)),
		canonical.Entry("timeout", canonical.String(cfg.Embedding.Timeout.CanonicalLiteral())),
		canonical.Entry("batch_size", canonical.Uint64(uint64(cfg.Embedding.BatchSize))),
		canonical.Entry("daily_call_budget", canonical.Uint64(uint64(cfg.Embedding.DailyCallBudget))),
	}
	if len(cfg.Embedding.ExtraHeaders) > 0 {
		embeddingEntries = append(embeddingEntries, canonical.Entry("extra_headers", canonicalHeaders(cfg.Embedding.ExtraHeaders)))
	}

	rerankEntries := []canonical.MapEntry{
		canonical.Entry("enabled", canonical.Bool(cfg.Rerank.Enabled)),
		canonical.Entry("base_url", canonical.String(cfg.Rerank.BaseURL.String())),
		canonical.Entry("model", canonical.String(cfg.Rerank.Model)),
		canonical.Entry("api_key_env", canonical.String(cfg.Rerank.APIKeyEnv)),
		canonical.Entry("timeout", canonical.String(cfg.Rerank.Timeout.CanonicalLiteral())),
		canonical.Entry("top_n", canonical.Uint64(uint64(cfg.Rerank.TopN))),
	}
	if len(cfg.Rerank.ExtraHeaders) > 0 {
		rerankEntries = append(rerankEntries, canonical.Entry("extra_headers", canonicalHeaders(cfg.Rerank.ExtraHeaders)))
	}

	llmEntries := []canonical.MapEntry{
		canonical.Entry("enabled", canonical.Bool(cfg.Llm.Enabled)),
		canonical.Entry("provider", canonical.String(cfg.Llm.Provider)),
		canonical.Entry("base_url", canonical.String(cfg.Llm.BaseURL.String())),
		canonical.Entry("model", canonical.String(cfg.Llm.Model)),
		canonical.Entry("api_key_env", canonical.String(cfg.Llm.APIKeyEnv)),
		canonical.Entry("timeout", canonical.String(cfg.Llm.Timeout.CanonicalLiteral())),
		canonical.Entry("max_concurrency", canonical.Uint64(uint64(cfg.Llm.MaxConcurrency))),
		canonical.Entry("episode_enrichment", canonical.String(string(cfg.Llm.EpisodeEnrichment))),
		canonical.Entry("max_episode_enrichments", canonical.Uint64(uint64(cfg.Llm.MaxEpisodeEnrichments))),
		canonical.Entry("daily_input_token_budget", canonical.Uint64(cfg.Llm.DailyInputTokenBudget)),
		canonical.Entry("daily_output_token_budget", canonical.Uint64(cfg.Llm.DailyOutputTokenBudget)),
		canonical.Entry("daily_call_budget", canonical.Uint64(uint64(cfg.Llm.DailyCallBudget))),
		canonical.Entry("daily_wall_time_budget", canonical.String(cfg.Llm.DailyWallTimeBudget.CanonicalLiteral())),
		canonical.Entry("unlimited_token_budget", canonical.Bool(cfg.Llm.UnlimitedTokenBudget)),
	}
	if cfg.Llm.ReasoningEffort != nil {
		llmEntries = append(llmEntries, canonical.Entry("reasoning_effort", canonical.String(string(*cfg.Llm.ReasoningEffort))))
	}
	if len(cfg.Llm.ExtraHeaders) > 0 {
		llmEntries = append(llmEntries, canonical.Entry("extra_headers", canonicalHeaders(cfg.Llm.ExtraHeaders)))
	}

	return canonical.Map(
		canonical.Entry("config_version", canonical.Uint64(uint64(cfg.ConfigVersion))),
		canonical.Entry("runtime", canonical.Map(
			canonical.Entry("data_dir", canonical.String(cfg.Runtime.DataDir)),
			canonical.Entry("log_level", canonical.String(string(cfg.Runtime.LogLevel))),
		)),
		canonical.Entry("dreaming", canonical.Map(
			canonical.Entry("idle_enabled", canonical.Bool(cfg.Dreaming.IdleEnabled)),
			canonical.Entry("idle_after", canonical.String(cfg.Dreaming.IdleAfter.CanonicalLiteral())),
			canonical.Entry("integrity_sweep_interval", canonical.String(cfg.Dreaming.IntegritySweepInterval.CanonicalLiteral())),
			canonical.Entry("max_llm_tasks_per_run", canonical.Uint64(uint64(cfg.Dreaming.MaxLlmTasksPerRun))),
			canonical.Entry("max_wall_time", canonical.String(cfg.Dreaming.MaxWallTime.CanonicalLiteral())),
			canonical.Entry("deep_enabled", canonical.Bool(cfg.Dreaming.DeepEnabled)),
			canonical.Entry("deep_interval", canonical.String(cfg.Dreaming.DeepInterval.CanonicalLiteral())),
			canonical.Entry("deep_min_delta", canonical.Uint64(uint64(cfg.Dreaming.DeepMinDelta))),
			canonical.Entry("deep_max_clusters_per_run", canonical.Uint64(uint64(cfg.Dreaming.DeepMaxClustersPerRun))),
			canonical.Entry("deep_auto_accept_descriptive", canonical.Bool(cfg.Dreaming.DeepAutoAcceptDescriptive)),
			canonical.Entry("procedure_distillation_mode", canonical.String(string(cfg.Dreaming.ProcedureDistillationMode))),
			canonical.Entry("forgetting_enabled", canonical.Bool(cfg.Dreaming.ForgettingEnabled)),
			canonical.Entry("forgetting_sweep_interval", canonical.String(cfg.Dreaming.ForgettingSweepInterval.CanonicalLiteral())),
			canonical.Entry("forgetting_proposal_expire_after", canonical.String(cfg.Dreaming.ForgettingProposalExpireAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_proposal_max_defers", canonical.Uint64(uint64(cfg.Dreaming.ForgettingProposalMaxDefers))),
			canonical.Entry("forgetting_ephemeral_dormant_after", canonical.String(cfg.Dreaming.ForgettingEphemeralDormantAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_probationary_dormant_after", canonical.String(cfg.Dreaming.ForgettingProbationaryDormantAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_probationary_min_usages_no_positive", canonical.Uint64(uint64(cfg.Dreaming.ForgettingProbationaryMinUsagesNoPos))),
			canonical.Entry("forgetting_atom_fade_after", canonical.String(cfg.Dreaming.ForgettingAtomFadeAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_fade_max_penalty_pct", canonical.Uint64(uint64(cfg.Dreaming.ForgettingFadeMaxPenaltyPct))),
			canonical.Entry("forgetting_atom_dormant_after", canonical.String(cfg.Dreaming.ForgettingAtomDormantAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_atom_extended_dormant_after", canonical.String(cfg.Dreaming.ForgettingAtomExtendedDormantAfter.CanonicalLiteral())),
			canonical.Entry("forgetting_atom_extension_min_strong_uses", canonical.Uint64(uint64(cfg.Dreaming.ForgettingAtomExtensionMinStrongUses))),
			canonical.Entry("forgetting_weak_refresh_bonus", canonical.String(cfg.Dreaming.ForgettingWeakRefreshBonus.CanonicalLiteral())),
			canonical.Entry("forgetting_weak_refresh_max_streak", canonical.Uint64(uint64(cfg.Dreaming.ForgettingWeakRefreshMaxStreak))),
		)),
		canonical.Entry("procedure", canonical.Map(
			canonical.Entry("include_probationary", canonical.Bool(cfg.Procedure.IncludeProbationary)),
			canonical.Entry("stable_min_outcome_supported", canonical.Uint64(uint64(cfg.Procedure.StableMinOutcomeSupported))),
		)),
		canonical.Entry("global_promotion", canonical.Map(
			canonical.Entry("atom", canonical.String(string(cfg.GlobalPromotion.Atom))),
			canonical.Entry("procedure", canonical.String(string(cfg.GlobalPromotion.Procedure))),
			canonical.Entry("core_membership", canonical.String(string(cfg.GlobalPromotion.CoreMembership))),
		)),
		canonical.Entry("search", canonical.Map(
			canonical.Entry("search_token_budget", canonical.Uint64(uint64(cfg.Search.SearchTokenBudget))),
			canonical.Entry("get_token_budget", canonical.Uint64(uint64(cfg.Search.GetTokenBudget))),
			canonical.Entry("default_mode", canonical.String(string(cfg.Search.DefaultMode))),
			canonical.Entry("fast_candidate_limit", canonical.Uint64(uint64(cfg.Search.FastCandidateLimit))),
			canonical.Entry("deep_candidate_limit", canonical.Uint64(uint64(cfg.Search.DeepCandidateLimit))),
			canonical.Entry("deep_max_rounds", canonical.Uint64(uint64(cfg.Search.DeepMaxRounds))),
		)),
		canonical.Entry("session_import", canonical.Map(
			canonical.Entry("historical_metadata_backfill", canonical.Bool(cfg.SessionImport.HistoricalMetadataBackfill)),
			canonical.Entry("max_body_import_mib_per_run", canonical.Uint64(uint64(cfg.SessionImport.MaxBodyImportMiBPerRun))),
			canonical.Entry("auto_track_active", canonical.Bool(cfg.SessionImport.AutoTrackActive)),
			canonical.Entry("opt_in_only", canonical.Bool(cfg.SessionImport.OptInOnly)),
			canonical.Entry("include_paths", canonicalStrings(cfg.SessionImport.IncludePaths)),
			canonical.Entry("exclude_paths", canonicalStrings(cfg.SessionImport.ExcludePaths)),
		)),
		canonical.Entry("capture", canonical.Map(
			canonical.Entry("preview_bytes", canonical.Uint64(uint64(cfg.Capture.PreviewBytes))),
			canonical.Entry("inline_payload_bytes", canonical.Uint64(uint64(cfg.Capture.InlinePayloadBytes))),
		)),
		canonical.Entry("recovery", canonical.Map(
			canonical.Entry("capture_timeout", canonical.String(cfg.Recovery.CaptureTimeout.CanonicalLiteral())),
			canonical.Entry("max_bundle_mib", canonical.Uint64(uint64(cfg.Recovery.MaxBundleMiB))),
			canonical.Entry("max_untracked_file_mib", canonical.Uint64(uint64(cfg.Recovery.MaxUntrackedFileMiB))),
			canonical.Entry("max_untracked_total_mib", canonical.Uint64(uint64(cfg.Recovery.MaxUntrackedTotalMiB))),
		)),
		canonical.Entry("segmentation", canonical.Map(
			canonical.Entry("batch_messages", canonical.Uint64(uint64(cfg.Segmentation.BatchMessages))),
			canonical.Entry("quiet_window", canonical.String(cfg.Segmentation.QuietWindow.CanonicalLiteral())),
			canonical.Entry("max_buffer_messages", canonical.Uint64(uint64(cfg.Segmentation.MaxBufferMessages))),
		)),
		canonical.Entry("embedding", canonical.Map(embeddingEntries...)),
		canonical.Entry("rerank", canonical.Map(rerankEntries...)),
		canonical.Entry("llm", canonical.Map(llmEntries...)),
	), nil
}

func canonicalStrings(items []string) canonical.Value {
	vals := make([]canonical.Value, len(items))
	for i, s := range items {
		vals[i] = canonical.String(s)
	}
	return canonical.Seq(vals...)
}

func canonicalHeaders(headers map[string]string) canonical.Value {
	entries := make([]canonical.MapEntry, 0, len(headers))
	for k, v := range headers {
		entries = append(entries, canonical.Entry(k, canonical.String(v)))
	}
	return canonical.Map(entries...)
}
