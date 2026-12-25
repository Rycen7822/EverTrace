package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

// ConfigVersionV1 is the only supported configuration schema version.
const ConfigVersionV1 uint32 = 1

// ConfigFile is the strict 12-section EverTrace TOML configuration schema.
type ConfigFile struct {
	ConfigVersion   uint32                    `toml:"config_version"`
	Runtime         RuntimeConfig             `toml:"runtime"`
	Dreaming        DreamingConfig            `toml:"dreaming"`
	Procedure       ProcedureConfig           `toml:"procedure"`
	GlobalPromotion GlobalPromotionConfig     `toml:"global_promotion"`
	Search          SearchConfig              `toml:"search"`
	SessionImport   SessionImportConfig       `toml:"session_import"`
	Capture         CaptureConfig             `toml:"capture"`
	Recovery        RecoveryConfig            `toml:"recovery"`
	Segmentation    SessionSegmentationConfig `toml:"segmentation"`
	Embedding       EmbeddingConfig           `toml:"embedding"`
	Rerank          RerankConfig              `toml:"rerank"`
	Llm             LlmConfig                 `toml:"llm"`
}

// Config is an alias for ConfigFile used by downstream domain/service packages.
type Config = ConfigFile

// RuntimeConfig holds daemon storage root and logging settings.
type RuntimeConfig struct {
	DataDir  string   `toml:"data_dir"`
	LogLevel LogLevel `toml:"log_level"`
}

// DreamingConfig controls idle dreaming, deep consolidation, and mechanical forgetting.
type DreamingConfig struct {
	IdleEnabled                          bool                      `toml:"idle_enabled"`
	IdleAfter                            DurationValue             `toml:"idle_after"`
	IntegritySweepInterval               DurationValue             `toml:"integrity_sweep_interval"`
	MaxLlmTasksPerRun                    uint8                     `toml:"max_llm_tasks_per_run"`
	MaxWallTime                          DurationValue             `toml:"max_wall_time"`
	DeepEnabled                          bool                      `toml:"deep_enabled"`
	DeepInterval                         DurationValue             `toml:"deep_interval"`
	DeepMinDelta                         uint32                    `toml:"deep_min_delta"`
	DeepMaxClustersPerRun                uint8                     `toml:"deep_max_clusters_per_run"`
	DeepAutoAcceptDescriptive            bool                      `toml:"deep_auto_accept_descriptive"`
	ProcedureDistillationMode            ProcedureDistillationMode `toml:"procedure_distillation_mode"`
	ForgettingEnabled                    bool                      `toml:"forgetting_enabled"`
	ForgettingSweepInterval              DurationValue             `toml:"forgetting_sweep_interval"`
	ForgettingProposalExpireAfter        DurationValue             `toml:"forgetting_proposal_expire_after"`
	ForgettingProposalMaxDefers          uint8                     `toml:"forgetting_proposal_max_defers"`
	ForgettingEphemeralDormantAfter      DurationValue             `toml:"forgetting_ephemeral_dormant_after"`
	ForgettingProbationaryDormantAfter   DurationValue             `toml:"forgetting_probationary_dormant_after"`
	ForgettingProbationaryMinUsagesNoPos uint8                     `toml:"forgetting_probationary_min_usages_no_positive"`
	ForgettingAtomFadeAfter              DurationValue             `toml:"forgetting_atom_fade_after"`
	ForgettingFadeMaxPenaltyPct          uint8                     `toml:"forgetting_fade_max_penalty_pct"`
	ForgettingAtomDormantAfter           DurationValue             `toml:"forgetting_atom_dormant_after"`
	ForgettingAtomExtendedDormantAfter   DurationValue             `toml:"forgetting_atom_extended_dormant_after"`
	ForgettingAtomExtensionMinStrongUses uint32                    `toml:"forgetting_atom_extension_min_strong_uses"`
	ForgettingWeakRefreshBonus           DurationValue             `toml:"forgetting_weak_refresh_bonus"`
	ForgettingWeakRefreshMaxStreak       uint8                     `toml:"forgetting_weak_refresh_max_streak"`
}

// ProcedureConfig controls probationary routing and stable promotion thresholds.
type ProcedureConfig struct {
	IncludeProbationary       bool   `toml:"include_probationary"`
	StableMinOutcomeSupported uint32 `toml:"stable_min_outcome_supported"`
}

// GlobalPromotionConfig controls promotion policies for global scope targets.
type GlobalPromotionConfig struct {
	Atom           PromotionLevel `toml:"atom"`
	Procedure      PromotionLevel `toml:"procedure"`
	CoreMembership PromotionLevel `toml:"core_membership"`
}

// SearchConfig controls fast/deep retrieval budgets and candidate limits.
type SearchConfig struct {
	SearchTokenBudget  uint32     `toml:"search_token_budget"`
	GetTokenBudget     uint32     `toml:"get_token_budget"`
	DefaultMode        SearchMode `toml:"default_mode"`
	FastCandidateLimit uint8      `toml:"fast_candidate_limit"`
	DeepCandidateLimit uint8      `toml:"deep_candidate_limit"`
	DeepMaxRounds      uint8      `toml:"deep_max_rounds"`
}

// SessionImportConfig controls host session backfill and workspace path policies.
type SessionImportConfig struct {
	HistoricalMetadataBackfill bool     `toml:"historical_metadata_backfill"`
	MaxBodyImportMiBPerRun     uint32   `toml:"max_body_import_mib_per_run"`
	AutoTrackActive            bool     `toml:"auto_track_active"`
	OptInOnly                  bool     `toml:"opt_in_only"`
	IncludePaths               []string `toml:"include_paths"`
	ExcludePaths               []string `toml:"exclude_paths"`
}

// CaptureConfig controls inline and preview payload thresholds.
type CaptureConfig struct {
	PreviewBytes       uint32 `toml:"preview_bytes"`
	InlinePayloadBytes uint32 `toml:"inline_payload_bytes"`
}

// RecoveryConfig controls pre-mutation recovery capture limits.
type RecoveryConfig struct {
	CaptureTimeout       DurationValue `toml:"capture_timeout"`
	MaxBundleMiB         uint32        `toml:"max_bundle_mib"`
	MaxUntrackedFileMiB  uint32        `toml:"max_untracked_file_mib"`
	MaxUntrackedTotalMiB uint32        `toml:"max_untracked_total_mib"`
}

// SessionSegmentationConfig controls message batching into work episodes.
type SessionSegmentationConfig struct {
	BatchMessages     uint16        `toml:"batch_messages"`
	QuietWindow       DurationValue `toml:"quiet_window"`
	MaxBufferMessages uint16        `toml:"max_buffer_messages"`
}

// EmbeddingConfig controls remote or local unauthenticated embedding endpoints.
type EmbeddingConfig struct {
	Enabled         bool              `toml:"enabled"`
	BaseURL         ValidatedBaseUrl  `toml:"base_url"`
	Model           string            `toml:"model"`
	APIKeyEnv       string            `toml:"api_key_env"`
	ExtraHeaders    map[string]string `toml:"extra_headers,omitempty"`
	Dimensions      uint32            `toml:"dimensions"`
	SendDimensions  bool              `toml:"send_dimensions"`
	Timeout         DurationValue     `toml:"timeout"`
	BatchSize       uint16            `toml:"batch_size"`
	DailyCallBudget uint32            `toml:"daily_call_budget"`
}

// RerankConfig controls remote or local unauthenticated rerank endpoints.
type RerankConfig struct {
	Enabled      bool              `toml:"enabled"`
	BaseURL      ValidatedBaseUrl  `toml:"base_url"`
	Model        string            `toml:"model"`
	APIKeyEnv    string            `toml:"api_key_env"`
	ExtraHeaders map[string]string `toml:"extra_headers,omitempty"`
	Timeout      DurationValue     `toml:"timeout"`
	TopN         uint8             `toml:"top_n"`
}

// LlmConfig controls LLM provider routing, concurrency, and daily quotas.
type LlmConfig struct {
	Enabled                bool              `toml:"enabled"`
	Provider               string            `toml:"provider"`
	BaseURL                ValidatedBaseUrl  `toml:"base_url"`
	Model                  string            `toml:"model"`
	ReasoningEffort        *ReasoningEffort  `toml:"reasoning_effort,omitempty"`
	ExtraHeaders           map[string]string `toml:"extra_headers,omitempty"`
	APIKeyEnv              string            `toml:"api_key_env"`
	Timeout                DurationValue     `toml:"timeout"`
	MaxConcurrency         uint8             `toml:"max_concurrency"`
	EpisodeEnrichment      EpisodeEnrichment `toml:"episode_enrichment"`
	MaxEpisodeEnrichments  uint8             `toml:"max_episode_enrichments"`
	DailyInputTokenBudget  uint64            `toml:"daily_input_token_budget"`
	DailyOutputTokenBudget uint64            `toml:"daily_output_token_budget"`
	DailyCallBudget        uint32            `toml:"daily_call_budget"`
	DailyWallTimeBudget    DurationValue     `toml:"daily_wall_time_budget"`
	UnlimitedTokenBudget   bool              `toml:"unlimited_token_budget"`
}

// LogLevel is the closed set of runtime logging levels.
type LogLevel string

const (
	LogLevelTrace LogLevel = "trace"
	LogLevelDebug LogLevel = "debug"
	LogLevelInfo  LogLevel = "info"
	LogLevelWarn  LogLevel = "warn"
	LogLevelError LogLevel = "error"
)

func (l LogLevel) Valid() bool {
	switch l {
	case LogLevelTrace, LogLevelDebug, LogLevelInfo, LogLevelWarn, LogLevelError:
		return true
	default:
		return false
	}
}

func (l LogLevel) MarshalText() ([]byte, error) {
	if !l.Valid() {
		return nil, fieldError(ErrInvalidField, "runtime.log_level")
	}
	return []byte(l), nil
}

func (l *LogLevel) UnmarshalText(text []byte) error {
	v := LogLevel(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "runtime.log_level")
	}
	*l = v
	return nil
}

// PromotionLevel is the closed set of global promotion policies.
type PromotionLevel string

const (
	PromotionManual   PromotionLevel = "manual"
	PromotionSemiAuto PromotionLevel = "semi_auto"
	PromotionFullAuto PromotionLevel = "full_auto"
)

func (p PromotionLevel) Valid() bool {
	switch p {
	case PromotionManual, PromotionSemiAuto, PromotionFullAuto:
		return true
	default:
		return false
	}
}

func (p PromotionLevel) MarshalText() ([]byte, error) {
	if !p.Valid() {
		return nil, fieldError(ErrInvalidField, "global_promotion")
	}
	return []byte(p), nil
}

func (p *PromotionLevel) UnmarshalText(text []byte) error {
	v := PromotionLevel(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "global_promotion")
	}
	*p = v
	return nil
}

// EpisodeEnrichment is the closed set of episode enrichment policies.
type EpisodeEnrichment string

const (
	EpisodeEnrichmentOff      EpisodeEnrichment = "off"
	EpisodeEnrichmentAdaptive EpisodeEnrichment = "adaptive"
)

func (e EpisodeEnrichment) Valid() bool {
	return e == EpisodeEnrichmentOff || e == EpisodeEnrichmentAdaptive
}

func (e EpisodeEnrichment) MarshalText() ([]byte, error) {
	if !e.Valid() {
		return nil, fieldError(ErrInvalidField, "llm.episode_enrichment")
	}
	return []byte(e), nil
}

func (e *EpisodeEnrichment) UnmarshalText(text []byte) error {
	v := EpisodeEnrichment(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "llm.episode_enrichment")
	}
	*e = v
	return nil
}

// ReasoningEffort is the closed set of optional LLM reasoning effort values.
type ReasoningEffort string

const (
	ReasoningEffortNone    ReasoningEffort = "none"
	ReasoningEffortMinimal ReasoningEffort = "minimal"
	ReasoningEffortLow     ReasoningEffort = "low"
	ReasoningEffortMedium  ReasoningEffort = "medium"
	ReasoningEffortHigh    ReasoningEffort = "high"
	ReasoningEffortXhigh   ReasoningEffort = "xhigh"
	ReasoningEffortMax     ReasoningEffort = "max"
)

func (r ReasoningEffort) Valid() bool {
	switch r {
	case ReasoningEffortNone,
		ReasoningEffortMinimal,
		ReasoningEffortLow,
		ReasoningEffortMedium,
		ReasoningEffortHigh,
		ReasoningEffortXhigh,
		ReasoningEffortMax:
		return true
	default:
		return false
	}
}

func (r ReasoningEffort) String() string { return string(r) }

func (r ReasoningEffort) MarshalText() ([]byte, error) {
	if !r.Valid() {
		return nil, fieldError(ErrInvalidField, "llm.reasoning_effort")
	}
	return []byte(r), nil
}

func (r *ReasoningEffort) UnmarshalText(text []byte) error {
	v := ReasoningEffort(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "llm.reasoning_effort")
	}
	*r = v
	return nil
}

// SearchMode is the closed set of default search modes.
type SearchMode string

const (
	SearchModeFast SearchMode = "fast"
	SearchModeDeep SearchMode = "deep"
)

func (m SearchMode) Valid() bool {
	return m == SearchModeFast || m == SearchModeDeep
}

func (m SearchMode) MarshalText() ([]byte, error) {
	if !m.Valid() {
		return nil, fieldError(ErrInvalidField, "search.default_mode")
	}
	return []byte(m), nil
}

func (m *SearchMode) UnmarshalText(text []byte) error {
	v := SearchMode(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "search.default_mode")
	}
	*m = v
	return nil
}

// ProcedureDistillationMode is the closed set of procedure distillation strategies.
type ProcedureDistillationMode string

const (
	ProcedureDistillationOff           ProcedureDistillationMode = "off"
	ProcedureDistillationSeededOnly    ProcedureDistillationMode = "seeded_only"
	ProcedureDistillationClusteredAuto ProcedureDistillationMode = "clustered_auto"
)

func (m ProcedureDistillationMode) Valid() bool {
	switch m {
	case ProcedureDistillationOff, ProcedureDistillationSeededOnly, ProcedureDistillationClusteredAuto:
		return true
	default:
		return false
	}
}

func (m ProcedureDistillationMode) MarshalText() ([]byte, error) {
	if !m.Valid() {
		return nil, fieldError(ErrInvalidField, "dreaming.procedure_distillation_mode")
	}
	return []byte(m), nil
}

func (m *ProcedureDistillationMode) UnmarshalText(text []byte) error {
	v := ProcedureDistillationMode(text)
	if !v.Valid() {
		return fieldError(ErrInvalidField, "dreaming.procedure_distillation_mode")
	}
	*m = v
	return nil
}

// DurationValue is a strictly positive duration expressed in whole seconds.
// It parses "<positive_u64>{s|m|h|d}" and serializes using the largest exact divisor.
type DurationValue struct {
	seconds uint64
}

// DurationFromSeconds constructs a DurationValue from a strictly positive second count.
func DurationFromSeconds(seconds uint64) (DurationValue, bool) {
	if seconds == 0 {
		return DurationValue{}, false
	}
	return DurationValue{seconds: seconds}, true
}

// ParseDuration parses a strict EverTrace duration literal ("<pos_u64>{s|m|h|d}").
func ParseDuration(value string) (DurationValue, error) {
	if len(value) < 2 {
		return DurationValue{}, fieldError(ErrInvalidField, "duration")
	}
	digits := value[:len(value)-1]
	unit := value[len(value)-1]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return DurationValue{}, fieldError(ErrInvalidField, "duration")
		}
	}
	magnitude, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || magnitude == 0 {
		return DurationValue{}, fieldError(ErrInvalidField, "duration")
	}
	var multiplier uint64
	switch unit {
	case 's':
		multiplier = 1
	case 'm':
		multiplier = 60
	case 'h':
		multiplier = 3_600
	case 'd':
		multiplier = 86_400
	default:
		return DurationValue{}, fieldError(ErrInvalidField, "duration")
	}
	if magnitude > math.MaxUint64/multiplier {
		return DurationValue{}, fieldError(ErrInvalidField, "duration")
	}
	return DurationValue{seconds: magnitude * multiplier}, nil
}

func mustDuration(s string) DurationValue {
	d, err := ParseDuration(s)
	if err != nil {
		panic("config: invalid built-in duration: " + s)
	}
	return d
}

// Seconds returns the duration in whole seconds.
func (d DurationValue) Seconds() uint64 { return d.seconds }

// Duration returns the duration as time.Duration (saturated at math.MaxInt64).
func (d DurationValue) Duration() time.Duration {
	const maxSecs = uint64(math.MaxInt64 / int64(time.Second))
	if d.seconds >= maxSecs {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(d.seconds) * time.Second
}

// CanonicalLiteral formats the duration using the largest exact unit divisor (d, h, m, s).
func (d DurationValue) CanonicalLiteral() string {
	const (
		day    uint64 = 86_400
		hour   uint64 = 3_600
		minute uint64 = 60
	)
	if d.seconds == 0 {
		return "0s"
	}
	if d.seconds%day == 0 {
		return strconv.FormatUint(d.seconds/day, 10) + "d"
	}
	if d.seconds%hour == 0 {
		return strconv.FormatUint(d.seconds/hour, 10) + "h"
	}
	if d.seconds%minute == 0 {
		return strconv.FormatUint(d.seconds/minute, 10) + "m"
	}
	return strconv.FormatUint(d.seconds, 10) + "s"
}

func (d DurationValue) String() string { return d.CanonicalLiteral() }

func (d DurationValue) MarshalText() ([]byte, error) {
	if d.seconds == 0 {
		return nil, fieldError(ErrInvalidField, "duration")
	}
	return []byte(d.CanonicalLiteral()), nil
}

func (d *DurationValue) UnmarshalText(text []byte) error {
	parsed, err := ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// ValidatedBaseUrl is a validated HTTPS or loopback-HTTP API base URL without userinfo or fragment.
type ValidatedBaseUrl struct {
	raw string
}

// ParseBaseURL parses and normalizes an API base URL following Rust url::Url security constraints:
// HTTPS on any host, HTTP on loopback only (localhost, 127.0.0.0/8, ::1), rejecting userinfo (@) and fragment (#).
func ParseBaseURL(value string) (ValidatedBaseUrl, error) {
	if value == "" || !utf8.ValidString(value) {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	for i := 0; i < len(value); i++ {
		if value[i] <= 0x20 || value[i] == 0x7F {
			return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
		}
	}
	if strings.ContainsRune(value, '#') {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	schemeRaw, rest, hasSep := strings.Cut(value, "://")
	if !hasSep || schemeRaw == "" || rest == "" {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	authority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		authority = rest[:idx]
	}
	if authority == "" || strings.ContainsRune(authority, '@') {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") ||
		parsed.Opaque != "" ||
		parsed.User != nil ||
		parsed.Fragment != "" {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	host := parsed.Hostname()
	if host == "" || strings.ContainsAny(host, "\\@/?# ") {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	// Reject bracketed non-IPv6, zoned, or malformed IPv6 host literals.
	isIPv6 := strings.HasPrefix(parsed.Host, "[")
	if isIPv6 {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
		}
		host = addr.String()
	} else if strings.ContainsRune(host, ':') {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}
	port := parsed.Port()
	if port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
		}
		if (scheme == "http" && p == 80) || (scheme == "https" && p == 443) {
			port = ""
		} else {
			port = strconv.FormatUint(p, 10)
		}
	}
	if scheme == "http" && !isLoopbackHost(host, isIPv6) {
		return ValidatedBaseUrl{}, fieldError(ErrInvalidField, "base_url")
	}

	canonicalHost := strings.ToLower(host)
	if isIPv6 {
		canonicalHost = "[" + canonicalHost + "]"
	}
	if port != "" {
		canonicalHost += ":" + port
	}
	normalized := *parsed
	normalized.Scheme = scheme
	normalized.Host = canonicalHost
	if normalized.Path == "" && normalized.RawPath == "" {
		normalized.Path = "/"
	}
	return ValidatedBaseUrl{raw: normalized.String()}, nil
}

var ipv6Loopback = netip.AddrFrom16([16]byte{15: 1})

func isLoopbackHost(host string, isIPv6 bool) bool {
	if !isIPv6 && strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	if isIPv6 {
		return addr == ipv6Loopback
	}
	return addr.Is4() && addr.IsLoopback()
}

func mustBaseURL(s string) ValidatedBaseUrl {
	u, err := ParseBaseURL(s)
	if err != nil {
		panic("config: invalid built-in base URL: " + s)
	}
	return u
}

// String returns the canonical validated URL string.
func (u ValidatedBaseUrl) String() string { return u.raw }

// Validate re-checks that a programmatically constructed ValidatedBaseUrl is valid.
func (u ValidatedBaseUrl) Validate() error {
	if u.raw == "" {
		return fieldError(ErrInvalidField, "base_url")
	}
	_, err := ParseBaseURL(u.raw)
	return err
}

func (u ValidatedBaseUrl) MarshalText() ([]byte, error) {
	if u.raw == "" {
		return nil, fieldError(ErrInvalidField, "base_url")
	}
	return []byte(u.raw), nil
}

func (u *ValidatedBaseUrl) UnmarshalText(text []byte) error {
	parsed, err := ParseBaseURL(string(text))
	if err != nil {
		return err
	}
	*u = parsed
	return nil
}

// DefaultConfig returns a complete ConfigFile matching Rust crates/evertrace-domain/src/config.rs defaults.
func DefaultConfig() ConfigFile {
	defaultURL := mustBaseURL("https://provider.example/v1")
	return ConfigFile{
		ConfigVersion: ConfigVersionV1,
		Runtime: RuntimeConfig{
			DataDir:  "~/.evertrace/data",
			LogLevel: LogLevelInfo,
		},
		Dreaming: DreamingConfig{
			IdleEnabled:                          true,
			IdleAfter:                            mustDuration("30m"),
			IntegritySweepInterval:               mustDuration("24h"),
			MaxLlmTasksPerRun:                    4,
			MaxWallTime:                          mustDuration("10m"),
			DeepEnabled:                          true,
			DeepInterval:                         mustDuration("24h"),
			DeepMinDelta:                         5,
			DeepMaxClustersPerRun:                6,
			DeepAutoAcceptDescriptive:            true,
			ProcedureDistillationMode:            ProcedureDistillationClusteredAuto,
			ForgettingEnabled:                    true,
			ForgettingSweepInterval:              mustDuration("6h"),
			ForgettingProposalExpireAfter:        mustDuration("7d"),
			ForgettingProposalMaxDefers:          2,
			ForgettingEphemeralDormantAfter:      mustDuration("3d"),
			ForgettingProbationaryDormantAfter:   mustDuration("14d"),
			ForgettingProbationaryMinUsagesNoPos: 3,
			ForgettingAtomFadeAfter:              mustDuration("7d"),
			ForgettingFadeMaxPenaltyPct:          30,
			ForgettingAtomDormantAfter:           mustDuration("30d"),
			ForgettingAtomExtendedDormantAfter:   mustDuration("60d"),
			ForgettingAtomExtensionMinStrongUses: 3,
			ForgettingWeakRefreshBonus:           mustDuration("3d"),
			ForgettingWeakRefreshMaxStreak:       3,
		},
		Procedure: ProcedureConfig{
			IncludeProbationary:       true,
			StableMinOutcomeSupported: 3,
		},
		GlobalPromotion: GlobalPromotionConfig{
			Atom:           PromotionSemiAuto,
			Procedure:      PromotionSemiAuto,
			CoreMembership: PromotionManual,
		},
		Search: SearchConfig{
			SearchTokenBudget:  600,
			GetTokenBudget:     1_200,
			DefaultMode:        SearchModeFast,
			FastCandidateLimit: 3,
			DeepCandidateLimit: 6,
			DeepMaxRounds:      2,
		},
		SessionImport: SessionImportConfig{
			HistoricalMetadataBackfill: true,
			MaxBodyImportMiBPerRun:     256,
			AutoTrackActive:            true,
			OptInOnly:                  false,
			IncludePaths:               []string{},
			ExcludePaths:               []string{},
		},
		Capture: CaptureConfig{
			PreviewBytes:       8_192,
			InlinePayloadBytes: 32_768,
		},
		Recovery: RecoveryConfig{
			CaptureTimeout:       mustDuration("10s"),
			MaxBundleMiB:         256,
			MaxUntrackedFileMiB:  16,
			MaxUntrackedTotalMiB: 128,
		},
		Segmentation: SessionSegmentationConfig{
			BatchMessages:     8,
			QuietWindow:       mustDuration("3m"),
			MaxBufferMessages: 32,
		},
		Embedding: EmbeddingConfig{
			Enabled:         false,
			BaseURL:         defaultURL,
			Model:           "text-embedding-3-small",
			APIKeyEnv:       "EVERTRACE_EMBEDDING_API_KEY",
			Dimensions:      1_536,
			SendDimensions:  true,
			Timeout:         mustDuration("15s"),
			BatchSize:       16,
			DailyCallBudget: 1_000,
		},
		Rerank: RerankConfig{
			Enabled:   false,
			BaseURL:   defaultURL,
			Model:     "rerank-model-name",
			APIKeyEnv: "EVERTRACE_RERANK_API_KEY",
			Timeout:   mustDuration("5s"),
			TopN:      10,
		},
		Llm: LlmConfig{
			Enabled:                true,
			Provider:               "openai_compatible",
			BaseURL:                defaultURL,
			Model:                  "provider-model-name",
			ReasoningEffort:        nil,
			APIKeyEnv:              "EVERTRACE_LLM_API_KEY",
			Timeout:                mustDuration("90s"),
			MaxConcurrency:         1,
			EpisodeEnrichment:      EpisodeEnrichmentAdaptive,
			MaxEpisodeEnrichments:  2,
			DailyInputTokenBudget:  500_000,
			DailyOutputTokenBudget: 100_000,
			DailyCallBudget:        200,
			DailyWallTimeBudget:    mustDuration("2h"),
			UnlimitedTokenBudget:   false,
		},
	}
}

func cloneConfig(src ConfigFile) ConfigFile {
	out := src
	if src.SessionImport.IncludePaths != nil {
		out.SessionImport.IncludePaths = append([]string(nil), src.SessionImport.IncludePaths...)
	} else {
		out.SessionImport.IncludePaths = []string{}
	}
	if src.SessionImport.ExcludePaths != nil {
		out.SessionImport.ExcludePaths = append([]string(nil), src.SessionImport.ExcludePaths...)
	} else {
		out.SessionImport.ExcludePaths = []string{}
	}
	out.Embedding.ExtraHeaders = cloneHeaders(src.Embedding.ExtraHeaders)
	out.Rerank.ExtraHeaders = cloneHeaders(src.Rerank.ExtraHeaders)
	out.Llm.ExtraHeaders = cloneHeaders(src.Llm.ExtraHeaders)
	if src.Llm.ReasoningEffort != nil {
		v := *src.Llm.ReasoningEffort
		out.Llm.ReasoningEffort = &v
	}
	return out
}

func cloneHeaders(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func decodeStrictTOML(input string) (ConfigFile, error) {
	if !utf8.ValidString(input) {
		return ConfigFile{}, ErrInvalidToml
	}
	// Pre-check raw TOML table keys case-sensitively (pelletier/go-toml/v2 struct matching
	// folds ASCII case, whereas EverTrace's Rust serde schema is strictly case-sensitive).
	var raw map[string]any
	if err := toml.Unmarshal([]byte(input), &raw); err != nil {
		return ConfigFile{}, ErrInvalidToml
	}
	if err := validateRawKeyCasing(raw); err != nil {
		return ConfigFile{}, err
	}

	cfg := DefaultConfig()
	// config_version is mandatory in TOML; zero it before decoding so omission fails validation.
	cfg.ConfigVersion = 0
	dec := toml.NewDecoder(bytes.NewReader([]byte(input))).DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return ConfigFile{}, ErrInvalidToml
	}
	return cfg, nil
}

// validateRawKeyCasing ensures all schema section and field keys use exact lowercase snake_case,
// while preserving arbitrary HTTP header casing inside *.extra_headers tables.
func validateRawKeyCasing(raw map[string]any) error {
	for topKey, topVal := range raw {
		if !isLowerSchemaKey(topKey) {
			return ErrInvalidToml
		}
		sec, ok := topVal.(map[string]any)
		if !ok {
			continue
		}
		for fieldKey, fieldVal := range sec {
			if !isLowerSchemaKey(fieldKey) {
				return ErrInvalidToml
			}
			// Only extra_headers under embedding/rerank/llm may contain a nested map.
			if fieldKey == "extra_headers" {
				if _, isMap := fieldVal.(map[string]any); !isMap {
					return ErrInvalidToml
				}
			}
		}
	}
	return nil
}

func isLowerSchemaKey(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

var (
	ErrHomeUnavailable   = errors.New("config: HOME unavailable for default EverTrace configuration")
	ErrConfigEnvEmpty    = errors.New("config: EVERTRACE_CONFIG is set but empty")
	ErrUnresolvedDataDir = errors.New("config: cannot resolve runtime.data_dir to an absolute path")
)

// DiscoverPath resolves the EverTrace configuration file path using strict precedence:
// explicit (--config) > EVERTRACE_CONFIG > $HOME/.evertrace/config.toml.
// XDG_CONFIG_HOME is explicitly ignored.
func DiscoverPath(explicit string) (string, error) {
	return DiscoverPathWithEnv(explicit, os.LookupEnv)
}

// DiscoverPathWithEnv resolves the configuration file path using an injected env lookup.
func DiscoverPathWithEnv(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if v, ok := lookupEnv("EVERTRACE_CONFIG"); ok {
		if v == "" {
			return "", ErrConfigEnvEmpty
		}
		return v, nil
	}
	home, ok := lookupEnv("HOME")
	if !ok || home == "" {
		return "", ErrHomeUnavailable
	}
	return filepath.Join(home, ".evertrace", "config.toml"), nil
}

// ReadConfinedFile opens path without following symlinks and without blocking
// on FIFOs/devices, verifies via fstat that the opened fd is a regular file
// within maxBytes, reads at most maxBytes bytes, and validates UTF-8.
func ReadConfinedFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, ErrInvalidToml
	}
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	var st unix.Stat_t
	for {
		err = unix.Fstat(fd, &st)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidToml, path)
	}
	if st.Size < 0 || st.Size > maxBytes {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s exceeds %d byte limit", ErrInvalidToml, path, maxBytes)
	}

	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d byte limit", ErrInvalidToml, path, maxBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidToml, path)
	}
	return data, nil
}

// LoadFile reads (bounded to 1 MiB, O_NOFOLLOW, regular-file only, valid UTF-8)
// and strictly validates a configuration TOML file from disk.
func LoadFile(path string) (*EffectiveConfig, error) {
	data, err := ReadConfinedFile(path, MaxConfinedConfigBytes)
	if err != nil {
		return nil, err
	}
	return ParseTOML(string(data))
}

// ResolveDataDir resolves runtime.data_dir (supporting /, ~, ~/, $ENV, ${ENV}) against the process environment.
func ResolveDataDir(raw string) (string, error) {
	home, _ := os.LookupEnv("HOME")
	return ResolveDataDirWithEnv(raw, home, os.LookupEnv)
}

// ResolveDataDirWithEnv resolves runtime.data_dir to an absolute path using explicit home and env lookup.
func ResolveDataDirWithEnv(raw, home string, lookupEnv func(string) (string, bool)) (string, error) {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return "", ErrUnresolvedDataDir
	}
	var expanded string
	switch {
	case raw == "~":
		if home == "" {
			return "", ErrUnresolvedDataDir
		}
		expanded = home
	case strings.HasPrefix(raw, "~/"):
		if home == "" {
			return "", ErrUnresolvedDataDir
		}
		expanded = filepath.Join(home, raw[2:])
	case strings.HasPrefix(raw, "${"):
		rest := raw[2:]
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return "", ErrUnresolvedDataDir
		}
		name := rest[:end]
		if !isValidEnvName(name) {
			return "", ErrUnresolvedDataDir
		}
		suffix := rest[end+1:]
		if suffix != "" && !strings.HasPrefix(suffix, "/") {
			return "", ErrUnresolvedDataDir
		}
		var err error
		expanded, err = appendEnvPath(name, suffix, lookupEnv)
		if err != nil {
			return "", err
		}
	case strings.HasPrefix(raw, "$"):
		rest := raw[1:]
		name, suffix, hasSlash := strings.Cut(rest, "/")
		if !isValidEnvName(name) {
			return "", ErrUnresolvedDataDir
		}
		if hasSlash {
			suffix = "/" + suffix
		}
		var err error
		expanded, err = appendEnvPath(name, suffix, lookupEnv)
		if err != nil {
			return "", err
		}
	default:
		expanded = raw
	}
	if !filepath.IsAbs(expanded) {
		return "", ErrUnresolvedDataDir
	}
	return expanded, nil
}

func appendEnvPath(name, suffix string, lookupEnv func(string) (string, bool)) (string, error) {
	base, ok := lookupEnv(name)
	if !ok || base == "" || !filepath.IsAbs(base) {
		return "", ErrUnresolvedDataDir
	}
	trimmed := strings.TrimLeft(suffix, "/")
	if trimmed == "" {
		return base, nil
	}
	return filepath.Join(base, trimmed), nil
}

// ConfigError wraps a sentinel configuration error with the offending field or relation name.
type ConfigError struct {
	Kind  error
	Field string
}

func (e *ConfigError) Error() string {
	if e.Field == "" {
		return e.Kind.Error()
	}
	return fmt.Sprintf("%s: %s", e.Kind.Error(), e.Field)
}

func (e *ConfigError) Unwrap() error { return e.Kind }

func fieldError(kind error, field string) error {
	return &ConfigError{Kind: kind, Field: field}
}
