use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::{Host, Url};

use crate::canonical::{self, CanonicalValue};

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConfigError {
    #[error("configuration TOML is invalid")]
    InvalidToml,
    #[error("configuration cannot be serialized")]
    Serialization,
    #[error("configuration field is invalid: {0}")]
    InvalidField(&'static str),
    #[error("configuration field is outside its allowed range: {0}")]
    OutOfRange(&'static str),
    #[error("configuration fields violate a required relation: {0}")]
    InvalidRelation(&'static str),
    #[error("configuration contains an unsupported canonical value")]
    UnsupportedCanonicalValue,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionLevel {
    Manual,
    SemiAuto,
    FullAuto,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeEnrichment {
    Off,
    Adaptive,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl ReasoningEffort {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    #[default]
    Fast,
    Deep,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcedureDistillationMode {
    Off,
    SeededOnly,
    #[default]
    ClusteredAuto,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DurationValue(u64);

impl DurationValue {
    pub const fn from_seconds(seconds: u64) -> Option<Self> {
        if seconds == 0 {
            None
        } else {
            Some(Self(seconds))
        }
    }

    pub const fn seconds(self) -> u64 {
        self.0
    }

    fn canonical_literal(self) -> String {
        const DAY: u64 = 86_400;
        const HOUR: u64 = 3_600;
        const MINUTE: u64 = 60;
        if self.0.is_multiple_of(DAY) {
            format!("{}d", self.0 / DAY)
        } else if self.0.is_multiple_of(HOUR) {
            format!("{}h", self.0 / HOUR)
        } else if self.0.is_multiple_of(MINUTE) {
            format!("{}m", self.0 / MINUTE)
        } else {
            format!("{}s", self.0)
        }
    }
}

impl FromStr for DurationValue {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() < 2 {
            return Err(ConfigError::InvalidField("duration"));
        }
        let (digits, unit) = value.split_at(value.len() - 1);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ConfigError::InvalidField("duration"));
        }
        let magnitude = digits
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidField("duration"))?;
        if magnitude == 0 {
            return Err(ConfigError::InvalidField("duration"));
        }
        let multiplier = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            _ => return Err(ConfigError::InvalidField("duration")),
        };
        magnitude
            .checked_mul(multiplier)
            .and_then(Self::from_seconds)
            .ok_or(ConfigError::InvalidField("duration"))
    }
}

impl Serialize for DurationValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.canonical_literal())
    }
}

impl<'de> Deserialize<'de> for DurationValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedBaseUrl(Url);

impl ValidatedBaseUrl {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        let authority = value
            .split_once("://")
            .map(|(_, remainder)| remainder.split(['/', '?', '#']).next().unwrap_or_default());
        if authority.is_some_and(|authority| authority.contains('@')) {
            return Err(ConfigError::InvalidField("llm.base_url"));
        }
        let parsed = Url::parse(value).map_err(|_| ConfigError::InvalidField("llm.base_url"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ConfigError::InvalidField("llm.base_url"));
        }
        if parsed.scheme() == "http" && !is_loopback_host(&parsed) {
            return Err(ConfigError::InvalidField("llm.base_url"));
        }
        Ok(Self(parsed))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
        Some(Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
        None => false,
    }
}

impl Serialize for ValidatedBaseUrl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ValidatedBaseUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub config_version: u32,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub dreaming: DreamingConfig,
    #[serde(default)]
    pub procedure: ProcedureConfig,
    #[serde(default)]
    pub global_promotion: GlobalPromotionConfig,
    #[serde(default)]
    pub search: SearchConfig,
    #[serde(default)]
    pub session_import: SessionImportConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub segmentation: SessionSegmentationConfig,
    #[serde(default)]
    pub embedding: EmbeddingConfig,
    #[serde(default)]
    pub rerank: RerankConfig,
    #[serde(default)]
    pub llm: LlmConfig,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub data_dir: String,
    pub log_level: LogLevel,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DreamingConfig {
    pub idle_enabled: bool,
    pub idle_after: DurationValue,
    pub integrity_sweep_interval: DurationValue,
    pub max_llm_tasks_per_run: u8,
    pub max_wall_time: DurationValue,
    pub deep_enabled: bool,
    pub deep_interval: DurationValue,
    pub deep_min_delta: u32,
    pub deep_max_clusters_per_run: u8,
    pub deep_auto_accept_descriptive: bool,
    pub procedure_distillation_mode: ProcedureDistillationMode,
    pub forgetting_enabled: bool,
    pub forgetting_sweep_interval: DurationValue,
    pub forgetting_proposal_expire_after: DurationValue,
    pub forgetting_proposal_max_defers: u8,
    pub forgetting_ephemeral_dormant_after: DurationValue,
    pub forgetting_probationary_dormant_after: DurationValue,
    pub forgetting_probationary_min_usages_no_positive: u8,
    pub forgetting_atom_fade_after: DurationValue,
    pub forgetting_fade_max_penalty_pct: u8,
    pub forgetting_atom_dormant_after: DurationValue,
    pub forgetting_atom_extended_dormant_after: DurationValue,
    pub forgetting_atom_extension_min_strong_uses: u32,
    pub forgetting_weak_refresh_bonus: DurationValue,
    pub forgetting_weak_refresh_max_streak: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcedureConfig {
    pub include_probationary: bool,
    pub stable_min_outcome_supported: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalPromotionConfig {
    pub atom: PromotionLevel,
    pub procedure: PromotionLevel,
    pub core_membership: PromotionLevel,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchConfig {
    pub search_token_budget: u32,
    pub get_token_budget: u32,
    pub default_mode: SearchMode,
    pub fast_candidate_limit: u8,
    pub deep_candidate_limit: u8,
    pub deep_max_rounds: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionImportConfig {
    pub historical_metadata_backfill: bool,
    pub max_body_import_mib_per_run: u32,
    pub auto_track_active: bool,
    pub opt_in_only: bool,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
}

impl SessionImportConfig {
    pub fn allows_workspace_path(&self, workspace: Option<&str>) -> bool {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        self.allows_workspace_path_with_home(workspace, home.as_deref())
    }

    pub fn allows_auto_track(&self, workspace: Option<&str>) -> bool {
        self.auto_track_active && self.allows_workspace_path(workspace)
    }

    pub fn allows_workspace_path_with_home(
        &self,
        workspace: Option<&str>,
        home: Option<&std::path::Path>,
    ) -> bool {
        let Some(raw_workspace) = workspace else {
            return !self.opt_in_only;
        };
        let Some(normalized_ws) = normalize_policy_path(raw_workspace, home) else {
            return false;
        };
        for pattern in &self.exclude_paths {
            let Some(normalized_pat) = normalize_policy_path(pattern, home) else {
                return false;
            };
            if normalized_ws.starts_with(&normalized_pat) {
                return false;
            }
        }
        if !self.opt_in_only {
            return true;
        }
        self.include_paths.iter().any(|pattern| {
            normalize_policy_path(pattern, home)
                .is_some_and(|normalized_pat| normalized_ws.starts_with(&normalized_pat))
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    pub preview_bytes: u32,
    pub inline_payload_bytes: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryConfig {
    pub capture_timeout: DurationValue,
    pub max_bundle_mib: u32,
    pub max_untracked_file_mib: u32,
    pub max_untracked_total_mib: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionSegmentationConfig {
    pub batch_messages: u16,
    pub quiet_window: DurationValue,
    pub max_buffer_messages: u16,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmbeddingConfig {
    pub enabled: bool,
    pub base_url: ValidatedBaseUrl,
    pub model: String,
    pub api_key_env: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    pub dimensions: u32,
    #[serde(default = "default_true")]
    pub send_dimensions: bool,
    pub timeout: DurationValue,
    pub batch_size: u16,
    pub daily_call_budget: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RerankConfig {
    pub enabled: bool,
    pub base_url: ValidatedBaseUrl,
    pub model: String,
    pub api_key_env: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    pub timeout: DurationValue,
    pub top_n: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    pub enabled: bool,
    pub provider: String,
    pub base_url: ValidatedBaseUrl,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    pub api_key_env: String,
    pub timeout: DurationValue,
    pub max_concurrency: u8,
    pub episode_enrichment: EpisodeEnrichment,
    pub max_episode_enrichments: u8,
    pub daily_input_token_budget: u64,
    pub daily_output_token_budget: u64,
    pub daily_call_budget: u32,
    pub daily_wall_time_budget: DurationValue,
    pub unlimited_token_budget: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            data_dir: "~/.evertrace/data".to_owned(),
            log_level: LogLevel::Info,
        }
    }
}

impl Default for DreamingConfig {
    fn default() -> Self {
        Self {
            idle_enabled: true,
            idle_after: duration("30m"),
            integrity_sweep_interval: duration("24h"),
            max_llm_tasks_per_run: 4,
            max_wall_time: duration("10m"),
            deep_enabled: true,
            deep_interval: duration("24h"),
            deep_min_delta: 5,
            deep_max_clusters_per_run: 6,
            deep_auto_accept_descriptive: true,
            procedure_distillation_mode: ProcedureDistillationMode::ClusteredAuto,
            forgetting_enabled: true,
            forgetting_sweep_interval: duration("6h"),
            forgetting_proposal_expire_after: duration("7d"),
            forgetting_proposal_max_defers: 2,
            forgetting_ephemeral_dormant_after: duration("3d"),
            forgetting_probationary_dormant_after: duration("14d"),
            forgetting_probationary_min_usages_no_positive: 3,
            forgetting_atom_fade_after: duration("7d"),
            forgetting_fade_max_penalty_pct: 30,
            forgetting_atom_dormant_after: duration("30d"),
            forgetting_atom_extended_dormant_after: duration("60d"),
            forgetting_atom_extension_min_strong_uses: 3,
            forgetting_weak_refresh_bonus: duration("3d"),
            forgetting_weak_refresh_max_streak: 3,
        }
    }
}

impl Default for ProcedureConfig {
    fn default() -> Self {
        Self {
            include_probationary: true,
            stable_min_outcome_supported: 3,
        }
    }
}

impl Default for GlobalPromotionConfig {
    fn default() -> Self {
        Self {
            atom: PromotionLevel::SemiAuto,
            procedure: PromotionLevel::SemiAuto,
            core_membership: PromotionLevel::Manual,
        }
    }
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            search_token_budget: 600,
            get_token_budget: 1_200,
            default_mode: SearchMode::Fast,
            fast_candidate_limit: 3,
            deep_candidate_limit: 6,
            deep_max_rounds: 2,
        }
    }
}

impl Default for SessionImportConfig {
    fn default() -> Self {
        Self {
            historical_metadata_backfill: true,
            max_body_import_mib_per_run: 256,
            auto_track_active: true,
            opt_in_only: false,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            preview_bytes: 8_192,
            inline_payload_bytes: 32_768,
        }
    }
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            capture_timeout: duration("10s"),
            max_bundle_mib: 256,
            max_untracked_file_mib: 16,
            max_untracked_total_mib: 128,
        }
    }
}

impl Default for SessionSegmentationConfig {
    fn default() -> Self {
        Self {
            batch_messages: 8,
            quiet_window: duration("3m"),
            max_buffer_messages: 32,
        }
    }
}

impl Default for EmbeddingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: ValidatedBaseUrl::parse("https://provider.example/v1")
                .expect("fixed default URL is valid"),
            model: "text-embedding-3-small".to_owned(),
            api_key_env: "EVERTRACE_EMBEDDING_API_KEY".to_owned(),
            extra_headers: BTreeMap::new(),
            dimensions: 1_536,
            send_dimensions: true,
            timeout: duration("15s"),
            batch_size: 16,
            daily_call_budget: 1_000,
        }
    }
}

impl Default for RerankConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: ValidatedBaseUrl::parse("https://provider.example/v1")
                .expect("fixed default URL is valid"),
            model: "rerank-model-name".to_owned(),
            api_key_env: "EVERTRACE_RERANK_API_KEY".to_owned(),
            extra_headers: BTreeMap::new(),
            timeout: duration("5s"),
            top_n: 10,
        }
    }
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: "openai_compatible".to_owned(),
            base_url: ValidatedBaseUrl::parse("https://provider.example/v1")
                .expect("fixed default URL is valid"),
            model: "provider-model-name".to_owned(),
            reasoning_effort: None,
            extra_headers: BTreeMap::new(),
            api_key_env: "EVERTRACE_LLM_API_KEY".to_owned(),
            timeout: duration("90s"),
            max_concurrency: 1,
            episode_enrichment: EpisodeEnrichment::Adaptive,
            max_episode_enrichments: 2,
            daily_input_token_budget: 500_000,
            daily_output_token_budget: 100_000,
            daily_call_budget: 200,
            daily_wall_time_budget: duration("2h"),
            unlimited_token_budget: false,
        }
    }
}

impl Default for ConfigFile {
    fn default() -> Self {
        Self {
            config_version: 1,
            runtime: RuntimeConfig::default(),
            dreaming: DreamingConfig::default(),
            procedure: ProcedureConfig::default(),
            global_promotion: GlobalPromotionConfig::default(),
            search: SearchConfig::default(),
            session_import: SessionImportConfig::default(),
            capture: CaptureConfig::default(),
            recovery: RecoveryConfig::default(),
            segmentation: SessionSegmentationConfig::default(),
            embedding: EmbeddingConfig::default(),
            rerank: RerankConfig::default(),
            llm: LlmConfig::default(),
        }
    }
}

fn duration(value: &str) -> DurationValue {
    value.parse().expect("fixed default duration is valid")
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectiveConfig {
    config: ConfigFile,
    hash: [u8; 32],
}

impl EffectiveConfig {
    pub fn parse_toml(input: &str) -> Result<Self, ConfigError> {
        let config = toml::from_str(input).map_err(|_| ConfigError::InvalidToml)?;
        Self::new(config)
    }

    pub fn new(config: ConfigFile) -> Result<Self, ConfigError> {
        validate(&config)?;
        let hash = effective_hash(&config)?;
        Ok(Self { config, hash })
    }

    pub const fn config(&self) -> &ConfigFile {
        &self.config
    }

    pub const fn hash(&self) -> [u8; 32] {
        self.hash
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(&self.config).map_err(|_| ConfigError::Serialization)
    }
}

impl Default for EffectiveConfig {
    fn default() -> Self {
        Self::new(ConfigFile::default()).expect("fixed default configuration is valid")
    }
}

fn validate(config: &ConfigFile) -> Result<(), ConfigError> {
    if config.config_version != 1 {
        return Err(ConfigError::InvalidField("config_version"));
    }
    validate_data_dir(&config.runtime.data_dir)?;
    range_duration(
        config.dreaming.idle_after,
        300,
        86_400,
        "dreaming.idle_after",
    )?;
    range_duration(
        config.dreaming.integrity_sweep_interval,
        3_600,
        604_800,
        "dreaming.integrity_sweep_interval",
    )?;
    range_u64(
        u64::from(config.dreaming.max_llm_tasks_per_run),
        0,
        16,
        "dreaming.max_llm_tasks_per_run",
    )?;
    range_duration(
        config.dreaming.max_wall_time,
        60,
        86_400,
        "dreaming.max_wall_time",
    )?;
    range_duration(
        config.dreaming.deep_interval,
        60,
        2_592_000,
        "dreaming.deep_interval",
    )?;
    range_u64(
        u64::from(config.dreaming.deep_min_delta),
        1,
        10_000,
        "dreaming.deep_min_delta",
    )?;
    range_u64(
        u64::from(config.dreaming.deep_max_clusters_per_run),
        1,
        32,
        "dreaming.deep_max_clusters_per_run",
    )?;
    validate_forgetting_config(&config.dreaming)?;
    if !(3..=256).contains(&config.procedure.stable_min_outcome_supported) {
        return Err(ConfigError::OutOfRange(
            "procedure.stable_min_outcome_supported",
        ));
    }
    range_u64(
        u64::from(config.search.search_token_budget),
        0,
        1_200,
        "search.search_token_budget",
    )?;
    range_u64(
        u64::from(config.search.get_token_budget),
        0,
        2_400,
        "search.get_token_budget",
    )?;
    range_u64(
        u64::from(config.search.fast_candidate_limit),
        1,
        10,
        "search.fast_candidate_limit",
    )?;
    range_u64(
        u64::from(config.search.deep_candidate_limit),
        1,
        16,
        "search.deep_candidate_limit",
    )?;
    range_u64(
        u64::from(config.search.deep_max_rounds),
        1,
        2,
        "search.deep_max_rounds",
    )?;
    range_u64(
        u64::from(config.session_import.max_body_import_mib_per_run),
        16,
        2_048,
        "session_import.max_body_import_mib_per_run",
    )?;
    validate_session_import_paths(
        &config.session_import.include_paths,
        "session_import.include_paths",
    )?;
    validate_session_import_paths(
        &config.session_import.exclude_paths,
        "session_import.exclude_paths",
    )?;
    range_u64(
        u64::from(config.capture.preview_bytes),
        256,
        65_536,
        "capture.preview_bytes",
    )?;
    range_u64(
        u64::from(config.capture.inline_payload_bytes),
        1_024,
        1_048_576,
        "capture.inline_payload_bytes",
    )?;
    if config.capture.inline_payload_bytes < config.capture.preview_bytes {
        return Err(ConfigError::InvalidRelation(
            "capture.inline_payload_bytes >= capture.preview_bytes",
        ));
    }
    range_duration(
        config.recovery.capture_timeout,
        1,
        120,
        "recovery.capture_timeout",
    )?;
    range_u64(
        u64::from(config.recovery.max_bundle_mib),
        16,
        4_096,
        "recovery.max_bundle_mib",
    )?;
    range_u64(
        u64::from(config.recovery.max_untracked_file_mib),
        1,
        1_024,
        "recovery.max_untracked_file_mib",
    )?;
    range_u64(
        u64::from(config.recovery.max_untracked_total_mib),
        1,
        4_096,
        "recovery.max_untracked_total_mib",
    )?;
    if config.recovery.max_untracked_total_mib > config.recovery.max_bundle_mib {
        return Err(ConfigError::InvalidRelation(
            "recovery.max_untracked_total_mib <= recovery.max_bundle_mib",
        ));
    }
    range_u64(
        u64::from(config.segmentation.batch_messages),
        2,
        64,
        "segmentation.batch_messages",
    )?;
    range_duration(
        config.segmentation.quiet_window,
        30,
        3_600,
        "segmentation.quiet_window",
    )?;
    range_u64(
        u64::from(config.segmentation.max_buffer_messages),
        8,
        128,
        "segmentation.max_buffer_messages",
    )?;
    if config.segmentation.max_buffer_messages < config.segmentation.batch_messages {
        return Err(ConfigError::InvalidRelation(
            "segmentation.max_buffer_messages >= segmentation.batch_messages",
        ));
    }
    validate_short_text(&config.embedding.model, "embedding.model")?;
    if !config.embedding.api_key_env.is_empty() {
        validate_env_name(&config.embedding.api_key_env, "embedding.api_key_env")?;
    }
    validate_extra_headers(&config.embedding.extra_headers, "embedding.extra_headers")?;
    range_u64(
        u64::from(config.embedding.dimensions),
        64,
        4_096,
        "embedding.dimensions",
    )?;
    range_duration(config.embedding.timeout, 1, 120, "embedding.timeout")?;
    range_u64(
        u64::from(config.embedding.batch_size),
        1,
        64,
        "embedding.batch_size",
    )?;
    positive(
        u64::from(config.embedding.daily_call_budget),
        "embedding.daily_call_budget",
    )?;
    validate_short_text(&config.rerank.model, "rerank.model")?;
    if !config.rerank.api_key_env.is_empty() {
        validate_env_name(&config.rerank.api_key_env, "rerank.api_key_env")?;
    }
    validate_extra_headers(&config.rerank.extra_headers, "rerank.extra_headers")?;
    range_duration(config.rerank.timeout, 1, 30, "rerank.timeout")?;
    range_u64(u64::from(config.rerank.top_n), 1, 32, "rerank.top_n")?;
    validate_short_text(&config.llm.provider, "llm.provider")?;
    validate_short_text(&config.llm.model, "llm.model")?;
    validate_extra_headers(&config.llm.extra_headers, "llm.extra_headers")?;
    validate_env_name(&config.llm.api_key_env, "llm.api_key_env")?;
    range_duration(config.llm.timeout, 1, 600, "llm.timeout")?;
    range_u64(
        u64::from(config.llm.max_concurrency),
        1,
        8,
        "llm.max_concurrency",
    )?;
    let enrichment_minimum = match config.llm.episode_enrichment {
        EpisodeEnrichment::Off => 0,
        EpisodeEnrichment::Adaptive => 1,
    };
    range_u64(
        u64::from(config.llm.max_episode_enrichments),
        enrichment_minimum,
        4,
        "llm.max_episode_enrichments",
    )?;
    positive(
        config.llm.daily_input_token_budget,
        "llm.daily_input_token_budget",
    )?;
    positive(
        config.llm.daily_output_token_budget,
        "llm.daily_output_token_budget",
    )?;
    positive(
        u64::from(config.llm.daily_call_budget),
        "llm.daily_call_budget",
    )?;
    range_duration(
        config.llm.daily_wall_time_budget,
        60,
        86_400,
        "llm.daily_wall_time_budget",
    )?;
    Ok(())
}

fn validate_forgetting_config(dreaming: &DreamingConfig) -> Result<(), ConfigError> {
    range_duration(
        dreaming.forgetting_sweep_interval,
        60,
        2_592_000,
        "dreaming.forgetting_sweep_interval",
    )?;
    range_duration(
        dreaming.forgetting_proposal_expire_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_proposal_expire_after",
    )?;
    range_u64(
        u64::from(dreaming.forgetting_proposal_max_defers),
        1,
        32,
        "dreaming.forgetting_proposal_max_defers",
    )?;
    range_duration(
        dreaming.forgetting_ephemeral_dormant_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_ephemeral_dormant_after",
    )?;
    range_duration(
        dreaming.forgetting_probationary_dormant_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_probationary_dormant_after",
    )?;
    range_u64(
        u64::from(dreaming.forgetting_probationary_min_usages_no_positive),
        1,
        64,
        "dreaming.forgetting_probationary_min_usages_no_positive",
    )?;
    range_duration(
        dreaming.forgetting_atom_fade_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_atom_fade_after",
    )?;
    range_u64(
        u64::from(dreaming.forgetting_fade_max_penalty_pct),
        0,
        50,
        "dreaming.forgetting_fade_max_penalty_pct",
    )?;
    range_duration(
        dreaming.forgetting_atom_dormant_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_atom_dormant_after",
    )?;
    range_duration(
        dreaming.forgetting_atom_extended_dormant_after,
        3_600,
        31_536_000,
        "dreaming.forgetting_atom_extended_dormant_after",
    )?;
    range_u64(
        u64::from(dreaming.forgetting_atom_extension_min_strong_uses),
        1,
        1_000,
        "dreaming.forgetting_atom_extension_min_strong_uses",
    )?;
    range_duration(
        dreaming.forgetting_weak_refresh_bonus,
        60,
        2_592_000,
        "dreaming.forgetting_weak_refresh_bonus",
    )?;
    range_u64(
        u64::from(dreaming.forgetting_weak_refresh_max_streak),
        0,
        32,
        "dreaming.forgetting_weak_refresh_max_streak",
    )?;
    if dreaming.forgetting_atom_fade_after.seconds()
        >= dreaming.forgetting_atom_dormant_after.seconds()
    {
        return Err(ConfigError::OutOfRange(
            "dreaming.forgetting_atom_fade_after",
        ));
    }
    if dreaming.forgetting_atom_dormant_after.seconds()
        > dreaming.forgetting_atom_extended_dormant_after.seconds()
    {
        return Err(ConfigError::OutOfRange(
            "dreaming.forgetting_atom_extended_dormant_after",
        ));
    }
    Ok(())
}

fn validate_data_dir(value: &str) -> Result<(), ConfigError> {
    let valid = !value.is_empty()
        && !value.contains('\0')
        && (value.starts_with('/')
            || value == "~"
            || value.starts_with("~/")
            || valid_variable_path(value));
    if !valid {
        return Err(ConfigError::InvalidField("runtime.data_dir"));
    }
    Ok(())
}

fn validate_session_import_paths(
    values: &[String],
    field: &'static str,
) -> Result<(), ConfigError> {
    if values.len() > 128 {
        return Err(ConfigError::InvalidField(field));
    }
    for value in values {
        let valid_prefix = value.starts_with('/') || value == "~" || value.starts_with("~/");
        if value.is_empty()
            || value.len() > 4096
            || value.chars().any(char::is_control)
            || !valid_prefix
            || std::path::Path::new(value)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(ConfigError::InvalidField(field));
        }
    }
    Ok(())
}

fn normalize_policy_path(
    value: &str,
    home: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    let expanded = if value == "~" {
        home?.to_path_buf()
    } else if let Some(rest) = value.strip_prefix("~/") {
        home?.join(rest)
    } else if value.starts_with('/') {
        std::path::PathBuf::from(value)
    } else {
        return None;
    };
    let mut normalized = std::path::PathBuf::new();
    for component in expanded.components() {
        match component {
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => return None,
        }
    }
    normalized.is_absolute().then_some(normalized)
}

fn valid_variable_path(value: &str) -> bool {
    if let Some(remainder) = value.strip_prefix("${") {
        let Some(closing) = remainder.find('}') else {
            return false;
        };
        let (name, suffix_with_brace) = remainder.split_at(closing);
        let suffix = &suffix_with_brace[1..];
        return is_valid_env_name(name) && (suffix.is_empty() || suffix.starts_with('/'));
    }
    let Some(remainder) = value.strip_prefix('$') else {
        return false;
    };
    let (name, suffix) = remainder
        .split_once('/')
        .map_or((remainder, ""), |(name, suffix)| (name, suffix));
    is_valid_env_name(name) && (suffix.is_empty() || remainder.starts_with(&format!("{name}/")))
}

fn validate_short_text(value: &str, field: &'static str) -> Result<(), ConfigError> {
    if value.trim().is_empty() || value.len() > 256 {
        return Err(ConfigError::InvalidField(field));
    }
    Ok(())
}

fn validate_env_name(value: &str, field: &'static str) -> Result<(), ConfigError> {
    if !is_valid_env_name(value) {
        return Err(ConfigError::InvalidField(field));
    }
    Ok(())
}

fn validate_extra_headers(
    headers: &BTreeMap<String, String>,
    field: &'static str,
) -> Result<(), ConfigError> {
    if headers.len() > 16 {
        return Err(ConfigError::OutOfRange(field));
    }
    let mut seen = BTreeSet::new();
    for (name, value) in headers {
        if name.is_empty()
            || name.len() > 64
            || !name.bytes().all(is_http_header_token)
            || value.is_empty()
            || value.len() > 256
            || value.trim() != value
            || !value.bytes().all(|byte| matches!(byte, 0x20..=0x7E))
        {
            return Err(ConfigError::InvalidField(field));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "api-key"
                | "cookie"
                | "host"
                | "content-type"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "anthropic-version"
        ) || !seen.insert(lower)
        {
            return Err(ConfigError::InvalidField(field));
        }
    }
    Ok(())
}

fn is_http_header_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_env_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    let valid_first = bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    let valid_rest = bytes[bytes.len().min(1)..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    !bytes.is_empty() && bytes.len() <= 128 && valid_first && valid_rest
}

fn range_duration(
    value: DurationValue,
    minimum: u64,
    maximum: u64,
    field: &'static str,
) -> Result<(), ConfigError> {
    range_u64(value.seconds(), minimum, maximum, field)
}

fn range_u64(
    value: u64,
    minimum: u64,
    maximum: u64,
    field: &'static str,
) -> Result<(), ConfigError> {
    if !(minimum..=maximum).contains(&value) {
        return Err(ConfigError::OutOfRange(field));
    }
    Ok(())
}

fn positive(value: u64, field: &'static str) -> Result<(), ConfigError> {
    if value == 0 {
        return Err(ConfigError::OutOfRange(field));
    }
    Ok(())
}

fn effective_hash(config: &ConfigFile) -> Result<[u8; 32], ConfigError> {
    let value = toml::Value::try_from(config).map_err(|_| ConfigError::Serialization)?;
    let canonical = canonicalize_toml(&value)?;
    canonical::sha256(
        "evertrace.effective_config",
        config.config_version,
        &canonical,
    )
    .map_err(|_| ConfigError::UnsupportedCanonicalValue)
}

fn canonicalize_toml(value: &toml::Value) -> Result<CanonicalValue, ConfigError> {
    match value {
        toml::Value::String(value) => Ok(CanonicalValue::String(value.clone())),
        toml::Value::Integer(value) => Ok(CanonicalValue::Integer(i128::from(*value))),
        toml::Value::Boolean(value) => Ok(CanonicalValue::Bool(*value)),
        toml::Value::Array(values) => values
            .iter()
            .map(canonicalize_toml)
            .collect::<Result<Vec<_>, _>>()
            .map(CanonicalValue::Sequence),
        toml::Value::Table(table) => table
            .iter()
            .map(|(key, value)| Ok((key.clone(), canonicalize_toml(value)?)))
            .collect::<Result<Vec<_>, ConfigError>>()
            .map(CanonicalValue::Map),
        toml::Value::Float(_) | toml::Value::Datetime(_) => {
            Err(ConfigError::UnsupportedCanonicalValue)
        }
    }
}

impl fmt::Display for DurationValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.canonical_literal())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segmentation_config_defaults_validate_ranges_and_relation() {
        let default_cfg = EffectiveConfig::default();
        assert_eq!(default_cfg.config().segmentation.batch_messages, 8);
        assert_eq!(
            default_cfg.config().segmentation.quiet_window,
            DurationValue::from_seconds(180).unwrap()
        );
        assert_eq!(default_cfg.config().segmentation.max_buffer_messages, 32);
        assert_eq!(default_cfg.config().llm.reasoning_effort, None);

        for (raw, expected) in [
            ("none", ReasoningEffort::None),
            ("minimal", ReasoningEffort::Minimal),
            ("low", ReasoningEffort::Low),
            ("medium", ReasoningEffort::Medium),
            ("high", ReasoningEffort::High),
            ("xhigh", ReasoningEffort::Xhigh),
            ("max", ReasoningEffort::Max),
        ] {
            let parsed = EffectiveConfig::parse_toml(&format!(
                "config_version = 1\n[llm]\nreasoning_effort = \"{raw}\"\n"
            ))
            .unwrap();
            assert_eq!(parsed.config().llm.reasoning_effort, Some(expected));
            assert_eq!(expected.as_str(), raw);
            assert_ne!(parsed.hash(), default_cfg.hash());
        }
        assert!(
            EffectiveConfig::parse_toml(
                "config_version = 1\n[llm]\nreasoning_effort = \"turbo\"\n"
            )
            .is_err()
        );

        let with_headers = EffectiveConfig::parse_toml(
            "config_version = 1\n[llm.extra_headers]\nx-session-id = \"local-session\"\n",
        )
        .unwrap();
        assert_eq!(
            with_headers.config().llm.extra_headers.get("x-session-id"),
            Some(&"local-session".to_owned())
        );
        assert_ne!(with_headers.hash(), default_cfg.hash());
        for bad_headers in [
            "config_version = 1\n[llm.extra_headers]\nAuthorization = \"Bearer secret\"\n",
            "config_version = 1\n[llm.extra_headers]\nx-api-key = \"secret\"\n",
            "config_version = 1\n[llm.extra_headers]\n\"bad header\" = \"v\"\n",
            "config_version = 1\n[llm.extra_headers]\nx-a = \"line1\\nline2\"\n",
            "config_version = 1\n[llm.extra_headers]\nx-dup = \"1\"\nX-Dup = \"2\"\n",
        ] {
            assert!(
                EffectiveConfig::parse_toml(bad_headers).is_err(),
                "expected invalid extra_headers: {bad_headers}"
            );
        }

        let parsed = EffectiveConfig::parse_toml(
            "config_version = 1\n[segmentation]\nbatch_messages = 16\nquiet_window = \"30s\"\nmax_buffer_messages = 16\n",
        )
        .unwrap();
        assert_eq!(parsed.config().segmentation.batch_messages, 16);
        assert_eq!(parsed.config().segmentation.quiet_window.seconds(), 30);
        assert_eq!(parsed.config().segmentation.max_buffer_messages, 16);

        for invalid in [
            "config_version = 1\n[segmentation]\nbatch_messages = 1\n",
            "config_version = 1\n[segmentation]\nbatch_messages = 65\n",
            "config_version = 1\n[segmentation]\nquiet_window = \"29s\"\n",
            "config_version = 1\n[segmentation]\nquiet_window = \"3601s\"\n",
            "config_version = 1\n[segmentation]\nmax_buffer_messages = 7\n",
            "config_version = 1\n[segmentation]\nmax_buffer_messages = 129\n",
            "config_version = 1\n[segmentation]\nbatch_messages = 24\nmax_buffer_messages = 16\n",
            "config_version = 1\n[segmentation]\nunknown = true\n",
        ] {
            assert!(
                EffectiveConfig::parse_toml(invalid).is_err(),
                "expected invalid config: {invalid}"
            );
        }
    }

    #[test]
    fn phase3_search_embedding_and_rerank_configs_validate_defaults_and_bounds() {
        let default_cfg = EffectiveConfig::default();
        let cfg = default_cfg.config();
        assert_eq!(cfg.search.default_mode, SearchMode::Fast);
        assert_eq!(cfg.search.fast_candidate_limit, 3);
        assert_eq!(cfg.search.deep_candidate_limit, 6);
        assert_eq!(cfg.search.deep_max_rounds, 2);
        assert!(!cfg.embedding.enabled);
        assert_eq!(cfg.embedding.dimensions, 1_536);
        assert_eq!(cfg.embedding.timeout.seconds(), 15);
        assert_eq!(cfg.embedding.batch_size, 16);
        assert_eq!(cfg.embedding.daily_call_budget, 1_000);
        assert_eq!(cfg.embedding.api_key_env, "EVERTRACE_EMBEDDING_API_KEY");
        assert!(!cfg.rerank.enabled);
        assert_eq!(cfg.rerank.timeout.seconds(), 5);
        assert_eq!(cfg.rerank.top_n, 10);
        assert_eq!(cfg.rerank.api_key_env, "EVERTRACE_RERANK_API_KEY");

        let valid = EffectiveConfig::parse_toml(concat!(
            "config_version = 1\n",
            "[search]\ndefault_mode = \"deep\"\nfast_candidate_limit = 5\n",
            "deep_candidate_limit = 12\ndeep_max_rounds = 1\n",
            "[embedding]\nenabled = true\nbase_url = \"http://localhost:11434/v1\"\n",
            "model = \"nomic-embed\"\napi_key_env = \"EMBED_KEY\"\n",
            "dimensions = 768\ntimeout = \"30s\"\nbatch_size = 32\ndaily_call_budget = 500\n",
            "[rerank]\nenabled = true\nbase_url = \"http://127.0.0.1:8080/v1\"\n",
            "model = \"bge-reranker\"\napi_key_env = \"RERANK_KEY\"\n",
            "timeout = \"10s\"\ntop_n = 16\n",
        ))
        .unwrap();
        assert_eq!(valid.config().search.default_mode, SearchMode::Deep);
        assert_eq!(valid.config().search.fast_candidate_limit, 5);
        assert!(valid.config().embedding.enabled);
        assert_eq!(valid.config().embedding.dimensions, 768);
        assert!(valid.config().embedding.send_dimensions);
        assert!(valid.config().rerank.enabled);
        assert_eq!(valid.config().rerank.top_n, 16);

        let local_nokey = EffectiveConfig::parse_toml(concat!(
            "config_version = 1\n",
            "[embedding]\nenabled = true\nbase_url = \"http://127.0.0.1:11434/v1\"\n",
            "model = \"bge-m3\"\napi_key_env = \"\"\ndimensions = 1024\nsend_dimensions = false\n",
            "extra_headers = { \"x-client\" = \"evertrace\" }\n",
            "[rerank]\nenabled = true\nbase_url = \"http://127.0.0.1:8080/rerank\"\n",
            "model = \"bge-reranker-v2\"\napi_key_env = \"\"\n",
            "extra_headers = { \"x-client\" = \"evertrace\" }\n",
        ))
        .unwrap();
        assert!(local_nokey.config().embedding.api_key_env.is_empty());
        assert!(!local_nokey.config().embedding.send_dimensions);
        assert!(local_nokey.config().rerank.api_key_env.is_empty());

        for invalid in [
            "config_version = 1\n[search]\ndefault_mode = \"turbo\"\n",
            "config_version = 1\n[search]\nfast_candidate_limit = 0\n",
            "config_version = 1\n[search]\nfast_candidate_limit = 11\n",
            "config_version = 1\n[search]\ndeep_candidate_limit = 0\n",
            "config_version = 1\n[search]\ndeep_candidate_limit = 17\n",
            "config_version = 1\n[search]\ndeep_max_rounds = 0\n",
            "config_version = 1\n[search]\ndeep_max_rounds = 3\n",
            "config_version = 1\n[embedding]\nbase_url = \"http://remote.example/v1\"\n",
            "config_version = 1\n[embedding]\nmodel = \"  \"\n",
            "config_version = 1\n[embedding]\napi_key_env = \"9BAD\"\n",
            "config_version = 1\n[embedding]\ndimensions = 63\n",
            "config_version = 1\n[embedding]\ndimensions = 4097\n",
            "config_version = 1\n[embedding]\ntimeout = \"121s\"\n",
            "config_version = 1\n[embedding]\nbatch_size = 0\n",
            "config_version = 1\n[embedding]\nbatch_size = 65\n",
            "config_version = 1\n[embedding]\ndaily_call_budget = 0\n",
            "config_version = 1\n[embedding]\nextra = 1\n",
            "config_version = 1\n[rerank]\nbase_url = \"http://remote.example/v1\"\n",
            "config_version = 1\n[rerank]\nmodel = \"\"\n",
            "config_version = 1\n[rerank]\napi_key_env = \"bad-name\"\n",
            "config_version = 1\n[rerank]\ntimeout = \"31s\"\n",
            "config_version = 1\n[rerank]\ntop_n = 0\n",
            "config_version = 1\n[rerank]\ntop_n = 33\n",
            "config_version = 1\n[rerank]\nunknown = true\n",
        ] {
            assert!(
                EffectiveConfig::parse_toml(invalid).is_err(),
                "expected invalid config: {invalid}"
            );
        }
    }

    #[test]
    fn deep_dream_config_defaults_preserve_existing_fields_and_validate_bounds() {
        let default_cfg = EffectiveConfig::default();
        let dreaming = &default_cfg.config().dreaming;
        assert!(dreaming.deep_enabled);
        assert_eq!(dreaming.deep_interval.seconds(), 86_400);
        assert_eq!(dreaming.deep_min_delta, 5);
        assert_eq!(dreaming.deep_max_clusters_per_run, 6);
        assert!(dreaming.deep_auto_accept_descriptive);
        assert_eq!(dreaming.max_wall_time.seconds(), 600);

        let parsed = EffectiveConfig::parse_toml(concat!(
            "config_version = 1\n",
            "[dreaming]\n",
            "deep_enabled = false\n",
            "deep_interval = \"60s\"\n",
            "deep_min_delta = 1\n",
            "deep_max_clusters_per_run = 32\n",
            "deep_auto_accept_descriptive = false\n",
        ))
        .unwrap();
        let dreaming = &parsed.config().dreaming;
        assert!(!dreaming.deep_enabled);
        assert_eq!(dreaming.deep_interval.seconds(), 60);
        assert_eq!(dreaming.deep_min_delta, 1);
        assert_eq!(dreaming.deep_max_clusters_per_run, 32);
        assert!(!dreaming.deep_auto_accept_descriptive);
        assert_eq!(dreaming.max_wall_time.seconds(), 600);

        for invalid in [
            "config_version = 1\n[dreaming]\ndeep_interval = \"59s\"\n",
            "config_version = 1\n[dreaming]\ndeep_interval = \"31d\"\n",
            "config_version = 1\n[dreaming]\ndeep_min_delta = 0\n",
            "config_version = 1\n[dreaming]\ndeep_min_delta = 10001\n",
            "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 0\n",
            "config_version = 1\n[dreaming]\ndeep_max_clusters_per_run = 33\n",
            "config_version = 1\n[dreaming]\nunknown_deep = true\n",
        ] {
            assert!(
                EffectiveConfig::parse_toml(invalid).is_err(),
                "expected invalid deep dream config: {invalid}"
            );
        }
    }

    #[test]
    fn mechanical_forgetting_config_defaults_and_bounds() {
        let default_cfg = EffectiveConfig::default();
        let dreaming = &default_cfg.config().dreaming;
        assert!(dreaming.forgetting_enabled);
        assert_eq!(dreaming.forgetting_sweep_interval.seconds(), 6 * 3_600);
        assert_eq!(
            dreaming.forgetting_proposal_expire_after.seconds(),
            7 * 86_400
        );
        assert_eq!(dreaming.forgetting_proposal_max_defers, 2);
        assert_eq!(
            dreaming.forgetting_ephemeral_dormant_after.seconds(),
            3 * 86_400
        );
        assert_eq!(
            dreaming.forgetting_probationary_dormant_after.seconds(),
            14 * 86_400
        );
        assert_eq!(dreaming.forgetting_probationary_min_usages_no_positive, 3);
        assert_eq!(dreaming.forgetting_atom_fade_after.seconds(), 7 * 86_400);
        assert_eq!(dreaming.forgetting_fade_max_penalty_pct, 30);
        assert_eq!(
            dreaming.forgetting_atom_dormant_after.seconds(),
            30 * 86_400
        );
        assert_eq!(
            dreaming.forgetting_atom_extended_dormant_after.seconds(),
            60 * 86_400
        );
        assert_eq!(dreaming.forgetting_atom_extension_min_strong_uses, 3);
        assert_eq!(dreaming.forgetting_weak_refresh_bonus.seconds(), 3 * 86_400);
        assert_eq!(dreaming.forgetting_weak_refresh_max_streak, 3);

        for invalid in [
            "config_version = 1\n[dreaming]\nforgetting_fade_max_penalty_pct = 51\n",
            "config_version = 1\n[dreaming]\nforgetting_atom_fade_after = \"30d\"\nforgetting_atom_dormant_after = \"30d\"\n",
            "config_version = 1\n[dreaming]\nforgetting_atom_dormant_after = \"61d\"\nforgetting_atom_extended_dormant_after = \"60d\"\n",
            "config_version = 1\n[dreaming]\nforgetting_proposal_max_defers = 0\n",
            "config_version = 1\n[dreaming]\nforgetting_probationary_min_usages_no_positive = 0\n",
        ] {
            assert!(
                EffectiveConfig::parse_toml(invalid).is_err(),
                "expected invalid mechanical forgetting config: {invalid}"
            );
        }
    }

    #[test]
    fn session_import_path_policy_enforces_exclude_opt_in_and_component_boundaries() {
        let home = std::path::Path::new("/home/tester");
        let default_policy = SessionImportConfig::default();
        assert!(default_policy.auto_track_active);
        assert!(!default_policy.opt_in_only);
        assert!(
            default_policy.allows_workspace_path_with_home(Some("/home/tester/any"), Some(home))
        );

        let excluded = SessionImportConfig {
            exclude_paths: vec!["~/.orca/bots".into(), "/home/tester/proj".into()],
            ..SessionImportConfig::default()
        };
        assert!(
            !excluded.allows_workspace_path_with_home(
                Some("/home/tester/.orca/bots/wikibot"),
                Some(home)
            )
        );
        assert!(!excluded.allows_workspace_path_with_home(Some("/home/tester/proj"), Some(home)));
        assert!(excluded.allows_workspace_path_with_home(Some("/home/tester/project"), Some(home)));

        let opt_in = SessionImportConfig {
            opt_in_only: true,
            include_paths: vec!["~/work".into()],
            exclude_paths: vec!["~/work/secret".into()],
            ..SessionImportConfig::default()
        };
        assert!(opt_in.allows_workspace_path_with_home(Some("/home/tester/work/app"), Some(home)));
        assert!(
            !opt_in
                .allows_workspace_path_with_home(Some("/home/tester/work/secret/sub"), Some(home))
        );
        assert!(!opt_in.allows_workspace_path_with_home(Some("/home/tester/other"), Some(home)));
        assert!(!opt_in.allows_workspace_path_with_home(None, Some(home)));

        assert!(
            EffectiveConfig::parse_toml(
                "config_version = 1\n[session_import]\nexclude_paths = [\"relative/path\"]\n"
            )
            .is_err()
        );
        assert!(
            EffectiveConfig::parse_toml(
                "config_version = 1\n[session_import]\ninclude_paths = [\"~/../escape\"]\n"
            )
            .is_err()
        );
    }
}
