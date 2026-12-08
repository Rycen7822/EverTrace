//! Antigravity (AGY) `brain/<uuid>/.system_generated/logs/transcript.jsonl` layout
//! validation, read-only `conversation_summaries.db` metadata reader, record
//! classification, surface sanitization, and namespace witness construction.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs, io,
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub use evertrace_codex::session_import::{MAX_RECORD_BYTES, SessionMetadataError};
use evertrace_codex::{
    install::current_uid,
    source_time::{ParsedSourceTimestamp, parse_source_timestamp},
};
use evertrace_domain::evidence::{
    ObservationRole, SourceLocalNamespace, SourceLocalNamespaceWitness, SourceLocalNativeCall,
    SourceLocalProfile, UnsupportedRecordClassification,
};
use rusqlite::{Connection, OpenFlags, params_from_iter};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    SafeMetaError, ancestors_are_real_dirs, check_safe_dir, check_safe_file,
    check_safe_optional_dir_boundary, decode_file_uri, normalize_lexical_absolute,
    read_safe_optional_bounded_file,
    trust::{AgyTrustStore, TrustStoreError},
};

const SUMMARY_BUSY_TIMEOUT: Duration = Duration::from_millis(100);
const SUMMARY_BATCH_SIZE: usize = 200;
const MAX_PROJECT_ID_BYTES: usize = 128;
const MAX_PROJECT_FILE_BYTES: u64 = 1024 * 1024;
const WORKTREE_APP_DIRS: [&str; 3] = ["antigravity", "antigravity-cli", "antigravity-ide"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SummaryReaderError {
    UnsafePath,
    InvalidProjectId,
    InvalidFormat,
    Database,
    Io,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgyConversationSummary {
    pub conversation_id: String,
    pub workspace_uris: Vec<String>,
    pub project_id: Option<String>,
    pub parent_conversation_id: Option<String>,
    pub nesting_depth: u32,
    pub agent_name: Option<String>,
    pub title: Option<String>,
    pub source: Option<String>,
    pub last_modified_time: Option<String>,
}

impl AgyConversationSummary {
    pub fn has_parent_session(&self) -> bool {
        self.parent_conversation_id.is_some() || self.nesting_depth > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgyRecordClassification {
    pub source_time: Option<ParsedSourceTimestamp>,
    pub role: ObservationRole,
    pub unsupported: Option<UnsupportedRecordClassification>,
    pub surface_eligible: bool,
}

pub fn valid_conversation_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value)
}

fn parse_agy_transcript_layout(
    transcript: &str,
) -> Result<(PathBuf, String, &'static str), SessionMetadataError> {
    let normalized = normalize_lexical_absolute(transcript).ok_or(SessionMetadataError)?;
    let file_name = match normalized.file_name().and_then(OsStr::to_str) {
        Some("transcript.jsonl") => "transcript.jsonl",
        Some("transcript_full.jsonl") => "transcript_full.jsonl",
        _ => return Err(SessionMetadataError),
    };
    let logs_dir = normalized.parent().ok_or(SessionMetadataError)?;
    if logs_dir.file_name().and_then(OsStr::to_str) != Some("logs") {
        return Err(SessionMetadataError);
    }
    let sys_dir = logs_dir.parent().ok_or(SessionMetadataError)?;
    if sys_dir.file_name().and_then(OsStr::to_str) != Some(".system_generated") {
        return Err(SessionMetadataError);
    }
    let conv_dir = sys_dir.parent().ok_or(SessionMetadataError)?;
    let conv_id = conv_dir
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(SessionMetadataError)?;
    if !valid_conversation_uuid(conv_id) {
        return Err(SessionMetadataError);
    }
    let brain_root = conv_dir.parent().ok_or(SessionMetadataError)?;
    if brain_root.file_name().and_then(OsStr::to_str) != Some("brain") {
        return Err(SessionMetadataError);
    }
    if !brain_root
        .parent()
        .is_some_and(|app_dir| app_dir != Path::new("/"))
    {
        return Err(SessionMetadataError);
    }
    Ok((brain_root.to_path_buf(), conv_id.to_owned(), file_name))
}

/// Validates `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript{,_full}.jsonl`
/// and returns `(brain_root, "<uuid>/.system_generated/logs/transcript.jsonl")`.
///
/// AGY hooks emit `transcript_full.jsonl` in `transcriptPath`, while EverTrace imports
/// the sibling compact `transcript.jsonl`; this helper canonicalizes both to `transcript.jsonl`.
pub fn agy_session_path(transcript: &str) -> Result<(PathBuf, PathBuf), SessionMetadataError> {
    let (brain_root, conv_id, _) = parse_agy_transcript_layout(transcript)?;
    let relative = PathBuf::from(conv_id)
        .join(".system_generated")
        .join("logs")
        .join("transcript.jsonl");
    Ok((brain_root, relative))
}

/// Validates `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript{,_full}.jsonl`
/// and returns `(brain_root, "<uuid>/.system_generated/logs/<actual_filename>")` so witness
/// identity probes observe the exact file named by `transcript`.
pub fn agy_transcript_witness_path(
    transcript: &str,
) -> Result<(PathBuf, PathBuf), SessionMetadataError> {
    let (brain_root, conv_id, file_name) = parse_agy_transcript_layout(transcript)?;
    let relative = PathBuf::from(conv_id)
        .join(".system_generated")
        .join("logs")
        .join(file_name);
    Ok((brain_root, relative))
}

pub fn canonical_agy_transcript_path(transcript: &str) -> Result<PathBuf, SessionMetadataError> {
    let (brain_root, relative) = agy_session_path(transcript)?;
    Ok(brain_root.join(relative))
}

/// Extracts and validates the conversation UUID from a canonical AGY relative path
/// `<uuid>/.system_generated/logs/transcript.jsonl`.
pub fn conversation_id_from_relative(rel: &Path) -> Result<String, SessionMetadataError> {
    fn next_str<'a>(iter: &mut std::path::Components<'a>) -> Option<&'a str> {
        match iter.next() {
            Some(Component::Normal(value)) => value.to_str(),
            _ => None,
        }
    }
    let mut parts = rel.components();
    let conv_id = next_str(&mut parts).ok_or(SessionMetadataError)?;
    let sys_dir = next_str(&mut parts).ok_or(SessionMetadataError)?;
    let logs_dir = next_str(&mut parts).ok_or(SessionMetadataError)?;
    let file_name = next_str(&mut parts).ok_or(SessionMetadataError)?;
    if parts.next().is_some()
        || !valid_conversation_uuid(conv_id)
        || sys_dir != ".system_generated"
        || logs_dir != "logs"
        || file_name != "transcript.jsonl"
    {
        return Err(SessionMetadataError);
    }
    Ok(conv_id.to_owned())
}

/// Builds a validated `SourceLocalNamespaceWitness` from an AGY native hook call
/// and its transcript file identity (`device`, `inode`, `file_length`).
pub fn namespace_from_transcript(
    call: &SourceLocalNativeCall,
    device: u64,
    inode: u64,
    file_length: u64,
) -> Result<SourceLocalNamespaceWitness, SessionMetadataError> {
    let path = call
        .transcript_path
        .as_deref()
        .ok_or(SessionMetadataError)?;
    let (_, relative) = agy_session_path(path)?;
    let conv_id = conversation_id_from_relative(&relative)?;
    if conv_id != call.session_id
        || call
            .agent_id
            .as_ref()
            .is_some_and(|agent| *agent != conv_id)
    {
        return Err(SessionMetadataError);
    }
    let witness = SourceLocalNamespaceWitness {
        namespace: SourceLocalNamespace {
            profile: SourceLocalProfile::NativeHookV1,
            root_session: call.session_id.clone(),
            thread: conv_id.clone(),
            rollout: conv_id,
        },
        transcript_path: path.into(),
        filesystem_device: device,
        filesystem_inode: inode,
        observed_file_length: file_length,
        metadata_length: 1,
    };
    witness.validate().map_err(|_| SessionMetadataError)?;
    Ok(witness)
}

/// Read-only batched reader for `<app_data_dir>/conversation_summaries.db`.
pub struct AgySummaryReader {
    conn: Connection,
}

impl AgySummaryReader {
    /// Opens `<brain_root>/../conversation_summaries.db` read-only if present.
    pub fn open_for_brain_root(brain_root: &Path) -> Result<Option<Self>, SummaryReaderError> {
        let brain_str = brain_root.to_str().ok_or(SummaryReaderError::UnsafePath)?;
        let normalized =
            normalize_lexical_absolute(brain_str).ok_or(SummaryReaderError::UnsafePath)?;
        let app_dir = normalized.parent().ok_or(SummaryReaderError::UnsafePath)?;
        let db_path = app_dir.join("conversation_summaries.db");
        match fs::symlink_metadata(&db_path) {
            Ok(_) => Self::open(&db_path).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SummaryReaderError::Io),
        }
    }

    /// Opens an AGY `conversation_summaries.db` strictly read-only after validating
    /// ownership, non-symlink ancestors/sidecars, and `mode & 0o022 == 0`.
    pub fn open(db_path: &Path) -> Result<Self, SummaryReaderError> {
        let db_str = db_path.to_str().ok_or(SummaryReaderError::UnsafePath)?;
        let normalized =
            normalize_lexical_absolute(db_str).ok_or(SummaryReaderError::UnsafePath)?;
        let parent = normalized.parent().ok_or(SummaryReaderError::UnsafePath)?;
        if !ancestors_are_real_dirs(parent, false).map_err(|_| SummaryReaderError::Io)? {
            return Err(SummaryReaderError::UnsafePath);
        }
        let uid = current_uid().map_err(|_| SummaryReaderError::Io)?;
        check_safe_dir(parent, &[uid]).map_err(map_summary_meta_err)?;
        check_safe_file(&normalized, &[uid]).map_err(map_summary_meta_err)?;
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", normalized.to_string_lossy()));
            match check_safe_file(&sidecar, &[uid]) {
                Ok(_) | Err(SafeMetaError::NotFound) => {}
                Err(error) => return Err(map_summary_meta_err(error)),
            }
        }

        let conn = Connection::open_with_flags(
            &normalized,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| SummaryReaderError::Database)?;
        conn.busy_timeout(SUMMARY_BUSY_TIMEOUT)
            .map_err(|_| SummaryReaderError::Database)?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|_| SummaryReaderError::Database)?;
        Ok(Self { conn })
    }

    /// Batched `conversation_id IN (...)` query over `conversation_summaries`.
    pub fn fetch_summaries(
        &self,
        conversation_ids: &[&str],
    ) -> Result<BTreeMap<String, AgyConversationSummary>, SummaryReaderError> {
        let valid_ids: Vec<&str> = conversation_ids
            .iter()
            .copied()
            .filter(|id| valid_conversation_uuid(id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut results = BTreeMap::new();
        for chunk in valid_ids.chunks(SUMMARY_BATCH_SIZE) {
            let placeholders = (1..=chunk.len())
                .map(|idx| format!("?{idx}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                concat!(
                    "SELECT conversation_id, workspace_uris, project_id, ",
                    "parent_conversation_id, nesting_depth, agent_name, title, source, ",
                    "last_modified_time FROM conversation_summaries ",
                    "WHERE conversation_id IN ({})"
                ),
                placeholders
            );
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(|_| SummaryReaderError::Database)?;
            let rows = stmt
                .query_map(params_from_iter(chunk.iter().copied()), |row| {
                    let conversation_id: String = row.get(0)?;
                    let workspace_uris_raw: Option<String> = row.get(1)?;
                    let project_id: Option<String> = row.get(2)?;
                    let parent_id: Option<String> = row.get(3)?;
                    let nesting_depth: Option<i64> = row.get(4)?;
                    let agent_name: Option<String> = row.get(5)?;
                    let title: Option<String> = row.get(6)?;
                    let source: Option<String> = row.get(7)?;
                    let last_modified: Option<String> = row.get(8)?;
                    Ok(AgyConversationSummary {
                        conversation_id,
                        workspace_uris: parse_workspace_uris_json(
                            workspace_uris_raw.as_deref().unwrap_or(""),
                        ),
                        project_id: non_empty_opt(project_id),
                        parent_conversation_id: non_empty_opt(parent_id),
                        nesting_depth: nesting_depth
                            .and_then(|v| u32::try_from(v).ok())
                            .unwrap_or(0),
                        agent_name: non_empty_opt(agent_name),
                        title: non_empty_opt(title),
                        source: non_empty_opt(source),
                        last_modified_time: non_empty_opt(last_modified),
                    })
                })
                .map_err(|_| SummaryReaderError::Database)?;
            for row in rows {
                let summary = row.map_err(|_| SummaryReaderError::Database)?;
                results.insert(summary.conversation_id.clone(), summary);
            }
        }
        Ok(results)
    }
}

/// Returns true when `path` points inside an ephemeral AGY worktree directory
/// (`.../.gemini/antigravity{,-cli,-ide}/worktrees/...`).
pub fn is_ephemeral_agy_worktree_path(path: &Path) -> bool {
    let parts: Vec<&str> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .collect();
    parts.windows(3).any(|window| {
        window[0] == ".gemini" && WORKTREE_APP_DIRS.contains(&window[1]) && window[2] == "worktrees"
    })
}

/// Read-only lookup of `<gemini_config_dir>/projects/<project_id>.json`, returning
/// decoded local folder paths (`gitFolder.folderUri` / `folderUri`).
pub fn resolve_project_folder_uri(
    gemini_config_dir: &Path,
    project_id: &str,
) -> Result<Vec<PathBuf>, SummaryReaderError> {
    if !valid_project_id(project_id) {
        return Err(SummaryReaderError::InvalidProjectId);
    }
    let cfg_str = gemini_config_dir
        .to_str()
        .ok_or(SummaryReaderError::UnsafePath)?;
    let cfg_norm = normalize_lexical_absolute(cfg_str).ok_or(SummaryReaderError::UnsafePath)?;
    let uid = current_uid().map_err(|_| SummaryReaderError::Io)?;
    let projects_dir = cfg_norm.join("projects");
    for dir in [&cfg_norm, &projects_dir] {
        if check_safe_optional_dir_boundary(dir, &[uid])
            .map_err(map_summary_meta_err)?
            .is_none()
        {
            return Ok(Vec::new());
        }
    }
    let project_file = projects_dir.join(format!("{project_id}.json"));
    let Some((bytes, _)) =
        read_safe_optional_bounded_file(&project_file, &[uid], MAX_PROJECT_FILE_BYTES)
            .map_err(map_summary_meta_err)?
    else {
        return Ok(Vec::new());
    };
    AgyTrustStore::parse_project_json(&bytes).map_err(|error| match error {
        TrustStoreError::UnsafePath => SummaryReaderError::UnsafePath,
        TrustStoreError::Io | TrustStoreError::Deadline => SummaryReaderError::Io,
        TrustStoreError::InvalidFormat | TrustStoreError::Oversize => {
            SummaryReaderError::InvalidFormat
        }
    })
}

/// Resolves local workspace paths from a conversation summary, automatically falling
/// back to `<gemini_config_dir>/projects/<project_id>.json` when `workspace_uris` is
/// empty or points exclusively to ephemeral `~/.gemini/antigravity*/worktrees/...` paths.
pub fn resolve_summary_workspace_paths(
    summary: &AgyConversationSummary,
    gemini_config_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut non_ephemeral = BTreeSet::new();
    let mut ephemeral = BTreeSet::new();
    for raw_uri in &summary.workspace_uris {
        if let Some(path) = decode_file_uri(raw_uri).or_else(|| normalize_lexical_absolute(raw_uri))
        {
            if is_ephemeral_agy_worktree_path(&path) {
                ephemeral.insert(path);
            } else {
                non_ephemeral.insert(path);
            }
        }
    }
    if !non_ephemeral.is_empty() {
        return non_ephemeral.into_iter().collect();
    }
    if let (Some(config_dir), Some(project_id)) = (gemini_config_dir, summary.project_id.as_deref())
        && let Ok(fallback) = resolve_project_folder_uri(config_dir, project_id)
        && !fallback.is_empty()
    {
        return fallback
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    }
    ephemeral.into_iter().collect()
}

/// Reads the fixed `created_at` RFC3339 timestamp field from an AGY `transcript.jsonl` record.
pub fn agy_record_source_timestamp(bytes: &[u8]) -> Option<ParsedSourceTimestamp> {
    #[derive(Deserialize)]
    struct AgyTimestamp {
        created_at: Option<String>,
    }
    let record: AgyTimestamp = serde_json::from_slice(bytes).ok()?;
    parse_source_timestamp(record.created_at.as_deref()?)
}

pub fn parse_first_step_timestamp(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    agy_record_source_timestamp(bytes).map(|parsed| parsed.timestamp_us)
}

/// Classifies a single AGY `transcript.jsonl` record for EverTrace ingest & FTS eligibility.
pub fn classify_agy_record(bytes: &[u8]) -> Result<AgyRecordClassification, SessionMetadataError> {
    let record: Value = serde_json::from_slice(bytes).map_err(|_| SessionMetadataError)?;
    let obj = record.as_object().ok_or(SessionMetadataError)?;
    let record_type = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or(SessionMetadataError)?;
    let source_time = obj
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_source_timestamp);
    let has_non_empty_str = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let (role, unsupported, surface_eligible) = match record_type {
        "USER_INPUT" => {
            let eligible = obj
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|raw| !normalize_agy_user_input(raw).trim().is_empty());
            (ObservationRole::Message, None, eligible)
        }
        "PLANNER_RESPONSE" => {
            let has_tool_calls = obj
                .get("tool_calls")
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty());
            if has_non_empty_str("content") {
                (ObservationRole::Message, None, true)
            } else if has_tool_calls {
                (ObservationRole::Intent, None, true)
            } else if has_non_empty_str("thinking") {
                (
                    ObservationRole::Other,
                    Some(UnsupportedRecordClassification::Reasoning),
                    false,
                )
            } else if has_non_empty_str("error") {
                (ObservationRole::Lifecycle, None, false)
            } else {
                (
                    ObservationRole::Other,
                    Some(UnsupportedRecordClassification::UnknownRecordType),
                    false,
                )
            }
        }
        "GENERIC" => (ObservationRole::Result, None, true),
        "SYSTEM_MESSAGE" | "CHECKPOINT" => (ObservationRole::StateProbe, None, false),
        "ERROR_MESSAGE" => (ObservationRole::Lifecycle, None, false),
        _ => (
            ObservationRole::Other,
            Some(UnsupportedRecordClassification::UnknownRecordType),
            false,
        ),
    };
    Ok(AgyRecordClassification {
        source_time,
        role,
        unsupported,
        surface_eligible,
    })
}

/// Strips AGY's `<ADDITIONAL_METADATA>...</ADDITIONAL_METADATA>`,
/// `<USER_SETTINGS_CHANGE>...</USER_SETTINGS_CHANGE>`, and `<USER_REQUEST>` wrapper
/// tags from `USER_INPUT.content` while preserving literal user text inside `<USER_REQUEST>`.
pub fn normalize_agy_user_input(raw: &str) -> String {
    if let Some((open, close)) = find_outer_user_request(raw) {
        let before = strip_host_metadata(&raw[..open]);
        let body = &raw[open + "<USER_REQUEST>".len()..close];
        let after = strip_host_metadata(&raw[close + "</USER_REQUEST>".len()..]);
        let combined = format!("{before}{body}{after}");
        return combined.trim().to_owned();
    }
    let text = strip_host_metadata(raw);
    let unwrapped = unwrap_tag_pair(&text, "<USER_REQUEST>", "</USER_REQUEST>");
    if unwrapped == raw {
        raw.to_owned()
    } else {
        unwrapped.trim().to_owned()
    }
}

/// Sanitizes an AGY `transcript.jsonl` JSON record before FTS / surface indexing:
/// strips `thinking` and `media`, and normalizes `USER_INPUT.content` wrappers.
/// Returns `Some(sanitized)` only when the payload was modified.
pub fn sanitize_agy_payload_for_surface(protected: &[u8]) -> Option<Vec<u8>> {
    sanitize_agy_payload_for_surface_bounded(protected, usize::MAX)
}

/// Sanitizes an AGY `transcript.jsonl` JSON record before FTS / surface indexing and, when
/// the sanitized JSON still exceeds `max_bytes`, compacts it into a bounded, valid sanitized
/// JSON projection strictly within `max_bytes` so segmentation and search can read it without
/// raising the surface limit or falling back to unfiltered transcript bytes.
pub fn sanitize_agy_payload_for_surface_bounded(
    protected: &[u8],
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(protected).ok()?;
    let root = value.as_object_mut()?;
    let mut changed = false;

    for key in ["thinking", "media"] {
        if root.remove(key).is_some() {
            changed = true;
        }
    }
    if root.get("type").and_then(Value::as_str) == Some("USER_INPUT")
        && let Some(content) = root.get("content").and_then(Value::as_str)
    {
        let normalized = normalize_agy_user_input(content);
        if normalized != content {
            root.insert("content".into(), Value::String(normalized));
            changed = true;
        }
    }
    let serialized = serde_json::to_vec(root).ok()?;
    if serialized.len() <= max_bytes {
        return (changed || protected.len() > max_bytes).then_some(serialized);
    }
    compact_agy_surface_object(root, max_bytes)
}

fn compact_agy_surface_object(
    root: &serde_json::Map<String, Value>,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let record_type = root.get("type")?.as_str()?;
    let mut out = serde_json::Map::new();
    out.insert("type".into(), Value::String(record_type.to_owned()));
    if let Some(step) = root.get("step_index").filter(|v| v.is_number()) {
        out.insert("step_index".into(), step.clone());
    }
    for key in ["source", "status", "created_at"] {
        if let Some(val) = root
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 128)
        {
            out.insert(key.into(), Value::String(val.to_owned()));
        }
    }
    let base_len = serde_json::to_vec(&out).ok()?.len();
    if base_len > max_bytes {
        return None;
    }

    let content = root
        .get("content")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let error = root
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let tool_calls = root
        .get("tool_calls")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty());

    let remaining_after_base = max_bytes.saturating_sub(base_len);
    let error_budget = if error.is_some() {
        if content.is_some() || tool_calls.is_some() {
            remaining_after_base.min(1024)
        } else {
            remaining_after_base
        }
    } else {
        0
    };
    let tools_budget = if tool_calls.is_some() {
        if content.is_some() {
            remaining_after_base.saturating_sub(error_budget).min(2048)
        } else {
            remaining_after_base.saturating_sub(error_budget)
        }
    } else {
        0
    };

    if let Some(err) = error {
        insert_bounded_json_string(&mut out, "error", err, base_len + error_budget);
    }
    if let Some(calls) = tool_calls {
        let cur_len = serde_json::to_vec(&out).ok()?.len();
        insert_bounded_tool_calls(
            &mut out,
            calls,
            cur_len.saturating_add(tools_budget).min(max_bytes),
        );
    }
    if let Some(body) = content {
        insert_bounded_json_string(&mut out, "content", body, max_bytes);
    }
    let bytes = serde_json::to_vec(&out).ok()?;
    (bytes.len() <= max_bytes).then_some(bytes)
}

fn safe_prefix_end(text: &str, max_raw: usize) -> usize {
    let mut end = text.len().min(max_raw);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    for (start, _) in text.match_indices("[REDACTED]") {
        if start >= end {
            break;
        }
        if start + "[REDACTED]".len() > end {
            end = start;
            break;
        }
    }
    end
}

fn insert_bounded_json_string(
    out: &mut serde_json::Map<String, Value>,
    key: &str,
    value: &str,
    max_total_bytes: usize,
) {
    let cur_len = match serde_json::to_vec(out) {
        Ok(v) => v.len(),
        Err(_) => return,
    };
    // Overhead for `,"<key>":` plus closing brace safety margin.
    let key_overhead = key.len() + 4;
    if cur_len + key_overhead + 2 > max_total_bytes {
        return;
    }
    let max_val_json = max_total_bytes - cur_len - key_overhead;
    if let Ok(full_json) = serde_json::to_vec(&Value::String(value.to_owned()))
        && full_json.len() <= max_val_json
    {
        out.insert(key.into(), Value::String(value.to_owned()));
        return;
    }
    let format_truncated = |end: usize| {
        if end < value.len() {
            format!("{}...", &value[..end])
        } else {
            value[..end].to_owned()
        }
    };
    let mut lo = 0_usize;
    let mut hi = value.len();
    let mut best = 0_usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let end = safe_prefix_end(value, mid);
        let encoded_len = serde_json::to_vec(&Value::String(format_truncated(end)))
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if encoded_len <= max_val_json {
            best = end;
            lo = mid.saturating_add(1);
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    if best == 0 {
        return;
    }
    out.insert(key.into(), Value::String(format_truncated(best)));
    if serde_json::to_vec(out)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
        > max_total_bytes
    {
        out.remove(key);
    }
}

fn insert_bounded_tool_calls(
    out: &mut serde_json::Map<String, Value>,
    calls: &[Value],
    max_total_bytes: usize,
) {
    out.insert("tool_calls".into(), Value::Array(Vec::new()));
    let mut count = 0_usize;
    for call in calls.iter().take(16) {
        let Some(obj) = call.as_object() else {
            continue;
        };
        let raw_name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tool");
        let name_end = safe_prefix_end(raw_name, 128);
        let mut entry = serde_json::Map::new();
        entry.insert(
            "name".into(),
            Value::String(raw_name[..name_end].to_owned()),
        );
        if let Some(args) = obj.get("args")
            && serde_json::to_vec(args).is_ok_and(|bytes| bytes.len() <= 256)
        {
            entry.insert("args".into(), args.clone());
        }
        let mut inserted = false;
        for strip_args in [false, true] {
            if strip_args && entry.remove("args").is_none() {
                break;
            }
            if let Some(Value::Array(arr)) = out.get_mut("tool_calls") {
                arr.push(Value::Object(entry.clone()));
            }
            if serde_json::to_vec(out).is_ok_and(|v| v.len() <= max_total_bytes) {
                count += 1;
                inserted = true;
                break;
            }
            if let Some(Value::Array(arr)) = out.get_mut("tool_calls") {
                arr.pop();
            }
        }
        if !inserted {
            break;
        }
    }
    if count == 0 {
        out.remove("tool_calls");
    }
}

const HOST_METADATA_TAGS: [(&str, &str); 2] = [
    ("<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"),
    ("<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"),
];

fn find_outer_user_request(raw: &str) -> Option<(usize, usize)> {
    let mut pos = 0;
    loop {
        let rest = &raw[pos..];
        pos += rest.len() - rest.trim_start().len();
        let rest = &raw[pos..];
        let Some(next_pos) = HOST_METADATA_TAGS.iter().find_map(|(open, close)| {
            let after = rest.strip_prefix(open)?;
            let end = after.find(close)?;
            Some(pos + open.len() + end + close.len())
        }) else {
            break;
        };
        pos = next_pos;
    }
    let open = pos + raw[pos..].find("<USER_REQUEST>")?;
    let body_start = open + "<USER_REQUEST>".len();
    let close = body_start + raw[body_start..].rfind("</USER_REQUEST>")?;
    Some((open, close))
}

fn strip_host_metadata(input: &str) -> String {
    HOST_METADATA_TAGS
        .iter()
        .fold(input.to_owned(), |acc, (open, close)| {
            strip_xml_block(&acc, open, close)
        })
}

fn strip_xml_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    if !input.contains(open_tag) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(open_tag) {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + open_tag.len()..];
        if let Some(end) = after_open.find(close_tag) {
            rest = &after_open[end + close_tag.len()..];
        } else {
            // Unclosed truncated block at the tail of the message.
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn unwrap_tag_pair(input: &str, open_tag: &str, close_tag: &str) -> String {
    if !input.contains(open_tag) && !input.contains(close_tag) {
        return input.to_owned();
    }
    input.replace(open_tag, "").replace(close_tag, "")
}

fn map_summary_meta_err(error: SafeMetaError) -> SummaryReaderError {
    match error {
        SafeMetaError::InvalidType
        | SafeMetaError::InvalidPermissions
        | SafeMetaError::Oversize => SummaryReaderError::UnsafePath,
        SafeMetaError::NotFound | SafeMetaError::Io => SummaryReaderError::Io,
    }
}

fn parse_workspace_uris_json(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
}

fn non_empty_opt(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

fn valid_project_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PROJECT_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const CONV_A: &str = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    const CONV_B: &str = "55596d41-aaed-438c-ae68-69543d44cdca";

    fn mkdir_700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn agy_session_path_canonicalizes_transcript_full_and_rejects_invalid_layouts() {
        let compact = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_A}/.system_generated/logs/transcript.jsonl"
        );
        let full = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_A}/.system_generated/logs/transcript_full.jsonl"
        );
        let expected_rel =
            PathBuf::from(format!("{CONV_A}/.system_generated/logs/transcript.jsonl"));

        let (root1, rel1) = agy_session_path(&compact).unwrap();
        let (root2, rel2) = agy_session_path(&full).unwrap();
        assert_eq!(root1, Path::new("/home/u/.gemini/antigravity/brain"));
        assert_eq!(root2, root1);
        assert_eq!(rel1, expected_rel);
        assert_eq!(rel2, expected_rel);
        assert_eq!(conversation_id_from_relative(&rel1).unwrap(), CONV_A);

        for bad in [
            "relative/brain/1ef42da6-2578-4c43-856c-b2f85c301c23/.system_generated/logs/transcript.jsonl",
            "/brain/1ef42da6-2578-4c43-856c-b2f85c301c23/.system_generated/logs/transcript.jsonl",
            "/home/u/.gemini/antigravity/brain/tempmediaStorage/.system_generated/logs/transcript.jsonl",
            "/home/u/.gemini/antigravity/brain/1EF42DA6-2578-4C43-856C-B2F85C301C23/.system_generated/logs/transcript.jsonl",
            "/home/u/.gemini/antigravity/brain/1ef42da6-2578-4c43-856c-b2f85c301c23/../x/.system_generated/logs/transcript.jsonl",
            "/home/u/.gemini/antigravity/brain/1ef42da6-2578-4c43-856c-b2f85c301c23/.system_generated/logs/other.jsonl",
        ] {
            assert!(agy_session_path(bad).is_err(), "expected rejection: {bad}");
        }
    }

    #[test]
    fn summary_reader_reads_readonly_and_resolves_ephemeral_worktree_via_project_json() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let gemini = dir.path().join(".gemini");
        let app = gemini.join("antigravity");
        let brain = app.join("brain");
        let config = gemini.join("config");
        let projects = config.join("projects");
        for path in [&gemini, &app, &brain, &config, &projects] {
            mkdir_700(path);
        }

        let db_path = app.join("conversation_summaries.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE conversation_summaries (
                    conversation_id text PRIMARY KEY,
                    workspace_uris text NOT NULL,
                    project_id text NOT NULL DEFAULT '',
                    parent_conversation_id text NOT NULL DEFAULT '',
                    nesting_depth integer NOT NULL DEFAULT 0,
                    agent_name text NOT NULL DEFAULT '',
                    title text NOT NULL DEFAULT '',
                    source text NOT NULL DEFAULT '',
                    last_modified_time text NOT NULL DEFAULT ''
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                (
                    CONV_A,
                    r#"["file:///work/evertrace"]"#,
                    "proj-1",
                    "",
                    0_i64,
                    "",
                    "Root conv",
                    "CORTEX_TRAJECTORY_SOURCE_CLI",
                    "2026-12-08 01:00:00+00:00",
                ),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                (
                    CONV_B,
                    r#"["file:///home/u/.gemini/antigravity/worktrees/root/wt1"]"#,
                    "proj-1",
                    CONV_A,
                    1_i64,
                    "agy-core",
                    "Child conv",
                    "CORTEX_TRAJECTORY_SOURCE_CLI",
                    "2026-12-08 01:05:00+00:00",
                ),
            )
            .unwrap();
        }
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();

        let proj_file = projects.join("proj-1.json");
        fs::write(
            &proj_file,
            br#"{"id":"proj-1","projectResources":{"resources":[{"gitFolder":{"folderUri":"file:///work/evertrace"}}]}}"#,
        )
        .unwrap();
        fs::set_permissions(&proj_file, fs::Permissions::from_mode(0o600)).unwrap();

        let reader = AgySummaryReader::open_for_brain_root(&brain)
            .unwrap()
            .unwrap();
        let summaries = reader
            .fetch_summaries(&[CONV_A, CONV_B, "not-a-uuid"])
            .unwrap();
        assert_eq!(summaries.len(), 2);

        let root = &summaries[CONV_A];
        assert!(!root.has_parent_session());
        assert_eq!(
            resolve_summary_workspace_paths(root, Some(&config)),
            vec![PathBuf::from("/work/evertrace")]
        );

        let child = &summaries[CONV_B];
        assert!(child.has_parent_session());
        assert_eq!(
            resolve_summary_workspace_paths(child, Some(&config)),
            vec![PathBuf::from("/work/evertrace")]
        );

        assert_eq!(
            resolve_project_folder_uri(&config, "../escape"),
            Err(SummaryReaderError::InvalidProjectId)
        );

        // Symlinked DB must be rejected fail-closed.
        let link_db = app.join("linked.db");
        symlink(&db_path, &link_db).unwrap();
        assert!(matches!(
            AgySummaryReader::open(&link_db),
            Err(SummaryReaderError::UnsafePath)
        ));
    }

    #[test]
    fn sanitizes_thinking_media_wrappers_and_parses_timestamps_and_namespace() {
        let user = serde_json::to_vec(&json!({
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-08T09:35:26Z",
            "content": concat!(
                "<USER_REQUEST>\nFix AGY import\n</USER_REQUEST>\n",
                "<ADDITIONAL_METADATA>\nTime: now\n</ADDITIONAL_METADATA>\n",
                "<USER_SETTINGS_CHANGE>\nModel changed"
            ),
            "media": [{"mime": "image/png", "data": "AAAA"}]
        }))
        .unwrap();
        assert!(agy_record_source_timestamp(&user).is_some());
        assert!(parse_first_step_timestamp(&user).is_some());

        let sanitized = sanitize_agy_payload_for_surface(&user).unwrap();
        let val: Value = serde_json::from_slice(&sanitized).unwrap();
        assert_eq!(val["content"], "Fix AGY import");
        assert!(val.get("media").is_none());

        let planner = serde_json::to_vec(&json!({
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-08T09:35:27Z",
            "thinking": "secret chain of thought",
            "content": "Done."
        }))
        .unwrap();
        let p_san = sanitize_agy_payload_for_surface(&planner).unwrap();
        let p_val: Value = serde_json::from_slice(&p_san).unwrap();
        assert!(p_val.get("thinking").is_none());
        assert_eq!(p_val["content"], "Done.");

        let thinking_only = serde_json::to_vec(&json!({
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-08T09:35:28Z",
            "thinking": "internal only"
        }))
        .unwrap();
        let cls = classify_agy_record(&thinking_only).unwrap();
        assert_eq!(cls.role, ObservationRole::Other);
        assert_eq!(
            cls.unsupported,
            Some(UnsupportedRecordClassification::Reasoning)
        );
        assert!(!cls.surface_eligible);

        let full_path = format!(
            "/home/u/.gemini/antigravity/brain/{CONV_A}/.system_generated/logs/transcript_full.jsonl"
        );
        let call = SourceLocalNativeCall {
            session_id: CONV_A.into(),
            agent_id: None,
            transcript_path: Some(full_path.clone()),
            request_id: "call_1".into(),
            turn_id: "step-0".into(),
            tool_name: "call_mcp_tool".into(),
            namespace_witness: None,
        };
        let witness = namespace_from_transcript(&call, 11, 22, 512).unwrap();
        assert!(call.accepts_witness(&witness));
        assert_eq!(witness.namespace.root_session, CONV_A);
        assert_eq!(witness.transcript_path, full_path);
        assert!(namespace_from_transcript(&call, 11, 22, 1).is_err());
    }

    #[test]
    fn normalize_agy_user_input_preserves_literal_metadata_tags_inside_user_request() {
        let raw = concat!(
            "<ADDITIONAL_METADATA>\nLeading host metadata\n</ADDITIONAL_METADATA>\n",
            "<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>.\n</USER_REQUEST>\n",
            "<ADDITIONAL_METADATA>\nTruncated host tail without close"
        );
        assert_eq!(
            normalize_agy_user_input(raw),
            "Explain the literal <ADDITIONAL_METADATA> tag and <USER_SETTINGS_CHANGE>."
        );
    }

    #[test]
    fn sanitize_agy_payload_for_surface_bounded_compacts_oversized_records_without_leaking_thinking()
     {
        let big_content = format!("HEAD_MARKER {} TAIL_MARKER", "a".repeat(20 * 1024));
        let planner = serde_json::to_vec(&json!({
            "step_index": 3,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-08T09:35:30Z",
            "thinking": "PRIVATE_THINKING_MUST_NOT_APPEAR",
            "content": big_content,
            "tool_calls": [{"name": "write_file", "args": {"Content": "z".repeat(8 * 1024)}}]
        }))
        .unwrap();
        assert!(planner.len() > 16 * 1024);

        let bounded = sanitize_agy_payload_for_surface_bounded(&planner, 16 * 1024).unwrap();
        assert!(bounded.len() <= 16 * 1024);
        let parsed: Value = serde_json::from_slice(&bounded).unwrap();
        assert_eq!(parsed["type"], "PLANNER_RESPONSE");
        assert!(parsed.get("thinking").is_none());
        let content = parsed["content"].as_str().unwrap();
        assert!(content.starts_with("HEAD_MARKER"));
        assert!(content.ends_with("..."));
        assert_eq!(parsed["tool_calls"][0]["name"], "write_file");
        assert!(parsed["tool_calls"][0].get("args").is_none());

        // Tool-only oversized PLANNER_RESPONSE preserves tool name cleanly within surface cap.
        let tool_only = serde_json::to_vec(&json!({
            "step_index": 4,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-08T09:35:31Z",
            "tool_calls": [{"name": "edit_file", "args": {"Replacement": "b".repeat(24 * 1024)}}]
        }))
        .unwrap();
        let bounded_tool = sanitize_agy_payload_for_surface_bounded(&tool_only, 16 * 1024).unwrap();
        assert!(bounded_tool.len() <= 16 * 1024);
        let parsed_tool: Value = serde_json::from_slice(&bounded_tool).unwrap();
        assert_eq!(parsed_tool["tool_calls"][0]["name"], "edit_file");

        // E3: >16 KiB JSON with whitespace or \u escapes shrinks <=16 KiB on reserialization even with no field edits.
        let padded = format!(
            "{{\"type\":\"PLANNER_RESPONSE\",{}\"content\":\"short answer\"}}",
            " ".repeat(17 * 1024)
        );
        assert!(padded.len() > 16 * 1024);
        let compact =
            sanitize_agy_payload_for_surface_bounded(padded.as_bytes(), 16 * 1024).unwrap();
        assert!(compact.len() <= 16 * 1024);
        let parsed_compact: Value = serde_json::from_slice(&compact).unwrap();
        assert_eq!(parsed_compact["content"], "short answer");

        // >16 KiB JSON built with \u0061 unicode escapes shrinks <=16 KiB on compact reserialization.
        let escaped = format!(
            "{{\"type\":\"PLANNER_RESPONSE\",\"content\":\"{}\"}}",
            "\\u0061".repeat(3_000)
        );
        assert!(escaped.len() > 16 * 1024);
        let compact_escaped =
            sanitize_agy_payload_for_surface_bounded(escaped.as_bytes(), 16 * 1024).unwrap();
        assert!(compact_escaped.len() <= 16 * 1024);
        let parsed_escaped: Value = serde_json::from_slice(&compact_escaped).unwrap();
        assert_eq!(parsed_escaped["content"], "a".repeat(3_000));
    }
}
