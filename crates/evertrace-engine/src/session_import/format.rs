use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

use evertrace_capture::{
    CasDigest, ConfinedEntryType, ConfinedFileIdentity, ConfinedReadError, ConfinedRoot,
};
use evertrace_codex::{
    CodexCapabilities, QualifiedSessionCatalogRoot, SessionCatalogRootError,
    SessionCatalogRootKind, SessionCatalogRootState, qualify_requested_session_root,
    session_import::SessionGit,
};
use evertrace_domain::evidence::SourceRevision;

use super::{
    AGY_SOURCE_FORMAT, MAX_RECORD_BYTES, PI_SOURCE_FORMAT, SOURCE_FORMAT, SessionCatalogError,
};

pub(crate) struct NormalizedSessionHeader {
    pub id: String,
    pub session_id: Option<String>,
    pub timestamp: String,
    pub cwd: Option<String>,
    pub originator: Option<String>,
    pub model_provider: Option<String>,
    pub git: SessionGit,
    pub has_parent_session: bool,
    pub parent_session: Option<String>,
    pub title: Option<String>,
    pub is_subagent: bool,
}

pub(crate) fn session_root_kind_for_format(format: &str) -> Option<SessionCatalogRootKind> {
    match format {
        SOURCE_FORMAT => Some(SessionCatalogRootKind::CodexSessions),
        PI_SOURCE_FORMAT => Some(SessionCatalogRootKind::PiSessions),
        AGY_SOURCE_FORMAT => Some(SessionCatalogRootKind::AgySessions),
        _ => None,
    }
}

pub(crate) fn parse_transcript_path(
    transcript: &str,
) -> Result<(SessionCatalogRootKind, PathBuf, PathBuf), SessionCatalogError> {
    if let Ok((root, relative)) = evertrace_codex::session_import::native_session_path(transcript) {
        return Ok((SessionCatalogRootKind::CodexSessions, root, relative));
    }
    if let Ok((root, relative)) = evertrace_pi::session_import::pi_session_path(transcript) {
        return Ok((SessionCatalogRootKind::PiSessions, root, relative));
    }
    if let Ok((root, relative)) = evertrace_agy::session_import::agy_session_path(transcript) {
        return Ok((SessionCatalogRootKind::AgySessions, root, relative));
    }
    Err(SessionCatalogError::Unsupported)
}

fn source_ids_from_name(
    root_kind: SessionCatalogRootKind,
    name: &str,
) -> Result<(String, String), SessionCatalogError> {
    match root_kind {
        SessionCatalogRootKind::CodexSessions => {
            let (thread, rollout) = evertrace_codex::session_import::rollout_ids_from_name(name)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-rollout:{thread}:{rollout}");
            Ok((thread, source_instance_id))
        }
        SessionCatalogRootKind::PiSessions => {
            let session_id = evertrace_pi::session_import::session_id_from_name(name)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-pi:{session_id}");
            Ok((session_id, source_instance_id))
        }
        SessionCatalogRootKind::AgySessions => Err(SessionCatalogError::Unsupported),
    }
}

pub(crate) fn source_ids_from_relative(
    root_kind: SessionCatalogRootKind,
    relative: &Path,
) -> Result<(String, String), SessionCatalogError> {
    match root_kind {
        SessionCatalogRootKind::AgySessions => {
            let session_id = evertrace_agy::session_import::conversation_id_from_relative(relative)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-agy:{session_id}");
            Ok((session_id, source_instance_id))
        }
        SessionCatalogRootKind::CodexSessions | SessionCatalogRootKind::PiSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            source_ids_from_name(root_kind, name)
        }
    }
}

pub(crate) fn qualified_roots_for_kind(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
) -> Vec<QualifiedSessionCatalogRoot> {
    report
        .session_catalog_roots()
        .iter()
        .filter(|root| root.root_kind == root_kind && root.state == SessionCatalogRootState::Ready)
        .filter_map(|root| root.canonical_absolute_path.as_deref())
        .filter_map(|path| qualify_requested_session_root(report, root_kind, Path::new(path)).ok())
        .collect()
}

pub(crate) enum ExternalSliceError {
    Limit,
    Unavailable,
}

pub(crate) fn read_external_indexed_protected_bytes(
    cas_dir: &Path,
    roots: &[PathBuf],
    relative: &Path,
    receipt: &evertrace_domain::evidence::SourceReceipt,
    max_bytes: Option<u64>,
    deadline: Instant,
    mut check: impl FnMut() -> Result<(), ExternalSliceError>,
) -> Result<Vec<u8>, ExternalSliceError> {
    let byte_range = receipt
        .source_byte_range
        .as_ref()
        .ok_or(ExternalSliceError::Unavailable)?;
    let raw_len = byte_range
        .end
        .checked_sub(byte_range.start)
        .filter(|&len| len > 0 && len <= MAX_RECORD_BYTES as u64 + 1)
        .ok_or(ExternalSliceError::Unavailable)?;
    if max_bytes.is_some_and(|limit| raw_len > limit) {
        return Err(ExternalSliceError::Limit);
    }
    let keys_dir = cas_dir
        .parent()
        .ok_or(ExternalSliceError::Unavailable)?
        .join("keys");
    let key = evertrace_capture::DeviceKeyStore::new(keys_dir)
        .load()
        .map_err(|_| ExternalSliceError::Unavailable)?;
    let expected_digest = evertrace_capture::CasStore::parse_digest(&receipt.cas_ref)
        .map_err(|_| ExternalSliceError::Unavailable)?;

    for root_path in roots {
        check()?;
        let Ok(root) = ConfinedRoot::open_external_source(root_path) else {
            continue;
        };
        let Ok(Some(identity)) = root.probe_regular_file(relative, deadline) else {
            continue;
        };
        if identity.size < byte_range.end {
            continue;
        }
        let Ok(chunk) = root.read_range(
            relative,
            identity,
            byte_range.start,
            raw_len as usize,
            deadline,
        ) else {
            continue;
        };
        if chunk.bytes.len() as u64 != raw_len {
            continue;
        }
        let raw_line = chunk.bytes.strip_suffix(b"\n").unwrap_or(&chunk.bytes);
        let Ok(protected) = evertrace_capture::protect(raw_line, &key) else {
            continue;
        };
        let bytes = protected.protected_bytes();
        if max_bytes.is_some_and(|limit| bytes.len() as u64 > limit) {
            return Err(ExternalSliceError::Limit);
        }
        if CasDigest::for_protected_bytes(bytes) != expected_digest {
            continue;
        }
        root.revalidate_file(relative, identity)
            .map_err(|_| ExternalSliceError::Unavailable)?;
        check()?;
        return Ok(bytes.to_vec());
    }
    Err(ExternalSliceError::Unavailable)
}

pub(crate) fn identity_mtime_us(
    identity: ConfinedFileIdentity,
) -> Result<i64, SessionCatalogError> {
    identity
        .mtime_seconds
        .checked_mul(1_000_000)
        .and_then(|value| {
            value.checked_add(i64::try_from(identity.mtime_nanoseconds / 1_000).ok()?)
        })
        .ok_or(SessionCatalogError::Unsupported)
}

pub(crate) fn session_source_fingerprint(identity: ConfinedFileIdentity) -> CasDigest {
    use std::io::Write;
    let mut buf = [0_u8; 160];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(
        cur,
        "{}:{}:{}:{}:{}:{}:{}",
        identity.device,
        identity.inode,
        identity.size,
        identity.mtime_seconds,
        identity.mtime_nanoseconds,
        identity.ctime_seconds,
        identity.ctime_nanoseconds
    );
    let len = cur.position() as usize;
    CasDigest::for_protected_bytes(&buf[..len])
}

pub(super) fn session_source_revision(
    identity: ConfinedFileIdentity,
) -> Result<SourceRevision, ()> {
    use std::io::Write;
    let mut buf = [0_u8; 64];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{}:{}", identity.device, identity.inode);
    let len = cur.position() as usize;
    SourceRevision::parse(CasDigest::for_protected_bytes(&buf[..len]).to_string()).map_err(|_| ())
}

#[cfg(test)]
pub(super) fn session_id_from_name(name: &str) -> Result<String, SessionCatalogError> {
    evertrace_codex::session_import::session_id_from_name(name)
        .map_err(|_| SessionCatalogError::Unsupported)
}

pub(crate) fn read_normalized_session_header(
    root_kind: SessionCatalogRootKind,
    root: &ConfinedRoot,
    relative: &Path,
    identity: ConfinedFileIdentity,
    remaining: &mut usize,
    deadline: Instant,
) -> Result<NormalizedSessionHeader, SessionCatalogError> {
    let (parsed_id, _) = source_ids_from_relative(root_kind, relative)?;
    let bytes = root
        .read_first_record(relative, identity, MAX_RECORD_BYTES, remaining, deadline)
        .map_err(|error| match error {
            ConfinedReadError::LimitExceeded {
                kind: evertrace_capture::ConfinedLimitKind::SingleFile,
                ..
            } => SessionCatalogError::Unsupported,
            other => map_read(other),
        })?;
    match root_kind {
        SessionCatalogRootKind::CodexSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            let header = evertrace_codex::session_import::parse_session_header(name, &bytes)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let is_subagent = header.payload.is_subagent();
            let title = header
                .payload
                .agent_label()
                .and_then(|label| evertrace_capture::sanitize_metadata_title(&label));
            Ok(NormalizedSessionHeader {
                id: header.payload.id,
                session_id: header.payload.session_id,
                timestamp: header.timestamp,
                cwd: header.payload.cwd,
                originator: header.payload.originator,
                model_provider: header.payload.model_provider,
                git: header.payload.git,
                has_parent_session: false,
                parent_session: None,
                title,
                is_subagent,
            })
        }
        SessionCatalogRootKind::PiSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            let header = evertrace_pi::session_import::parse_session_header(name, &bytes)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let title = read_pi_session_title(
                root,
                relative,
                identity,
                bytes.len() as u64,
                remaining,
                deadline,
            );
            Ok(NormalizedSessionHeader {
                session_id: Some(header.id.clone()),
                id: header.id,
                timestamp: header.timestamp,
                cwd: Some(header.cwd),
                originator: Some("pi".to_owned()),
                model_provider: None,
                git: SessionGit::Missing,
                has_parent_session: header.parent_session.is_some(),
                parent_session: header.parent_session,
                title,
                is_subagent: false,
            })
        }
        SessionCatalogRootKind::AgySessions => {
            let timestamp =
                agy_first_step_timestamp_str(&bytes).ok_or(SessionCatalogError::Unsupported)?;
            Ok(NormalizedSessionHeader {
                session_id: Some(parsed_id.clone()),
                id: parsed_id,
                timestamp,
                cwd: None,
                originator: Some("agy".to_owned()),
                model_provider: None,
                git: SessionGit::Missing,
                has_parent_session: false,
                parent_session: None,
                title: None,
                is_subagent: false,
            })
        }
    }
}

const PI_TITLE_HEAD_BYTES: usize = 64 * 1024;
const PI_TITLE_TAIL_BYTES: usize = 16 * 1024;

fn read_pi_session_title(
    root: &ConfinedRoot,
    relative: &Path,
    identity: ConfinedFileIdentity,
    after_header_offset: u64,
    remaining: &mut usize,
    deadline: Instant,
) -> Option<String> {
    if *remaining == 0 || after_header_offset >= identity.size {
        return None;
    }
    let head_cap = (*remaining).min(PI_TITLE_HEAD_BYTES);
    let head = root
        .read_range(relative, identity, after_header_offset, head_cap, deadline)
        .ok()?;
    *remaining = remaining.saturating_sub(head.bytes.len());
    let (head_name, first_user) =
        evertrace_pi::session_import::parse_pi_title_from_jsonl_chunk(&head.bytes);
    let head_end = after_header_offset.saturating_add(head.bytes.len() as u64);
    let mut final_name = head_name;
    if final_name.is_none() && head_end < identity.size && *remaining > 0 {
        let tail_cap = (*remaining).min(PI_TITLE_TAIL_BYTES);
        let tail_offset = identity.size.saturating_sub(tail_cap as u64).max(head_end);
        if tail_offset < identity.size
            && let Ok(tail) = root.read_range(relative, identity, tail_offset, tail_cap, deadline)
        {
            *remaining = remaining.saturating_sub(tail.bytes.len());
            let (tail_name, _) =
                evertrace_pi::session_import::parse_pi_title_from_jsonl_chunk(&tail.bytes);
            final_name = tail_name;
        }
    }
    final_name
        .or(first_user)
        .and_then(|raw| evertrace_capture::sanitize_metadata_title(&raw))
}

fn agy_first_step_timestamp_str(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct AgyHeaderTimestamp {
        created_at: Option<String>,
    }
    let parsed: AgyHeaderTimestamp = serde_json::from_slice(bytes).ok()?;
    let created_at = parsed.created_at?;
    evertrace_codex::source_time::parse_source_timestamp(&created_at)?;
    Some(created_at)
}

/// Maps a standard `<gemini_dir>/<app_data_dir>/brain` root to its sibling `<gemini_dir>/config`.
pub(crate) fn agy_config_dir_from_brain_root(brain_root: &Path) -> Option<PathBuf> {
    if brain_root.file_name().and_then(|value| value.to_str()) != Some("brain") {
        return None;
    }
    brain_root
        .parent()
        .and_then(Path::parent)
        .filter(|gemini| *gemini != Path::new("/"))
        .map(|gemini| gemini.join("config"))
}

pub(super) fn agy_config_dir_for_brain_root(
    report: &CodexCapabilities,
    brain_root: &Path,
) -> Option<PathBuf> {
    let sibling = agy_config_dir_from_brain_root(brain_root);
    if let Some(ref expected) = sibling
        && report
            .verified_agy_config_roots()
            .iter()
            .any(|root| Path::new(root) == expected)
    {
        return sibling;
    }
    if let Some(host) = report
        .inventory_host()
        .filter(|host| host.host_kind == evertrace_codex::NativeHostKind::Agy)
    {
        let config = if host.config_root.file_name().and_then(|v| v.to_str()) == Some("config") {
            host.config_root.clone()
        } else {
            host.config_root.join("config")
        };
        return Some(config);
    }
    report
        .verified_agy_config_roots()
        .first()
        .map(PathBuf::from)
        .or(sibling)
}

pub(super) fn load_agy_summaries(
    brain_root: &Path,
    conversation_ids: &[&str],
) -> (
    BTreeMap<String, evertrace_agy::session_import::AgyConversationSummary>,
    bool,
) {
    match evertrace_agy::session_import::fetch_summaries_for_brain_root(
        brain_root,
        conversation_ids,
    ) {
        Ok(None) => (BTreeMap::new(), false),
        Ok(Some(map)) => (map, false),
        Err(_) => (BTreeMap::new(), true),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AgyRootCheckResult {
    Root,
    Child,
    ReadError,
}

pub(super) fn verify_agy_not_child_session(
    brain_root: &Path,
    conversation_id: &str,
) -> AgyRootCheckResult {
    let (summaries, db_unavailable) = load_agy_summaries(brain_root, &[conversation_id]);
    if db_unavailable {
        return AgyRootCheckResult::ReadError;
    }
    if summaries
        .get(conversation_id)
        .is_some_and(evertrace_agy::session_import::AgyConversationSummary::has_parent_session)
    {
        AgyRootCheckResult::Child
    } else {
        AgyRootCheckResult::Root
    }
}

pub(super) fn safe_pending_session_ancestor(transcript: &Path) -> bool {
    let Ok(uid) = evertrace_codex::install::current_uid() else {
        return false;
    };
    let mut found_existing = false;
    for ancestor in transcript.ancestors().skip(1) {
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir()
                    || meta.file_type().is_symlink()
                    || ![0, uid].contains(&meta.uid())
                    || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
                {
                    return false;
                }
                found_existing = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    found_existing
}

pub(super) fn require_directory_component(
    value: &str,
    length: usize,
    entry_type: &ConfinedEntryType,
) -> Result<(), SessionCatalogError> {
    if *entry_type != ConfinedEntryType::Directory
        || value.len() != length
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SessionCatalogError::Unsupported);
    }
    Ok(())
}

pub(super) fn map_root(error: SessionCatalogRootError) -> SessionCatalogError {
    match error {
        SessionCatalogRootError::Unavailable | SessionCatalogRootError::Mismatch => {
            SessionCatalogError::Unavailable
        }
        SessionCatalogRootError::UnsafeIdentity => SessionCatalogError::Changed,
    }
}

pub(super) fn map_read(error: ConfinedReadError) -> SessionCatalogError {
    match error {
        ConfinedReadError::Deadline | ConfinedReadError::LimitExceeded { .. } => {
            SessionCatalogError::Budget
        }
        ConfinedReadError::Changed => SessionCatalogError::Changed,
        _ => SessionCatalogError::Unsupported,
    }
}
