use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_agy::trust::{AgyTrustDecision, AgyTrustStore};
use evertrace_capture::{ConfinedFile, ConfinedReadError, ConfinedReadLimits, ConfinedRoot};
use evertrace_codex::{
    CODEX_SESSION_LAYOUT_REVISION, CodexCapabilities, NativeHostKind, SessionCatalogRootKind,
    SessionCatalogRootResult, SessionCatalogRootState,
    policy::{RepositoryTrustResult, RepositoryTrustState, parse_repository_trust},
    qualify_requested_session_root,
};
use evertrace_domain::ids::WorktreeId;
use evertrace_pi::trust::{PiTrustDecision, PiTrustStore};
use evertrace_store::repository::RepositoryCurrentView;
use thiserror::Error;

pub(crate) const SESSION_ROOT_PROBE_BUDGET: Duration = Duration::from_millis(50);

pub(crate) fn freeze_native_namespace(
    call: &evertrace_domain::evidence::SourceLocalNativeCall,
) -> Option<evertrace_domain::evidence::SourceLocalNamespaceWitness> {
    let deadline = Instant::now() + SESSION_ROOT_PROBE_BUDGET;
    let transcript = call.transcript_path.as_deref()?;
    let (root_kind, root, relative) =
        crate::session_import::parse_transcript_path(transcript).ok()?;
    let (root, relative) = if root_kind == SessionCatalogRootKind::AgySessions {
        evertrace_agy::session_import::agy_transcript_witness_path(transcript).ok()?
    } else {
        (root, relative)
    };
    let root = ConfinedRoot::open_external_source(&root).ok()?;
    let identity = match root.read(
        &relative,
        ConfinedReadLimits {
            single_file_remaining: 0,
            untracked_total_remaining: 0,
            bundle_remaining: 0,
            deadline,
        },
    ) {
        Ok(file) => file.identity,
        Err(ConfinedReadError::LimitExceeded { metadata, .. }) => metadata.identity,
        Err(_) => return None,
    };
    if root_kind == SessionCatalogRootKind::AgySessions {
        return evertrace_agy::session_import::namespace_from_transcript(
            call,
            identity.device,
            identity.inode,
            identity.size,
        )
        .ok();
    }
    let mut remaining = evertrace_codex::session_import::MAX_RECORD_BYTES + 1;
    let bytes = root
        .read_first_record(
            &relative,
            identity,
            evertrace_codex::session_import::MAX_RECORD_BYTES,
            &mut remaining,
            deadline,
        )
        .ok()?;
    match root_kind {
        SessionCatalogRootKind::CodexSessions => {
            evertrace_codex::session_import::namespace_from_header(
                call,
                &bytes,
                identity.device,
                identity.inode,
                identity.size,
            )
            .ok()
        }
        SessionCatalogRootKind::PiSessions => evertrace_pi::session_import::namespace_from_header(
            call,
            &bytes,
            identity.device,
            identity.inode,
            identity.size,
        )
        .ok(),
        SessionCatalogRootKind::AgySessions => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionCatalogObservationError {
    #[error("native pre-tool input is invalid")]
    InvalidNativeInput,
    #[error("transcript path does not match a supported native session layout")]
    UnsupportedLayout,
    #[error("session catalog root or transcript identity is unsafe")]
    UnsafeIdentity,
}

fn observe_session_catalog_root(
    transcript_path: Option<&str>,
    session_id: &str,
    tool_use_id: &str,
    agent_id: Option<&str>,
) -> Result<SessionCatalogRootResult, SessionCatalogObservationError> {
    observe_session_catalog_root_at(
        transcript_path,
        session_id,
        tool_use_id,
        agent_id,
        Instant::now() + SESSION_ROOT_PROBE_BUDGET,
    )
    .map(|(evidence, _)| evidence)
}

/// Compiles the daemon's bounded, transient current report from one validated
/// native binding request.
pub fn observe_session_catalog_report(
    transcript_path: Option<&str>,
    session_id: &str,
    tool_use_id: &str,
    agent_id: Option<&str>,
) -> Result<CodexCapabilities, SessionCatalogObservationError> {
    let root = observe_session_catalog_root(transcript_path, session_id, tool_use_id, agent_id)?;
    CodexCapabilities::for_session_root("codex-native-binding-v1", root)
        .map_err(|_| SessionCatalogObservationError::InvalidNativeInput)
}

/// Compiles a transient report whose root evidence names this native source
/// observation, without manufacturing a pre-tool identity.
pub fn observe_session_source_report(
    transcript_path: &str,
    session_id: &str,
    agent_id: Option<&str>,
    source_reference: &str,
    deadline: Instant,
) -> Result<CodexCapabilities, SessionCatalogObservationError> {
    let (root, _) = observe_session_source_root_at(
        Some(transcript_path),
        session_id,
        agent_id,
        source_reference,
        deadline.min(Instant::now() + SESSION_ROOT_PROBE_BUDGET),
    )?;
    CodexCapabilities::for_session_root("codex-native-session-source-v1", root)
        .map_err(|_| SessionCatalogObservationError::InvalidNativeInput)
}

fn observe_session_catalog_root_at(
    transcript_path: Option<&str>,
    session_id: &str,
    tool_use_id: &str,
    agent_id: Option<&str>,
    deadline: Instant,
) -> Result<(SessionCatalogRootResult, PathBuf), SessionCatalogObservationError> {
    if tool_use_id.is_empty()
        || tool_use_id.len() > 256
        || tool_use_id.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(SessionCatalogObservationError::InvalidNativeInput);
    }
    observe_session_source_root_at(
        transcript_path,
        session_id,
        agent_id,
        &format!("native_pre_tool:{tool_use_id}"),
        deadline,
    )
}

fn observe_session_source_root_at(
    transcript_path: Option<&str>,
    session_id: &str,
    agent_id: Option<&str>,
    source_reference: &str,
    deadline: Instant,
) -> Result<(SessionCatalogRootResult, PathBuf), SessionCatalogObservationError> {
    if session_id.is_empty()
        || session_id.len() > 256
        || session_id.bytes().any(|byte| byte.is_ascii_control())
        || source_reference.is_empty()
        || source_reference.len() > 512
        || source_reference.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(SessionCatalogObservationError::InvalidNativeInput);
    }
    let transcript = transcript_path.ok_or(SessionCatalogObservationError::UnsupportedLayout)?;
    let (root_kind, root, relative) = crate::session_import::parse_transcript_path(transcript)
        .map_err(|_| SessionCatalogObservationError::UnsupportedLayout)?;
    let confined = ConfinedRoot::open_external_source(&root)
        .map_err(|_| SessionCatalogObservationError::UnsafeIdentity)?;
    let observed_identity = match confined.read(
        &relative,
        ConfinedReadLimits {
            single_file_remaining: 0,
            untracked_total_remaining: 0,
            bundle_remaining: 0,
            deadline,
        },
    ) {
        Ok(file) => file.identity,
        Err(ConfinedReadError::LimitExceeded { metadata, .. }) => metadata.identity,
        Err(_) => return Err(SessionCatalogObservationError::UnsafeIdentity),
    };
    let canonical_transcript = root.join(&relative);
    let transcript_metadata = std::fs::symlink_metadata(&canonical_transcript)
        .map_err(|_| SessionCatalogObservationError::UnsafeIdentity)?;
    let root_metadata = std::fs::symlink_metadata(&root)
        .map_err(|_| SessionCatalogObservationError::UnsafeIdentity)?;
    let process_owner = std::fs::metadata("/proc/self")
        .map_err(|_| SessionCatalogObservationError::UnsafeIdentity)?
        .uid();
    if !root_metadata.file_type().is_dir()
        || root_metadata.file_type().is_symlink()
        || root_metadata.uid() != process_owner
        || root_metadata.permissions().mode() & 0o022 != 0
        || root_metadata.dev() != confined.identity().device
        || root_metadata.ino() != confined.identity().inode
        || !transcript_metadata.file_type().is_file()
        || transcript_metadata.file_type().is_symlink()
        || transcript_metadata.uid() != process_owner
        || transcript_metadata.permissions().mode() & 0o022 != 0
        || transcript_metadata.dev() != observed_identity.device
        || transcript_metadata.ino() != observed_identity.inode
        || transcript_metadata.size() != observed_identity.size
        || transcript_metadata.mtime() != observed_identity.mtime_seconds
        || transcript_metadata.mtime_nsec() as u64 != observed_identity.mtime_nanoseconds
        || transcript_metadata.ctime() != observed_identity.ctime_seconds
        || transcript_metadata.ctime_nsec() as u64 != observed_identity.ctime_nanoseconds
    {
        return Err(SessionCatalogObservationError::UnsafeIdentity);
    }
    let mut remaining = crate::session_import::MAX_RECORD_BYTES + 1;
    let header = crate::session_import::read_normalized_session_header(
        root_kind,
        &confined,
        &relative,
        observed_identity,
        &mut remaining,
        deadline,
    )
    .map_err(|_| SessionCatalogObservationError::UnsupportedLayout)?;
    if header.session_id.as_deref() != Some(session_id)
        || agent_id.is_some_and(|agent| agent != header.id)
    {
        return Err(SessionCatalogObservationError::InvalidNativeInput);
    }
    confined
        .revalidate()
        .map_err(|_| SessionCatalogObservationError::UnsafeIdentity)?;
    let root_identity = confined.identity();
    let layout_revision = match root_kind {
        SessionCatalogRootKind::CodexSessions => CODEX_SESSION_LAYOUT_REVISION,
        SessionCatalogRootKind::PiSessions => evertrace_pi::PI_SESSION_LAYOUT_REVISION,
        SessionCatalogRootKind::AgySessions => evertrace_agy::AGY_SESSION_LAYOUT_REVISION,
    };
    let evidence = SessionCatalogRootResult {
        root_kind,
        state: SessionCatalogRootState::Ready,
        canonical_absolute_path: Some(root.to_string_lossy().into_owned()),
        layout_revision: layout_revision.into(),
        filesystem_device: Some(root_identity.device),
        filesystem_inode: Some(root_identity.inode),
        evidence_refs: vec![source_reference.to_owned()],
    };
    Ok((evidence, root))
}

/// Revalidates repository trust from the daemon's current observed-host
/// report. No caller path participates: the ready root is selected from the
/// report and must survive exact qualification before `config.toml` is read.
pub fn read_report_repository_trust(
    report: &CodexCapabilities,
    current: &RepositoryCurrentView,
    worktree_id: WorktreeId,
) -> RepositoryTrustResult {
    read_report_repository_trust_before(
        report,
        current,
        worktree_id,
        Instant::now() + SESSION_ROOT_PROBE_BUDGET,
    )
}

pub(crate) fn read_report_repository_trust_before(
    report: &CodexCapabilities,
    current: &RepositoryCurrentView,
    worktree_id: WorktreeId,
    deadline: Instant,
) -> RepositoryTrustResult {
    read_report_worktree_trust_before(report, current.worktrees.get(&worktree_id), deadline)
}

pub(crate) fn read_report_worktree_trust_before(
    report: &CodexCapabilities,
    worktree: Option<&evertrace_domain::repository::WorktreeInstance>,
    deadline: Instant,
) -> RepositoryTrustResult {
    read_report_path_trust_before(
        report,
        worktree
            .filter(|value| value.validate().is_ok())
            .and_then(|value| {
                value
                    .current_path
                    .as_deref()
                    .or_else(|| value.path_history.last().map(|item| item.path.as_str()))
            }),
        deadline,
    )
}

fn read_host_trust_before(
    report: &CodexCapabilities,
    inventory_host: Option<&evertrace_codex::inventory::InventoryHostObservation>,
    host_kind: NativeHostKind,
    root_kind: SessionCatalogRootKind,
    read_at: impl Fn(&Path) -> RepositoryTrustResult,
) -> Option<RepositoryTrustResult> {
    if let Some(host) = inventory_host.filter(|host| host.host_kind == host_kind) {
        Some(read_at(&host.config_root))
    } else {
        qualified_adapter_roots(report, root_kind)
            .into_iter()
            .map(|adapter_root| read_at(&adapter_root))
            .reduce(combine_repository_trust)
    }
}

pub(crate) fn read_report_path_trust_before(
    report: &CodexCapabilities,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let inventory_host = report.inventory_host();
    let codex_trust = read_host_trust_before(
        report,
        inventory_host,
        NativeHostKind::Codex,
        SessionCatalogRootKind::CodexSessions,
        |root| read_repository_trust_at(root, repository_path, deadline),
    );
    let pi_trust = read_host_trust_before(
        report,
        inventory_host,
        NativeHostKind::Pi,
        SessionCatalogRootKind::PiSessions,
        |root| read_pi_repository_trust_at(root, repository_path, deadline),
    );
    let agy_trust = read_host_trust_before(
        report,
        inventory_host,
        NativeHostKind::Agy,
        SessionCatalogRootKind::AgySessions,
        |root| read_agy_repository_trust_at(root, repository_path, deadline),
    );
    [codex_trust, pi_trust, agy_trust]
        .into_iter()
        .flatten()
        .reduce(combine_repository_trust)
        .unwrap_or_else(unknown_repository_trust)
}

fn qualified_adapter_roots(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
) -> Vec<PathBuf> {
    if root_kind == SessionCatalogRootKind::AgySessions {
        let verified = report.verified_agy_config_roots();
        if !verified.is_empty() {
            return verified.iter().map(PathBuf::from).collect();
        }
    }
    let mut adapter_roots = Vec::new();
    for root in report
        .session_catalog_roots()
        .iter()
        .filter(|root| root.root_kind == root_kind)
    {
        let Some(path) = root.canonical_absolute_path.as_deref() else {
            continue;
        };
        let Ok(qualified) = qualify_requested_session_root(report, root_kind, Path::new(path))
        else {
            continue;
        };
        // Only standard `<agent_dir>/sessions` roots map their parent to a Pi agent_dir;
        // flat `--session-dir` roots do not imply a sibling `trust.json`.
        if root_kind == SessionCatalogRootKind::PiSessions
            && qualified.path().file_name().and_then(|v| v.to_str()) != Some("sessions")
        {
            continue;
        }
        let derived = if root_kind == SessionCatalogRootKind::AgySessions {
            // Standard `<gemini_dir>/<app_data_dir>/brain` maps to `<gemini_dir>/config`.
            if qualified.path().file_name().and_then(|v| v.to_str()) != Some("brain") {
                None
            } else {
                qualified
                    .path()
                    .parent()
                    .and_then(Path::parent)
                    .filter(|gemini| *gemini != Path::new("/"))
                    .map(|gemini| gemini.join("config"))
            }
        } else {
            qualified.path().parent().map(Path::to_path_buf)
        };
        if let Some(root_dir) = derived
            && !adapter_roots.contains(&root_dir)
        {
            adapter_roots.push(root_dir);
        }
    }
    if root_kind == SessionCatalogRootKind::PiSessions {
        for verified in report.verified_pi_config_roots() {
            let path = PathBuf::from(verified);
            if !adapter_roots.contains(&path) {
                adapter_roots.push(path);
            }
        }
    }
    adapter_roots
}

pub(super) fn combine_repository_trust(
    left: RepositoryTrustResult,
    right: RepositoryTrustResult,
) -> RepositoryTrustResult {
    let canonical_repository_path = left
        .canonical_repository_path
        .clone()
        .or_else(|| right.canonical_repository_path.clone());
    if left.state == RepositoryTrustState::Untrusted
        || right.state == RepositoryTrustState::Untrusted
    {
        let mut evidence_refs = Vec::new();
        if left.state == RepositoryTrustState::Untrusted {
            evidence_refs.extend(left.evidence_refs);
        }
        if right.state == RepositoryTrustState::Untrusted {
            evidence_refs.extend(right.evidence_refs);
        }
        return RepositoryTrustResult {
            state: RepositoryTrustState::Untrusted,
            canonical_repository_path,
            evidence_refs,
        };
    }
    if left.state == RepositoryTrustState::Trusted || right.state == RepositoryTrustState::Trusted {
        let mut evidence_refs = Vec::new();
        if left.state == RepositoryTrustState::Trusted {
            evidence_refs.extend(left.evidence_refs);
        }
        if right.state == RepositoryTrustState::Trusted {
            evidence_refs.extend(right.evidence_refs);
        }
        return RepositoryTrustResult {
            state: RepositoryTrustState::Trusted,
            canonical_repository_path,
            evidence_refs,
        };
    }
    let mut evidence_refs = left.evidence_refs;
    evidence_refs.extend(right.evidence_refs);
    RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path,
        evidence_refs,
    }
}

type TrustFileStamp = (u64, u64, u64, i64, i64, u32, u32);
type TrustFileCache =
    std::sync::Mutex<std::collections::BTreeMap<(PathBuf, &'static str), CachedTrustFile>>;

struct CachedTrustFile {
    root_stamp: (u64, u64, u32),
    file_stamp: TrustFileStamp,
    file: std::sync::Arc<ConfinedFile>,
}

fn trust_file_stamp(meta: &std::fs::Metadata) -> TrustFileStamp {
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.permissions().mode(),
        meta.uid(),
    )
}

fn trust_file_cache() -> &'static TrustFileCache {
    static CACHE: std::sync::OnceLock<TrustFileCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

fn evict_trust_file(key: &(PathBuf, &'static str)) {
    if let Ok(mut cache) = trust_file_cache().lock() {
        cache.remove(key);
    }
}

fn read_confined_owner_file(
    adapter_root: &Path,
    file_name: &'static str,
    deadline: Instant,
) -> Option<std::sync::Arc<ConfinedFile>> {
    let key = (adapter_root.to_path_buf(), file_name);
    let root_meta = std::fs::symlink_metadata(adapter_root).ok()?;
    let file_meta = std::fs::symlink_metadata(adapter_root.join(file_name)).ok()?;
    if !root_meta.file_type().is_dir()
        || root_meta.file_type().is_symlink()
        || !file_meta.file_type().is_file()
        || file_meta.file_type().is_symlink()
        || file_meta.permissions().mode() & 0o022 != 0
    {
        evict_trust_file(&key);
        return None;
    }
    let root_stamp = (
        root_meta.dev(),
        root_meta.ino(),
        root_meta.permissions().mode(),
    );
    let file_stamp = trust_file_stamp(&file_meta);
    if let Ok(cache) = trust_file_cache().lock()
        && let Some(hit) = cache.get(&key)
        && hit.root_stamp == root_stamp
        && hit.file_stamp == file_stamp
    {
        return Some(std::sync::Arc::clone(&hit.file));
    }
    let confined = ConfinedRoot::open_external_source(adapter_root).ok()?;
    let file = std::sync::Arc::new(
        confined
            .read(
                Path::new(file_name),
                ConfinedReadLimits {
                    single_file_remaining: 256 * 1024,
                    untracked_total_remaining: 256 * 1024,
                    bundle_remaining: 256 * 1024,
                    deadline,
                },
            )
            .ok()?,
    );
    let metadata = std::fs::symlink_metadata(adapter_root.join(file_name)).ok()?;
    let process = std::fs::metadata("/proc/self").ok()?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != process.uid()
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.dev() != file.identity.device
        || metadata.ino() != file.identity.inode
        || metadata.size() != file.identity.size
        || confined.revalidate().is_err()
    {
        evict_trust_file(&key);
        return None;
    }
    if let Ok(mut cache) = trust_file_cache().lock() {
        if cache.len() >= 16 && !cache.contains_key(&key) {
            cache.clear();
        }
        cache.insert(
            key,
            CachedTrustFile {
                root_stamp,
                file_stamp: trust_file_stamp(&metadata),
                file: std::sync::Arc::clone(&file),
            },
        );
    }
    Some(file)
}

fn unknown_repository_trust() -> RepositoryTrustResult {
    RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path: None,
        evidence_refs: Vec::new(),
    }
}

pub(super) fn read_repository_trust_at(
    adapter_root: &Path,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let Some(path) = repository_path else {
        return unknown_repository_trust();
    };
    let Some(config) = read_confined_owner_file(adapter_root, "config.toml", deadline) else {
        return unknown_repository_trust();
    };
    let Ok(state) = parse_repository_trust(&config.bytes, path) else {
        return unknown_repository_trust();
    };
    RepositoryTrustResult {
        state,
        canonical_repository_path: Some(path.to_owned()),
        evidence_refs: vec![format!(
            "codex_config:{}:{}",
            config.identity.device, config.identity.inode
        )],
    }
}

pub(super) fn read_pi_repository_trust_at(
    adapter_root: &Path,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let Some(path) = repository_path else {
        return unknown_repository_trust();
    };
    let Some(config) = read_confined_owner_file(adapter_root, "trust.json", deadline) else {
        return unknown_repository_trust();
    };
    let Ok(store) = PiTrustStore::parse(&config.bytes) else {
        return unknown_repository_trust();
    };
    let Ok(evidence) = store.lookup(Path::new(path)) else {
        return unknown_repository_trust();
    };
    let state = match evidence.decision {
        PiTrustDecision::ExplicitTrue => RepositoryTrustState::Trusted,
        PiTrustDecision::ExplicitFalse => RepositoryTrustState::Untrusted,
        PiTrustDecision::ExplicitNull | PiTrustDecision::Absent => RepositoryTrustState::Unknown,
    };
    RepositoryTrustResult {
        state,
        canonical_repository_path: Some(path.to_owned()),
        evidence_refs: vec![format!(
            "pi_trust:{}:{}",
            config.identity.device, config.identity.inode
        )],
    }
}

fn agy_trust_roots_from_config(config_root: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    match config_root.file_name().and_then(|value| value.to_str()) {
        Some("config") => (
            config_root
                .parent()
                .map(|gemini| gemini.join("antigravity-cli")),
            Some(config_root.to_path_buf()),
        ),
        Some("antigravity-cli") => (
            Some(config_root.to_path_buf()),
            config_root.parent().map(|gemini| gemini.join("config")),
        ),
        _ => (
            Some(config_root.join("antigravity-cli")),
            Some(config_root.join("config")),
        ),
    }
}

const MAX_AGY_TRUST_PROJECT_FILES: usize = 512;

type AgyDirStamp = (u64, u64, i64, i64, u32, u32);
type AgyTrustFileStamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32);
type AgyTrustCacheKey = (Option<PathBuf>, Option<PathBuf>);
type AgyTrustCache = std::sync::Mutex<std::collections::BTreeMap<AgyTrustCacheKey, CachedAgyTrust>>;

#[derive(Clone, Eq, PartialEq)]
struct AgyTrustStamp {
    cli_dir: Option<AgyDirStamp>,
    settings_file: Option<AgyTrustFileStamp>,
    config_dir: Option<AgyDirStamp>,
    projects_dir: Option<AgyDirStamp>,
    project_files: Vec<(String, AgyTrustFileStamp)>,
}

struct CachedAgyTrust {
    stamp: AgyTrustStamp,
    store: std::sync::Arc<AgyTrustStore>,
    evidence_refs: Vec<String>,
}

fn agy_trust_cache() -> &'static AgyTrustCache {
    static CACHE: std::sync::OnceLock<AgyTrustCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

fn evict_agy_trust(key: &AgyTrustCacheKey) {
    if let Ok(mut cache) = agy_trust_cache().lock() {
        cache.remove(key);
    }
}

fn agy_dir_stamp(meta: &std::fs::Metadata) -> AgyDirStamp {
    (
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.permissions().mode(),
        meta.uid(),
    )
}

fn agy_file_stamp(meta: &std::fs::Metadata) -> AgyTrustFileStamp {
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.permissions().mode(),
        meta.uid(),
    )
}

fn check_optional_owned_entry(
    path: &Path,
    process_uid: u32,
    expect_dir: bool,
) -> Result<Option<std::fs::Metadata>, ()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta)
            if (if expect_dir {
                meta.file_type().is_dir()
            } else {
                meta.file_type().is_file()
            }) && !meta.file_type().is_symlink()
                && meta.uid() == process_uid
                && meta.permissions().mode() & 0o022 == 0 =>
        {
            Ok(Some(meta))
        }
        Ok(_) => Err(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn ancestors_are_real_dirs(path: &Path) -> bool {
    let Some(path_str) = path.to_str() else {
        return false;
    };
    if evertrace_codex::binding::normalize_lexical_absolute(path_str).is_none() {
        return false;
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            _ => return false,
        }
    }
    true
}

fn probe_agy_trust_stamp(
    cli_dir: Option<&Path>,
    config_dir: Option<&Path>,
    process_uid: u32,
    deadline: Instant,
) -> Option<(AgyTrustStamp, Vec<String>)> {
    if Instant::now() >= deadline {
        return None;
    }
    let mut evidence_refs = Vec::new();
    let mut cli_dir_stamp = None;
    let mut settings_stamp = None;
    if let Some(cli) = cli_dir {
        if !ancestors_are_real_dirs(cli) {
            return None;
        }
        if let Some(dir_meta) = check_optional_owned_entry(cli, process_uid, true).ok()? {
            cli_dir_stamp = Some(agy_dir_stamp(&dir_meta));
            if let Some(file_meta) =
                check_optional_owned_entry(&cli.join("settings.json"), process_uid, false).ok()?
            {
                evidence_refs.push(format!(
                    "agy_trust_settings:{}:{}",
                    file_meta.dev(),
                    file_meta.ino()
                ));
                settings_stamp = Some(agy_file_stamp(&file_meta));
            }
        }
    }
    let mut config_dir_stamp = None;
    let mut projects_dir_stamp = None;
    let mut project_files = Vec::new();
    if let Some(config) = config_dir {
        if !ancestors_are_real_dirs(config) {
            return None;
        }
        if let Some(cfg_meta) = check_optional_owned_entry(config, process_uid, true).ok()? {
            config_dir_stamp = Some(agy_dir_stamp(&cfg_meta));
            let projects_path = config.join("projects");
            if let Some(proj_meta) =
                check_optional_owned_entry(&projects_path, process_uid, true).ok()?
            {
                evidence_refs.push(format!(
                    "agy_trust_projects:{}:{}",
                    proj_meta.dev(),
                    proj_meta.ino()
                ));
                projects_dir_stamp = Some(agy_dir_stamp(&proj_meta));
                for entry_res in std::fs::read_dir(&projects_path).ok()? {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let entry = entry_res.ok()?;
                    let path = entry.path();
                    if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                        continue;
                    }
                    if project_files.len() >= MAX_AGY_TRUST_PROJECT_FILES {
                        return None;
                    }
                    let file_meta =
                        check_optional_owned_entry(&path, process_uid, false).ok()??;
                    let name = entry.file_name().to_str()?.to_owned();
                    project_files.push((name, agy_file_stamp(&file_meta)));
                }
                project_files.sort_by(|left, right| left.0.cmp(&right.0));
            }
        }
    }
    Some((
        AgyTrustStamp {
            cli_dir: cli_dir_stamp,
            settings_file: settings_stamp,
            config_dir: config_dir_stamp,
            projects_dir: projects_dir_stamp,
            project_files,
        },
        evidence_refs,
    ))
}

fn read_cached_agy_trust_store(
    cli_dir: Option<&Path>,
    config_dir: Option<&Path>,
    deadline: Instant,
) -> Option<(std::sync::Arc<AgyTrustStore>, Vec<String>)> {
    let key = (
        cli_dir.map(Path::to_path_buf),
        config_dir.map(Path::to_path_buf),
    );
    let process_uid = std::fs::metadata("/proc/self").ok()?.uid();
    let Some((stamp_before, evidence_refs)) =
        probe_agy_trust_stamp(cli_dir, config_dir, process_uid, deadline)
    else {
        evict_agy_trust(&key);
        return None;
    };
    if evidence_refs.is_empty() {
        evict_agy_trust(&key);
        return None;
    }
    if let Ok(cache) = agy_trust_cache().lock()
        && let Some(hit) = cache.get(&key)
        && hit.stamp == stamp_before
    {
        return Some((std::sync::Arc::clone(&hit.store), hit.evidence_refs.clone()));
    }
    let Ok(store) = AgyTrustStore::read_from_roots_before(cli_dir, config_dir, deadline) else {
        evict_agy_trust(&key);
        return None;
    };
    let Some((stamp_after, _)) = probe_agy_trust_stamp(cli_dir, config_dir, process_uid, deadline)
    else {
        evict_agy_trust(&key);
        return None;
    };
    if stamp_after != stamp_before {
        evict_agy_trust(&key);
        return None;
    }
    let store = std::sync::Arc::new(store);
    if let Ok(mut cache) = agy_trust_cache().lock() {
        if cache.len() >= 16 && !cache.contains_key(&key) {
            cache.clear();
        }
        cache.insert(
            key,
            CachedAgyTrust {
                stamp: stamp_before,
                store: std::sync::Arc::clone(&store),
                evidence_refs: evidence_refs.clone(),
            },
        );
    }
    Some((store, evidence_refs))
}

pub(super) fn read_agy_repository_trust_at(
    adapter_root: &Path,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    if Instant::now() >= deadline {
        return unknown_repository_trust();
    }
    let Some(path) = repository_path else {
        return unknown_repository_trust();
    };
    let (cli_dir, config_dir) = agy_trust_roots_from_config(adapter_root);
    let Some((store, evidence_refs)) =
        read_cached_agy_trust_store(cli_dir.as_deref(), config_dir.as_deref(), deadline)
    else {
        return unknown_repository_trust();
    };
    let Ok(evidence) = store.lookup(Path::new(path)) else {
        return unknown_repository_trust();
    };
    let state = match evidence.decision {
        AgyTrustDecision::Trusted => RepositoryTrustState::Trusted,
        AgyTrustDecision::Unknown => RepositoryTrustState::Unknown,
    };
    RepositoryTrustResult {
        state,
        canonical_repository_path: Some(path.to_owned()),
        evidence_refs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn pi_inventory_host_routes_trust_to_trust_json_without_codex_config() {
        let root = std::env::temp_dir().join(format!(
            "evertrace-session-catalog-pi-trust-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let agent = root.join("pi-agent");
        let repo = root.join("repo");
        fs::create_dir_all(&agent).unwrap();
        fs::create_dir_all(&repo).unwrap();
        for dir in [&root, &agent, &repo] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let trust_json = agent.join("trust.json");
        fs::write(
            &trust_json,
            format!("{{\"{}\": true}}\n", repo.to_string_lossy()),
        )
        .unwrap();
        fs::set_permissions(&trust_json, fs::Permissions::from_mode(0o600)).unwrap();

        let report = CodexCapabilities::unobserved("pi-test")
            .with_inventory_host(evertrace_codex::inventory::InventoryHostObservation {
                host_kind: NativeHostKind::Pi,
                home: root.clone(),
                config_root: agent.clone(),
                cwd: repo.clone(),
                profile: None,
                selections_observed: true,
            })
            .unwrap();
        let trust = read_report_path_trust_before(
            &report,
            repo.to_str(),
            Instant::now() + Duration::from_secs(2),
        );
        assert_eq!(trust.state, RepositoryTrustState::Trusted);
        assert!(
            trust
                .evidence_refs
                .iter()
                .any(|r| r.starts_with("pi_trust:"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_transcript_and_transcript_full_observe_ready_root_and_freeze_namespace() {
        let root = std::env::temp_dir().join(format!(
            "evertrace-session-catalog-agy-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let conv_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
        let app_dir = root.join(".gemini/antigravity");
        let brain = app_dir.join("brain");
        let logs = brain.join(conv_id).join(".system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        for dir in [
            &root,
            &root.join(".gemini"),
            &app_dir,
            &brain,
            &brain.join(conv_id),
            &brain.join(conv_id).join(".system_generated"),
            &logs,
        ] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let compact = logs.join("transcript.jsonl");
        let full = logs.join("transcript_full.jsonl");
        let line = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:35:26Z\",",
            "\"content\":\"hello\"}\n"
        );
        fs::write(&compact, line).unwrap();
        fs::write(&full, format!("{line}{line}")).unwrap();
        fs::set_permissions(&compact, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&full, fs::Permissions::from_mode(0o600)).unwrap();

        for observed_path in [&compact, &full] {
            let path_str = observed_path.to_str().unwrap();
            assert!(crate::repository::is_agy_transcript_path(path_str));
            let report =
                observe_session_catalog_report(Some(path_str), conv_id, "tool-agy-1", None)
                    .unwrap();
            assert_eq!(report.session_catalog_roots().len(), 1);
            let entry = &report.session_catalog_roots()[0];
            assert_eq!(entry.root_kind, SessionCatalogRootKind::AgySessions);
            assert_eq!(entry.state, SessionCatalogRootState::Ready);
            assert_eq!(
                entry.layout_revision,
                evertrace_agy::AGY_SESSION_LAYOUT_REVISION
            );
            assert_eq!(
                entry.canonical_absolute_path.as_deref(),
                Some(brain.to_str().unwrap())
            );

            let call = evertrace_domain::evidence::SourceLocalNativeCall {
                session_id: conv_id.into(),
                agent_id: None,
                transcript_path: Some(path_str.into()),
                request_id: "tool-agy-1".into(),
                turn_id: "step-0".into(),
                tool_name: "call_mcp_tool".into(),
                namespace_witness: None,
            };
            let observed_meta = fs::metadata(observed_path).unwrap();
            let witness = freeze_native_namespace(&call).unwrap();
            assert_eq!(witness.namespace.root_session, conv_id);
            assert_eq!(witness.transcript_path, path_str);
            assert_eq!(witness.filesystem_inode, observed_meta.ino());
            assert_eq!(witness.observed_file_length, observed_meta.len());
            assert!(call.accepts_witness(&witness));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_trust_reads_cli_settings_and_project_resources_and_never_overrides_untrusted() {
        let root = std::env::temp_dir().join(format!(
            "evertrace-session-catalog-agy-trust-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let gemini = root.join(".gemini");
        let cli_dir = gemini.join("antigravity-cli");
        let config_dir = gemini.join("config");
        let projects_dir = config_dir.join("projects");
        let pi_dir = root.join("pi-agent");
        let repo_cli = root.join("repo-cli");
        let repo_proj = root.join("repo-proj");
        let repo_other = root.join("repo-other");
        for dir in [
            &root,
            &gemini,
            &cli_dir,
            &config_dir,
            &projects_dir,
            &pi_dir,
            &repo_cli,
            &repo_proj,
            &repo_other,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let settings = cli_dir.join("settings.json");
        fs::write(
            &settings,
            format!("{{\"trustedWorkspaces\":[\"{}\"]}}\n", repo_cli.display()),
        )
        .unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

        let project_file = projects_dir.join("p1.json");
        fs::write(
            &project_file,
            format!(
                "{{\"projectResources\":{{\"resources\":[{{\"gitFolder\":{{\"folderUri\":\"file://{}\"}}}}]}}}}\n",
                repo_proj.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&project_file, fs::Permissions::from_mode(0o600)).unwrap();

        let pi_trust = pi_dir.join("trust.json");
        fs::write(
            &pi_trust,
            format!("{{\"{}\": false}}\n", repo_cli.display()),
        )
        .unwrap();
        fs::set_permissions(&pi_trust, fs::Permissions::from_mode(0o600)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let agy_host_report = CodexCapabilities::unobserved("agy-host-test")
            .with_inventory_host(evertrace_codex::inventory::InventoryHostObservation {
                host_kind: NativeHostKind::Agy,
                home: root.clone(),
                config_root: config_dir.clone(),
                cwd: repo_cli.clone(),
                profile: None,
                selections_observed: true,
            })
            .unwrap();
        let cli_trust =
            read_report_path_trust_before(&agy_host_report, repo_cli.to_str(), deadline);
        assert_eq!(cli_trust.state, RepositoryTrustState::Trusted);
        assert!(
            cli_trust
                .evidence_refs
                .iter()
                .any(|r| r.starts_with("agy_trust_settings:"))
        );
        let proj_trust =
            read_report_path_trust_before(&agy_host_report, repo_proj.to_str(), deadline);
        assert_eq!(proj_trust.state, RepositoryTrustState::Trusted);
        assert!(
            proj_trust
                .evidence_refs
                .iter()
                .any(|r| r.starts_with("agy_trust_projects:"))
        );
        let other_trust =
            read_report_path_trust_before(&agy_host_report, repo_other.to_str(), deadline);
        assert_eq!(other_trust.state, RepositoryTrustState::Unknown);

        // AGY Trusted must never override explicit Untrusted from another host.
        let mut mixed = CodexCapabilities::unobserved("agy-pi-mixed");
        mixed.merge_verified_agy_config_root(&config_dir).unwrap();
        mixed.merge_verified_pi_config_root(&pi_dir).unwrap();
        let combined = read_report_path_trust_before(&mixed, repo_cli.to_str(), deadline);
        assert_eq!(combined.state, RepositoryTrustState::Untrusted);
        let proj_combined = read_report_path_trust_before(&mixed, repo_proj.to_str(), deadline);
        assert_eq!(proj_combined.state, RepositoryTrustState::Trusted);

        // Modifying settings.json invalidates the AGY trust cache immediately.
        fs::write(
            &settings,
            format!(
                "{{\"trustedWorkspaces\":[\"{}\",\"{}\"]}}\n",
                repo_cli.display(),
                repo_other.display()
            ),
        )
        .unwrap();
        let refreshed_other =
            read_report_path_trust_before(&agy_host_report, repo_other.to_str(), deadline);
        assert_eq!(refreshed_other.state, RepositoryTrustState::Trusted);

        // Verified AGY config override must NOT merge inferred trust from a default brain root.
        let override_cfg = root.join("override-gemini/config");
        fs::create_dir_all(&override_cfg).unwrap();
        fs::set_permissions(
            &root.join("override-gemini"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&override_cfg, fs::Permissions::from_mode(0o700)).unwrap();
        let brain = gemini.join("antigravity/brain");
        fs::create_dir_all(&brain).unwrap();
        fs::set_permissions(
            &gemini.join("antigravity"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&brain, fs::Permissions::from_mode(0o700)).unwrap();
        let brain_meta = fs::metadata(&brain).unwrap();
        let mut override_report = CodexCapabilities::for_session_root(
            "agy-override-test",
            SessionCatalogRootResult {
                root_kind: SessionCatalogRootKind::AgySessions,
                state: SessionCatalogRootState::Ready,
                canonical_absolute_path: Some(brain.to_string_lossy().into_owned()),
                layout_revision: evertrace_agy::AGY_SESSION_LAYOUT_REVISION.into(),
                filesystem_device: Some(brain_meta.dev()),
                filesystem_inode: Some(brain_meta.ino()),
                evidence_refs: vec!["test".into()],
            },
        )
        .unwrap();
        override_report
            .merge_verified_agy_config_root(&override_cfg)
            .unwrap();
        assert_eq!(
            read_report_path_trust_before(&override_report, repo_cli.to_str(), deadline).state,
            RepositoryTrustState::Unknown
        );

        // Moving `.gemini` and replacing it with a symlink must invalidate the cached AGY trust.
        let moved_gemini = root.join("moved-gemini");
        fs::rename(&gemini, &moved_gemini).unwrap();
        std::os::unix::fs::symlink(&moved_gemini, &gemini).unwrap();
        assert_eq!(
            read_report_path_trust_before(&agy_host_report, repo_cli.to_str(), deadline).state,
            RepositoryTrustState::Unknown
        );

        let _ = fs::remove_dir_all(&root);
    }
}
