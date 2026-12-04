use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_capture::{ConfinedReadError, ConfinedReadLimits, ConfinedRoot};
use evertrace_codex::{
    CODEX_SESSION_LAYOUT_REVISION, CodexCapabilities, SessionCatalogRootKind,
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
    let (root_kind, root, relative) = session_path_kind(transcript).ok()?;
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
    let (root_kind, root, relative) = session_path_kind(transcript)?;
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
    let transcript_metadata = std::fs::symlink_metadata(transcript)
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

pub(crate) fn read_report_path_trust_before(
    report: &CodexCapabilities,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let unknown = || RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path: None,
        evidence_refs: Vec::new(),
    };
    let codex_trust = if let Some(host) = report.inventory_host() {
        Some(read_repository_trust_at(
            &host.config_root,
            repository_path,
            deadline,
        ))
    } else {
        qualified_adapter_root(report, SessionCatalogRootKind::CodexSessions)
            .map(|adapter_root| read_repository_trust_at(&adapter_root, repository_path, deadline))
    };
    let pi_trust = qualified_adapter_root(report, SessionCatalogRootKind::PiSessions)
        .map(|adapter_root| read_pi_repository_trust_at(&adapter_root, repository_path, deadline));
    match (codex_trust, pi_trust) {
        (None, None) => unknown(),
        (Some(result), None) | (None, Some(result)) => result,
        (Some(codex), Some(pi)) => combine_repository_trust(codex, pi),
    }
}

fn qualified_adapter_root(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
) -> Option<PathBuf> {
    let path = report
        .session_catalog_roots()
        .iter()
        .find(|root| root.root_kind == root_kind)
        .and_then(|root| root.canonical_absolute_path.as_deref())
        .map(PathBuf::from)?;
    let qualified = qualify_requested_session_root(report, root_kind, &path).ok()?;
    qualified.path().parent().map(Path::to_path_buf)
}

fn combine_repository_trust(
    codex: RepositoryTrustResult,
    pi: RepositoryTrustResult,
) -> RepositoryTrustResult {
    let canonical_repository_path = codex
        .canonical_repository_path
        .clone()
        .or_else(|| pi.canonical_repository_path.clone());
    if codex.state == RepositoryTrustState::Untrusted || pi.state == RepositoryTrustState::Untrusted
    {
        let mut evidence_refs = Vec::new();
        if codex.state == RepositoryTrustState::Untrusted {
            evidence_refs.extend(codex.evidence_refs);
        }
        if pi.state == RepositoryTrustState::Untrusted {
            evidence_refs.extend(pi.evidence_refs);
        }
        return RepositoryTrustResult {
            state: RepositoryTrustState::Untrusted,
            canonical_repository_path,
            evidence_refs,
        };
    }
    if codex.state == RepositoryTrustState::Trusted || pi.state == RepositoryTrustState::Trusted {
        let mut evidence_refs = Vec::new();
        if codex.state == RepositoryTrustState::Trusted {
            evidence_refs.extend(codex.evidence_refs);
        }
        if pi.state == RepositoryTrustState::Trusted {
            evidence_refs.extend(pi.evidence_refs);
        }
        return RepositoryTrustResult {
            state: RepositoryTrustState::Trusted,
            canonical_repository_path,
            evidence_refs,
        };
    }
    let mut evidence_refs = codex.evidence_refs;
    evidence_refs.extend(pi.evidence_refs);
    RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path,
        evidence_refs,
    }
}

pub(super) fn read_repository_trust_at(
    adapter_root: &Path,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let unknown = || RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path: None,
        evidence_refs: Vec::new(),
    };
    let Some(path) = repository_path else {
        return unknown();
    };
    let Ok(confined) = ConfinedRoot::open_external_source(adapter_root) else {
        return unknown();
    };
    let Ok(config) = confined.read(
        Path::new("config.toml"),
        ConfinedReadLimits {
            single_file_remaining: 256 * 1024,
            untracked_total_remaining: 256 * 1024,
            bundle_remaining: 256 * 1024,
            deadline,
        },
    ) else {
        return unknown();
    };
    let Ok(metadata) = std::fs::symlink_metadata(adapter_root.join("config.toml")) else {
        return unknown();
    };
    let Ok(process) = std::fs::metadata("/proc/self") else {
        return unknown();
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != process.uid()
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.dev() != config.identity.device
        || metadata.ino() != config.identity.inode
        || metadata.size() != config.identity.size
        || confined.revalidate().is_err()
    {
        return unknown();
    }
    let Ok(state) = parse_repository_trust(&config.bytes, path) else {
        return unknown();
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

fn read_pi_repository_trust_at(
    adapter_root: &Path,
    repository_path: Option<&str>,
    deadline: Instant,
) -> RepositoryTrustResult {
    let unknown = || RepositoryTrustResult {
        state: RepositoryTrustState::Unknown,
        canonical_repository_path: None,
        evidence_refs: Vec::new(),
    };
    let Some(path) = repository_path else {
        return unknown();
    };
    let Ok(confined) = ConfinedRoot::open_external_source(adapter_root) else {
        return unknown();
    };
    let Ok(config) = confined.read(
        Path::new("trust.json"),
        ConfinedReadLimits {
            single_file_remaining: 256 * 1024,
            untracked_total_remaining: 256 * 1024,
            bundle_remaining: 256 * 1024,
            deadline,
        },
    ) else {
        return unknown();
    };
    let Ok(metadata) = std::fs::symlink_metadata(adapter_root.join("trust.json")) else {
        return unknown();
    };
    let Ok(process) = std::fs::metadata("/proc/self") else {
        return unknown();
    };
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != process.uid()
        || metadata.permissions().mode() & 0o022 != 0
        || metadata.dev() != config.identity.device
        || metadata.ino() != config.identity.inode
        || metadata.size() != config.identity.size
        || confined.revalidate().is_err()
    {
        return unknown();
    }
    let Ok(store) = PiTrustStore::parse(&config.bytes) else {
        return unknown();
    };
    let Ok(evidence) = store.lookup(Path::new(path)) else {
        return unknown();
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

fn session_path_kind(
    transcript: &str,
) -> Result<(SessionCatalogRootKind, PathBuf, PathBuf), SessionCatalogObservationError> {
    if let Ok((root, relative)) = evertrace_codex::session_import::native_session_path(transcript) {
        return Ok((SessionCatalogRootKind::CodexSessions, root, relative));
    }
    if let Ok((root, relative)) = evertrace_pi::session_import::pi_session_path(transcript) {
        return Ok((SessionCatalogRootKind::PiSessions, root, relative));
    }
    Err(SessionCatalogObservationError::UnsupportedLayout)
}
