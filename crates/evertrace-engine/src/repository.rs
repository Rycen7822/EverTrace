//! Read-only bounded Git probe evidence and the
//! Repository/Worktree/Snapshot/Transition/Integration resolver.
//!
//! The probe ([`git_probe`]) is the only product code path that executes
//! `git`. It can only express the closed [`GitProbeOp`] allowlist, always runs
//! with `GIT_OPTIONAL_LOCKS=0`, no pager and a fixed `LC_ALL=C` locale, and
//! enforces [`ProbeLimits`] by killing the child process as soon as any bound
//! is exceeded. The resolver ([`resolver`]) and the integration resolver
//! ([`integration`]) allocate fresh UUIDv7 object and command IDs at
//! construction time; idempotent replay works because the caller re-submits
//! the already-constructed command and the writer deduplicates by command ID.

mod access;
mod git_probe;
mod host_context;
mod integration;
mod resolver;
mod session_catalog;
#[cfg(test)]
pub(crate) use access::read_inventory_snapshot;
pub(crate) use access::{
    RepositoryReadAuthority, blocked_repositories, blocked_repositories_before,
    read_inventory_before, read_procedure_historical_inventory, record_trust_revocations,
    repository_read_assessment, repository_read_gate, row_repository_contexts_from_scopes,
};
pub use host_context::NativeHostPeer;
pub(crate) use host_context::{
    NativeHostContext, observe_verified_agy_hook_config_root, observe_verified_pi_hook_config_root,
};

pub fn is_pi_transcript_path(path: &str) -> bool {
    evertrace_pi::session_import::pi_session_path(path).is_ok()
}

pub fn is_agy_transcript_path(path: &str) -> bool {
    evertrace_agy::session_import::agy_session_path(path).is_ok()
}

pub fn resolve_disk_transcript_path(path: &str) -> std::path::PathBuf {
    evertrace_agy::session_import::canonical_agy_transcript_path(path)
        .unwrap_or_else(|_| std::path::PathBuf::from(path))
}

pub fn merge_verified_hook_config_root(
    report: &mut evertrace_codex::CodexCapabilities,
    peer: NativeHostPeer,
    transcript_path: &str,
    data_dir: &std::path::Path,
    config_path: &std::path::Path,
    deadline: std::time::Instant,
) -> bool {
    if is_pi_transcript_path(transcript_path) {
        return observe_verified_pi_hook_config_root(peer, data_dir, config_path, deadline)
            .is_some_and(|dir| report.merge_verified_pi_config_root(&dir).is_ok());
    }
    if is_agy_transcript_path(transcript_path) {
        return observe_verified_agy_hook_config_root(peer, data_dir, config_path, deadline)
            .is_some_and(|dir| report.merge_verified_agy_config_root(&dir).is_ok());
    }
    false
}
pub(crate) use session_catalog::{
    SESSION_ROOT_PROBE_BUDGET, freeze_native_namespace, read_report_path_trust_before,
    read_report_worktree_trust_before,
};

pub(crate) use git_probe::with_probe_deadline;
pub use git_probe::{
    AdminPathProbe, AffectedPathGitProof, GIT_PROBE_SCHEMA_VERSION, GitAdminIdentity,
    GitIndexEntryProof, GitOid, GitProbeEvidence, GitProbeOp, GitTreeEntryProof, HostTrustDecision,
    ProbeField, ProbeLimits, ProbeOmission, RecoveryGitCaptureEvidence, RecoveryGitCaptureItem,
    RecoveryGitCaptureOmission, RepositoryProbeError, WorktreeAdminEntry,
    probe_affected_path_git_proof_pinned, probe_is_ancestor, probe_patch_equivalence,
    probe_recovery_capture_scoped_pinned, probe_repository, probe_repository_pinned,
    remote_fingerprint,
};
pub(crate) use git_probe::{
    WorkspaceGitLocation, probe_repository_identity, workspace_git_location,
};
pub use integration::{IntegrationEvidence, resolve_integration};
pub use resolver::{
    PathHint, RepositoryResolution, RepositoryResolveError, RepositoryResolveInput, ResolutionKind,
    resolve_repository, resolve_repository_source_start,
};
pub use session_catalog::{
    SessionCatalogObservationError, observe_session_catalog_report, observe_session_source_report,
    read_report_repository_trust,
};
