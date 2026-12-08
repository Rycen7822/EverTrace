use super::capture::{
    PrepareCaptureContext, ProtectedTargetState, prepare_capture, tracked_paths,
    validate_protected_targets,
};
use super::{RecoveryError, pending_request_command, terminal_capture_command};
use evertrace_capture::{CasError, CasStore, MaintenanceFence};
use evertrace_domain::{
    ids::{CommandId, RecoveryBundleId},
    repository::{RecoveryCaptureRequest, RecoveryReasonCode, RecoveryRequestStatus},
};
use evertrace_store::projections::RecoveryCurrentView;
use std::{
    collections::BTreeSet,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryBarrierLocator {
    pub spool_record_id: String,
    pub recovery_capture_request_id: evertrace_domain::ids::RecoveryCaptureRequestId,
    pub pending_revision_id: evertrace_domain::revision::RevisionId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryTerminalAck {
    pub recovery_capture_request_id: evertrace_domain::ids::RecoveryCaptureRequestId,
    pub pending_revision_id: evertrace_domain::revision::RevisionId,
    pub terminal_revision_id: evertrace_domain::revision::RevisionId,
    pub status: RecoveryRequestStatus,
    pub recovery_bundle_id: Option<RecoveryBundleId>,
}

#[derive(Clone)]
pub struct RecoveryBarrierService {
    snapshot: evertrace_capture::RuntimeSnapshot,
    writer: crate::WriterHandle,
    fence: RecoveryMutationFence,
}

#[derive(Clone, Default)]
pub struct RecoveryMutationFence {
    fenced: Arc<Mutex<BTreeSet<evertrace_domain::ids::WorktreeId>>>,
}

pub(super) struct RecoveryFenceLease {
    fenced: Arc<Mutex<BTreeSet<evertrace_domain::ids::WorktreeId>>>,
    worktree_id: evertrace_domain::ids::WorktreeId,
}

struct CaptureAndCommitContext<'a> {
    locator: &'a RecoveryBarrierLocator,
    pending: &'a RecoveryCaptureRequest,
    adapter_manifest_id: &'a str,
    target_path: &'a std::path::Path,
    protected_target_paths: Vec<std::path::PathBuf>,
    allow_absent_targets: bool,
    pre_git_protected_targets: Option<(
        Vec<std::path::PathBuf>,
        Result<Vec<(std::path::PathBuf, ProtectedTargetState)>, RecoveryError>,
    )>,
    repository_view: &'a evertrace_store::repository::RepositoryCurrentView,
    recovery_view: &'a RecoveryCurrentView,
    attempt_view: &'a evertrace_store::projections::AttemptCurrentView,
    attempt_anchor_ids: Vec<evertrace_domain::ids::AttemptId>,
    artifact_refs: Vec<String>,
    config_and_run_refs: Vec<String>,
    frontier: u64,
    cas: &'a CasStore,
    deadline: RecoveryDeadline,
    lease: RecoveryFenceLease,
    pinned_root: evertrace_capture::ConfinedRoot,
    snapshot_evidence: crate::repository::GitProbeEvidence,
    capture_evidence: crate::repository::RecoveryGitCaptureEvidence,
    captured_at_us: i64,
}

enum ParsedRecoveryCommand {
    Codex(evertrace_codex::recovery::CodexLocalCommandPayload),
    ShellChain {
        command: String,
        cwd: String,
        effective_cwd: String,
    },
    PiCustomTool {
        tool_name: String,
        cwd: String,
    },
    AgyMutationTool {
        tool_name: String,
        cwd: String,
        target_path: Option<std::path::PathBuf>,
    },
}

impl ParsedRecoveryCommand {
    fn cwd(&self) -> &str {
        match self {
            Self::Codex(command) => &command.cwd,
            Self::ShellChain { cwd, .. }
            | Self::PiCustomTool { cwd, .. }
            | Self::AgyMutationTool { cwd, .. } => cwd,
        }
    }

    fn agy_file_target(&self) -> Option<&std::path::Path> {
        match self {
            Self::AgyMutationTool { target_path, .. } => target_path.as_deref(),
            _ => None,
        }
    }

    fn allow_absent_targets(&self) -> bool {
        matches!(
            self,
            Self::AgyMutationTool { tool_name, .. } if tool_name == "write_file"
        )
    }
}

fn resolve_shell_chain_worktree<'a>(
    repository_view: &'a evertrace_store::repository::RepositoryCurrentView,
    shell_cmd: &str,
    envelope_cwd: &str,
    effective_cwd: &str,
) -> Result<(&'a evertrace_domain::repository::WorktreeInstance, bool), RecoveryError> {
    let all_active_roots: Vec<std::path::PathBuf> = repository_view
        .worktrees
        .values()
        .filter(|wt| wt.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active)
        .filter_map(|wt| wt.current_path.as_deref())
        .map(std::path::PathBuf::from)
        .collect();
    let matched_targets = evertrace_pi::recovery::extract_matched_segment_targets(
        shell_cmd,
        std::path::Path::new(effective_cwd),
        &all_active_roots,
    );
    if matched_targets.is_empty() {
        let start_path = resolve_canonical_target_path(std::path::Path::new(effective_cwd))
            .unwrap_or_else(|| std::path::PathBuf::from(effective_cwd));
        let wt = resolve_active_worktree_for_cwd(repository_view, &start_path)
            .ok_or(RecoveryError::NotAdmitted)?;
        return Ok((wt, false));
    }
    let mut resolved_wt: Option<&evertrace_domain::repository::WorktreeInstance> = None;
    let mut uncovered = false;
    for target in &matched_targets {
        let canonical = resolve_canonical_target_path(target).unwrap_or_else(|| target.clone());
        match resolve_active_worktree_for_cwd(repository_view, &canonical) {
            Some(wt) => match resolved_wt {
                None => resolved_wt = Some(wt),
                Some(prev) if prev.worktree_instance_id == wt.worktree_instance_id => {}
                Some(_) => return Err(RecoveryError::Probe),
            },
            None => uncovered = true,
        }
    }
    if uncovered {
        let resolved_envelope = resolve_canonical_target_path(std::path::Path::new(envelope_cwd))
            .unwrap_or_else(|| std::path::PathBuf::from(envelope_cwd));
        let envelope_tracked =
            resolve_active_worktree_for_cwd(repository_view, &resolved_envelope).is_some();
        let cwd_overridden = std::path::Path::new(effective_cwd) != resolved_envelope.as_path();
        return Err(
            if resolved_wt.is_some() || envelope_tracked || cwd_overridden {
                RecoveryError::Probe
            } else {
                RecoveryError::NotAdmitted
            },
        );
    }
    let wt = resolved_wt.ok_or(RecoveryError::Probe)?;
    Ok((wt, true))
}

fn resolve_canonical_target_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing) {
            Ok(_) => {
                let mut canonical = std::fs::canonicalize(&existing).ok()?;
                for component in tail.into_iter().rev() {
                    canonical.push(component);
                }
                return evertrace_codex::binding::normalize_lexical_absolute(canonical.to_str()?);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = existing.file_name()?.to_os_string();
                tail.push(name);
                existing = existing.parent()?.to_path_buf();
            }
            Err(_) => return None,
        }
    }
}

fn parse_barrier_payload(
    source_kind: evertrace_domain::evidence::EvidenceSourceKind,
    raw: &str,
    observed_cwd: &str,
) -> Option<ParsedRecoveryCommand> {
    let resolve_cwd = |cwd: Option<String>| cwd.unwrap_or_else(|| observed_cwd.to_owned());
    match source_kind {
        evertrace_domain::evidence::EvidenceSourceKind::CodexHook => {
            evertrace_codex::recovery::parse_codex_pretool_payload(raw)
                .map(ParsedRecoveryCommand::Codex)
        }
        evertrace_domain::evidence::EvidenceSourceKind::PiHook => {
            match evertrace_pi::recovery::parse_pi_pretool_payload(raw)? {
                evertrace_pi::recovery::PiPretoolPayload::Bash { command, cwd } => {
                    let cwd = resolve_cwd(cwd);
                    Some(ParsedRecoveryCommand::ShellChain {
                        command,
                        effective_cwd: cwd.clone(),
                        cwd,
                    })
                }
                evertrace_pi::recovery::PiPretoolPayload::CustomTool { tool_name, cwd } => {
                    Some(ParsedRecoveryCommand::PiCustomTool {
                        tool_name,
                        cwd: resolve_cwd(cwd),
                    })
                }
                evertrace_pi::recovery::PiPretoolPayload::ReadOnly => None,
            }
        }
        evertrace_domain::evidence::EvidenceSourceKind::AgyHook => {
            match evertrace_agy::recovery::parse_agy_pretool_payload(raw)? {
                evertrace_agy::recovery::AgyPretoolPayload::RunCommand {
                    command,
                    cwd,
                    command_cwd,
                } => {
                    let envelope_cwd = resolve_cwd(cwd);
                    let effective_cwd = command_cwd.unwrap_or_else(|| envelope_cwd.clone());
                    Some(ParsedRecoveryCommand::ShellChain {
                        command,
                        cwd: envelope_cwd,
                        effective_cwd,
                    })
                }
                evertrace_agy::recovery::AgyPretoolPayload::MutationTool {
                    tool_name,
                    cwd,
                    target_path,
                } => Some(ParsedRecoveryCommand::AgyMutationTool {
                    tool_name,
                    cwd: resolve_cwd(cwd),
                    target_path,
                }),
                evertrace_agy::recovery::AgyPretoolPayload::ReadOnly => None,
            }
        }
        _ => None,
    }
}

fn classify_recovery_command(
    command: &ParsedRecoveryCommand,
    worktree_root: std::path::PathBuf,
    known_worktree_roots: Vec<std::path::PathBuf>,
    protected_paths: Vec<evertrace_codex::recovery::ProtectedPath>,
) -> evertrace_codex::recovery::DestructiveClassification {
    match command {
        ParsedRecoveryCommand::Codex(command) => {
            evertrace_codex::recovery::classify_destructive_command(
                &evertrace_codex::recovery::DestructiveCommandInput {
                    program: command.program.clone(),
                    args: command.args.clone(),
                    cwd: std::path::PathBuf::from(&command.cwd),
                    worktree_root,
                    known_worktree_roots,
                    protected_paths,
                },
            )
        }
        ParsedRecoveryCommand::ShellChain {
            command,
            effective_cwd,
            ..
        } => evertrace_pi::recovery::classify_pi_bash_command(
            &evertrace_pi::recovery::PiBashCommandInput {
                command: command.clone(),
                cwd: std::path::PathBuf::from(effective_cwd),
                worktree_root,
                known_worktree_roots,
                protected_paths,
            },
        ),
        ParsedRecoveryCommand::PiCustomTool { tool_name, cwd } => {
            evertrace_pi::recovery::classify_pi_custom_tool(
                tool_name,
                std::path::Path::new(cwd),
                &worktree_root,
            )
        }
        ParsedRecoveryCommand::AgyMutationTool {
            tool_name,
            cwd,
            target_path,
        } => evertrace_agy::recovery::classify_agy_mutation_tool(
            tool_name,
            std::path::Path::new(cwd),
            target_path.as_deref(),
            &worktree_root,
        ),
    }
}

fn resolve_active_worktree_for_cwd<'a>(
    repository_view: &'a evertrace_store::repository::RepositoryCurrentView,
    cwd: &std::path::Path,
) -> Option<&'a evertrace_domain::repository::WorktreeInstance> {
    if !cwd.is_absolute() {
        return None;
    }
    let mut best: Option<(usize, &'a evertrace_domain::repository::WorktreeInstance)> = None;
    let mut tied = false;
    for worktree in repository_view.worktrees.values() {
        if worktree.lifecycle != evertrace_domain::repository::WorktreeLifecycle::Active
            || !repository_view
                .repositories
                .contains_key(&worktree.repository_instance_id)
        {
            continue;
        }
        let Some(root) = worktree.current_path.as_deref() else {
            continue;
        };
        let root_path = std::path::Path::new(root);
        if !root_path.is_absolute() || !cwd.starts_with(root_path) {
            continue;
        }
        let depth = root_path.components().count();
        match best {
            None => {
                best = Some((depth, worktree));
                tied = false;
            }
            Some((best_depth, _)) if depth > best_depth => {
                best = Some((depth, worktree));
                tied = false;
            }
            Some((best_depth, _)) if depth == best_depth => {
                tied = true;
            }
            Some(_) => {}
        }
    }
    (!tied).then(|| best.map(|(_, wt)| wt)).flatten()
}

impl RecoveryFenceLease {
    fn acquire(
        fenced: Arc<Mutex<BTreeSet<evertrace_domain::ids::WorktreeId>>>,
        worktree_id: evertrace_domain::ids::WorktreeId,
    ) -> Result<Self, RecoveryError> {
        if !fenced
            .lock()
            .map_err(|_| RecoveryError::FenceBusy)?
            .insert(worktree_id)
        {
            return Err(RecoveryError::FenceBusy);
        }
        Ok(Self {
            fenced,
            worktree_id,
        })
    }
}

impl RecoveryMutationFence {
    pub(super) fn acquire(
        &self,
        worktree_id: evertrace_domain::ids::WorktreeId,
    ) -> Result<RecoveryFenceLease, RecoveryError> {
        RecoveryFenceLease::acquire(Arc::clone(&self.fenced), worktree_id)
    }
}

impl Drop for RecoveryFenceLease {
    fn drop(&mut self) {
        if let Ok(mut fenced) = self.fenced.lock() {
            fenced.remove(&self.worktree_id);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct RecoveryDeadline(pub(super) Instant);

impl RecoveryDeadline {
    fn from_pending(started_at_us: i64, timeout_ms: u32) -> Self {
        let elapsed_us = current_time_us().saturating_sub(started_at_us).max(0) as u64;
        let total_us = u64::from(timeout_ms).saturating_mul(1_000);
        let remaining = total_us.saturating_sub(elapsed_us);
        Self(Instant::now() + Duration::from_micros(remaining))
    }

    pub(super) fn remaining_ms(self) -> Result<u64, RecoveryError> {
        let remaining = self
            .0
            .checked_duration_since(Instant::now())
            .ok_or(RecoveryError::Deadline)?;
        Ok(u64::try_from(remaining.as_millis())
            .unwrap_or(u64::MAX)
            .max(1))
    }

    pub(super) fn expired(self) -> bool {
        Instant::now() >= self.0
    }
}

impl RecoveryBarrierService {
    pub fn for_config(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
    ) -> Result<Self, crate::ConfigReloadError> {
        let mut operation = self.clone();
        operation.snapshot = crate::config_reload::operation_runtime(&self.snapshot, config)?;
        Ok(operation)
    }

    fn probe_limits(
        &self,
        deadline: RecoveryDeadline,
    ) -> Result<crate::repository::ProbeLimits, RecoveryError> {
        let max_bundle = usize::try_from(self.snapshot.recovery_max_bundle_bytes)
            .map_err(|_| RecoveryError::Budget)?;
        Ok(crate::repository::ProbeLimits {
            max_stdout_bytes: max_bundle,
            max_stderr_bytes: 16 << 10,
            max_records: 4096,
            max_untracked_paths: 128,
            max_diff_bytes: max_bundle,
            max_duration_ms: deadline.remaining_ms()?,
        })
    }

    pub fn new(snapshot: evertrace_capture::RuntimeSnapshot, writer: crate::WriterHandle) -> Self {
        Self {
            snapshot,
            writer,
            fence: RecoveryMutationFence::default(),
        }
    }

    pub fn mutation_fence(&self) -> RecoveryMutationFence {
        self.fence.clone()
    }

    pub async fn handle(
        &self,
        locator: RecoveryBarrierLocator,
    ) -> Result<RecoveryTerminalAck, RecoveryError> {
        if self.snapshot.recovery_gate != evertrace_capture::RecoveryGateMode::Active {
            return Err(RecoveryError::GateInactive);
        }
        let spool = evertrace_capture::DurableSpool::open_read_only(
            self.snapshot.spool_dir.clone(),
            self.snapshot
                .spool_limits()
                .map_err(|_| RecoveryError::Spool)?,
        )
        .map_err(|_| RecoveryError::Spool)?;
        let record = spool
            .find_durable_record(
                &locator.spool_record_id,
                64,
                self.snapshot.main_high_watermark_bytes,
            )
            .map_err(|_| RecoveryError::Spool)?
            .ok_or(RecoveryError::PendingUnavailable)?;
        let body = evertrace_capture::decode_record_body(&record.record_body)
            .map_err(|_| RecoveryError::PendingUnavailable)?;
        let candidate = body
            .recovery_preflight
            .ok_or(RecoveryError::PendingUnavailable)?;
        if candidate.recovery_capture_request_id != locator.recovery_capture_request_id
            || candidate.pending_revision_id != locator.pending_revision_id
            || record.spool_record_id != locator.spool_record_id
        {
            return Err(RecoveryError::PendingUnavailable);
        }
        let deadline = RecoveryDeadline::from_pending(
            body.recorded_at_us,
            self.snapshot.recovery_preflight_timeout_ms,
        );
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let initial_recovery = RecoveryCurrentView::from_snapshot(&projected)?;
        let existing_pending = match initial_recovery
            .state
            .requests
            .get(&locator.recovery_capture_request_id)
        {
            Some(request) if request.request_status.is_terminal() => {
                if request.parent_request_revision_id != Some(locator.pending_revision_id) {
                    return Err(RecoveryError::PendingUnavailable);
                }
                return ack(request, locator.pending_revision_id);
            }
            Some(request)
                if request.request_status == RecoveryRequestStatus::Pending
                    && request.request_revision_id == locator.pending_revision_id
                    && request.parent_request_revision_id.is_none() =>
            {
                Some(request.clone())
            }
            Some(_) => return Err(RecoveryError::PendingUnavailable),
            None => None,
        };
        if let Some(pending) = existing_pending.as_ref() {
            return if deadline.expired() {
                self.commit_timed_out(pending).await
            } else {
                self.commit_failed(pending).await
            };
        }
        let cas = evertrace_capture::CasStore::open(self.snapshot.cas_dir.clone())
            .map_err(|_| RecoveryError::Cas)?;
        let raw = cas
            .read(
                &evertrace_capture::CasDigest::from_str(&body.cas_ref)
                    .map_err(|_| RecoveryError::PendingUnavailable)?,
            )
            .map_err(|_| RecoveryError::PendingUnavailable)?;
        let raw = std::str::from_utf8(&raw).map_err(|_| RecoveryError::NotAdmitted)?;
        if candidate.classifier_revision != evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION
            || candidate.adapter_manifest_id != body.adapter_manifest_ref
        {
            return Err(RecoveryError::NotAdmitted);
        }
        let mut command = parse_barrier_payload(body.source_kind, raw, &candidate.observed_cwd)
            .ok_or(RecoveryError::NotAdmitted)?;
        if command.cwd() != candidate.observed_cwd {
            return Err(RecoveryError::NotAdmitted);
        }
        match &mut command {
            ParsedRecoveryCommand::AgyMutationTool {
                target_path: Some(raw_target),
                ..
            } => {
                let resolved =
                    resolve_canonical_target_path(raw_target).ok_or(RecoveryError::Probe)?;
                *raw_target = resolved;
            }
            ParsedRecoveryCommand::ShellChain { effective_cwd, .. } => {
                if let Some(resolved) =
                    resolve_canonical_target_path(std::path::Path::new(effective_cwd))
                    && let Some(resolved_str) = resolved.to_str()
                {
                    *effective_cwd = resolved_str.to_owned();
                }
            }
            _ => {}
        }
        let repository_view =
            evertrace_store::repository::RepositoryCurrentView::from_snapshot(&projected)?;
        let (source_repository_id, source_worktree, target_file_resolved, shell_had_matched_target) =
            match (
                body.repository_instance_id,
                body.worktree_instance_id,
                body.source_kind,
                &command,
            ) {
                (
                    None,
                    None,
                    evertrace_domain::evidence::EvidenceSourceKind::AgyHook,
                    ParsedRecoveryCommand::AgyMutationTool {
                        target_path: Some(file_target),
                        ..
                    },
                ) => {
                    let cwd_path = std::path::Path::new(&candidate.observed_cwd);
                    if let Some(wt) = resolve_active_worktree_for_cwd(&repository_view, file_target)
                    {
                        (wt.repository_instance_id, wt, true, false)
                    } else {
                        let cwd_tracked =
                            resolve_active_worktree_for_cwd(&repository_view, cwd_path).is_some();
                        if cwd_tracked || !file_target.starts_with(cwd_path) {
                            return Err(RecoveryError::Probe);
                        }
                        return Err(RecoveryError::NotAdmitted);
                    }
                }
                (
                    None,
                    None,
                    evertrace_domain::evidence::EvidenceSourceKind::PiHook
                    | evertrace_domain::evidence::EvidenceSourceKind::AgyHook,
                    ParsedRecoveryCommand::ShellChain {
                        command: shell_cmd,
                        cwd: envelope_cwd,
                        effective_cwd,
                    },
                ) => {
                    let (wt, matched) = resolve_shell_chain_worktree(
                        &repository_view,
                        shell_cmd,
                        envelope_cwd,
                        effective_cwd,
                    )?;
                    (wt.repository_instance_id, wt, false, matched)
                }
                (Some(repo_id), Some(wt_id), _, _) => {
                    let wt = repository_view
                        .worktrees
                        .get(&wt_id)
                        .ok_or(RecoveryError::NotAdmitted)?;
                    (repo_id, wt, false, false)
                }
                (
                    None,
                    None,
                    evertrace_domain::evidence::EvidenceSourceKind::PiHook
                    | evertrace_domain::evidence::EvidenceSourceKind::AgyHook,
                    _,
                ) => {
                    let wt = resolve_active_worktree_for_cwd(
                        &repository_view,
                        std::path::Path::new(&candidate.observed_cwd),
                    )
                    .ok_or(RecoveryError::NotAdmitted)?;
                    (wt.repository_instance_id, wt, false, false)
                }
                _ => return Err(RecoveryError::NotAdmitted),
            };
        let source_root = source_worktree
            .current_path
            .as_deref()
            .map(std::path::PathBuf::from)
            .ok_or(RecoveryError::NotAdmitted)?;
        if source_worktree.lifecycle != evertrace_domain::repository::WorktreeLifecycle::Active
            || source_worktree.repository_instance_id != source_repository_id
        {
            return Err(RecoveryError::NotAdmitted);
        }
        if !shell_had_matched_target {
            let covered_path = if target_file_resolved {
                command
                    .agy_file_target()
                    .ok_or(RecoveryError::NotAdmitted)?
            } else if let ParsedRecoveryCommand::ShellChain { effective_cwd, .. } = &command {
                std::path::Path::new(effective_cwd)
            } else {
                std::path::Path::new(command.cwd())
            };
            if !covered_path.starts_with(&source_root) {
                return Err(if target_file_resolved {
                    RecoveryError::Probe
                } else {
                    RecoveryError::NotAdmitted
                });
            }
        }
        if deadline.expired() {
            return Err(RecoveryError::Deadline);
        }
        let known_worktree_roots = repository_view
            .worktrees
            .values()
            .filter(|value| {
                value.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active
                    && value.repository_instance_id == source_repository_id
            })
            .filter_map(|value| value.current_path.as_deref())
            .map(std::path::PathBuf::from)
            .collect::<Vec<_>>();
        let preliminary = classify_recovery_command(
            &command,
            source_root.clone(),
            known_worktree_roots.clone(),
            Vec::new(),
        );
        let target_path = if preliminary.destructive_class
            == Some(evertrace_domain::repository::DestructiveClass::GitWorktreeRemove)
        {
            preliminary
                .target_worktree
                .clone()
                .ok_or(RecoveryError::NotAdmitted)?
        } else {
            source_root
        };
        let target_worktree = repository_view
            .worktrees
            .values()
            .filter(|value| {
                value.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active
                    && value.repository_instance_id == source_repository_id
                    && value.current_path.as_deref() == target_path.to_str()
            })
            .collect::<Vec<_>>();
        if target_worktree.len() != 1 {
            return Err(RecoveryError::NotAdmitted);
        }
        let target_worktree = target_worktree[0];
        let admission_lease = self.fence.acquire(target_worktree.worktree_instance_id)?;
        let limits = self.probe_limits(deadline)?;
        let probe_path = target_path.clone();
        let untracked_scope = if preliminary.destructive_class
            == Some(evertrace_domain::repository::DestructiveClass::GitWorktreeRemove)
        {
            evertrace_domain::repository::UntrackedCaptureScope::StandardAndIgnored
        } else {
            preliminary
                .untracked_capture_scope
                .unwrap_or(evertrace_domain::repository::UntrackedCaptureScope::Standard)
        };
        let target_probe_path = probe_path.clone();
        let captured_at_us = current_time_us();
        let spool_ref = format!("spool:{}", locator.spool_record_id);
        let pre_probe_targets = preliminary.target_paths.clone();
        let allow_absent_targets = command.allow_absent_targets();
        let evidence = tokio::task::spawn_blocking(move || {
            let pinned_root = evertrace_capture::ConfinedRoot::open(&probe_path)
                .map_err(|_| crate::repository::RepositoryProbeError::InvalidInput)?;
            let pinned_cwd = pinned_root
                .proc_cwd_path()
                .map_err(|_| crate::repository::RepositoryProbeError::InvalidInput)?;
            let identity = evertrace_domain::repository::FilesystemIdentity {
                device: pinned_root.identity().device,
                inode: pinned_root.identity().inode,
            };
            let pre_git_targets = if !pre_probe_targets.is_empty() {
                let observed = validate_protected_targets(
                    &pinned_root,
                    &probe_path,
                    &pre_probe_targets,
                    allow_absent_targets,
                    deadline,
                );
                Some((pre_probe_targets, observed))
            } else {
                None
            };
            crate::repository::with_probe_deadline(deadline.0, || {
                let capture = crate::repository::probe_recovery_capture_scoped_pinned(
                    &pinned_cwd,
                    identity,
                    &limits,
                    untracked_scope,
                )?;
                let target = crate::repository::probe_repository_pinned(
                    &pinned_cwd,
                    &target_probe_path,
                    identity,
                    crate::repository::HostTrustDecision::Trusted,
                    &[spool_ref],
                    captured_at_us,
                    &limits,
                    &[],
                    &[],
                )?;
                Ok::<_, crate::repository::RepositoryProbeError>((
                    capture,
                    target,
                    admission_lease,
                    pinned_root,
                    pre_git_targets,
                ))
            })
        })
        .await;
        if deadline.expired() {
            return Err(RecoveryError::Deadline);
        }
        let (evidence, target_probe, lease, pinned_root, pre_git_protected_targets) = evidence
            .map_err(|_| RecoveryError::Probe)?
            .map_err(|_| RecoveryError::Probe)?;
        let protected_paths = tracked_paths(&target_path, evidence.index_entries.as_deref());
        if deadline.expired() {
            return Err(RecoveryError::Deadline);
        }
        let protected_paths = protected_paths?;
        let classification = classify_recovery_command(
            &command,
            target_path.clone(),
            known_worktree_roots,
            protected_paths,
        );
        if deadline.expired() {
            return Err(RecoveryError::Deadline);
        }
        if classification.detection_status
            != evertrace_domain::repository::DestructiveDetectionStatus::Matched
            || classification.target_worktree.as_ref() != Some(&target_path)
        {
            if shell_had_matched_target
                && classification.detection_status
                    != evertrace_domain::repository::DestructiveDetectionStatus::Unsupported
            {
                return Err(RecoveryError::Probe);
            }
            return Err(RecoveryError::NotAdmitted);
        }

        let admitted = RecoveryCaptureRequest {
            recovery_capture_request_id: candidate.recovery_capture_request_id,
            request_revision_id: candidate.pending_revision_id,
            parent_request_revision_id: None,
            trigger_event_id: body.source_record_identity.as_str().to_owned(),
            repository_instance_id: source_repository_id,
            worktree_instance_id: target_worktree.worktree_instance_id,
            pre_operation_snapshot_id: None,
            command_fingerprint: classification.command_fingerprint,
            destructive_class: classification
                .destructive_class
                .ok_or(RecoveryError::NotAdmitted)?,
            untracked_capture_scope: if classification.destructive_class
                == Some(evertrace_domain::repository::DestructiveClass::GitWorktreeRemove)
            {
                evertrace_domain::repository::UntrackedCaptureScope::StandardAndIgnored
            } else {
                classification
                    .untracked_capture_scope
                    .ok_or(RecoveryError::NotAdmitted)?
            },
            detection_status: evertrace_domain::repository::DestructiveDetectionStatus::Matched,
            request_status: RecoveryRequestStatus::Pending,
            recovery_bundle_id: None,
            reason_codes: Vec::new(),
            started_at_us: body.recorded_at_us,
            finished_at_us: None,
            effective_config_hash: self.snapshot.effective_config_hash,
        };
        admitted
            .validate()
            .map_err(|_| RecoveryError::NotAdmitted)?;
        let request = admitted;
        let protected_target_paths = classification.target_paths.clone();
        let validate_result = super::capture::validate_recovery_target(
            &repository_view,
            &request,
            &target_path,
            &target_probe,
        );
        if let Err(err) = validate_result {
            if matches!(
                body.source_kind,
                evertrace_domain::evidence::EvidenceSourceKind::AgyHook
                    | evertrace_domain::evidence::EvidenceSourceKind::PiHook
            ) {
                return Err(RecoveryError::Probe);
            }
            return Err(err);
        }

        if !initial_recovery
            .state
            .requests
            .contains_key(&request.recovery_capture_request_id)
        {
            let pending_command =
                pending_request_command(candidate.pending_command_id, request.clone())?;
            self.writer
                .commit(pending_command, body.recorded_at_us)
                .await
                .map_err(|_| RecoveryError::Store)?;
        }
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let recovery_view = RecoveryCurrentView::from_snapshot(&projected)?;
        if let Some(terminal) = recovery_view
            .state
            .requests
            .get(&locator.recovery_capture_request_id)
            .filter(|request| request.request_status.is_terminal())
        {
            return ack(terminal, locator.pending_revision_id);
        }
        let capture_result = async {
            let repository_view =
                evertrace_store::repository::RepositoryCurrentView::from_snapshot(&projected)?;
            let attempt_view =
                evertrace_store::projections::AttemptCurrentView::from_snapshot(&projected)?;
            let attempt_anchor_ids = attempt_view
                .attempts
                .values()
                .filter(|attempt| {
                    attempt.repository_instance_id == Some(request.repository_instance_id)
                        && attempt
                            .worktree_instance_ids
                            .contains(&request.worktree_instance_id)
                        && attempt.lifecycle_status
                            == evertrace_domain::work::AttemptLifecycleStatus::Active
                        && matches!(
                            attempt.execution_status,
                            evertrace_domain::work::AttemptExecutionStatus::Proposed
                                | evertrace_domain::work::AttemptExecutionStatus::Active
                                | evertrace_domain::work::AttemptExecutionStatus::Interrupted
                        )
                })
                .map(|attempt| attempt.attempt_id)
                .collect::<Vec<_>>();
            let worktree = repository_view
                .worktrees
                .get(&request.worktree_instance_id)
                .ok_or(RecoveryError::PendingUnavailable)?;
            if worktree.current_path.as_deref() != target_path.to_str()
                || worktree.repository_instance_id != request.repository_instance_id
            {
                return Err(RecoveryError::PendingUnavailable);
            }
            self.capture_and_commit(CaptureAndCommitContext {
                locator: &locator,
                pending: &request,
                adapter_manifest_id: &candidate.adapter_manifest_id,
                target_path: &target_path,
                protected_target_paths,
                allow_absent_targets,
                pre_git_protected_targets,
                repository_view: &repository_view,
                recovery_view: &recovery_view,
                attempt_view: &attempt_view,
                attempt_anchor_ids,
                artifact_refs: Vec::new(),
                config_and_run_refs: Vec::new(),
                frontier: projected.frontier,
                cas: &cas,
                deadline,
                lease,
                pinned_root,
                snapshot_evidence: target_probe,
                capture_evidence: evidence,
                captured_at_us,
            })
            .await
        }
        .await;
        match capture_result {
            Ok(ack) => Ok(ack),
            Err(error @ RecoveryError::Store) => Err(error),
            Err(error) => self.commit_failed(&request).await.map_err(|commit_err| {
                if matches!(error, RecoveryError::NotAdmitted) {
                    if matches!(commit_err, RecoveryError::NotAdmitted) {
                        RecoveryError::Store
                    } else {
                        commit_err
                    }
                } else {
                    error
                }
            }),
        }
    }

    async fn commit_failed(
        &self,
        pending: &RecoveryCaptureRequest,
    ) -> Result<RecoveryTerminalAck, RecoveryError> {
        self.commit_terminal_error(
            pending,
            RecoveryRequestStatus::Failed,
            RecoveryReasonCode::DaemonCaptureFailed,
        )
        .await
    }

    async fn commit_timed_out(
        &self,
        pending: &RecoveryCaptureRequest,
    ) -> Result<RecoveryTerminalAck, RecoveryError> {
        self.commit_terminal_error(
            pending,
            RecoveryRequestStatus::TimedOut,
            RecoveryReasonCode::DeadlineExhausted,
        )
        .await
    }

    async fn commit_terminal_error(
        &self,
        pending: &RecoveryCaptureRequest,
        request_status: RecoveryRequestStatus,
        reason_code: RecoveryReasonCode,
    ) -> Result<RecoveryTerminalAck, RecoveryError> {
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let current = RecoveryCurrentView::from_snapshot(&projected)?;
        if let Some(terminal) = current.terminal_request(pending.recovery_capture_request_id) {
            return ack(terminal, pending.request_revision_id);
        }
        let terminal_request = RecoveryCaptureRequest {
            request_revision_id: evertrace_domain::revision::RevisionId::new_v7(),
            parent_request_revision_id: Some(pending.request_revision_id),
            request_status,
            reason_codes: vec![reason_code],
            finished_at_us: Some(terminal_finished_at(pending.started_at_us)),
            ..pending.clone()
        };
        let command =
            terminal_capture_command(CommandId::new_v7(), &current, terminal_request, None, None)?;
        self.writer
            .commit_if_frontier(command, current_time_us(), current.frontier)
            .await
            .map_err(|_| RecoveryError::Store)?;
        let fresh = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let fresh = RecoveryCurrentView::from_snapshot(&fresh)?;
        let terminal = fresh
            .terminal_request(pending.recovery_capture_request_id)
            .ok_or(RecoveryError::Store)?;
        ack(terminal, pending.request_revision_id)
    }

    pub async fn reconcile_pending_on_startup(&self) -> Result<(), RecoveryError> {
        loop {
            let current = {
                let facts = self
                    .writer
                    .project_current(true)
                    .await
                    .map_err(|_| RecoveryError::Store)?;
                RecoveryCurrentView::from_current(&facts)?
            };
            let Some(pending) = current
                .state
                .requests
                .values()
                .find(|request| request.request_status == RecoveryRequestStatus::Pending)
                .cloned()
            else {
                return Ok(());
            };
            let timed_out = RecoveryCaptureRequest {
                request_revision_id: evertrace_domain::revision::RevisionId::new_v7(),
                parent_request_revision_id: Some(pending.request_revision_id),
                request_status: RecoveryRequestStatus::TimedOut,
                reason_codes: vec![RecoveryReasonCode::DeadlineExhausted],
                finished_at_us: Some(terminal_finished_at(pending.started_at_us)),
                ..pending
            };
            let command =
                terminal_capture_command(CommandId::new_v7(), &current, timed_out, None, None)?;
            self.writer
                .commit_if_frontier(command, current_time_us(), current.frontier)
                .await
                .map_err(|_| RecoveryError::Store)?;
        }
    }

    async fn capture_and_commit(
        &self,
        context: CaptureAndCommitContext<'_>,
    ) -> Result<RecoveryTerminalAck, RecoveryError> {
        let maintenance_fence =
            MaintenanceFence::open(self.snapshot.data_dir().map_err(|_| RecoveryError::Cas)?)
                .map_err(|error| match error {
                    CasError::LockBusy => RecoveryError::FenceBusy,
                    _ => RecoveryError::Cas,
                })?;
        let _cas_producer = maintenance_fence.shared().map_err(|error| match error {
            CasError::LockBusy => RecoveryError::FenceBusy,
            _ => RecoveryError::Cas,
        })?;
        let CaptureAndCommitContext {
            locator,
            pending,
            adapter_manifest_id,
            target_path,
            protected_target_paths,
            allow_absent_targets,
            pre_git_protected_targets,
            repository_view,
            recovery_view,
            attempt_view,
            attempt_anchor_ids,
            artifact_refs,
            config_and_run_refs,
            frontier,
            cas,
            deadline,
            lease,
            pinned_root,
            snapshot_evidence,
            capture_evidence,
            captured_at_us,
        } = context;
        let snapshot_config = self.snapshot.clone();
        let pending_owned = pending.clone();
        let adapter_manifest_id = adapter_manifest_id.to_owned();
        let target_path = target_path.to_path_buf();
        let repository_view = repository_view.clone();
        let attempt_view = attempt_view.clone();
        let cas = cas.clone();
        let (mut prepared, _lease, pinned_root) = tokio::task::spawn_blocking(move || {
            let mut prepared = prepare_capture(PrepareCaptureContext {
                runtime: &snapshot_config,
                pending: &pending_owned,
                adapter_manifest_id: &adapter_manifest_id,
                target_path: &target_path,
                pinned_root: &pinned_root,
                protected_target_paths,
                allow_absent_targets,
                pre_git_protected_targets,
                repository_view: &repository_view,
                attempt_anchor_ids,
                artifact_refs,
                config_and_run_refs,
                cas: &cas,
                deadline,
                snapshot_evidence,
                capture_evidence,
                captured_at_us,
            })?;
            attach_attempt_anchor_claims(
                &mut prepared,
                &attempt_view,
                &pending_owned,
                &pinned_root,
                &cas,
                &snapshot_config,
                deadline,
            );
            Ok::<_, RecoveryError>((prepared, lease, pinned_root))
        })
        .await
        .map_err(|_| RecoveryError::Probe)??;
        if pinned_root.revalidate().is_err() {
            prepared.status = status_after_root_change(prepared.status);
            if let Some(bundle) = prepared.bundle.as_mut() {
                bundle.capture_status =
                    evertrace_domain::repository::RecoveryCaptureStatus::Partial;
                bundle.ordering_integrity = evertrace_domain::repository::OrderingIntegrity::Raced;
                bundle
                    .omissions
                    .push(evertrace_domain::repository::RecoveryOmission {
                        item_ref: "worktree_root_identity".into(),
                        reason:
                            evertrace_domain::repository::RecoveryOmissionReason::ConcurrentChange,
                        metadata_ref: None,
                    });
                bundle.validate().map_err(|_| RecoveryError::Probe)?;
            }
        }
        let snapshot = prepared.snapshot;
        let bundle = prepared.bundle;
        let status = prepared.status;
        let terminal = RecoveryCaptureRequest {
            request_revision_id: evertrace_domain::revision::RevisionId::new_v7(),
            parent_request_revision_id: Some(pending.request_revision_id),
            pre_operation_snapshot_id: snapshot.as_ref().map(|value| value.worktree_snapshot_id),
            request_status: status,
            recovery_bundle_id: bundle.as_ref().map(|value| value.recovery_bundle_id),
            reason_codes: vec![match status {
                RecoveryRequestStatus::Complete => RecoveryReasonCode::CaptureComplete,
                RecoveryRequestStatus::Partial => RecoveryReasonCode::CapturePartial,
                RecoveryRequestStatus::TimedOut => RecoveryReasonCode::DeadlineExhausted,
                _ => RecoveryReasonCode::NoRecoverableContent,
            }],
            finished_at_us: Some(terminal_finished_at(pending.started_at_us)),
            ..pending.clone()
        };
        let command = terminal_capture_command(
            CommandId::new_v7(),
            recovery_view,
            terminal.clone(),
            snapshot,
            bundle,
        )?;
        self.writer
            .commit_if_frontier(command, current_time_us(), frontier)
            .await
            .map_err(|_| RecoveryError::StaleCurrent)?;
        let fresh = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let view = RecoveryCurrentView::from_snapshot(&fresh)?;
        let durable = view
            .terminal_request(locator.recovery_capture_request_id)
            .ok_or(RecoveryError::StaleCurrent)?;
        let result = ack(durable, locator.pending_revision_id);
        drop(pinned_root);
        result
    }
}

fn attach_attempt_anchor_claims(
    prepared: &mut super::capture::PreparedRecoveryCapture,
    attempts: &evertrace_store::projections::AttemptCurrentView,
    pending: &RecoveryCaptureRequest,
    pinned_root: &evertrace_capture::ConfinedRoot,
    cas: &CasStore,
    runtime: &evertrace_capture::RuntimeSnapshot,
    deadline: RecoveryDeadline,
) {
    let (Some(snapshot), Some(bundle)) = (&prepared.snapshot, &mut prepared.bundle) else {
        return;
    };
    if snapshot.capture_status != evertrace_domain::repository::SnapshotCaptureStatus::Complete
        || !bundle.is_exact_patch_only_anchor_shape()
        || bundle.attempt_anchor_ids.is_empty()
    {
        return;
    }
    let diff = &bundle.tracked_diff_blob_refs[0];
    if diff.payload.redaction_spans != 0 || diff.payload.protected_secret_digest.is_some() {
        return;
    }
    let Ok(digest) = evertrace_capture::CasDigest::from_str(&diff.payload.cas_ref) else {
        return;
    };
    let Ok(patch) = cas.read(&digest) else {
        return;
    };
    let Some(relative_path) = super::patch::strict_patch_target(&patch) else {
        return;
    };
    let Ok(file) = pinned_root.read_after_owned_mutation(
        &relative_path,
        evertrace_capture::ConfinedReadLimits {
            single_file_remaining: runtime.recovery_max_bundle_bytes,
            untracked_total_remaining: runtime.recovery_max_bundle_bytes,
            bundle_remaining: runtime.recovery_max_bundle_bytes,
            deadline: deadline.0,
        },
    ) else {
        return;
    };
    let Ok(key) = evertrace_capture::DeviceKeyStore::new(runtime.device_key_dir.clone()).load()
    else {
        return;
    };
    #[cfg(unix)]
    let raw_path = {
        use std::os::unix::ffi::OsStrExt;
        relative_path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let raw_path = relative_path.to_string_lossy().as_bytes();
    let Ok(protected_path) = evertrace_capture::protect(raw_path, &key) else {
        return;
    };
    let Ok(path_ref) = super::bundle::protected_ref(&protected_path, cas) else {
        return;
    };
    let Some(captured_bytes) = bundle
        .captured_bytes
        .checked_add(path_ref.protected_length)
        .filter(|value| *value <= runtime.recovery_max_bundle_bytes)
    else {
        return;
    };
    let identity = evertrace_domain::repository::RecoveryConfinedFileIdentity {
        device: file.identity.device,
        inode: file.identity.inode,
        size: file.identity.size,
        mtime_seconds: file.identity.mtime_seconds,
        mtime_nanoseconds: file.identity.mtime_nanoseconds,
        ctime_seconds: file.identity.ctime_seconds,
        ctime_nanoseconds: file.identity.ctime_nanoseconds,
    };
    let mut claims = Vec::new();
    for attempt_id in &bundle.attempt_anchor_ids {
        let Some(attempt) = attempts.attempts.get(attempt_id) else {
            continue;
        };
        let mut competing_groups = Vec::new();
        let mut complete = true;
        for group_id in &attempt.competing_group_ids {
            let Some(group) = attempts
                .competing_groups
                .get(group_id)
                .filter(|group| group.member_attempt_ids.contains(attempt_id))
            else {
                complete = false;
                break;
            };
            competing_groups.push(evertrace_domain::repository::RecoveryCompetingGroupClaim {
                competing_group_id: *group_id,
                revision_id: group.revision_id,
                resolution_status: group.resolution_status,
            });
        }
        if complete {
            claims.push(evertrace_domain::repository::RecoveryAttemptAnchorClaim {
                attempt_id: *attempt_id,
                attempt_revision_id: attempt.revision_id,
                strategy_contract_fingerprint: attempt.strategy_contract_fingerprint,
                source_repository_instance_id: pending.repository_instance_id,
                source_worktree_instance_id: pending.worktree_instance_id,
                source_snapshot_id: snapshot.worktree_snapshot_id,
                affected_relative_path: path_ref.clone(),
                source_file_identity: identity,
                competing_groups,
            });
        }
    }
    if !claims.is_empty() && claims.iter().all(|claim| claim.validate().is_ok()) {
        bundle.attempt_anchor_claims = claims;
        bundle.captured_bytes = captured_bytes;
    }
}

const fn status_after_root_change(status: RecoveryRequestStatus) -> RecoveryRequestStatus {
    match status {
        RecoveryRequestStatus::Complete | RecoveryRequestStatus::Skipped => {
            RecoveryRequestStatus::Partial
        }
        RecoveryRequestStatus::Pending
        | RecoveryRequestStatus::Partial
        | RecoveryRequestStatus::TimedOut
        | RecoveryRequestStatus::Failed => status,
    }
}
fn ack(
    request: &RecoveryCaptureRequest,
    pending_revision_id: evertrace_domain::revision::RevisionId,
) -> Result<RecoveryTerminalAck, RecoveryError> {
    if !request.request_status.is_terminal()
        || request.parent_request_revision_id != Some(pending_revision_id)
    {
        return Err(RecoveryError::StaleCurrent);
    }
    Ok(RecoveryTerminalAck {
        recovery_capture_request_id: request.recovery_capture_request_id,
        pending_revision_id,
        terminal_revision_id: request.request_revision_id,
        status: request.request_status,
        recovery_bundle_id: request.recovery_bundle_id,
    })
}

pub(super) fn current_time_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .unwrap_or(0)
}

fn terminal_finished_at(started_at_us: i64) -> i64 {
    current_time_us().max(started_at_us)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_lease_remains_exclusive_until_owner_drop_and_unwinds_safely() {
        let fenced = Arc::new(Mutex::new(BTreeSet::new()));
        let worktree_id = evertrace_domain::ids::WorktreeId::new_v7();
        let lease = RecoveryFenceLease::acquire(Arc::clone(&fenced), worktree_id).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            lease
        });
        ready_rx.recv().unwrap();
        assert!(matches!(
            RecoveryFenceLease::acquire(Arc::clone(&fenced), worktree_id),
            Err(RecoveryError::FenceBusy)
        ));
        release_tx.send(()).unwrap();
        let lease = worker.join().unwrap();
        assert!(matches!(
            RecoveryFenceLease::acquire(Arc::clone(&fenced), worktree_id),
            Err(RecoveryError::FenceBusy)
        ));
        let unwind = std::panic::catch_unwind(|| {
            let _owned_until_unwind = lease;
            panic!("lease lifetime probe");
        });
        assert!(unwind.is_err());
        let reacquired = RecoveryFenceLease::acquire(Arc::clone(&fenced), worktree_id).unwrap();
        drop(reacquired);
        assert!(fenced.lock().unwrap().is_empty());
    }

    #[test]
    fn terminal_status_gives_deadline_precedence_without_sleeping() {
        assert_eq!(
            super::super::capture::recovery_terminal_status(true, None),
            RecoveryRequestStatus::TimedOut
        );
        assert_eq!(
            super::super::capture::recovery_terminal_status(false, None),
            RecoveryRequestStatus::Skipped
        );
        assert_eq!(
            status_after_root_change(RecoveryRequestStatus::TimedOut),
            RecoveryRequestStatus::TimedOut
        );
        assert_eq!(
            status_after_root_change(RecoveryRequestStatus::Failed),
            RecoveryRequestStatus::Failed
        );
        assert_eq!(
            status_after_root_change(RecoveryRequestStatus::Complete),
            RecoveryRequestStatus::Partial
        );
        let future_start = current_time_us().saturating_add(1_000_000);
        assert_eq!(terminal_finished_at(future_start), future_start);
    }

    #[test]
    fn agy_barrier_parses_and_classifies_run_command_mutations_and_ignores_readonly() {
        use evertrace_domain::repository::{DestructiveClass, DestructiveDetectionStatus};
        use std::path::PathBuf;

        let worktree = PathBuf::from("/workspace/repo");
        let observed_cwd = "/workspace/repo/src";

        let parse_agy = |raw: &str| {
            parse_barrier_payload(
                evertrace_domain::evidence::EvidenceSourceKind::AgyHook,
                raw,
                observed_cwd,
            )
        };

        let reset_raw = serde_json::json!({
            "cwd": observed_cwd,
            "toolCall": {
                "id": "call-1",
                "name": "run_command",
                "args": { "CommandLine": "git reset --hard HEAD~1" }
            }
        })
        .to_string();
        let reset_cmd = parse_agy(&reset_raw).unwrap();
        assert_eq!(reset_cmd.cwd(), observed_cwd);
        let reset_cls = classify_recovery_command(
            &reset_cmd,
            worktree.clone(),
            vec![worktree.clone()],
            Vec::new(),
        );
        assert_eq!(
            reset_cls.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(
            reset_cls.destructive_class,
            Some(DestructiveClass::GitResetHard)
        );
        assert_eq!(reset_cls.target_worktree, Some(worktree.clone()));

        for tool in ["write_file", "edit_file"] {
            let mut_raw = serde_json::json!({
                "cwd": observed_cwd,
                "toolCall": {
                    "id": "call-2",
                    "name": tool,
                    "args": { "Path": "/workspace/repo/src/lib.rs" }
                }
            })
            .to_string();
            let cmd = parse_agy(&mut_raw).unwrap();
            let cls = classify_recovery_command(
                &cmd,
                worktree.clone(),
                vec![worktree.clone()],
                Vec::new(),
            );
            assert_eq!(cls.detection_status, DestructiveDetectionStatus::Matched);
            assert_eq!(
                cls.destructive_class,
                Some(DestructiveClass::UnclassifiedToolMutation)
            );
            assert_eq!(cls.target_worktree, Some(worktree.clone()));
        }

        for readonly in [
            serde_json::json!({
                "cwd": observed_cwd,
                "toolCall": { "id": "c3", "name": "read_file", "args": { "Path": "/workspace/repo/a" } }
            }),
            serde_json::json!({
                "cwd": observed_cwd,
                "toolCall": {
                    "id": "c4",
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "evertrace_memory", "ToolName": "evertrace" }
                }
            }),
            serde_json::json!({
                "cwd": observed_cwd,
                "toolCall": {
                    "id": "c5",
                    "name": "mcp_evertrace_memory_evertrace",
                    "args": { "action": "search" }
                }
            }),
        ] {
            assert!(parse_agy(&readonly.to_string()).is_none());
        }

        // Missing Path on write_file fails closed.
        let missing_path = serde_json::json!({
            "cwd": "/elsewhere/other",
            "toolCall": { "id": "c6a", "name": "write_file", "args": {} }
        })
        .to_string();
        assert!(parse_agy(&missing_path).is_none());

        // Cross-worktree edit_file carries its Path target so worktree B is matched, not cwd's worktree A.
        let cross_worktree = serde_json::json!({
            "cwd": observed_cwd,
            "toolCall": {
                "id": "c6b",
                "name": "edit_file",
                "args": { "Path": "/workspace/repo-b/src/main.rs" }
            }
        })
        .to_string();
        let cross_cmd = parse_agy(&cross_worktree).unwrap();
        assert_eq!(
            cross_cmd.agy_file_target(),
            Some(std::path::Path::new("/workspace/repo-b/src/main.rs"))
        );
        let worktree_b = PathBuf::from("/workspace/repo-b");
        let cross_cls = classify_recovery_command(
            &cross_cmd,
            worktree_b.clone(),
            vec![worktree.clone(), worktree_b.clone()],
            Vec::new(),
        );
        assert_eq!(
            cross_cls.detection_status,
            DestructiveDetectionStatus::Matched
        );
        assert_eq!(cross_cls.target_worktree, Some(worktree_b));

        // write_file targeting a path outside worktree classifies as Unknown against that worktree.
        let outside = serde_json::json!({
            "cwd": "/elsewhere/other",
            "toolCall": {
                "id": "c6",
                "name": "write_file",
                "args": { "Path": "/elsewhere/other/out.txt" }
            }
        })
        .to_string();
        let outside_cmd = parse_agy(&outside).unwrap();
        assert_ne!(outside_cmd.cwd(), observed_cwd);
        let outside_cls =
            classify_recovery_command(&outside_cmd, worktree.clone(), vec![worktree], Vec::new());
        assert_eq!(
            outside_cls.detection_status,
            DestructiveDetectionStatus::Unknown
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_deadline_after_spool_capture_returns_deadline_error() {
        use evertrace_capture::{
            CaptureRecordInput, CasStore, DeviceKeyStore, DurableSpool, RecoveryGateMode,
            RecoveryPreflightCandidate, RecoverySnapshotSettings, RuntimeSnapshot, SpoolLimits,
            decode_record_body, encode_record_body, prepare_direct_record,
        };
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
                HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceRevisionMode,
                SourceRole,
            },
            ids::{CommandId, RecoveryCaptureRequestId, RepositoryId, WorktreeId},
            repository::{
                FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
                RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
            revision::RevisionId,
        };
        use evertrace_store::{
            EventScope, JournalCommand, JournalEventDraft, JournalPayload, JournalWriter,
            SourceKind,
        };
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "evertrace-barrier-deadline-{}",
            RevisionId::new_v7()
        ));
        let data = root.join("data");
        let worktree = root.join("worktree");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(worktree.join(".git")).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&worktree, std::fs::Permissions::from_mode(0o700)).unwrap();

        let snapshot = RuntimeSnapshot::for_data_dir(
            &data,
            1,
            SpoolLimits {
                high_watermark_bytes: 1 << 20,
                low_watermark_bytes: 1,
                max_main_files: 4,
                emergency_slots: 1,
            },
            RecoverySnapshotSettings {
                gate: RecoveryGateMode::Active,
                preflight_timeout_ms: 10_000,
                effective_config_hash: [7; 32],
                adapter_manifest_id: Some("adapter-s16".into()),
                classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
                max_bundle_bytes: 4 << 20,
                max_untracked_file_bytes: 1 << 20,
                max_untracked_total_bytes: 2 << 20,
                recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
                recall_cue_adapter_manifest_id: None,
            },
        )
        .unwrap();

        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let request_id = RecoveryCaptureRequestId::new_v7();
        let pending_revision_id = RevisionId::new_v7();
        let worktree_str = worktree.to_string_lossy().into_owned();
        let spool_record_id = "expired-barrier-record".to_owned();

        let key = DeviceKeyStore::new(snapshot.device_key_dir.clone())
            .load_or_create()
            .unwrap();
        let cas = CasStore::open(snapshot.cas_dir.clone()).unwrap();
        let input = CaptureRecordInput {
            source_local_evidence: None,
            spool_record_id: Some(spool_record_id.clone()),
            source_observation_id_hint: None,
            source_instance_id: "source-s16".into(),
            source_revision: "revision-1".into(),
            source_record_identity: Some("pretool-deadline-1".into()),
            identity_strength: Some(IdentityStrength::StableNative),
            source_kind: EvidenceSourceKind::CodexHook,
            identity_domain: "codex-hook-v1".into(),
            source_ref: "source-s16".into(),
            session_ref: "session-s16".into(),
            turn_ref: Some("turn-s16".into()),
            tool_ref: Some("tool-s16".into()),
            source_sequence: 1,
            source_sequence_origin: None,
            task_id: None,
            repository_instance_id: Some(repo_id.to_string()),
            worktree_instance_id: Some(wt_id.to_string()),
            source_byte_range: None,
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::Intent,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Intent,
                field_provenance: Vec::new(),
                adapter_manifest_ref: "adapter-s16".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
            lifecycle: None,
            unsupported_record_classification: None,
            source_role: SourceRole::Tool,
            content_trust: ContentTrust::Observed,
            capture_completeness: CaptureCompleteness::Partial,
            surface_eligible: true,
            adapter_revision: 1,
            adapter_manifest_ref: "adapter-s16".into(),
            eligible_event_manifest_ref: "eligible-s16".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            event_time_us: Some(10),
            event_time_provenance: None,
            raw_payload: serde_json::to_vec(&serde_json::json!({
                "program": "git",
                "args": ["reset", "--hard"],
                "cwd": worktree_str,
            }))
            .unwrap(),
        };
        let mut spool_record =
            prepare_direct_record(&snapshot, &cas, &key, input, CommandId::new_v7()).unwrap();
        let mut body = decode_record_body(&spool_record.record_body).unwrap();
        body.recorded_at_us = current_time_us().saturating_sub(60_000_000).max(10);
        body.event_time_us = 10;
        body.recovery_preflight = Some(RecoveryPreflightCandidate {
            pending_command_id: CommandId::new_v7(),
            recovery_capture_request_id: request_id,
            pending_revision_id,
            observed_cwd: worktree_str.clone(),
            classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
            adapter_manifest_id: "adapter-s16".into(),
        });
        spool_record.record_body = encode_record_body(&body).unwrap();
        let (mut spool, _) =
            DurableSpool::open(snapshot.spool_dir.clone(), snapshot.spool_limits().unwrap())
                .unwrap();
        spool.append(&spool_record).unwrap();
        drop(spool);

        let obs = |value: &str, evidence: &str| PathObservation {
            path: value.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec![evidence.into()],
        };
        let repository = RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id: repo_id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: worktree_str.clone(),
            path_history: vec![obs(&worktree_str, "repo-path")],
            git_common_dir_path: Some(format!("{worktree_str}/.git")),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 1,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["repo-identity".into()],
            recorded_at_us: 1,
        };
        let worktree_instance = WorktreeInstance {
            worktree_instance_id: wt_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo_id,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(worktree_str.clone()),
            path_history: vec![obs(&worktree_str, "worktree-path")],
            git_admin_path_history: vec![obs(&format!("{worktree_str}/.git"), "worktree-admin")],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "worktree-created".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let event = |payload| JournalEventDraft {
            occurred_at_us: 1,
            source_kind: SourceKind::System,
            scope: EventScope {
                repository_id: Some(repo_id.to_string()),
                worktree_id: Some(wt_id.to_string()),
                ..EventScope::default()
            },
            causation_id: None,
            correlation_id: None,
            effective_config_hash: [7; 32],
            algorithm_revision: "s16-deadline-test".into(),
            payload,
        };
        let seed_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                event(JournalPayload::RepositoryInstanceRecorded(Box::new(
                    repository,
                ))),
                event(JournalPayload::WorktreeInstanceRecorded(Box::new(
                    worktree_instance,
                ))),
            ],
        )
        .unwrap();

        let mut writer = JournalWriter::open(&data).await.unwrap();
        writer.commit(&seed_cmd, 1).await.unwrap();
        let (handle, task) = crate::spawn_writer(writer, 8).unwrap();
        let service = RecoveryBarrierService::new(snapshot, handle.clone());

        let result = service
            .handle(RecoveryBarrierLocator {
                spool_record_id,
                recovery_capture_request_id: request_id,
                pending_revision_id,
            })
            .await;
        assert_eq!(result, Err(RecoveryError::Deadline));

        handle.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
