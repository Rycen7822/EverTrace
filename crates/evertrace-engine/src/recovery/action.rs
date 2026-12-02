use std::os::unix::process::ExitStatusExt;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use evertrace_capture::{CasDigest, CasStore, ConfinedFile, ConfinedReadLimits, ConfinedRoot};
use evertrace_domain::{
    ids::{CasId, CommandId, RecoveryApplicationId, RecoveryBundleId, RequestId, WorktreeId},
    repository::{
        OrderingIntegrity, RecoveryApplication, RecoveryApplicationKind, RecoveryApplicationStatus,
        RecoveryCaptureStatus, RecoveryInputDeliveryKind, RecoveryInputDeliveryState,
        RecoveryVerificationOutcome, SnapshotCaptureStatus, WorktreeLifecycle,
    },
    revision::RevisionId,
};
use evertrace_store::{
    JournalCommand, JournalEventDraft, JournalPayload, projections::RecoveryCurrentView,
    repository::RepositoryCurrentView,
};

use super::{
    RecoveryError,
    barrier::{RecoveryMutationFence, current_time_us},
    patch::strict_patch_target,
};
use crate::{WriterHandle, repository};

const ACTION_ALGORITHM_REVISION: &str = "s17_supervised_patch_v1";
const OUTPUT_LIMIT: usize = 16 << 10;
const POLL_INTERVAL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryUnsupportedReason {
    UnsupportedApplicationKind,
    AmbiguousPatchContent,
    UnsupportedPatchShape,
    RedactedContent,
    IncompleteBundle,
    TargetUnavailable,
    PatchPreflightFailed,
    PhysicalPreflightUnavailable,
    PhysicalPreflightRaced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryRequest {
    pub request_id: RequestId,
    pub recovery_bundle_id: RecoveryBundleId,
    pub target_worktree_instance_id: WorktreeId,
    pub application_kind: RecoveryApplicationKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryActionOutcome {
    Application {
        recovery_application_id: RecoveryApplicationId,
        application_status: RecoveryApplicationStatus,
        replayed: bool,
    },
    Unsupported(RecoveryUnsupportedReason),
}

#[derive(Clone)]
pub struct RecoveryActionService {
    snapshot: evertrace_capture::RuntimeSnapshot,
    writer: WriterHandle,
    fence: RecoveryMutationFence,
    custody: Arc<ActionCustody>,
    report: Option<Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>>,
}

struct ActionCustody {
    shutting_down: AtomicBool,
    active: AtomicUsize,
    cancelled: Arc<AtomicBool>,
    active_tx: tokio::sync::watch::Sender<usize>,
}

impl Default for ActionCustody {
    fn default() -> Self {
        let (active_tx, _) = tokio::sync::watch::channel(0);
        Self {
            shutting_down: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            cancelled: Arc::new(AtomicBool::new(false)),
            active_tx,
        }
    }
}

impl ActionCustody {
    fn register(&self) -> bool {
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.active_tx.send_replace(active);
        if self.shutting_down.load(Ordering::Acquire) {
            self.finish();
            return false;
        }
        true
    }

    fn finish(&self) {
        let previous = self.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0);
        self.active_tx.send_replace(previous.saturating_sub(1));
    }

    async fn shutdown_and_drain(&self) {
        let mut active_rx = self.active_tx.subscribe();
        self.shutting_down.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
        while *active_rx.borrow_and_update() != 0 {
            if active_rx.changed().await.is_err() {
                break;
            }
        }
    }

    fn resume(&self) -> bool {
        if self.active.load(Ordering::Acquire) != 0 {
            return false;
        }
        self.cancelled.store(false, Ordering::Release);
        self.shutting_down.store(false, Ordering::Release);
        true
    }
}

struct ActiveAction(Arc<ActionCustody>);

impl Drop for ActiveAction {
    fn drop(&mut self) {
        self.0.finish();
    }
}

struct PreparedPatch {
    application_id: RecoveryApplicationId,
    bundle_id: RecoveryBundleId,
    target_worktree_id: WorktreeId,
    pre_snapshot_id: evertrace_domain::ids::WorktreeSnapshotId,
    selected_cas_id: CasId,
    patch: Vec<u8>,
    logical_root: PathBuf,
    pinned_root: ConfinedRoot,
    pinned_cwd: PathBuf,
    repository_id: evertrace_domain::ids::RepositoryId,
    affected_relative_path: PathBuf,
    affected_prestate: ConfinedFile,
    affected_git_prestate: repository::AffectedPathGitProof,
    relevant_attempt_anchor_ids: Vec<evertrace_domain::ids::AttemptId>,
    attempt_anchor_claims: Vec<evertrace_domain::repository::RecoveryAttemptAnchorClaim>,
    created_at_us: i64,
}

impl RecoveryActionService {
    pub fn for_config(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
    ) -> Result<Self, crate::ConfigReloadError> {
        let mut operation = self.clone();
        operation.snapshot = crate::config_reload::operation_runtime(&self.snapshot, config)?;
        Ok(operation)
    }

    pub fn new(
        snapshot: evertrace_capture::RuntimeSnapshot,
        writer: WriterHandle,
        fence: RecoveryMutationFence,
    ) -> Self {
        Self {
            snapshot,
            writer,
            fence,
            custody: Arc::new(ActionCustody::default()),
            report: None,
        }
    }

    pub fn with_session_report(
        mut self,
        report: Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Self {
        self.report = Some(report);
        self
    }

    pub async fn handle(
        &self,
        request: RecoveryRequest,
    ) -> Result<RecoveryActionOutcome, RecoveryError> {
        if !self.custody.register() {
            return Err(RecoveryError::GateInactive);
        }
        let service = self.clone();
        let custody = Arc::clone(&self.custody);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _active = ActiveAction(custody);
            let result = service.execute_once(request).await;
            let _ = result_tx.send(result);
        });
        result_rx.await.map_err(|_| RecoveryError::Probe)?
    }

    pub async fn shutdown_and_drain(&self) {
        self.custody.shutdown_and_drain().await;
    }

    pub async fn quiesce_and_drain(&self) {
        self.custody.shutdown_and_drain().await;
    }

    pub fn resume_after_quiesce(&self) -> bool {
        self.custody.resume()
    }

    pub async fn reconcile_pending_on_startup(&self) -> Result<(), RecoveryError> {
        Ok(())
    }

    async fn repository_allowed(
        &self,
        repository_id: evertrace_domain::ids::RepositoryId,
    ) -> Result<bool, RecoveryError> {
        let report = match &self.report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        crate::repository::blocked_repositories(
            &self.writer,
            [repository_id].into_iter().collect(),
            report.as_ref(),
            self.snapshot.effective_config_hash,
        )
        .await
        .map(|blocked| blocked.is_empty())
        .map_err(|_| RecoveryError::Store)
    }

    async fn execute_once(
        &self,
        request: RecoveryRequest,
    ) -> Result<RecoveryActionOutcome, RecoveryError> {
        if self.snapshot.recovery_gate != evertrace_capture::RecoveryGateMode::Active {
            return Err(RecoveryError::GateInactive);
        }
        let application_id = RecoveryApplicationId::from_uuid(request.request_id.as_uuid())
            .map_err(|_| RecoveryError::InvalidInput)?;
        if let Some(outcome) = self.replay_outcome(application_id, &request).await? {
            return Ok(outcome);
        }
        if request.application_kind != RecoveryApplicationKind::Patch {
            return Ok(RecoveryActionOutcome::Unsupported(
                RecoveryUnsupportedReason::UnsupportedApplicationKind,
            ));
        }
        let _lease = self.fence.acquire(request.target_worktree_instance_id)?;
        let deadline = Instant::now()
            + Duration::from_millis(u64::from(self.snapshot.recovery_preflight_timeout_ms));
        let prepared = match self
            .prepare_patch(&request, application_id, deadline)
            .await?
        {
            Ok(value) => value,
            Err(reason) => return Ok(RecoveryActionOutcome::Unsupported(reason)),
        };
        let admitted = admitted_application(&prepared, request.request_id)?;
        prepared
            .pinned_root
            .revalidate()
            .map_err(|_| RecoveryError::Probe)?;
        if self.action_expired(deadline) {
            return Err(RecoveryError::Deadline);
        }
        let command = application_command(
            CommandId::from_uuid(request.request_id.as_uuid())
                .map_err(|_| RecoveryError::InvalidInput)?,
            &admitted,
            self.snapshot.effective_config_hash,
        )?;
        let committed = self
            .writer
            .commit(command, admitted.created_at_us)
            .await
            .map_err(|_| RecoveryError::Store)?;
        if committed.replayed {
            return self
                .replay_outcome(application_id, &request)
                .await?
                .ok_or(RecoveryError::Store);
        }
        if self.action_expired(deadline)
            || !self.repository_allowed(prepared.repository_id).await?
            || self
                .affected_git_proof(
                    &prepared.pinned_root,
                    &prepared.affected_relative_path,
                    deadline,
                )
                .await?
                .as_ref()
                != Some(&prepared.affected_git_prestate)
            || prepared.pinned_root.revalidate().is_err()
            || read_affected_file(
                &prepared.pinned_root,
                &prepared.affected_relative_path,
                deadline,
                self.snapshot.recovery_max_bundle_bytes,
            )
            .as_ref()
                != Ok(&prepared.affected_prestate)
        {
            return Ok(RecoveryActionOutcome::Application {
                recovery_application_id: admitted.recovery_application_id,
                application_status: RecoveryApplicationStatus::Unknown,
                replayed: false,
            });
        }

        let (supervisor_tx, supervisor_rx) = tokio::sync::oneshot::channel();
        let cancellation = Arc::clone(&self.custody.cancelled);
        thread::Builder::new()
            .name("evertrace-recovery-patch".into())
            .spawn(move || {
                let execution = run_git_apply(
                    &prepared.pinned_cwd,
                    &prepared.patch,
                    PatchMode::Apply,
                    deadline,
                    &cancellation,
                );
                let _ = supervisor_tx.send((prepared, _lease, execution));
            })
            .map_err(|_| RecoveryError::Probe)?;
        let (prepared, _lease, execution) =
            supervisor_rx.await.map_err(|_| RecoveryError::Probe)?;
        let execution = execution?;

        let affected_before_post = read_affected_file_after_mutation(
            &prepared.pinned_root,
            &prepared.affected_relative_path,
            deadline,
            self.snapshot.recovery_max_bundle_bytes,
        )
        .ok();
        let post_snapshot = self
            .capture_post_snapshot(&prepared, request.target_worktree_instance_id, deadline)
            .await
            .ok()
            .flatten();
        let affected_after_post = read_affected_file_after_mutation(
            &prepared.pinned_root,
            &prepared.affected_relative_path,
            deadline,
            self.snapshot.recovery_max_bundle_bytes,
        )
        .ok();
        let stable_post = affected_before_post
            .zip(affected_after_post)
            .filter(|(before, after)| before == after)
            .filter(|_| prepared.pinned_root.revalidate_stable().is_ok());
        let post_snapshot = match (post_snapshot, stable_post) {
            (Some(snapshot), Some(_)) => Some(snapshot),
            _ => None,
        };
        let verification = post_snapshot.and_then(|_| {
            verify_patch_outcome(&prepared, execution, deadline, &self.custody.cancelled)
                .ok()
                .flatten()
        });
        let application_status = match (verification, post_snapshot) {
            (Some(RecoveryVerificationOutcome::Applied), Some(post_id))
                if post_id != admitted.pre_application_snapshot_id =>
            {
                RecoveryApplicationStatus::Applied
            }
            (Some(RecoveryVerificationOutcome::NotApplied), _) => RecoveryApplicationStatus::Failed,
            _ => RecoveryApplicationStatus::Unknown,
        };
        let terminal = RecoveryApplication {
            revision_id: RevisionId::new_v7(),
            parent_revision_id: Some(admitted.revision_id),
            post_application_snapshot_id: post_snapshot,
            input_delivery_state: RecoveryInputDeliveryState::Delivered,
            application_status,
            created_at_us: current_time_us().max(admitted.created_at_us),
            ..admitted.clone()
        };
        terminal.validate().map_err(|_| RecoveryError::Store)?;
        let terminal_command = application_command(
            CommandId::new_v7(),
            &terminal,
            self.snapshot.effective_config_hash,
        )?;
        self.writer
            .commit(terminal_command, terminal.created_at_us)
            .await
            .map_err(|_| RecoveryError::Store)?;
        Ok(RecoveryActionOutcome::Application {
            recovery_application_id: terminal.recovery_application_id,
            application_status: terminal.application_status,
            replayed: false,
        })
    }

    async fn replay_outcome(
        &self,
        application_id: RecoveryApplicationId,
        request: &RecoveryRequest,
    ) -> Result<Option<RecoveryActionOutcome>, RecoveryError> {
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let view = RecoveryCurrentView::from_snapshot(&projected)?;
        let Some(application) = view.state.applications.get(&application_id).cloned() else {
            return Ok(None);
        };
        if application.recovery_bundle_id != request.recovery_bundle_id
            || application.target_worktree_instance_id != request.target_worktree_instance_id
            || application.application_kind != request.application_kind
        {
            return Err(RecoveryError::InvalidSuccessor);
        }
        Ok(Some(RecoveryActionOutcome::Application {
            recovery_application_id: application_id,
            application_status: application.application_status,
            replayed: true,
        }))
    }

    async fn prepare_patch(
        &self,
        request: &RecoveryRequest,
        application_id: RecoveryApplicationId,
        deadline: Instant,
    ) -> Result<Result<PreparedPatch, RecoveryUnsupportedReason>, RecoveryError> {
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let recovery = RecoveryCurrentView::from_snapshot(&projected)?;
        let repository = RepositoryCurrentView::from_snapshot(&projected)?;
        let Some(bundle) = recovery.state.bundles.get(&request.recovery_bundle_id) else {
            return Ok(Err(RecoveryUnsupportedReason::IncompleteBundle));
        };
        if bundle.capture_status != RecoveryCaptureStatus::Complete
            || bundle.ordering_integrity != OrderingIntegrity::Complete
            || !bundle.omissions.is_empty()
        {
            return Ok(Err(RecoveryUnsupportedReason::IncompleteBundle));
        }
        let patches = bundle
            .tracked_diff_blob_refs
            .iter()
            .filter(|value| value.item_ref == "git:tracked_diff")
            .collect::<Vec<_>>();
        if patches.len() != 1 || bundle.tracked_diff_blob_refs.len() != 1 {
            return Ok(Err(RecoveryUnsupportedReason::AmbiguousPatchContent));
        }
        let selected = patches[0];
        if selected.payload.redaction_spans != 0
            || selected.payload.protected_secret_digest.is_some()
            || selected.payload.protected_length != selected.payload.original_length
            || selected.protected_relative_path.is_some()
        {
            return Ok(Err(RecoveryUnsupportedReason::RedactedContent));
        }
        let Some(target) = repository
            .worktrees
            .get(&request.target_worktree_instance_id)
        else {
            return Ok(Err(RecoveryUnsupportedReason::TargetUnavailable));
        };
        let Some(source) = repository
            .worktrees
            .get(&bundle.source_worktree_instance_id)
        else {
            return Ok(Err(RecoveryUnsupportedReason::TargetUnavailable));
        };
        let Some(logical_root) = target.current_path.as_deref().map(PathBuf::from) else {
            return Ok(Err(RecoveryUnsupportedReason::TargetUnavailable));
        };
        if target.lifecycle != WorktreeLifecycle::Active
            || target.repository_instance_id != source.repository_instance_id
            || !self
                .repository_allowed(target.repository_instance_id)
                .await?
        {
            return Ok(Err(RecoveryUnsupportedReason::TargetUnavailable));
        }
        let pinned_root =
            ConfinedRoot::open_owned_private(&logical_root).map_err(|_| RecoveryError::Probe)?;
        let pinned_cwd = pinned_root
            .proc_cwd_path()
            .map_err(|_| RecoveryError::Probe)?;
        let pre_snapshot_id = match self
            .refresh_pinned_target(
                request.target_worktree_instance_id,
                target.repository_instance_id,
                &logical_root,
                &pinned_root,
                deadline,
            )
            .await?
        {
            Ok(id) => id,
            Err(reason) => return Ok(Err(reason)),
        };
        let cas = CasStore::open(self.snapshot.cas_dir.clone()).map_err(|_| RecoveryError::Cas)?;
        let digest = CasDigest::from_str(&selected.payload.cas_ref)
            .map_err(|_| RecoveryError::InvalidInput)?;
        let patch = cas.read(&digest).map_err(|_| RecoveryError::Cas)?;
        if self.action_expired(deadline) {
            return Err(RecoveryError::Deadline);
        }
        if u64::try_from(patch.len()).ok() != Some(selected.payload.original_length) {
            return Err(RecoveryError::InvalidInput);
        }
        let Some(affected_relative_path) = strict_patch_target(&patch) else {
            return Ok(Err(RecoveryUnsupportedReason::UnsupportedPatchShape));
        };
        let Ok(affected_before) = read_affected_file(
            &pinned_root,
            &affected_relative_path,
            deadline,
            self.snapshot.recovery_max_bundle_bytes,
        ) else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        };
        let Some(affected_git_before) = self
            .affected_git_proof(&pinned_root, &affected_relative_path, deadline)
            .await?
        else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        };
        let prepared_cwd = pinned_cwd.clone();
        let checked_patch = patch.clone();
        let cancellation = Arc::clone(&self.custody.cancelled);
        let check = tokio::task::spawn_blocking(move || {
            run_git_apply(
                &pinned_cwd,
                &checked_patch,
                PatchMode::Check,
                deadline,
                &cancellation,
            )
        })
        .await
        .map_err(|_| RecoveryError::Probe)??;
        if !check.success || check.timed_out || check.truncated || check.io_error {
            return Ok(Err(RecoveryUnsupportedReason::PatchPreflightFailed));
        }
        let Ok(affected_after) = read_affected_file(
            &pinned_root,
            &affected_relative_path,
            deadline,
            self.snapshot.recovery_max_bundle_bytes,
        ) else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightRaced));
        };
        if affected_before != affected_after {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightRaced));
        }
        let Some(affected_git_after) = self
            .affected_git_proof(&pinned_root, &affected_relative_path, deadline)
            .await?
        else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightRaced));
        };
        if affected_git_before != affected_git_after {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightRaced));
        }
        pinned_root.revalidate().map_err(|_| RecoveryError::Probe)?;
        let selected_cas_id = cas_id(&selected.payload.cas_ref)?;
        Ok(Ok(PreparedPatch {
            application_id,
            bundle_id: request.recovery_bundle_id,
            target_worktree_id: request.target_worktree_instance_id,
            pre_snapshot_id,
            selected_cas_id,
            patch,
            logical_root,
            pinned_root,
            pinned_cwd: prepared_cwd,
            repository_id: target.repository_instance_id,
            affected_relative_path,
            affected_prestate: affected_before,
            affected_git_prestate: affected_git_before,
            relevant_attempt_anchor_ids: bundle.attempt_anchor_ids.clone(),
            attempt_anchor_claims: bundle.attempt_anchor_claims.clone(),
            created_at_us: current_time_us().max(bundle.captured_at_us),
        }))
    }

    async fn affected_git_proof(
        &self,
        pinned_root: &ConfinedRoot,
        relative_path: &Path,
        deadline: Instant,
    ) -> Result<Option<repository::AffectedPathGitProof>, RecoveryError> {
        if self.action_expired(deadline) {
            return Ok(None);
        }
        let cwd = pinned_root
            .proc_cwd_path()
            .map_err(|_| RecoveryError::Probe)?;
        let relative_path = relative_path.to_path_buf();
        let identity = evertrace_domain::repository::FilesystemIdentity {
            device: pinned_root.identity().device,
            inode: pinned_root.identity().inode,
        };
        let limits = self.probe_limits(deadline);
        let value = tokio::task::spawn_blocking(move || {
            repository::probe_affected_path_git_proof_pinned(
                &cwd,
                identity,
                &relative_path,
                &limits,
            )
        })
        .await
        .map_err(|_| RecoveryError::Probe)?
        .map_err(|_| RecoveryError::Probe)?;
        if self.action_expired(deadline) {
            return Ok(None);
        }
        Ok(value)
    }

    async fn refresh_pinned_target(
        &self,
        worktree_id: WorktreeId,
        repository_id: evertrace_domain::ids::RepositoryId,
        logical_root: &Path,
        pinned_root: &ConfinedRoot,
        deadline: Instant,
    ) -> Result<
        Result<evertrace_domain::ids::WorktreeSnapshotId, RecoveryUnsupportedReason>,
        RecoveryError,
    > {
        if self.action_expired(deadline) || pinned_root.revalidate().is_err() {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        }
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let view = RepositoryCurrentView::from_snapshot(&projected)?;
        let known_admin = view.known_admin_paths();
        let known_heads = view
            .snapshots
            .values()
            .filter_map(|snapshot| snapshot.head_oid.as_deref())
            .filter_map(|value| repository::GitOid::parse(value).ok())
            .collect::<Vec<_>>();
        let evidence_ref = format!("recovery-preflight:{worktree_id}");
        let limits = self.probe_limits(deadline);
        let mut evidence = repository::probe_repository_pinned(
            &pinned_root
                .proc_cwd_path()
                .map_err(|_| RecoveryError::Probe)?,
            logical_root,
            evertrace_domain::repository::FilesystemIdentity {
                device: pinned_root.identity().device,
                inode: pinned_root.identity().inode,
            },
            repository::HostTrustDecision::Trusted,
            &[evidence_ref],
            current_time_us(),
            &limits,
            &known_admin,
            &known_heads,
        )
        .map_err(|_| RecoveryError::Probe)?;
        if evidence.unavailable_reason.is_some() || !evidence.omissions.is_empty() {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        }
        if let (Some(root), Some(git_dir)) =
            (evidence.worktree_root.as_deref(), evidence.git_dir.clone())
        {
            let Some(candidate) = evidence
                .worktree_entries
                .iter_mut()
                .find(|entry| entry.path == root)
            else {
                return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
            };
            if candidate.gitdir.is_none() {
                candidate.gitdir = Some(git_dir);
            }
        }
        let resolution = repository::resolve_repository(&repository::RepositoryResolveInput {
            view: &view,
            evidence: &evidence,
            derived_from_hint: None,
        })
        .map_err(|_| RecoveryError::Probe)?;
        if matches!(
            resolution.kind,
            Some(
                repository::ResolutionKind::Create
                    | repository::ResolutionKind::Correction
                    | repository::ResolutionKind::Ambiguous
                    | repository::ResolutionKind::Unavailable
            )
        ) || resolution.repositories.iter().any(|value| {
            value.repository_id != repository_id
                || !view.repositories.contains_key(&value.repository_id)
        }) || resolution
            .worktrees
            .iter()
            .any(|value| !view.worktrees.contains_key(&value.worktree_instance_id))
        {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        }
        let candidate_matches = evidence
            .worktree_entries
            .iter()
            .filter(|entry| evidence.worktree_root.as_deref() == Some(entry.path.as_str()))
            .filter_map(|entry| {
                view.worktrees.values().find(|worktree| {
                    worktree.repository_instance_id == repository_id
                        && worktree
                            .git_admin_path_history
                            .last()
                            .map(|path| path.path.as_str())
                            == entry.gitdir.as_deref()
                })
            })
            .map(|worktree| worktree.worktree_instance_id)
            .collect::<std::collections::BTreeSet<_>>();
        if candidate_matches.len() != 1 || !candidate_matches.contains(&worktree_id) {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        }
        if let Some(command) = resolution
            .journal_command(
                current_time_us(),
                self.snapshot.effective_config_hash,
                ACTION_ALGORITHM_REVISION,
            )
            .map_err(|_| RecoveryError::Store)?
        {
            self.writer
                .commit_if_frontier(command, current_time_us(), view.frontier)
                .await
                .map_err(|_| RecoveryError::Store)?;
        }
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let current = RepositoryCurrentView::from_snapshot(&projected)?;
        let Some(target) = current.worktrees.get(&worktree_id) else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        };
        let Some(snapshot_id) = target.current_snapshot_id else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        };
        let Some(snapshot) = current.snapshots.get(&snapshot_id) else {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        };
        if target.repository_instance_id != repository_id
            || target.lifecycle != WorktreeLifecycle::Active
            || snapshot.worktree_instance_id != worktree_id
            || snapshot.capture_status != SnapshotCaptureStatus::Complete
        {
            return Ok(Err(RecoveryUnsupportedReason::PhysicalPreflightUnavailable));
        }
        Ok(Ok(snapshot_id))
    }

    async fn capture_post_snapshot(
        &self,
        prepared: &PreparedPatch,
        worktree_id: WorktreeId,
        deadline: Instant,
    ) -> Result<Option<evertrace_domain::ids::WorktreeSnapshotId>, RecoveryError> {
        if self.action_expired(deadline) {
            return Ok(None);
        }
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let view = RepositoryCurrentView::from_snapshot(&projected)?;
        let known_admin = view.known_admin_paths();
        let known_heads = view
            .snapshots
            .values()
            .filter_map(|snapshot| snapshot.head_oid.as_deref())
            .filter_map(|value| repository::GitOid::parse(value).ok())
            .collect::<Vec<_>>();
        let pinned_cwd = prepared.pinned_cwd.clone();
        let logical_root = prepared.logical_root.clone();
        let identity = evertrace_domain::repository::FilesystemIdentity {
            device: prepared.pinned_root.identity().device,
            inode: prepared.pinned_root.identity().inode,
        };
        let limits = self.probe_limits(deadline);
        let mut evidence = tokio::task::spawn_blocking(move || {
            repository::probe_repository_pinned(
                &pinned_cwd,
                &logical_root,
                identity,
                repository::HostTrustDecision::Trusted,
                &["recovery:post-snapshot".into()],
                current_time_us(),
                &limits,
                &known_admin,
                &known_heads,
            )
        })
        .await
        .map_err(|_| RecoveryError::Probe)?
        .map_err(|_| RecoveryError::Probe)?;
        if self.action_expired(deadline)
            || evidence.unavailable_reason.is_some()
            || !evidence.omissions.is_empty()
        {
            return Ok(None);
        }
        if let (Some(root), Some(git_dir)) =
            (evidence.worktree_root.as_deref(), evidence.git_dir.clone())
        {
            let candidate = evidence
                .worktree_entries
                .iter_mut()
                .find(|entry| entry.path == root)
                .ok_or(RecoveryError::Probe)?;
            if candidate.gitdir.is_none() {
                candidate.gitdir = Some(git_dir);
            }
        }
        let resolution = repository::resolve_repository(&repository::RepositoryResolveInput {
            view: &view,
            evidence: &evidence,
            derived_from_hint: None,
        })
        .map_err(|_| RecoveryError::Probe)?;
        if let Some(command) = resolution
            .journal_command(
                current_time_us(),
                self.snapshot.effective_config_hash,
                ACTION_ALGORITHM_REVISION,
            )
            .map_err(|_| RecoveryError::Store)?
        {
            self.writer
                .commit_if_frontier(command, current_time_us(), view.frontier)
                .await
                .map_err(|_| RecoveryError::Store)?;
        }
        let projected = self
            .writer
            .project()
            .await
            .map_err(|_| RecoveryError::Store)?;
        let current = RepositoryCurrentView::from_snapshot(&projected)?;
        Ok(current
            .worktrees
            .get(&worktree_id)
            .and_then(|value| value.current_snapshot_id))
    }

    fn probe_limits(&self, deadline: Instant) -> repository::ProbeLimits {
        repository::ProbeLimits {
            max_stdout_bytes: usize::try_from(self.snapshot.recovery_max_bundle_bytes)
                .unwrap_or(1 << 20),
            max_stderr_bytes: OUTPUT_LIMIT,
            max_records: 4096,
            max_untracked_paths: 128,
            max_diff_bytes: usize::try_from(self.snapshot.recovery_max_bundle_bytes)
                .unwrap_or(1 << 20),
            max_duration_ms: deadline
                .checked_duration_since(Instant::now())
                .map_or(1, |value| {
                    u64::try_from(value.as_millis()).unwrap_or(u64::MAX).max(1)
                }),
        }
    }

    fn action_expired(&self, deadline: Instant) -> bool {
        Instant::now() >= deadline || self.custody.cancelled.load(Ordering::Acquire)
    }
}

fn admitted_application(
    prepared: &PreparedPatch,
    request_id: RequestId,
) -> Result<RecoveryApplication, RecoveryError> {
    let value = RecoveryApplication {
        recovery_application_id: prepared.application_id,
        revision_id: RevisionId::from_uuid(request_id.as_uuid())
            .map_err(|_| RecoveryError::InvalidInput)?,
        parent_revision_id: None,
        recovery_bundle_id: prepared.bundle_id,
        target_worktree_instance_id: prepared.target_worktree_id,
        pre_application_snapshot_id: prepared.pre_snapshot_id,
        post_application_snapshot_id: None,
        application_kind: RecoveryApplicationKind::Patch,
        ticket_claims_version: 1,
        selected_cas_refs: vec![prepared.selected_cas_id],
        input_delivery_kind: RecoveryInputDeliveryKind::PatchStdin,
        input_delivery_state: RecoveryInputDeliveryState::Admitted,
        operation_id: None,
        operation_revision: None,
        execution_lane_id: None,
        capture_receipt_revision_id: None,
        scope_effect_ids: vec![],
        input_source_observation_ids: vec![],
        result_source_observation_ids: vec![],
        verifier_receipts: vec![],
        relevant_attempt_anchor_ids: prepared.relevant_attempt_anchor_ids.clone(),
        attempt_anchor_claims: prepared.attempt_anchor_claims.clone(),
        anchor_verifier_receipts: vec![],
        application_status: RecoveryApplicationStatus::Unknown,
        created_at_us: prepared.created_at_us,
    };
    value.validate().map_err(|_| RecoveryError::InvalidInput)?;
    Ok(value)
}

fn cas_id(value: &str) -> Result<CasId, RecoveryError> {
    if value.starts_with("cas:") {
        CasId::from_str(value)
    } else {
        CasId::from_str(&format!("cas:{value}"))
    }
    .map_err(|_| RecoveryError::InvalidInput)
}

fn verify_patch_outcome(
    prepared: &PreparedPatch,
    execution: GitApplyResult,
    deadline: Instant,
    cancellation: &AtomicBool,
) -> Result<Option<RecoveryVerificationOutcome>, RecoveryError> {
    if execution.timed_out
        || execution.cancelled
        || execution.truncated
        || execution.io_error
        || execution.signal.is_some()
    {
        return Ok(None);
    }
    prepared
        .pinned_root
        .revalidate_stable()
        .map_err(|_| RecoveryError::Probe)?;
    let limits = repository::ProbeLimits {
        max_duration_ms: deadline
            .checked_duration_since(Instant::now())
            .map_or(1, |value| {
                u64::try_from(value.as_millis()).unwrap_or(u64::MAX).max(1)
            }),
        ..repository::ProbeLimits::default()
    };
    let current_git = repository::probe_affected_path_git_proof_pinned(
        &prepared.pinned_cwd,
        evertrace_domain::repository::FilesystemIdentity {
            device: prepared.pinned_root.identity().device,
            inode: prepared.pinned_root.identity().inode,
        },
        &prepared.affected_relative_path,
        &limits,
    )
    .map_err(|_| RecoveryError::Probe)?;
    if current_git.as_ref() != Some(&prepared.affected_git_prestate) {
        return Ok(None);
    }
    let mode = if execution.success {
        PatchMode::ReverseCheck
    } else {
        PatchMode::Check
    };
    let check = run_git_apply(
        &prepared.pinned_cwd,
        &prepared.patch,
        mode,
        deadline,
        cancellation,
    )?;
    if !check.success
        || check.timed_out
        || check.truncated
        || check.io_error
        || check.signal.is_some()
    {
        return Ok(None);
    }
    if execution.success {
        return Ok(Some(RecoveryVerificationOutcome::Applied));
    }
    let current = prepared
        .pinned_root
        .read_after_owned_mutation(
            &prepared.affected_relative_path,
            ConfinedReadLimits {
                single_file_remaining: u64::try_from(prepared.affected_prestate.bytes.len())
                    .unwrap_or(u64::MAX),
                untracked_total_remaining: u64::MAX,
                bundle_remaining: u64::MAX,
                deadline,
            },
        )
        .map_err(|_| RecoveryError::Probe)?;
    Ok((current.bytes == prepared.affected_prestate.bytes)
        .then_some(RecoveryVerificationOutcome::NotApplied))
}

fn read_affected_file(
    root: &ConfinedRoot,
    relative: &Path,
    deadline: Instant,
    max_bytes: u64,
) -> Result<ConfinedFile, ()> {
    root.read(
        relative,
        ConfinedReadLimits {
            single_file_remaining: max_bytes,
            untracked_total_remaining: max_bytes,
            bundle_remaining: max_bytes,
            deadline,
        },
    )
    .map_err(|_| ())
}

fn read_affected_file_after_mutation(
    root: &ConfinedRoot,
    relative: &Path,
    deadline: Instant,
    max_bytes: u64,
) -> Result<ConfinedFile, ()> {
    root.read_after_owned_mutation(
        relative,
        ConfinedReadLimits {
            single_file_remaining: max_bytes,
            untracked_total_remaining: max_bytes,
            bundle_remaining: max_bytes,
            deadline,
        },
    )
    .map_err(|_| ())
}

fn application_command(
    command_id: CommandId,
    application: &RecoveryApplication,
    effective_config_hash: [u8; 32],
) -> Result<JournalCommand, RecoveryError> {
    JournalCommand::new(
        command_id,
        vec![JournalEventDraft::runtime(
            application.created_at_us,
            effective_config_hash,
            ACTION_ALGORITHM_REVISION,
            JournalPayload::RecoveryApplicationRecorded(Box::new(application.clone())),
        )],
    )
    .map_err(|_| RecoveryError::Store)
}

#[derive(Clone, Copy)]
enum PatchMode {
    Check,
    Apply,
    ReverseCheck,
}

#[derive(Clone, Copy)]
struct GitApplyResult {
    success: bool,
    signal: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    truncated: bool,
    io_error: bool,
}

fn run_git_apply(
    cwd: &Path,
    patch: &[u8],
    mode: PatchMode,
    deadline: Instant,
    cancellation: &AtomicBool,
) -> Result<GitApplyResult, RecoveryError> {
    let args: &[&str] = match mode {
        PatchMode::Check => &["apply", "--check", "--whitespace=nowarn", "-"],
        PatchMode::Apply => &["apply", "--whitespace=nowarn", "-"],
        PatchMode::ReverseCheck => &["apply", "--reverse", "--check", "--whitespace=nowarn", "-"],
    };
    if Instant::now() >= deadline || cancellation.load(Ordering::Acquire) {
        return Err(RecoveryError::Deadline);
    }
    let mut child = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_PAGER", "cat")
        .env("HOME", "/nonexistent")
        .env("PAGER", "cat")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_CONFIG_HOME", "/nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| RecoveryError::Probe)?;
    let stdout = child.stdout.take().ok_or(RecoveryError::Probe)?;
    let stderr = child.stderr.take().ok_or(RecoveryError::Probe)?;
    let truncated = Arc::new(AtomicBool::new(false));
    let io_error = Arc::new(AtomicBool::new(false));
    let stdout_thread = read_output(stdout, Arc::clone(&truncated), Arc::clone(&io_error));
    let stderr_thread = read_output(stderr, Arc::clone(&truncated), Arc::clone(&io_error));
    let mut stdin = child.stdin.take().ok_or(RecoveryError::Probe)?;
    let input = patch.to_vec();
    let (stdin_tx, stdin_rx) = std::sync::mpsc::sync_channel(1);
    let stdin_thread = thread::spawn(move || {
        let result = stdin.write_all(&input);
        drop(stdin);
        let _ = stdin_tx.send(result);
    });
    loop {
        if truncated.load(Ordering::Relaxed)
            || io_error.load(Ordering::Relaxed)
            || Instant::now() >= deadline
            || cancellation.load(Ordering::Acquire)
        {
            let timed_out = Instant::now() >= deadline;
            let cancelled = cancellation.load(Ordering::Acquire);
            terminate(&mut child);
            stdin_thread.join().map_err(|_| RecoveryError::Probe)?;
            stdout_thread.join().map_err(|_| RecoveryError::Probe)?;
            stderr_thread.join().map_err(|_| RecoveryError::Probe)?;
            return Ok(GitApplyResult {
                success: false,
                signal: None,
                timed_out,
                cancelled,
                truncated: truncated.load(Ordering::Relaxed),
                io_error: io_error.load(Ordering::Relaxed),
            });
        }
        match stdin_rx.recv_timeout(POLL_INTERVAL) {
            Ok(Ok(())) => break,
            Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                terminate(&mut child);
                stdin_thread.join().map_err(|_| RecoveryError::Probe)?;
                stdout_thread.join().map_err(|_| RecoveryError::Probe)?;
                stderr_thread.join().map_err(|_| RecoveryError::Probe)?;
                return Ok(GitApplyResult {
                    success: false,
                    signal: None,
                    timed_out: false,
                    cancelled: false,
                    truncated: truncated.load(Ordering::Relaxed),
                    io_error: true,
                });
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    stdin_thread.join().map_err(|_| RecoveryError::Probe)?;
    let (status, timed_out, cancelled) = loop {
        if truncated.load(Ordering::Relaxed) || io_error.load(Ordering::Relaxed) {
            terminate(&mut child);
            break (None, false, false);
        }
        if let Some(status) = child.try_wait().map_err(|_| RecoveryError::Probe)? {
            break (Some(status), false, false);
        }
        if Instant::now() >= deadline || cancellation.load(Ordering::Acquire) {
            terminate(&mut child);
            break (
                None,
                Instant::now() >= deadline,
                cancellation.load(Ordering::Acquire),
            );
        }
        thread::sleep(POLL_INTERVAL);
    };
    stdout_thread.join().map_err(|_| RecoveryError::Probe)?;
    stderr_thread.join().map_err(|_| RecoveryError::Probe)?;
    Ok(GitApplyResult {
        success: status
            .as_ref()
            .is_some_and(std::process::ExitStatus::success),
        signal: status.as_ref().and_then(ExitStatusExt::signal),
        timed_out,
        cancelled,
        truncated: truncated.load(Ordering::Relaxed),
        io_error: io_error.load(Ordering::Relaxed),
    })
}

fn read_output<R: Read + Send + 'static>(
    mut reader: R,
    truncated: Arc<AtomicBool>,
    io_error: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut remaining = OUTPUT_LIMIT;
        let mut buffer = [0_u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Err(_) => {
                    io_error.store(true, Ordering::Relaxed);
                    break;
                }
                Ok(read) if read <= remaining => remaining -= read,
                Ok(_) => {
                    truncated.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    })
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
