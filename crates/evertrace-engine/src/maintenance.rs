mod capture_recovery;
use capture_recovery::CAPTURE_ARTIFACT_JOB_KIND;

/// Offline installation keeps runtime interpretation in Engine/Capture. The
/// adapter never manufactures snapshot JSON or alters a pinned runtime.
pub fn install_offline(
    paths: &evertrace_codex::install::ManagedInstallPaths,
    uninstall: bool,
) -> Result<
    evertrace_codex::install::ManagedInstallResult,
    evertrace_codex::install::ManagedInstallError,
> {
    use evertrace_codex::install::{InstallError, ManagedInstallError};
    let invalid = || ManagedInstallError {
        stage: "configuration",
        cause: InstallError::InvalidType,
        preserved: Vec::new(),
    };
    let (config, bytes) = match std::fs::symlink_metadata(&paths.config) {
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 1024 * 1024 =>
        {
            let bytes = std::fs::read(&paths.config).map_err(|_| invalid())?;
            let config = evertrace_domain::config::EffectiveConfig::parse_toml(
                std::str::from_utf8(&bytes).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
            (config, bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let config = evertrace_domain::config::EffectiveConfig::default();
            let bytes = config.to_toml().map_err(|_| invalid())?.into_bytes();
            (config, bytes)
        }
        _ => return Err(invalid()),
    };
    evertrace_codex::install::managed_install(paths, &bytes, uninstall, || {
        let snapshot_path = RuntimeSnapshot::snapshot_path(&paths.data_root);
        match std::fs::symlink_metadata(&snapshot_path) {
            Ok(_) => {
                RuntimeSnapshot::load(&snapshot_path).map_err(|_| InstallError::InvalidType)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _lock = evertrace_store::SiblingWriterLock::acquire(&paths.data_root)
                    .map_err(|_| InstallError::LockBusy)?;
                if snapshot_path.try_exists().map_err(|_| InstallError::Io)? {
                    return Err(InstallError::InvalidType);
                }
                crate::publish_recovery_runtime(&paths.data_root, &config, None)
                    .map(|_| ())
                    .map_err(|_| InstallError::InvalidType)
            }
            Err(_) => Err(InstallError::Io),
        }
    })
}

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{CaptureAdmissionState, RuntimeSnapshot};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    config::DreamingConfig,
    ids::{CommandId, JobId, SourceObservationId},
    revision::RevisionId,
    semantic::{
        AtomLifecycleStatus, GlobalSuccessorSupportContract, GlobalSupportValidationEvent,
        ProposalStatus,
    },
};
use evertrace_store::projections::{CORE_AUTOMATIC_JOB, CurrentFacts};
use evertrace_store::{
    BackupError, BackupSummary, DirtyTargetKind, DurableJob, EventScope, JobBudget, JobLease,
    JobStatus, JobTerminalAudit, JobTerminalOutcome, JobTerminalReason, JournalCommand,
    JournalEventDraft, JournalPayload, QUIESCED_BACKUP_CREATE_JOB_KIND,
    QUIESCED_BACKUP_VERIFY_JOB_KIND, RuntimeSchedulerView, SourceKind,
};
use thiserror::Error;
use tokio::sync::{OwnedRwLockReadGuard, RwLock, mpsc, oneshot, watch};

use crate::procedure::PROCEDURE_USAGE_JOB_KIND;
use crate::{
    SessionImportBudget, SessionImportWorker, WriterActorError, WriterHandle,
    capture::{
        CAPTURE_ALGORITHM_REVISION, ReconcileError, ReconcileInput, reconcile_observations_once,
    },
    jobs::{JobResultDisposition, SynthesisPlanner, expired_leases, support_closure_result},
    session_import::{SessionCatalogService, session_import_job_budget},
};

const TOTAL_LIMIT: usize = 32;
pub(crate) const PER_LANE_LIMIT: usize = 8;
const CAPTURE_PROBE_LIMIT: usize = TOTAL_LIMIT + PER_LANE_LIMIT;
const RETRY_DELAY: Duration = Duration::from_secs(5);
const OBSERVATION_DEBOUNCE_RECHECK: Duration = Duration::from_secs(1);
const ACTIVE_SESSION_POLL_INTERVAL: Duration = Duration::from_secs(20);
const PROCEDURE_PROMOTION_JOB_KIND: &str = "procedure_cohort_promotion_v1";

fn procedure_promotion_budget() -> JobBudget {
    JobBudget {
        max_items: crate::procedure::PROMOTION_USAGE_LIMIT as u32,
        max_bytes: None,
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 5_000,
    }
}

fn procedure_usage_budget() -> JobBudget {
    JobBudget {
        max_bytes: Some(8 * 1024 * 1024),
        ..procedure_promotion_budget()
    }
}

fn procedure_usage_last_jobs(
    runtime: &RuntimeSchedulerView,
    deadline: Instant,
) -> Option<std::collections::BTreeMap<&str, JobId>> {
    let mut last_jobs = std::collections::BTreeMap::<&str, JobId>::new();
    for job in &runtime.jobs {
        if Instant::now() >= deadline {
            return None;
        }
        if job.kind == PROCEDURE_USAGE_JOB_KIND {
            let last = last_jobs.entry(&job.target_revision).or_insert(job.job_id);
            *last = (*last).max(job.job_id);
        }
    }
    Some(last_jobs)
}

pub enum OfflineRestoreOutcome {
    Historical { directory: std::path::PathBuf },
    Activated(evertrace_store::restore::RestoreActivated),
}

/// Offline only: no actor, provider, socket or background scheduler is started.
pub async fn restore_offline(
    data_dir: &Path,
    config_path: &Path,
    backup: &Path,
    current_hook: &Path,
    config_hash: [u8; 32],
) -> Result<OfflineRestoreOutcome, evertrace_store::restore::RestoreError> {
    use evertrace_store::restore::{RestoreError, RestorePreparation};
    let at = now_us().map_err(|_| RestoreError::Io)?;
    let preparation = evertrace_store::restore::prepare(data_dir, backup, at, config_hash).await?;
    let RestorePreparation::Candidate(mut candidate) = preparation else {
        let RestorePreparation::Historical { directory } = preparation else {
            unreachable!()
        };
        return Ok(OfflineRestoreOutcome::Historical { directory });
    };
    let prepared = async {
        let invalid = || RestoreError::Store(evertrace_store::StoreError::InvalidInput);
        let bytes = std::fs::read(candidate.path().join("config/config.toml"))
            .map_err(|_| RestoreError::Io)?;
        let config = evertrace_domain::config::EffectiveConfig::parse_toml(
            std::str::from_utf8(&bytes).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let mut restored = config.config().clone();
        restored.runtime.data_dir = data_dir.to_str().ok_or_else(invalid)?.to_owned();
        let config =
            evertrace_domain::config::EffectiveConfig::new(restored).map_err(|_| invalid())?;
        let config_bytes = config.to_toml().map_err(|_| invalid())?.into_bytes();
        let mut runtime = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(candidate.path()))
            .map_err(|_| invalid())?;
        let current_generation = RuntimeSnapshot::load(&RuntimeSnapshot::snapshot_path(data_dir))
            .map_err(|_| invalid())?
            .generation;
        runtime.generation = runtime
            .generation
            .max(current_generation)
            .checked_add(1)
            .ok_or_else(invalid)?;
        relocate_restore_runtime(&mut runtime, data_dir, config.hash());
        runtime
            .publish(&RuntimeSnapshot::snapshot_path(candidate.path()))
            .map_err(|_| invalid())?;
        evertrace_capture::DeviceKeyStore::new(candidate.path().join("keys"))
            .load_or_create()
            .map_err(|_| invalid())?;
        probe_package_capture(candidate.path(), current_hook, &runtime)?;
        validate_restore_jobs(&mut candidate, &config, at).await?;
        Ok::<_, RestoreError>(config_bytes)
    }
    .await;
    let config_bytes = match prepared {
        Ok(bytes) => bytes,
        Err(error) => return Err(candidate.discard(error)),
    };
    let activated = candidate.activate(config_path, &config_bytes).await?;
    Ok(OfflineRestoreOutcome::Activated(activated))
}

fn relocate_restore_runtime(runtime: &mut RuntimeSnapshot, root: &Path, config_hash: [u8; 32]) {
    runtime.device_key_dir = root.join("keys");
    runtime.cas_dir = root.join("cas");
    runtime.spool_dir = root.join("spool");
    runtime.recovery_socket_path = root.join("runtime/evertraced-v1.sock");
    runtime.effective_config_hash = config_hash;
    runtime.recall_cues.clear();
    runtime.recall_cue_gate = evertrace_capture::RecallCueGateMode::Disabled;
    runtime.recall_cue_adapter_manifest_id = None;
    runtime.recovery_gate = evertrace_capture::RecoveryGateMode::Disabled;
    runtime.recovery_adapter_manifest_id = None;
}

fn probe_package_capture(
    candidate: &Path,
    executable: &Path,
    runtime: &RuntimeSnapshot,
) -> Result<(), evertrace_store::restore::RestoreError> {
    use evertrace_capture::{CasStore, ConfinedRoot, DurableSpool};
    use evertrace_store::restore::RestoreError;
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, MetadataExt},
        process::Stdio,
    };
    let invalid = || RestoreError::Store(evertrace_store::StoreError::StoreCorrupt);
    let root = candidate.join(format!("restore-probe-{}", JobId::new_v7()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|_| RestoreError::Io)?;
    let custody = ConfinedRoot::open_owned_private(&root).map_err(|_| invalid())?;
    let fence = evertrace_capture::MaintenanceFence::open(&root).map_err(|_| invalid())?;
    let fence_identity =
        std::fs::symlink_metadata(fence.lock_path()).map_err(|_| RestoreError::Io)?;
    let result = (|| {
        let mut probe = runtime.clone();
        relocate_restore_runtime(&mut probe, &root, runtime.effective_config_hash);
        let snapshot_path = RuntimeSnapshot::snapshot_path(&root);
        probe.publish(&snapshot_path).map_err(|_| invalid())?;
        evertrace_capture::DeviceKeyStore::new(probe.device_key_dir.clone())
            .load_or_create()
            .map_err(|_| invalid())?;
        let input = serde_json::json!({
            "input_version": evertrace_codex::hook_input::CAPTURE_HOOK_INPUT_VERSION,
            "spool_record_id": "restore-package-probe", "source_observation_id_hint": null,
            "source_instance_id": "restore-package-probe", "source_revision": "probe-v1",
            "source_record_identity": "restore-package-probe", "identity_strength": "stable_native",
            "source_kind": "codex_hook", "identity_domain": "codex-hook-v1",
            "adapter_manifest_ref": "restore-package-probe", "eligible_event_manifest_ref": "restore-package-probe",
            "source_revision_mode": "append", "previous_source_revision": null,
            "source_ref": "restore-package-probe", "session_id": "restore-package-probe",
            "turn_id": null, "tool_use_id": null, "event_kind": "post_tool_use",
            "correlation": {
                "occurrence_schema_version": 1, "host_instance_id": null, "host_trace_lineage_id": null,
                "host_lane_key": null, "canonical_event_family": null, "native_request_id": null,
                "physical_execution_ordinal": null, "pairing_role": "result", "field_provenance": [],
                "adapter_manifest_ref": "restore-package-probe", "adapter_revision": 1,
                "strong_gate_receipt_ref": null, "admission": "unavailable", "partial_correlation_ref": null,
                "possible_duplicate_group_id": null
            },
            "scope_effect_claims": [], "lifecycle": null, "source_sequence": 1,
            "source_sequence_origin": null, "task_id": null, "repository_instance_id": null,
            "worktree_instance_id": null, "event_time_us": 1, "payload": "restore-package-probe"
        });
        let bytes = serde_json::to_vec(&input).map_err(|_| invalid())?;
        evertrace_codex::hook_input::CaptureHookInput::from_json(&bytes).map_err(|_| invalid())?;
        let mut child = std::process::Command::new(executable)
            .arg("--runtime-snapshot")
            .arg(&snapshot_path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| RestoreError::Io)?;
        let execution = (|| {
            child
                .stdin
                .take()
                .ok_or_else(invalid)?
                .write_all(&bytes)
                .map_err(|_| RestoreError::Io)?;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = child.try_wait().map_err(|_| RestoreError::Io)? {
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(invalid())
                    };
                }
                if std::time::Instant::now() >= deadline {
                    return Err(invalid());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })();
        if execution.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        execution?;
        let (spool, _) = DurableSpool::open(
            probe.spool_dir.clone(),
            probe.spool_limits().map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let frames = spool.read_active().map_err(|_| invalid())?;
        let [frame] = frames.as_slice() else {
            return Err(invalid());
        };
        if frame.record.spool_record_id != "restore-package-probe"
            || frame.record.spool_generation != probe.generation
            || frame.record.cas_refs.len() != 1
        {
            return Err(invalid());
        }
        evertrace_capture::decode_validated_record_body(&frame.record).map_err(|_| invalid())?;
        let cas = CasStore::open(probe.cas_dir).map_err(|_| invalid())?;
        let digest = CasStore::parse_digest(&frame.record.cas_refs[0]).map_err(|_| invalid())?;
        if cas.read(&digest).map_err(|_| invalid())? != b"restore-package-probe" {
            return Err(invalid());
        }
        Ok(())
    })();
    custody.revalidate_stable().map_err(|_| invalid())?;
    std::fs::remove_dir_all(&root).map_err(|_| RestoreError::Io)?;
    let located = std::fs::symlink_metadata(fence.lock_path()).map_err(|_| RestoreError::Io)?;
    if (located.dev(), located.ino()) != (fence_identity.dev(), fence_identity.ino()) {
        return Err(invalid());
    }
    std::fs::remove_file(fence.lock_path()).map_err(|_| RestoreError::Io)?;
    result
}

async fn validate_restore_jobs(
    candidate: &mut evertrace_store::restore::RestoreCandidate,
    config: &evertrace_domain::config::EffectiveConfig,
    at: i64,
) -> Result<(), evertrace_store::restore::RestoreError> {
    let snapshot = CurrentFacts::try_from(candidate.full_projection().await?)?;
    let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    for mut job in view
        .jobs
        .iter()
        .filter(|job| job.state == JobStatus::Queued)
        .cloned()
    {
        if restore_job_is_current(&snapshot, &view, &job, config)? {
            continue;
        }
        let replacement =
            if job.kind == "session_import_v1" && import_target_is_current(&snapshot, &job)? {
                Some(replacement_import_job(&job, config.hash()))
            } else if job.kind == "support_closure"
                && job_target_is_current(
                    &snapshot,
                    &view,
                    &job,
                    config.hash(),
                    None,
                    &config.config().segmentation,
                )?
            {
                let mut replacement = job.clone();
                replacement.job_id = JobId::new_v7();
                replacement.config_hash = config.hash();
                replacement.attempt = 1;
                replacement.backoff_until_us = None;
                Some(replacement)
            } else {
                None
            };
        job.state = JobStatus::Failed;
        job.lease_until_us = None;
        job.backoff_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::StaleGeneration,
            result_ref: Some(job.target_revision.clone()),
        }));
        let mut events = vec![JournalEventDraft {
            occurred_at_us: at,
            source_kind: SourceKind::System,
            scope: EventScope::default(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash: job.config_hash,
            algorithm_revision: job.algorithm_revision.clone(),
            payload: JournalPayload::JobState(job),
        }];
        if let Some(replacement) = replacement {
            events.push(JournalEventDraft::runtime(
                at,
                replacement.config_hash,
                replacement.algorithm_revision.clone(),
                JournalPayload::JobState(replacement),
            ));
        }
        let command = JournalCommand::new(CommandId::new_v7(), events)?;
        candidate.commit(&command, at).await?;
    }
    Ok(())
}

fn restore_job_is_current(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    job: &DurableJob,
    config: &evertrace_domain::config::EffectiveConfig,
) -> Result<bool, evertrace_store::StoreError> {
    if job.kind != "objects_projection" && job.config_hash != config.hash() {
        return Ok(false);
    }
    if job.kind == QUIESCED_BACKUP_VERIFY_JOB_KIND {
        return Ok(false);
    }
    if job.kind == "semantic_synthesis_v1" {
        let llm = &config.config().llm;
        if !crate::jobs::synthesis::synthesis_identity_is_current(llm, job, config.hash())
            || !crate::jobs::synthesis::synthesis_budget(
                llm,
                Duration::from_secs(config.config().dreaming.max_wall_time.seconds()),
            )
            .is_ok_and(|budget| budget == job.budget)
        {
            return Ok(false);
        }
    }
    job_target_is_current(
        snapshot,
        view,
        job,
        config.hash(),
        None,
        &config.config().segmentation,
    )
}

fn job_target_is_current(
    snapshot: &CurrentFacts,
    _view: &RuntimeSchedulerView,
    job: &DurableJob,
    config_hash: [u8; 32],
    cas: Option<&evertrace_capture::CasStore>,
    segmentation: &evertrace_domain::config::SessionSegmentationConfig,
) -> Result<bool, evertrace_store::StoreError> {
    if job.target_watermark > snapshot.frontier() {
        return Ok(false);
    }
    Ok(match job.kind.as_str() {
        CAPTURE_ARTIFACT_JOB_KIND => capture_recovery::job_is_current(job, config_hash),
        evertrace_store::optimize::GC_ALGORITHM_REVISION => {
            job.target_revision == job.job_id.to_string()
                && job.algorithm_revision == evertrace_store::optimize::GC_ALGORITHM_REVISION
                && job.target_generation == 1
                && job.idempotency_key == format!("{}:{}", job.kind, job.job_id)
        }
        "objects_projection" => snapshot
            .dirty_for_target_kind(&job.target_revision, DirtyTargetKind::ObjectsProjection)
            .into_iter()
            .any(|(dirty, _)| {
                dirty.target_kind == DirtyTargetKind::ObjectsProjection
                    && dirty.stable_key() == job.idempotency_key
                    && dirty.target_id == job.target_revision
                    && dirty.source_watermark == job.target_watermark
                    && job.target_generation == dirty.source_watermark.max(1)
                    && dirty.algorithm_revision == job.algorithm_revision
            }),
        "physical_normalization" | "capture_reconciliation" => {
            if !capture_job_is_current(job, config_hash) {
                return Ok(false);
            }
            let id = SourceObservationId::from_str(&job.target_revision)
                .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
            let frontier = snapshot.reconciliation_frontier_for_observations(&[id])?;
            if frontier.items.is_empty() {
                if job.kind == "physical_normalization"
                    && job.idempotency_key == format!("{}:{}", job.kind, job.target_revision)
                    && job.target_generation == job.target_watermark.max(1)
                    && snapshot
                        .other_row(&format!("runtime:watermark:normalization:{id}"))
                        .is_some_and(|row| job.target_watermark <= row.source_event_seq)
                {
                    return Ok(true);
                }
                let expected_kind = if job.kind == "physical_normalization" {
                    DirtyTargetKind::PhysicalNormalization
                } else {
                    DirtyTargetKind::CaptureReconciliation
                };
                return Ok(snapshot
                    .dirty_for_target_kind(&job.target_revision, expected_kind)
                    .into_iter()
                    .any(|(dirty, seq)| {
                        dirty.target_id == job.target_revision
                            && dirty.target_kind.as_str() == job.kind
                            && job.idempotency_key == format!("{}:{}", job.kind, dirty.target_id)
                            && seq == job.target_watermark
                            && job.target_generation == seq.max(1)
                    }));
            }
            frontier.items.iter().any(|item| {
                item.target_id == job.target_revision
                    && item.source_event_seq == job.target_watermark
                    && job.target_generation == item.source_event_seq.max(1)
                    && ((job.kind == "physical_normalization"
                        && item.target_kind == DirtyTargetKind::PhysicalNormalization)
                        || (job.kind == "capture_reconciliation"
                            && item.target_kind == DirtyTargetKind::CaptureReconciliation))
            })
        }
        "semantic_synthesis_v1" => {
            crate::jobs::synthesis::synthesis_target_is_current(snapshot, job)
        }
        crate::jobs::deep_dream::KIND => {
            job.config_hash == config_hash && crate::jobs::deep_dream::is_current(snapshot, job)
        }
        crate::jobs::asset_extraction::KIND => {
            job.config_hash == config_hash
                && crate::jobs::asset_extraction::is_current(snapshot, job)
        }
        crate::jobs::procedure_distillation::KIND => {
            job.config_hash == config_hash
                && crate::jobs::procedure_distillation::is_current(snapshot, job)
        }
        crate::segmentation::refinement::KIND => {
            job.config_hash == config_hash
                && crate::segmentation::refinement::current_episode(snapshot, job).is_some()
        }
        crate::segmentation::session_episode::KIND => {
            crate::segmentation::session_episode::job_target_is_current(
                snapshot,
                cas,
                job,
                segmentation,
                config_hash,
            )
            .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?
        }
        PROCEDURE_USAGE_JOB_KIND => {
            job.config_hash == config_hash
                && job.algorithm_revision == job.kind
                && job.model_id.is_none()
                && job.budget == procedure_usage_budget()
                && job.target_generation == job.target_watermark.max(1)
                && job.idempotency_key == format!("{}:{}", job.kind, job.target_revision)
        }
        PROCEDURE_PROMOTION_JOB_KIND => {
            let valid_job = job.config_hash == config_hash
                && job.algorithm_revision == PROCEDURE_PROMOTION_JOB_KIND
                && job.model_id.is_none()
                && job.budget == procedure_promotion_budget()
                && job.target_generation == job.target_watermark.max(1)
                && job.idempotency_key
                    == format!("{PROCEDURE_PROMOTION_JOB_KIND}:{}", job.target_revision);
            if !valid_job {
                false
            } else if let Ok(revision) = job.target_revision.parse() {
                crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
                    snapshot.frontier(),
                    snapshot.other_rows(),
                )
                .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?
                .current_procedure_by_revision(revision)
                .is_some()
            } else {
                false
            }
        }
        CORE_AUTOMATIC_JOB => {
            job.config_hash == config_hash
                && job.algorithm_revision == CORE_AUTOMATIC_JOB
                && job.target_generation == 1
                && job.model_id.is_none()
                && job.idempotency_key == format!("{CORE_AUTOMATIC_JOB}:{}", job.target_revision)
                && job.budget == crate::semantic::scenario_core::core_automatic_budget()
        }
        "support_closure" => support_context(snapshot, job).is_ok_and(|context| {
            context.current.dependency_generation == job.target_generation
                && context.current.state
                    == evertrace_domain::semantic::GlobalSupportState::RevalidationPending
        }),
        "session_import_v1" => {
            import_job_is_current(job, config_hash) && import_target_is_current(snapshot, job)?
        }
        QUIESCED_BACKUP_CREATE_JOB_KIND => {
            job.target_revision == job.job_id.to_string()
                && job.algorithm_revision == evertrace_store::QUIESCED_BACKUP_ALGORITHM_REVISION
        }
        QUIESCED_BACKUP_VERIFY_JOB_KIND => {
            JobId::from_str(&job.target_revision).is_ok()
                && job.algorithm_revision == evertrace_store::QUIESCED_BACKUP_ALGORITHM_REVISION
        }
        evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND => {
            evertrace_store::ScopePurgeCurrentView::from_rows(
                snapshot.frontier(),
                snapshot.other_rows(),
            )?
            .events
            .values()
            .any(|progress| {
                progress.purge_job_id == job.job_id
                    && progress.deletion_generation == job.target_generation
                    && progress.confirmation_frontier == job.target_watermark
                    && progress.stage != evertrace_domain::purge::ScopePurgeStage::Purged
            })
        }
        _ => return Err(evertrace_store::StoreError::InvalidInput),
    })
}

fn import_target_is_current(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Result<bool, evertrace_store::StoreError> {
    let sessions = evertrace_store::session_import::SessionImportCurrentView::from_rows(
        snapshot.frontier(),
        snapshot.other_rows(),
    )?;
    Ok(sessions.sessions.values().any(|session| {
        job.idempotency_key == format!("session_import:{}", session.source_key())
            && job.target_revision == session.metadata.source_revision.as_str()
            && job.target_generation <= session.revision
            && job.target_watermark <= session.source_event_seq
            && session.access_decision
                == Some(evertrace_store::session_import::SessionAccessDecision::Approved)
            && matches!(
                session.body_state,
                evertrace_store::session_import::SessionBodyState::Queued
                    | evertrace_store::session_import::SessionBodyState::Importing
                    | evertrace_store::session_import::SessionBodyState::Partial
            )
    }))
}

fn replacement_import_job(job: &DurableJob, config_hash: [u8; 32]) -> DurableJob {
    let mut replacement = job.clone();
    replacement.job_id = JobId::new_v7();
    replacement.config_hash = config_hash;
    replacement.algorithm_revision = "session_import_v1".into();
    replacement.model_id = None;
    replacement.budget = session_import_job_budget();
    replacement.state = JobStatus::Queued;
    replacement.attempt = 1;
    replacement.lease_until_us = None;
    replacement.backoff_until_us = None;
    replacement.terminal = None;
    replacement
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BackgroundLane {
    Critical,
    Deterministic,
    Import,
    Synthesis,
    Maintenance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduledJob {
    pub lane: BackgroundLane,
    pub job: DurableJob,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackgroundProgress {
    pub completed: usize,
    pub retryable: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RunOnceOutcome {
    progress: BackgroundProgress,
    next_wake_at: Option<tokio::time::Instant>,
}

#[derive(Default)]
struct JobPlanBatch {
    events: Vec<JournalEventDraft>,
    counts_as_completed: bool,
    touched_capture: bool,
}

impl JobPlanBatch {
    fn push_job(
        &mut self,
        view: &mut RuntimeSchedulerView,
        job: DurableJob,
        occurred_at_us: i64,
        counts_as_completed: bool,
    ) {
        if counts_as_completed {
            self.counts_as_completed = true;
        }
        if let Some(existing) = view.jobs.iter_mut().find(|cur| cur.job_id == job.job_id) {
            *existing = job.clone();
        } else {
            view.jobs.push(job.clone());
        }
        self.events.push(JournalEventDraft::runtime(
            occurred_at_us,
            job.config_hash,
            job.algorithm_revision.clone(),
            JournalPayload::JobState(job),
        ));
    }
}

pub struct QuiescedBackupRequest {
    backup_job_id: JobId,
    reply: oneshot::Sender<Result<BackupSummary, BackupError>>,
}

impl QuiescedBackupRequest {
    pub const fn backup_job_id(&self) -> JobId {
        self.backup_job_id
    }

    pub fn complete(self, result: Result<BackupSummary, BackupError>) {
        let _ = self.reply.send(result);
    }

    pub fn complete_fatal(self) {
        let _ = self.reply.send(Err(BackupError::Io));
    }
}

struct ClaimedJob {
    current: CurrentFacts,
    job: DurableJob,
    report: Option<OwnedRwLockReadGuard<Option<CodexCapabilities>>>,
}

#[derive(Debug, Error)]
pub enum BackgroundSchedulerError {
    #[error("background scheduler store state is corrupt")]
    Store,
    #[error("background scheduler writer stopped")]
    Writer,
}

#[derive(Default)]
struct CaptureScan {
    after: Option<String>,
    rescan_pending: bool,
}

impl CaptureScan {
    fn notified(&mut self) {
        self.rescan_pending |= self.after.is_some();
    }

    #[cfg(test)]
    fn page(&mut self, candidates: impl Iterator<Item = String>) -> (Vec<String>, bool) {
        if self.after.is_none() {
            self.rescan_pending = false;
        }
        let mut page: Vec<_> = candidates
            .filter(|target| self.after.as_ref().is_none_or(|after| target > after))
            .take(CAPTURE_PROBE_LIMIT + 1)
            .collect();
        let more = page.len() > CAPTURE_PROBE_LIMIT;
        page.truncate(CAPTURE_PROBE_LIMIT);
        self.after = more.then(|| page.last().unwrap().clone());
        let retryable = more || self.rescan_pending;
        if !more {
            self.rescan_pending = false;
        }
        (page, retryable)
    }
}

const CAPTURE_UNADMITTABLE_BUDGET: usize = 256;

type SessionCandidateKey = (
    u64,
    u64,
    Vec<(String, u64)>,
    Vec<(JobId, u8, u64)>,
    evertrace_domain::config::SessionSegmentationConfig,
);

struct CachedSessionCandidates {
    key: SessionCandidateKey,
    incremental: crate::segmentation::session_episode::SessionCandidateCache,
    candidates: Arc<Vec<crate::segmentation::session_episode::SessionUncutBuffer>>,
}

#[derive(Clone)]
pub struct BackgroundScheduler {
    writer: WriterHandle,
    catalog: SessionCatalogService,
    import: SessionImportWorker,
    inventory: Option<crate::jobs::InventoryWorker>,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    runtime: RuntimeSnapshot,
    synthesis: SynthesisPlanner,
    dreaming: DreamingConfig,
    segmentation: evertrace_domain::config::SessionSegmentationConfig,
    embedding: evertrace_domain::config::EmbeddingConfig,
    embedding_backfill: crate::jobs::embedding_backfill::EmbeddingBackfillCoordinator,
    capture_cursor: Arc<tokio::sync::Mutex<CaptureScan>>,
    idle: Arc<tokio::sync::Mutex<SynthesisIdle>>,
    session_candidates_cache: Arc<tokio::sync::Mutex<Option<CachedSessionCandidates>>>,
    last_import_seg_plan: Arc<tokio::sync::Mutex<Option<Instant>>>,
    segmentation_after: Arc<tokio::sync::Mutex<u64>>,
    artifact_scan: Arc<tokio::sync::Mutex<(tokio::time::Instant, u64, bool)>>,
    dispatch: Option<Arc<RwLock<()>>>,
    repository_purge_plans: Arc<std::sync::Mutex<BTreeMap<JobId, Vec<String>>>>,
    backup_requests: Option<mpsc::Sender<QuiescedBackupRequest>>,
    gc_rounds: Arc<tokio::sync::Mutex<BTreeMap<JobId, evertrace_store::optimize::GcRound>>>,
    gc_cursor: Arc<tokio::sync::Mutex<Option<evertrace_capture::cas::CasGcCursor>>>,
    config: Option<Arc<crate::ConfigReloadService>>,
    import_settings: evertrace_domain::config::SessionImportConfig,
    stable_min_outcome_supported: u32,
    core_automatic_enabled: bool,
    vitality: Option<Arc<evertrace_store::VitalityStore>>,
}

impl BackgroundScheduler {
    pub fn new(
        writer: WriterHandle,
        catalog: SessionCatalogService,
        import: SessionImportWorker,
        report: Arc<RwLock<Option<CodexCapabilities>>>,
        runtime: RuntimeSnapshot,
        mut synthesis: SynthesisPlanner,
        dreaming: DreamingConfig,
    ) -> Self {
        synthesis.share_concurrency(writer.llm_concurrency(synthesis.llm.max_concurrency));
        Self {
            writer,
            catalog,
            import,
            inventory: None,
            report,
            runtime,
            synthesis,
            dreaming,
            segmentation: evertrace_domain::config::SessionSegmentationConfig::default(),
            embedding: evertrace_domain::config::EmbeddingConfig::default(),
            embedding_backfill:
                crate::jobs::embedding_backfill::EmbeddingBackfillCoordinator::default(),
            capture_cursor: Arc::new(tokio::sync::Mutex::new(CaptureScan::default())),
            idle: Arc::new(tokio::sync::Mutex::new(SynthesisIdle::default())),
            session_candidates_cache: Arc::new(tokio::sync::Mutex::new(None)),
            last_import_seg_plan: Arc::new(tokio::sync::Mutex::new(None)),
            segmentation_after: Arc::default(),
            artifact_scan: Arc::new(tokio::sync::Mutex::new((
                tokio::time::Instant::now(),
                0,
                false,
            ))),
            dispatch: None,
            repository_purge_plans: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            backup_requests: None,
            gc_rounds: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            gc_cursor: Arc::new(tokio::sync::Mutex::new(None)),
            config: None,
            import_settings: evertrace_domain::config::SessionImportConfig::default(),
            core_automatic_enabled: false,
            stable_min_outcome_supported: evertrace_domain::config::ProcedureConfig::default()
                .stable_min_outcome_supported,
            vitality: None,
        }
    }

    pub fn with_vitality(mut self, vitality: Arc<evertrace_store::VitalityStore>) -> Self {
        self.vitality = Some(vitality);
        self
    }

    pub fn with_inventory(mut self, inventory: crate::jobs::InventoryWorker) -> Self {
        self.synthesis = self.synthesis.with_inventory(Some(inventory.clone()));
        self.inventory = Some(inventory);
        self
    }

    pub fn with_dispatch(mut self, dispatch: Arc<RwLock<()>>) -> Self {
        self.dispatch = Some(dispatch);
        self
    }

    pub fn with_backup_requests(mut self, requests: mpsc::Sender<QuiescedBackupRequest>) -> Self {
        self.backup_requests = Some(requests);
        self
    }

    pub fn with_config(mut self, config: Arc<crate::ConfigReloadService>) -> Self {
        self.import = self.import.with_config(Arc::clone(&config));
        self.config = Some(config);
        self
    }

    pub fn with_segmentation(
        mut self,
        segmentation: evertrace_domain::config::SessionSegmentationConfig,
    ) -> Self {
        self.segmentation = segmentation;
        self
    }

    pub fn with_embedding(mut self, embedding: evertrace_domain::config::EmbeddingConfig) -> Self {
        self.embedding = embedding;
        self
    }

    pub async fn run_once(&self) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        self.run_once_with_wake()
            .await
            .map(|outcome| outcome.progress)
    }

    async fn run_once_with_wake(&self) -> Result<RunOnceOutcome, BackgroundSchedulerError> {
        let mut operation = self.clone();
        if let Some(config) = &self.config {
            let config = config
                .admit_job()
                .await
                .map_err(|_| BackgroundSchedulerError::Writer)?;
            operation.runtime =
                crate::config_reload::operation_runtime(&self.runtime, &config.effective)
                    .map_err(|_| BackgroundSchedulerError::Store)?;
            operation.synthesis = config.synthesis.clone();
            operation.synthesis.share_concurrency(
                self.writer
                    .llm_concurrency(operation.synthesis.llm.max_concurrency),
            );
            operation.dreaming = config.effective.config().dreaming.clone();
            operation.segmentation = config.effective.config().segmentation.clone();
            operation.embedding = config.effective.config().embedding.clone();
            operation.catalog = self.catalog.for_config(&config.effective);
            operation.import_settings = config.effective.config().session_import.clone();
            operation.core_automatic_enabled =
                config.effective.config().global_promotion.core_membership
                    == evertrace_domain::config::PromotionLevel::FullAuto;
            operation.stable_min_outcome_supported = config
                .effective
                .config()
                .procedure
                .stable_min_outcome_supported;
            operation.import = self
                .import
                .for_config(Arc::clone(&config.effective))
                .map_err(|_| BackgroundSchedulerError::Store)?;
        }
        operation.inventory = operation
            .inventory
            .map(|worker| worker.for_runtime(operation.runtime.clone()));
        operation.synthesis = operation
            .synthesis
            .with_inventory(operation.inventory.clone());
        operation.run_once_inner().await
    }

    fn capture_admission(&self) -> (CaptureAdmissionState, bool) {
        self.runtime
            .spool_limits()
            .ok()
            .and_then(|limits| {
                let spool = evertrace_capture::DurableSpool::open_read_only(
                    self.runtime.spool_dir.clone(),
                    limits,
                )
                .ok()?;
                let quarantine = std::fs::read_dir(self.runtime.spool_dir.join("quarantine"))
                    .ok()?
                    .next()
                    .transpose()
                    .ok()?
                    .is_some();
                Some((
                    if spool.below_low_watermark().ok()?
                        && spool.pending_gap_markers().ok()?.is_empty()
                        && !quarantine
                    {
                        CaptureAdmissionState::Normal
                    } else {
                        CaptureAdmissionState::Recovering
                    },
                    spool.has_ordinary_backlog().ok()?,
                ))
            })
            .unwrap_or((CaptureAdmissionState::Unavailable, true))
    }

    async fn run_once_inner(&self) -> Result<RunOnceOutcome, BackgroundSchedulerError> {
        let (capture_state, ordinary_pending) = self.capture_admission();
        let optional_allowed = capture_state == CaptureAdmissionState::Normal && !ordinary_pending;
        let mut completed = self.run_gc_round().await?;
        let mut retryable = false;
        if optional_allowed {
            let report = self.report.read().await.clone();
            if let Some(report) = report.as_ref() {
                let refresh = if self.import_settings.historical_metadata_backfill {
                    match self.catalog.refresh_active(report).await {
                        Ok(0) => self.catalog.refresh(report).await,
                        Ok(changed) => {
                            retryable = true;
                            Ok(changed)
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    self.catalog.refresh_active(report).await
                };
                match refresh {
                    Ok(changed) => completed += changed,
                    Err(_) => retryable = true,
                }
            }
        }

        let mut snapshot = Arc::new(
            self.writer
                .project_current(true)
                .await
                .map_err(map_writer)?,
        );
        let mut view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut idle = self.idle.lock().await;
        let pre_plan = self
            .run_pre_plan_work(optional_allowed, &mut snapshot, &mut view, &mut idle)
            .await?;
        completed += pre_plan.completed;
        retryable |= pre_plan.retryable;

        let max_synthesis_wall_time = Duration::from_secs(self.dreaming.max_wall_time.seconds());
        let synthesis_budget = self
            .synthesis
            .durable_budget(max_synthesis_wall_time)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let report = self.report.read().await.clone();
        let now = now_us()?;
        if self.dreaming.forgetting_enabled
            && let Some(vitality) = &self.vitality
        {
            let interval_us = i64::try_from(
                self.dreaming
                    .forgetting_sweep_interval
                    .seconds()
                    .saturating_mul(1_000_000),
            )
            .unwrap_or(i64::MAX);
            if now.saturating_sub(vitality.last_sweep_at_us()) >= interval_us {
                let outcome = crate::jobs::mechanical_forgetting::run_mechanical_forgetting(
                    &self.writer,
                    &snapshot,
                    &self.dreaming,
                    vitality,
                    self.runtime.effective_config_hash,
                    now,
                )
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?;
                retryable |= outcome.proposal_commit_stale;
                if outcome.expired_proposals > 0 {
                    completed += 1;
                    snapshot = Arc::new(
                        self.writer
                            .project_current(true)
                            .await
                            .map_err(map_writer)?,
                    );
                    view =
                        RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                    if !self.import.has_runnable_import_job(&view).await {
                        idle.refresh_async(&snapshot, &view).await?;
                    }
                }
            }
        }
        let mut batch = JobPlanBatch::default();

        self.plan_expired_leases(&snapshot, &mut view, &mut batch, now)?;
        self.plan_incompatible_jobs(&mut view, &synthesis_budget, &mut batch, now);
        if optional_allowed {
            self.plan_promotion_jobs(&snapshot, &mut view, &mut batch, now)?;
        }
        self.plan_projection_jobs(&snapshot, &mut view, &mut batch, now);
        let capture_incomplete = self
            .plan_capture_jobs(&snapshot, &mut view, report.as_ref(), &mut batch, now)
            .await?;
        retryable |= capture_incomplete;
        let selection_time = now_us()?;
        let pre_llm_cooldown = self.llm_cooldown();
        if optional_allowed && pre_llm_cooldown.is_none() {
            self.plan_session_segmentation_jobs(
                &snapshot,
                &mut view,
                report.as_ref(),
                max_synthesis_wall_time,
                selection_time,
                &mut batch,
            )
            .await?;
        }
        if pre_llm_cooldown.is_none() {
            self.plan_synthesis_jobs(
                &snapshot,
                &mut view,
                &idle,
                &synthesis_budget,
                report.as_ref(),
                max_synthesis_wall_time,
                selection_time,
                &mut batch,
            )
            .await?;
        }

        if !batch.events.is_empty() {
            let counts_as_completed = batch.counts_as_completed;
            let had_capture = batch.touched_capture;
            let command = JournalCommand::new(CommandId::new_v7(), batch.events)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            match self
                .writer
                .commit_if_frontier(command, selection_time, snapshot.frontier())
                .await
            {
                Ok(outcome) => {
                    if counts_as_completed {
                        completed += usize::from(!outcome.replayed);
                    }
                    snapshot = Arc::new(
                        self.writer
                            .project_current(true)
                            .await
                            .map_err(map_writer)?,
                    );
                    view =
                        RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                    if !self.import.has_runnable_import_job(&view).await {
                        idle.refresh_async(&snapshot, &view).await?;
                    }
                }
                Err(WriterActorError::StaleFrontier) => {
                    if had_capture {
                        self.capture_cursor.lock().await.rescan_pending = true;
                    }
                    if counts_as_completed {
                        return Ok(RunOnceOutcome {
                            progress: BackgroundProgress {
                                completed,
                                retryable: true,
                            },
                            next_wake_at: None,
                        });
                    }
                    retryable = true;
                }
                Err(error) => return Err(map_writer(error)),
            }
        }

        let select_cas =
            evertrace_capture::CasStore::open_existing(self.runtime.cas_dir.clone()).ok();
        let mut selected = idle.select(
            &snapshot,
            &view,
            capture_state,
            ordinary_pending,
            &self.dreaming,
            select_cas.as_ref(),
            &self.segmentation,
            selection_time,
        )?;
        let llm_cooldown = self.llm_cooldown();
        if llm_cooldown.is_some() {
            selected.retain(|item| {
                item.lane != BackgroundLane::Synthesis
                    || crate::jobs::deep_dream::is_manual_job(&item.job)
            });
        }
        let paused_optional_pending = view.jobs.iter().any(|job| {
            matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                && matches!(
                    job.kind.as_str(),
                    "physical_normalization"
                        | "session_import_v1"
                        | "semantic_synthesis_v1"
                        | crate::jobs::deep_dream::KIND
                        | crate::jobs::asset_extraction::KIND
                        | crate::jobs::procedure_distillation::KIND
                        | crate::segmentation::refinement::KIND
                        | crate::segmentation::session_episode::KIND
                        | PROCEDURE_PROMOTION_JOB_KIND
                        | PROCEDURE_USAGE_JOB_KIND
                        | evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND
                )
        });
        let has_manual_deep_dream = selected
            .iter()
            .any(|selected| crate::jobs::deep_dream::is_manual_job(&selected.job));
        retryable |= (self.dreaming.max_llm_tasks_per_run != 0 || has_manual_deep_dream)
            && selected
                .iter()
                .any(|selected| selected.lane == BackgroundLane::Synthesis);
        retryable |= !optional_allowed && paused_optional_pending;
        let next_wake_at = if selected.is_empty() {
            let dreaming = self.dreaming_for_wake().await?;
            let wake_at = tokio::time::Instant::now();
            let wake_now = now_us()?;
            let wake = self
                .next_wake_from_current(
                    &snapshot, &view, &idle, &dreaming, retryable, wake_at, wake_now,
                )
                .await?;
            Some(wake)
        } else {
            None
        };
        let mut progress = BackgroundProgress {
            completed,
            retryable,
        };
        drop(snapshot);
        drop(view);
        if !selected.is_empty() {
            let had_import = selected
                .iter()
                .any(|item| item.lane == BackgroundLane::Import);
            let only_synthesis = selected
                .iter()
                .all(|item| item.lane == BackgroundLane::Synthesis);
            progress = Box::pin(self.dispatch_selected(
                &selected,
                &mut idle,
                optional_allowed,
                max_synthesis_wall_time,
                progress,
            ))
            .await?;
            let post_llm_cooldown = self.llm_cooldown();
            if only_synthesis && post_llm_cooldown.is_some() {
                progress.retryable = false;
            }
            if had_import
                && !progress.retryable
                && post_llm_cooldown.is_none()
                && self.last_import_seg_plan.lock().await.is_some()
            {
                progress.retryable = true;
            }
        }
        let mut next_wake_at = next_wake_at;
        if optional_allowed && self.embedding.enabled {
            let backfill = self
                .embedding_backfill
                .run_once(
                    &self.embedding,
                    &self.writer,
                    &self.runtime,
                    &self.report,
                    now_us()?,
                )
                .await?;
            progress.completed += backfill.completed;
            progress.retryable |= backfill.retryable;
            if backfill.retryable {
                next_wake_at = None;
            }
        }
        Ok(RunOnceOutcome {
            progress,
            next_wake_at,
        })
    }

    async fn refresh_snapshot_and_view(
        &self,
        snapshot: &mut Arc<CurrentFacts>,
        view: &mut RuntimeSchedulerView,
    ) -> Result<(), BackgroundSchedulerError> {
        *snapshot = Arc::new(
            self.writer
                .project_current(true)
                .await
                .map_err(map_writer)?,
        );
        *view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        Ok(())
    }

    async fn run_pre_plan_work(
        &self,
        optional_allowed: bool,
        snapshot: &mut Arc<CurrentFacts>,
        view: &mut RuntimeSchedulerView,
        idle: &mut SynthesisIdle,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let mut completed = 0;
        let mut retryable = false;
        let mut snapshot_mutated = false;

        if optional_allowed && let Some(inventory) = &self.inventory {
            match inventory.enqueue_observed(snapshot).await {
                Ok(true) => {
                    *snapshot = Arc::new(
                        self.writer
                            .project_current(true)
                            .await
                            .map_err(map_writer)?,
                    );
                    snapshot_mutated = true;
                }
                Ok(false) => {}
                Err(crate::jobs::InventoryWorkerError::StaleFrontier) => retryable = true,
                Err(crate::jobs::InventoryWorkerError::Store) => {
                    return Err(BackgroundSchedulerError::Store);
                }
            }
        }
        if optional_allowed {
            const SEGMENTATION_PAGE_LIMIT: usize = 4;
            for index in 0..SEGMENTATION_PAGE_LIMIT {
                if index != 0 && self.capture_admission() != (CaptureAdmissionState::Normal, false)
                {
                    break;
                }
                let mut after = self.segmentation_after.lock().await;
                let segmentation = crate::segmentation::advance_activity(
                    &self.writer,
                    snapshot,
                    &self.runtime,
                    &mut after,
                )
                .await?;
                drop(after);
                retryable |= segmentation.retryable;
                completed += segmentation.completed;
                if segmentation.completed != 0 {
                    *snapshot = Arc::new(
                        self.writer
                            .project_current(true)
                            .await
                            .map_err(map_writer)?,
                    );
                    snapshot_mutated = true;
                } else {
                    break;
                }
            }
            let scenarios =
                crate::semantic::advance_scenarios(&self.writer, snapshot, &self.runtime).await?;
            retryable |= scenarios.retryable;
            completed += scenarios.completed;
            if scenarios.completed != 0 {
                *snapshot = Arc::new(
                    self.writer
                        .project_current(true)
                        .await
                        .map_err(map_writer)?,
                );
                snapshot_mutated = true;
            }
        }
        if snapshot_mutated {
            *view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                .map_err(|_| BackgroundSchedulerError::Store)?;
        }
        if self.seed_capture_artifacts(snapshot, view).await? {
            self.refresh_snapshot_and_view(snapshot, view).await?;
        }
        if optional_allowed && self.enqueue_procedure_consumers(snapshot, view).await? {
            self.refresh_snapshot_and_view(snapshot, view).await?;
        }
        if !self.import.has_runnable_import_job(view).await {
            idle.refresh_async(snapshot, view).await?;
            if optional_allowed && self.dreaming.idle_enabled {
                let ready = idle.ready_episode_ids(&self.dreaming, now_us()?).collect();
                let checkpoint = crate::segmentation::advance_idle_checkpoints(
                    &self.writer,
                    snapshot,
                    &self.runtime,
                    ready,
                )
                .await?;
                retryable |= checkpoint.retryable;
                completed += checkpoint.completed;
                if checkpoint.completed != 0 {
                    self.refresh_snapshot_and_view(snapshot, view).await?;
                    idle.refresh_async(snapshot, view).await?;
                }
            }
        }
        Ok(BackgroundProgress {
            completed,
            retryable,
        })
    }

    fn plan_expired_leases(
        &self,
        snapshot: &CurrentFacts,
        view: &mut RuntimeSchedulerView,
        batch: &mut JobPlanBatch,
        now: i64,
    ) -> Result<(), BackgroundSchedulerError> {
        let recovery = expired_leases(snapshot.other_rows(), now, snapshot.frontier())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        for action in recovery {
            let mut job = action.job;
            job.state = JobStatus::Queued;
            job.attempt = action.next_attempt;
            job.backoff_until_us = None;
            job.lease_until_us = None;
            job.terminal = None;
            batch.push_job(view, job, now, true);
        }
        Ok(())
    }

    fn plan_incompatible_jobs(
        &self,
        view: &mut RuntimeSchedulerView,
        synthesis_budget: &JobBudget,
        batch: &mut JobPlanBatch,
        now: i64,
    ) {
        let incompatible = view
            .jobs
            .iter()
            .filter(|job| {
                matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                    && (job.kind == "session_import_v1"
                        && !import_job_is_current(job, self.runtime.effective_config_hash)
                        || job.kind == "procedure_review_v1"
                        || matches!(
                            job.kind.as_str(),
                            PROCEDURE_PROMOTION_JOB_KIND
                                | PROCEDURE_USAGE_JOB_KIND
                                | crate::jobs::deep_dream::KIND
                                | crate::jobs::asset_extraction::KIND
                                | crate::jobs::procedure_distillation::KIND
                                | crate::segmentation::refinement::KIND
                        ) && job.state == JobStatus::Queued
                            && job.config_hash != self.runtime.effective_config_hash
                        || job.kind == crate::segmentation::session_episode::KIND
                            && job.state == JobStatus::Queued
                            && (job.config_hash != self.runtime.effective_config_hash
                                || job
                                    .model_id
                                    .as_deref()
                                    .is_some_and(|m| m != self.synthesis.llm.model.as_str()))
                        || job.kind == crate::jobs::synthesis::KIND
                            && (matches!(
                                evertrace_domain::semantic::SemanticJobTarget::parse(
                                    &job.target_revision
                                ),
                                Ok(evertrace_domain::semantic::SemanticJobTarget::Source { .. })
                            ) || !self
                                .synthesis
                                .job_identity_is_current(job, self.runtime.effective_config_hash)
                                || !self.synthesis.job_is_current(
                                    job,
                                    self.runtime.effective_config_hash,
                                    synthesis_budget,
                                )))
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut replacement_keys = BTreeSet::new();
        for mut job in incompatible {
            let needs_replacement = job.kind == "session_import_v1"
                && !view.jobs.iter().any(|current| {
                    current.job_id != job.job_id
                        && matches!(current.state, JobStatus::Queued | JobStatus::Leased)
                        && current.idempotency_key == job.idempotency_key
                        && import_job_is_current(current, self.runtime.effective_config_hash)
                })
                && replacement_keys.insert((job.idempotency_key.clone(), job.target_generation));
            let replacement = needs_replacement
                .then(|| replacement_import_job(&job, self.runtime.effective_config_hash));
            job.state = JobStatus::Failed;
            job.lease_until_us = None;
            job.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason: JobTerminalReason::Unsupported,
                result_ref: Some(job.target_revision.clone()),
            }));
            batch.push_job(view, job, now, true);
            if let Some(replacement) = replacement {
                batch.push_job(view, replacement, now, true);
            }
        }
    }

    fn plan_promotion_jobs(
        &self,
        snapshot: &CurrentFacts,
        view: &mut RuntimeSchedulerView,
        batch: &mut JobPlanBatch,
        now: i64,
    ) -> Result<(), BackgroundSchedulerError> {
        let deadline = Instant::now() + Duration::from_millis(250);
        let usage = crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
            snapshot.frontier(),
            snapshot.other_rows(),
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let cohorts = usage
            .promotion_cohorts(
                self.stable_min_outcome_supported,
                now,
                None,
                PER_LANE_LIMIT,
                deadline,
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
        for cohort in cohorts {
            let target_revision = cohort.procedure_revision_id.to_string();
            if view.jobs.iter().any(|job| {
                job.kind == PROCEDURE_PROMOTION_JOB_KIND
                    && job.target_revision == target_revision
                    && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
            }) {
                continue;
            }
            let job = DurableJob {
                job_id: JobId::new_v7(),
                idempotency_key: format!("{PROCEDURE_PROMOTION_JOB_KIND}:{target_revision}"),
                target_revision,
                target_watermark: snapshot.frontier(),
                target_generation: snapshot.frontier().max(1),
                kind: PROCEDURE_PROMOTION_JOB_KIND.into(),
                algorithm_revision: PROCEDURE_PROMOTION_JOB_KIND.into(),
                model_id: None,
                priority: 0,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: self.runtime.effective_config_hash,
                budget: procedure_promotion_budget(),
                terminal: None,
                lease_until_us: None,
            };
            batch.push_job(view, job, now, false);
        }
        Ok(())
    }

    fn plan_projection_jobs(
        &self,
        snapshot: &CurrentFacts,
        view: &mut RuntimeSchedulerView,
        batch: &mut JobPlanBatch,
        now: i64,
    ) {
        let covered_projections = view
            .jobs
            .iter()
            .filter(|job| job.kind == "objects_projection")
            .map(|job| (job.idempotency_key.clone(), job.target_watermark))
            .collect::<BTreeSet<_>>();
        let jobs = snapshot
            .dirty_for_kind(DirtyTargetKind::ObjectsProjection)
            .into_iter()
            .map(|(dirty, _)| dirty)
            .filter(|dirty| {
                !covered_projections.contains(&(dirty.stable_key(), dirty.source_watermark))
            })
            .take(PER_LANE_LIMIT)
            .map(|dirty| DurableJob {
                job_id: JobId::new_v7(),
                idempotency_key: dirty.stable_key(),
                target_revision: dirty.target_id.clone(),
                target_watermark: dirty.source_watermark,
                target_generation: dirty.source_watermark.max(1),
                kind: "objects_projection".into(),
                algorithm_revision: dirty.algorithm_revision.clone(),
                model_id: None,
                priority: 0,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: self.runtime.effective_config_hash,
                budget: JobBudget {
                    max_items: 1,
                    max_bytes: None,
                    max_input_tokens: None,
                    max_output_tokens: None,
                    max_calls: None,
                    max_wall_time_ms: 250,
                },
                terminal: None,
                lease_until_us: None,
            })
            .collect::<Vec<_>>();
        for job in jobs {
            batch.push_job(view, job, now, false);
        }
    }

    async fn plan_capture_jobs(
        &self,
        snapshot: &CurrentFacts,
        view: &mut RuntimeSchedulerView,
        report: Option<&CodexCapabilities>,
        batch: &mut JobPlanBatch,
        now: i64,
    ) -> Result<bool, BackgroundSchedulerError> {
        let (probed, capture_page_incomplete) = {
            let current_manifest = report
                .filter(|report| report.validate().is_ok())
                .map(|report| report.adapter_manifest_id.as_str());
            let mut capture_jobs_by_target = BTreeMap::<&str, Vec<&DurableJob>>::new();
            let mut active_capture_targets = BTreeSet::new();
            for job in &view.jobs {
                if is_capture_job(job) {
                    capture_jobs_by_target
                        .entry(job.target_revision.as_str())
                        .or_default()
                        .push(job);
                    if matches!(job.state, JobStatus::Queued | JobStatus::Leased) {
                        active_capture_targets.insert(job.target_revision.as_str());
                    }
                }
            }
            let mut cursor = self.capture_cursor.lock().await;
            if cursor.after.is_none() {
                cursor.rescan_pending = false;
            }
            let mut scan_after = cursor.after.clone();
            let mut page = Vec::with_capacity(CAPTURE_PROBE_LIMIT + 1);
            let mut unadmittable_inspected = 0_usize;
            let mut last_inspected: Option<String> = None;
            let mut budget_hit = false;
            const CAPTURE_DB_BATCH: usize = 64;
            'scan: loop {
                let batch_items =
                    snapshot.capture_dirty_after(scan_after.as_deref(), CAPTURE_DB_BATCH);
                let batch_len = batch_items.len();
                if batch_len == 0 {
                    break;
                }
                for (target_id, dirty, physical) in batch_items {
                    scan_after = Some(target_id.clone());
                    if capture_target_covered_indexed(
                        &capture_jobs_by_target,
                        &dirty,
                        self.runtime.effective_config_hash,
                    ) {
                        continue;
                    }
                    let observation_id = SourceObservationId::from_str(&target_id)
                        .map_err(|_| BackgroundSchedulerError::Store)?;
                    if active_capture_targets.contains(target_id.as_str()) {
                        page.push(target_id);
                        if page.len() > CAPTURE_PROBE_LIMIT {
                            break 'scan;
                        }
                        continue;
                    }
                    let (observation, _) = snapshot
                        .source_observation(observation_id)
                        .ok_or(BackgroundSchedulerError::Store)?;
                    observation
                        .validate()
                        .map_err(|_| BackgroundSchedulerError::Store)?;
                    let (receipt, _) = snapshot
                        .source_receipt(observation.source_receipt_ref)
                        .ok_or(BackgroundSchedulerError::Store)?;
                    receipt
                        .validate()
                        .map_err(|_| BackgroundSchedulerError::Store)?;
                    let weak_import = dirty.target_kind == DirtyTargetKind::PhysicalNormalization
                        && evertrace_store::is_weak_session_import_observation(
                            &observation,
                            &receipt,
                        );
                    let manifest = receipt.adapter_manifest_ref.as_str();
                    let native_physical = physical
                        && native_generation_manifest(manifest, self.runtime.generation).is_some();
                    let admitted = !weak_import
                        && !(current_manifest.is_none() && !native_physical)
                        && (current_manifest == Some(manifest) || native_physical);
                    if admitted {
                        page.push(target_id);
                        if page.len() > CAPTURE_PROBE_LIMIT {
                            break 'scan;
                        }
                    } else {
                        unadmittable_inspected += 1;
                        last_inspected = Some(target_id);
                        if unadmittable_inspected >= CAPTURE_UNADMITTABLE_BUDGET {
                            budget_hit = true;
                            break 'scan;
                        }
                    }
                }
                if batch_len < CAPTURE_DB_BATCH {
                    break;
                }
            }
            let more = page.len() > CAPTURE_PROBE_LIMIT;
            page.truncate(CAPTURE_PROBE_LIMIT);
            cursor.after = if more {
                page.last().cloned()
            } else if budget_hit {
                last_inspected
            } else {
                None
            };
            let retryable = more || budget_hit || cursor.rescan_pending;
            if !more && !budget_hit {
                cursor.rescan_pending = false;
            }
            (page, retryable)
        };
        let probed = probed
            .iter()
            .map(|target| {
                SourceObservationId::from_str(target).map_err(|_| BackgroundSchedulerError::Store)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut capture_items = BTreeMap::new();
        for chunk in probed.chunks(16) {
            let frontier = snapshot
                .reconciliation_frontier_for_observations(chunk)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            for item in frontier.items {
                let replace = item.target_kind == DirtyTargetKind::CaptureReconciliation
                    && capture_items.get(&item.target_id).is_some_and(
                        |current: &evertrace_store::ReconciliationWorkItem| {
                            current.target_kind == DirtyTargetKind::PhysicalNormalization
                        },
                    );
                if replace || !capture_items.contains_key(&item.target_id) {
                    capture_items.insert(item.target_id.clone(), item);
                }
            }
        }
        let mut capture_jobs = Vec::new();
        for item in capture_items.into_values() {
            let kind = match item.target_kind {
                DirtyTargetKind::PhysicalNormalization => "physical_normalization",
                DirtyTargetKind::CaptureReconciliation => "capture_reconciliation",
                _ => return Err(BackgroundSchedulerError::Store),
            };
            let idempotency_key = format!("{kind}:{}", item.target_id);
            let active = view
                .jobs
                .iter()
                .filter(|job| {
                    is_capture_job(job)
                        && job.target_revision == item.target_id
                        && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                })
                .collect::<Vec<_>>();
            let current_active = active
                .iter()
                .filter(|existing| {
                    existing.kind == kind
                        && existing.idempotency_key == idempotency_key
                        && existing.target_watermark == item.source_event_seq
                        && existing.target_generation == item.source_event_seq.max(1)
                        && capture_job_is_current(existing, self.runtime.effective_config_hash)
                })
                .count();
            if current_active > 1 {
                return Err(BackgroundSchedulerError::Store);
            }
            for existing in active {
                let exact_tuple = existing.kind == kind
                    && existing.idempotency_key == idempotency_key
                    && existing.target_watermark == item.source_event_seq
                    && existing.target_generation == item.source_event_seq.max(1);
                if exact_tuple
                    && capture_job_is_current(existing, self.runtime.effective_config_hash)
                {
                    continue;
                }
                let mut failed = (*existing).clone();
                failed.state = JobStatus::Failed;
                failed.lease_until_us = None;
                failed.backoff_until_us = None;
                failed.terminal = Some(Box::new(JobTerminalAudit {
                    outcome: JobTerminalOutcome::Failed,
                    reason: if exact_tuple {
                        JobTerminalReason::Unsupported
                    } else {
                        JobTerminalReason::StaleGeneration
                    },
                    result_ref: Some(failed.target_revision.clone()),
                }));
                capture_jobs.push(failed);
            }
            if current_active == 1 {
                continue;
            }
            let matching = |job: &DurableJob| {
                job.kind == kind
                    && job.idempotency_key == idempotency_key
                    && job.target_watermark == item.source_event_seq
                    && job.target_generation == item.source_event_seq.max(1)
                    && capture_job_is_current(job, self.runtime.effective_config_hash)
            };
            let covered = view
                .jobs
                .iter()
                .any(|job| matching(job) && !capture_stale_retry(job));
            if covered || resolve_capture_manifests(&item, report, &self.runtime).is_none() {
                continue;
            }
            if let Some(previous) = view
                .jobs
                .iter()
                .find(|job| matching(job) && capture_stale_retry(job))
            {
                let mut retry = previous.clone();
                retry.state = JobStatus::Queued;
                retry.attempt = retry
                    .attempt
                    .checked_add(1)
                    .ok_or(BackgroundSchedulerError::Store)?;
                retry.terminal = None;
                retry.lease_until_us = None;
                retry.backoff_until_us = Some(now.saturating_add(RETRY_DELAY.as_micros() as i64));
                capture_jobs.push(retry);
                continue;
            }
            capture_jobs.push(DurableJob {
                job_id: JobId::new_v7(),
                idempotency_key,
                target_revision: item.target_id,
                target_watermark: item.source_event_seq,
                target_generation: item.source_event_seq.max(1),
                kind: kind.into(),
                algorithm_revision: CAPTURE_ALGORITHM_REVISION.into(),
                model_id: None,
                priority: 0,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: self.runtime.effective_config_hash,
                budget: capture_job_budget(),
                terminal: None,
                lease_until_us: None,
            });
        }
        for job in capture_jobs {
            batch.touched_capture = true;
            batch.push_job(view, job, now, false);
        }
        Ok(capture_page_incomplete)
    }

    async fn cached_session_candidates(
        &self,
        snapshot: &Arc<CurrentFacts>,
        view: &RuntimeSchedulerView,
        config: &evertrace_domain::config::SessionSegmentationConfig,
    ) -> Result<
        Arc<Vec<crate::segmentation::session_episode::SessionUncutBuffer>>,
        BackgroundSchedulerError,
    > {
        let seg_rows = snapshot
            .other_data_rows()
            .filter(|row| {
                matches!(
                    row.object_kind.as_deref(),
                    Some(
                        "session_import_current"
                            | "work_episode"
                            | "work_binding"
                            | "operation"
                            | "task"
                            | "workstream"
                            | "repository"
                            | "worktree"
                            | "worktree_snapshot"
                            | "object_deletion"
                            | "scope_purge"
                    )
                )
            })
            .map(|row| (row.row_id.clone(), row.source_event_seq))
            .collect::<Vec<_>>();
        let import_jobs = view
            .jobs
            .iter()
            .filter(|job| job.kind == "session_import_v1")
            .map(|job| (job.job_id, job_status_tag(job.state), job.target_watermark))
            .collect::<Vec<_>>();
        let key: SessionCandidateKey = (
            snapshot.source_receipts_version(),
            snapshot.evidence_surfaces_version(),
            seg_rows,
            import_jobs,
            config.clone(),
        );
        let mut incremental = {
            let guard = self.session_candidates_cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.key == key {
                    return Ok(Arc::clone(&cached.candidates));
                }
                cached.incremental.clone()
            } else {
                crate::segmentation::session_episode::SessionCandidateCache::default()
            }
        };
        let cas_dir = self.runtime.cas_dir.clone();
        let (candidates, incremental) = if snapshot.is_cold_backed() {
            let snap = Arc::clone(snapshot);
            let cfg = config.clone();
            tokio::task::spawn_blocking(move || {
                let cas = evertrace_capture::CasStore::open_existing(cas_dir).ok();
                let res = crate::segmentation::session_episode::session_candidates_incremental(
                    &snap,
                    cas.as_ref(),
                    &cfg,
                    &mut incremental,
                )?;
                Ok::<_, crate::segmentation::session_episode::SessionEpisodeError>((
                    res,
                    incremental,
                ))
            })
            .await
            .map_err(|_| BackgroundSchedulerError::Store)?
            .map_err(|_| BackgroundSchedulerError::Store)?
        } else {
            let cas = evertrace_capture::CasStore::open_existing(cas_dir).ok();
            let res = crate::segmentation::session_episode::session_candidates_incremental(
                snapshot,
                cas.as_ref(),
                config,
                &mut incremental,
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            (res, incremental)
        };
        let candidates = Arc::new(candidates);
        let mut guard = self.session_candidates_cache.lock().await;
        *guard = Some(CachedSessionCandidates {
            key,
            incremental,
            candidates: Arc::clone(&candidates),
        });
        Ok(candidates)
    }

    #[allow(clippy::too_many_arguments)]
    async fn plan_session_segmentation_jobs(
        &self,
        snapshot: &Arc<CurrentFacts>,
        view: &mut RuntimeSchedulerView,
        report: Option<&CodexCapabilities>,
        max_synthesis_wall_time: Duration,
        selection_time: i64,
        batch: &mut JobPlanBatch,
    ) -> Result<(), BackgroundSchedulerError> {
        if !self.dreaming.idle_enabled || self.dreaming.max_llm_tasks_per_run == 0 {
            return Ok(());
        }
        {
            let mut last = self.last_import_seg_plan.lock().await;
            if self.import.has_runnable_import_job(view).await {
                let now_inst = Instant::now();
                if last.is_some_and(|prev| {
                    now_inst.saturating_duration_since(prev) < Duration::from_secs(10)
                }) {
                    return Ok(());
                }
                *last = Some(now_inst);
            } else {
                *last = None;
            }
        }
        let candidates = self
            .cached_session_candidates(snapshot, view, &self.segmentation)
            .await?;
        let planned = crate::segmentation::session_episode::plan_jobs_from_candidates(
            &self.writer,
            snapshot,
            view,
            &candidates,
            report,
            &self.synthesis,
            &self.segmentation,
            self.runtime.effective_config_hash,
            max_synthesis_wall_time,
            selection_time,
            PER_LANE_LIMIT,
        )
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?;
        for job in planned {
            batch.push_job(view, job, selection_time, false);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn plan_synthesis_jobs(
        &self,
        snapshot: &CurrentFacts,
        view: &mut RuntimeSchedulerView,
        idle: &SynthesisIdle,
        synthesis_budget: &JobBudget,
        report: Option<&CodexCapabilities>,
        max_synthesis_wall_time: Duration,
        selection_time: i64,
        batch: &mut JobPlanBatch,
    ) -> Result<(), BackgroundSchedulerError> {
        let covered = view
            .jobs
            .iter()
            .filter(|job| {
                job.kind == "semantic_synthesis_v1"
                    && self
                        .synthesis
                        .job_identity_is_current(job, self.runtime.effective_config_hash)
                    && (!matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                        || self.synthesis.job_is_current(
                            job,
                            self.runtime.effective_config_hash,
                            synthesis_budget,
                        ))
            })
            .map(|job| {
                (
                    job.idempotency_key.clone(),
                    job.target_generation,
                    job.config_hash,
                )
            })
            .collect();
        let mut synthesis_candidates = if self.dreaming.max_llm_tasks_per_run == 0 {
            Vec::new()
        } else {
            let ready_list = idle
                .ready_episodes(&self.dreaming, selection_time)
                .collect::<Vec<_>>();
            let retries = self.synthesis.retry_failed_session_episode_jobs(
                &view.jobs,
                ready_list.iter(),
                self.runtime.effective_config_hash,
                synthesis_budget,
                selection_time,
                PER_LANE_LIMIT,
            );
            let episodes = self
                .synthesis
                .durable_jobs_for_episodes(
                    ready_list.into_iter(),
                    self.runtime.effective_config_hash,
                    &covered,
                    PER_LANE_LIMIT,
                    max_synthesis_wall_time,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?;
            let mut candidates = retries;
            candidates.extend(
                episodes
                    .into_iter()
                    .take(PER_LANE_LIMIT.saturating_sub(candidates.len())),
            );
            candidates
        };
        let _ = report;
        if self.dreaming.idle_enabled && self.dreaming.max_llm_tasks_per_run != 0 {
            synthesis_candidates.extend(
                crate::jobs::asset_extraction::plan_jobs(
                    snapshot,
                    view,
                    &self.synthesis,
                    self.runtime.effective_config_hash,
                    max_synthesis_wall_time,
                    PER_LANE_LIMIT,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?,
            );
            synthesis_candidates.extend(
                crate::jobs::procedure_distillation::plan_jobs(
                    snapshot,
                    view,
                    &self.synthesis,
                    self.dreaming.procedure_distillation_mode,
                    self.runtime.effective_config_hash,
                    max_synthesis_wall_time,
                    PER_LANE_LIMIT,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?,
            );
            synthesis_candidates.extend(
                crate::jobs::deep_dream::plan_jobs(
                    snapshot,
                    view,
                    &self.synthesis,
                    &self.dreaming,
                    self.runtime.effective_config_hash,
                    max_synthesis_wall_time,
                    selection_time,
                    PER_LANE_LIMIT,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?,
            );
        }
        if self.dreaming.idle_enabled
            && self.dreaming.max_llm_tasks_per_run != 0
            && self.synthesis.llm.enabled
            && self.synthesis.provider.is_some()
        {
            synthesis_candidates.extend(
                crate::segmentation::refinement::jobs(
                    &self.writer,
                    snapshot,
                    idle.episodes.values().filter(|episode| {
                        idle.delay(episode, &self.dreaming, selection_time)
                            .is_some_and(|delay| delay.is_zero())
                    }),
                    &self.synthesis,
                    &self.runtime,
                    view,
                    max_synthesis_wall_time,
                    selection_time,
                    PER_LANE_LIMIT,
                )
                .await?,
            );
        }
        for job in synthesis_candidates {
            batch.push_job(view, job, selection_time, false);
        }
        Ok(())
    }

    async fn dispatch_selected(
        &self,
        selected: &[ScheduledJob],
        idle: &mut SynthesisIdle,
        optional_allowed: bool,
        max_synthesis_wall_time: Duration,
        BackgroundProgress {
            mut completed,
            mut retryable,
        }: BackgroundProgress,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        for selected_job in selected
            .iter()
            .filter(|selected| selected.lane == BackgroundLane::Critical)
        {
            if let Some(claimed) = self.claim_job(&selected_job.job).await? {
                match claimed.job.kind.as_str() {
                    CORE_AUTOMATIC_JOB => {
                        let progress = Box::pin(self.run_core_automatic(claimed.job)).await?;
                        completed += progress.completed;
                        retryable |= progress.retryable;
                    }
                    "support_closure" => {
                        completed += self
                            .run_support_closure(&claimed.current, &claimed.job)
                            .await?;
                    }
                    "capture_reconciliation" => {
                        let progress = self.run_capture_reconciliation(claimed).await?;
                        completed += progress.completed;
                        retryable |= progress.retryable;
                    }
                    CAPTURE_ARTIFACT_JOB_KIND => {
                        let progress = self.run_capture_artifact(claimed).await?;
                        completed += progress.completed;
                        retryable |= progress.retryable;
                    }
                    _ => return Err(BackgroundSchedulerError::Store),
                }
            }
        }
        for selected_job in selected
            .iter()
            .filter(|selected| selected.lane == BackgroundLane::Deterministic)
        {
            if selected_job.job.kind == "physical_normalization"
                && let Some(progress) = self
                    .try_run_physical_normalization_direct(&selected_job.job)
                    .await?
            {
                completed += progress.completed;
                retryable |= progress.retryable;
                continue;
            }
            if let Some(claimed) = self.claim_job(&selected_job.job).await? {
                if claimed.job.kind == PROCEDURE_USAGE_JOB_KIND {
                    let progress = Box::pin(self.run_procedure_consumer(claimed)).await?;
                    completed += progress.completed;
                    retryable |= progress.retryable;
                    continue;
                }
                if claimed.job.kind == PROCEDURE_PROMOTION_JOB_KIND {
                    let progress = self.run_procedure_promotion(claimed).await?;
                    completed += progress.completed;
                    retryable |= progress.retryable;
                    continue;
                }
                if claimed.job.kind == "physical_normalization" {
                    let progress = self.run_capture_reconciliation(claimed).await?;
                    completed += progress.completed;
                    retryable |= progress.retryable;
                    continue;
                }
                if claimed.job.kind != "objects_projection" {
                    return Err(BackgroundSchedulerError::Store);
                }
                if claimed.current.frontier() < claimed.job.target_watermark {
                    retryable = true;
                    continue;
                }
                self.writer.sync_frontier().await.map_err(map_writer)?;
                let mut terminal = claimed.job;
                terminal.state = JobStatus::Succeeded;
                terminal.lease_until_us = None;
                terminal.terminal = Some(Box::new(JobTerminalAudit {
                    outcome: JobTerminalOutcome::Succeeded,
                    reason: JobTerminalReason::Completed,
                    result_ref: Some(terminal.target_revision.clone()),
                }));
                let occurred_at_us = now_us()?;
                let command = JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        occurred_at_us,
                        terminal.config_hash,
                        terminal.algorithm_revision.clone(),
                        JournalPayload::JobState(terminal),
                    )],
                )
                .map_err(|_| BackgroundSchedulerError::Store)?;
                match self
                    .writer
                    .commit_if_frontier(command, occurred_at_us, claimed.current.frontier())
                    .await
                {
                    Ok(outcome) => completed += usize::from(!outcome.replayed),
                    Err(WriterActorError::StaleFrontier) => retryable = true,
                    Err(error) => return Err(map_writer(error)),
                }
            }
        }
        if let Some(selected_job) = selected
            .iter()
            .find(|selected| selected.lane == BackgroundLane::Maintenance)
        {
            if selected_job.job.kind == evertrace_store::projections::INVENTORY_JOB_KIND {
                if let Some(inventory) = &self.inventory {
                    match inventory.run_job(&selected_job.job).await {
                        Ok(progress) => {
                            completed += usize::from(progress.completed);
                            retryable |= progress.retryable;
                        }
                        Err(crate::jobs::InventoryWorkerError::StaleFrontier) => retryable = true,
                        Err(crate::jobs::InventoryWorkerError::Store) => {
                            return Err(BackgroundSchedulerError::Store);
                        }
                    }
                }
            } else if let Some(claimed) = self.claim_job(&selected_job.job).await? {
                if claimed.job.kind == QUIESCED_BACKUP_CREATE_JOB_KIND {
                    let progress = self.run_backup_create(claimed).await?;
                    completed += progress.completed;
                    retryable |= progress.retryable;
                } else if claimed.job.kind == QUIESCED_BACKUP_VERIFY_JOB_KIND {
                    let progress = self.run_backup_verify(claimed).await?;
                    completed += progress.completed;
                    retryable |= progress.retryable;
                } else if claimed.job.kind == evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND {
                    let progress = crate::jobs::reconcile_repository_scope_purge_batch(
                        &self.writer,
                        &self.runtime,
                        claimed
                            .current
                            .into_full_snapshot()
                            .map_err(|_| BackgroundSchedulerError::Store)?,
                        &claimed.job,
                        &self.repository_purge_plans,
                    )
                    .await
                    .map_err(map_writer)?;
                    completed += usize::from(progress.committed);
                    retryable |= progress.retryable;
                } else {
                    return Err(BackgroundSchedulerError::Store);
                }
            } else {
                retryable = true;
            }
        }
        let has_manual_deep_dream = selected
            .iter()
            .any(|selected| crate::jobs::deep_dream::is_manual_job(&selected.job));
        if optional_allowed && (self.dreaming.max_llm_tasks_per_run != 0 || has_manual_deep_dream) {
            let synthesis_jobs = if self.dreaming.max_llm_tasks_per_run == 0 {
                selected
                    .iter()
                    .filter(|selected| crate::jobs::deep_dream::is_manual_job(&selected.job))
                    .map(|selected| &selected.job)
                    .collect::<Vec<_>>()
            } else {
                selected
                    .iter()
                    .filter(|selected| selected.lane == BackgroundLane::Synthesis)
                    .take(usize::from(self.dreaming.max_llm_tasks_per_run))
                    .map(|selected| &selected.job)
                    .collect::<Vec<_>>()
            };
            let progress = Box::pin(self.dispatch_synthesis_jobs(
                &synthesis_jobs,
                idle,
                max_synthesis_wall_time,
            ))
            .await?;
            completed += progress.completed;
            retryable |= progress.retryable;
        }
        // Dispatch direct incremental session import after already-idle
        // synthesis jobs so newly imported receipts in the same tick do not
        // prematurely reset SynthesisIdle before an eligible synthesis claim.
        if optional_allowed
            && selected
                .iter()
                .any(|selected| selected.lane == BackgroundLane::Import)
        {
            let Some(import_job) = selected
                .iter()
                .find(|selected| selected.lane == BackgroundLane::Import)
            else {
                return Err(BackgroundSchedulerError::Store);
            };
            let max_items = usize::try_from(import_job.job.budget.max_items)
                .unwrap_or(usize::MAX)
                .min(PER_LANE_LIMIT);
            let max_bytes = 4 * 1024 * 1024;
            let wall_time_ms = 1_000;
            let max_records = 256;
            let import_deadline = Instant::now() + Duration::from_millis(8_000);
            loop {
                match self
                    .import
                    .process_queued_once(
                        max_items,
                        SessionImportBudget {
                            max_bytes,
                            max_records,
                            max_work_time: Duration::from_millis(wall_time_ms),
                        },
                    )
                    .await
                {
                    Ok((processed, pending)) => {
                        completed += processed;
                        retryable |= pending;
                        if !pending
                            || processed == 0
                            || Instant::now() >= import_deadline
                            || self.capture_admission() != (CaptureAdmissionState::Normal, false)
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        retryable = true;
                        break;
                    }
                }
            }
        }
        Ok(BackgroundProgress {
            completed,
            retryable,
        })
    }

    async fn dispatch_synthesis_jobs(
        &self,
        jobs: &[&DurableJob],
        idle: &mut SynthesisIdle,
        max_synthesis_wall_time: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        enum ParallelOutcome {
            Episode(
                Result<
                    Result<JournalCommand, crate::semantic::SemanticServiceError>,
                    tokio::time::error::Elapsed,
                >,
            ),
            AssetExtraction(
                Result<
                    Result<
                        crate::jobs::asset_extraction::AssetExtractionOutcome,
                        crate::semantic::SemanticServiceError,
                    >,
                    tokio::time::error::Elapsed,
                >,
            ),
        }
        type ParallelExecution = (DurableJob, ParallelOutcome);
        let synthesis_started = std::time::Instant::now();
        let max_parallel = usize::from(self.synthesis.llm.max_concurrency).max(1);
        let mut completed = 0_usize;
        let mut retryable = false;
        let mut stop_claiming = false;
        let mut in_flight: Vec<
            std::pin::Pin<Box<dyn std::future::Future<Output = ParallelExecution> + Send + '_>>,
        > = Vec::with_capacity(max_parallel);
        let mut in_flight_targets = BTreeSet::<String>::new();

        for selected_job in jobs {
            if !crate::jobs::deep_dream::is_manual_job(selected_job)
                && self.llm_cooldown().is_some()
            {
                break;
            }
            if !is_parallel_synthesis_job(selected_job) {
                while let Some((done_job, outcome)) = next_ready_future(&mut in_flight).await {
                    in_flight_targets.remove(&done_job.target_revision);
                    let (progress, timed_out) = match outcome {
                        ParallelOutcome::Episode(exec) => {
                            self.commit_synthesis_execution(&done_job, exec).await?
                        }
                        ParallelOutcome::AssetExtraction(exec) => (
                            self.commit_asset_extraction_execution(&done_job, exec)
                                .await?,
                            false,
                        ),
                    };
                    completed += progress.completed;
                    retryable |= progress.retryable;
                    if timed_out || self.llm_cooldown().is_some() {
                        stop_claiming = true;
                    }
                }
                if stop_claiming {
                    break;
                }
                let Some(remaining_wall_time) =
                    max_synthesis_wall_time.checked_sub(synthesis_started.elapsed())
                else {
                    retryable = true;
                    break;
                };
                let Some(claimed) = self.claim_job_with_idle(selected_job, Some(idle)).await?
                else {
                    retryable = true;
                    continue;
                };
                let progress =
                    Box::pin(self.run_serial_synthesis_job(claimed, remaining_wall_time)).await?;
                completed += progress.completed;
                retryable |= progress.retryable;
                continue;
            }

            while in_flight.len() >= max_parallel
                || in_flight_targets.contains(&selected_job.target_revision)
            {
                let Some((done_job, outcome)) = next_ready_future(&mut in_flight).await else {
                    break;
                };
                in_flight_targets.remove(&done_job.target_revision);
                let (progress, timed_out) = match outcome {
                    ParallelOutcome::Episode(exec) => {
                        self.commit_synthesis_execution(&done_job, exec).await?
                    }
                    ParallelOutcome::AssetExtraction(exec) => (
                        self.commit_asset_extraction_execution(&done_job, exec)
                            .await?,
                        false,
                    ),
                };
                completed += progress.completed;
                retryable |= progress.retryable;
                if timed_out || self.llm_cooldown().is_some() {
                    stop_claiming = true;
                }
            }
            if stop_claiming {
                break;
            }
            let Some(remaining_wall_time) =
                max_synthesis_wall_time.checked_sub(synthesis_started.elapsed())
            else {
                retryable = true;
                break;
            };
            let Some(claimed) = self.claim_job_with_idle(selected_job, Some(idle)).await? else {
                retryable = true;
                continue;
            };
            if !self
                .synthesis_repository_allowed(&claimed.current, &claimed.job)
                .await?
            {
                let frontier = self.writer.sync_frontier().await.map_err(map_writer)?;
                self.fail_stale(&claimed.job, frontier).await?;
                completed += 1;
                continue;
            }
            let occurred_at_us = now_us()?;
            let job_wall_time = Duration::from_millis(claimed.job.budget.max_wall_time_ms);
            let ClaimedJob {
                current,
                job,
                report: claim_report,
            } = claimed;
            drop(claim_report);
            in_flight_targets.insert(job.target_revision.clone());
            if job.kind == crate::jobs::asset_extraction::KIND {
                let timeout_budget = remaining_wall_time.min(job_wall_time);
                in_flight.push(Box::pin(async move {
                    let job_for_exec = job.clone();
                    let execution = tokio::time::timeout(
                        timeout_budget,
                        crate::jobs::asset_extraction::execute(
                            &self.writer,
                            &self.synthesis,
                            &self.embedding,
                            current,
                            &job_for_exec,
                            occurred_at_us,
                            |refs| {
                                let check_job = job_for_exec.clone();
                                async move {
                                    self.check_job_refs_admitted(
                                        &check_job,
                                        &refs,
                                        crate::jobs::asset_extraction::is_current,
                                    )
                                    .await
                                }
                            },
                        ),
                    )
                    .await;
                    (job, ParallelOutcome::AssetExtraction(execution))
                }));
            } else {
                let daily_wall_time = self
                    .synthesis
                    .remaining_daily_wall_time(&current, occurred_at_us)
                    .map_err(|_| BackgroundSchedulerError::Store)?;
                let timeout_budget = remaining_wall_time.min(job_wall_time).min(daily_wall_time);
                in_flight.push(Box::pin(async move {
                    let job_for_exec = job.clone();
                    let execution_future = async move {
                        let report = self.report.read().await.clone();
                        let job_for_closure = job_for_exec.clone();
                        Box::pin(self.synthesis.execute_owned_episode_job(
                            current,
                            &job_for_exec,
                            occurred_at_us,
                            max_synthesis_wall_time,
                            &self.writer,
                            (&self.runtime, report.as_ref()),
                            move |refs| {
                                let check_job = job_for_closure.clone();
                                async move {
                                    self.check_job_refs_admitted(
                                        &check_job,
                                        &refs,
                                        crate::jobs::synthesis::synthesis_target_is_current,
                                    )
                                    .await
                                }
                            },
                        ))
                        .await
                    };
                    let execution = if daily_wall_time.is_zero() {
                        Ok(execution_future.await)
                    } else {
                        tokio::time::timeout(timeout_budget, execution_future).await
                    };
                    (job, ParallelOutcome::Episode(execution))
                }));
            }
        }

        while let Some((done_job, outcome)) = next_ready_future(&mut in_flight).await {
            in_flight_targets.remove(&done_job.target_revision);
            let progress = match outcome {
                ParallelOutcome::Episode(exec) => {
                    self.commit_synthesis_execution(&done_job, exec).await?.0
                }
                ParallelOutcome::AssetExtraction(exec) => {
                    self.commit_asset_extraction_execution(&done_job, exec)
                        .await?
                }
            };
            completed += progress.completed;
            retryable |= progress.retryable;
        }
        Ok(BackgroundProgress {
            completed,
            retryable,
        })
    }

    async fn run_serial_synthesis_job(
        &self,
        claimed: ClaimedJob,
        remaining_wall_time: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        if claimed.job.kind == crate::segmentation::refinement::KIND {
            return Box::pin(self.run_phase_refinement(claimed, remaining_wall_time)).await;
        }
        if claimed.job.kind == crate::segmentation::session_episode::KIND {
            return Box::pin(self.run_session_segmentation(claimed, remaining_wall_time)).await;
        }
        if claimed.job.kind == crate::jobs::deep_dream::KIND {
            return Box::pin(self.run_deep_dream(claimed, remaining_wall_time)).await;
        }
        if claimed.job.kind == crate::jobs::procedure_distillation::KIND {
            return Box::pin(self.run_procedure_distillation(claimed, remaining_wall_time)).await;
        }
        let frontier = self.writer.sync_frontier().await.map_err(map_writer)?;
        self.fail_stale(&claimed.job, frontier).await?;
        Ok(BackgroundProgress {
            completed: 1,
            retryable: false,
        })
    }

    async fn commit_synthesis_execution(
        &self,
        job: &DurableJob,
        execution: Result<
            Result<JournalCommand, crate::semantic::SemanticServiceError>,
            tokio::time::error::Elapsed,
        >,
    ) -> Result<(BackgroundProgress, bool), BackgroundSchedulerError> {
        match execution {
            Err(_) => Ok((
                BackgroundProgress {
                    completed: 0,
                    retryable: true,
                },
                true,
            )),
            Ok(Ok(command)) => Ok((self.commit_source_synthesis(job, command).await?, false)),
            Ok(Err(_)) => {
                let current = self
                    .writer
                    .project_current(true)
                    .await
                    .map_err(map_writer)?;
                if !RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                    .map_err(|_| BackgroundSchedulerError::Store)?
                    .jobs
                    .iter()
                    .any(|current| current == job)
                {
                    return Ok((BackgroundProgress::default(), false));
                }
                self.fail_stale(job, current.frontier()).await?;
                Ok((
                    BackgroundProgress {
                        completed: 1,
                        retryable: false,
                    },
                    false,
                ))
            }
        }
    }

    async fn run_phase_refinement(
        &self,
        claimed: ClaimedJob,
        remaining: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let job = claimed.job;
        let execution = crate::segmentation::refinement::execute(
            &self.writer,
            &claimed.current,
            &job,
            &self.synthesis,
            &self.runtime,
            now_us()?,
        );
        let command = tokio::time::timeout(
            remaining.min(Duration::from_millis(job.budget.max_wall_time_ms)),
            execution,
        )
        .await
        .ok()
        .and_then(Result::ok);
        for _ in 0..16 {
            let snapshot = self
                .writer
                .project_current(true)
                .await
                .map_err(map_writer)?;
            if !crate::segmentation::refinement::lease_current(&snapshot, &job)? {
                return Ok(BackgroundProgress::default());
            }
            let Some(command) = &command else {
                let progress = self
                    .finish_job(
                        &job,
                        snapshot.frontier(),
                        JobTerminalOutcome::Failed,
                        JobTerminalReason::SourceUnavailable,
                    )
                    .await?;
                if progress.retryable {
                    continue;
                }
                return Ok(progress);
            };
            if crate::segmentation::refinement::allowed(
                &self.writer,
                &snapshot,
                &job,
                &self.runtime,
            )
            .await?
            .is_none()
            {
                if self.writer.sync_frontier().await.map_err(map_writer)? != snapshot.frontier() {
                    continue;
                }
                let progress = self
                    .finish_job(
                        &job,
                        snapshot.frontier(),
                        JobTerminalOutcome::Failed,
                        JobTerminalReason::StaleGeneration,
                    )
                    .await?;
                if progress.retryable {
                    continue;
                }
                return Ok(progress);
            }
            match self
                .writer
                .commit_if_frontier(command.clone(), now_us()?, snapshot.frontier())
                .await
            {
                Ok(_) => {
                    return Ok(BackgroundProgress {
                        completed: 1,
                        retryable: false,
                    });
                }
                Err(WriterActorError::StaleFrontier) => continue,
                Err(error) => {
                    if self
                        .writer
                        .committed_command(command.command_id())
                        .await
                        .map_err(map_writer)?
                        .is_some_and(|committed| {
                            committed
                                .payloads
                                .iter()
                                .eq(command.events().iter().map(|event| &event.payload))
                        })
                    {
                        return Ok(BackgroundProgress {
                            completed: 1,
                            retryable: false,
                        });
                    }
                    return Err(map_writer(error));
                }
            }
        }
        Ok(BackgroundProgress {
            completed: 0,
            retryable: true,
        })
    }

    async fn run_session_segmentation(
        &self,
        claimed: ClaimedJob,
        remaining: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        use crate::segmentation::session_episode as seg;
        let ClaimedJob {
            current: claimed_current,
            job,
            report: claim_report,
        } = claimed;
        drop(claim_report);
        let claimed_current = Arc::new(claimed_current);
        let cas_dir = self.runtime.cas_dir.clone();
        let target_revision = job.target_revision.clone();
        let seg_cfg = self.segmentation.clone();
        let cur_for_buf = Arc::clone(&claimed_current);
        let Some(buffer) = tokio::task::spawn_blocking(move || {
            let cas = evertrace_capture::CasStore::open_existing(cas_dir).ok();
            seg::derive_session_buffer(&cur_for_buf, cas.as_ref(), &target_revision, &seg_cfg)
        })
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?
        .map_err(|_| BackgroundSchedulerError::Store)?
        else {
            return self
                .finish_job(
                    &job,
                    claimed_current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                )
                .await;
        };
        if buffer.max_journal_seq() != job.target_watermark {
            return self
                .finish_job(
                    &job,
                    claimed_current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                )
                .await;
        }
        let all_obs = buffer
            .items
            .iter()
            .map(|item| item.obs_id)
            .collect::<Vec<_>>();
        let report = self.report.read().await.clone();
        if !seg::session_slice_allowed(
            &self.writer,
            report.as_ref(),
            &claimed_current,
            buffer.repository_id,
            &all_obs,
            job.config_hash,
        )
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?
        {
            return self
                .finish_job(
                    &job,
                    claimed_current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                )
                .await;
        }

        let forced_fallback =
            seg::buffer_forces_deterministic_fallback(&buffer, &self.segmentation);
        let mut use_llm = job.model_id.is_some()
            && !buffer.boundary_messages.is_empty()
            && self.synthesis.llm.enabled
            && self.synthesis.provider.is_some();
        if use_llm {
            let now = now_us()?;
            let view = RuntimeSchedulerView::from_rows(
                claimed_current.frontier(),
                claimed_current.other_rows(),
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            let usage = self
                .writer
                .llm_daily_usage(now, view.frontier, &view.jobs)
                .await
                .map_err(map_writer)?;
            // `usage` already counts this leased job's claim reservation; verify total fits.
            if !crate::jobs::llm_budget::quota_within_budget(&self.synthesis.llm, usage) {
                if forced_fallback {
                    use_llm = false;
                } else {
                    return self.requeue_session_segmentation(&job, now).await;
                }
            }
        }

        let claimed_frontier = claimed_current.frontier();
        drop(claimed_current);

        let buffer = Arc::new(buffer);
        let decision = if use_llm {
            let provider = self
                .synthesis
                .provider
                .as_ref()
                .ok_or(BackgroundSchedulerError::Store)?;
            let input = seg::boundary_input_for_buffer(&buffer);
            let max_output = job
                .budget
                .max_output_tokens
                .unwrap_or(seg::BOUNDARY_MAX_OUTPUT_TOKENS)
                .clamp(1, seg::BOUNDARY_MAX_OUTPUT_TOKENS);
            let wall = remaining.min(Duration::from_millis(job.budget.max_wall_time_ms));
            let repo_id = buffer.repository_id;
            let job_ref = &job;
            let cas_dir = self.runtime.cas_dir.clone();
            let admission = || {
                let obs = all_obs.clone();
                let cas_dir = cas_dir.clone();
                async move {
                    let current = Arc::new(
                        self.writer
                            .project_current(true)
                            .await
                            .map_err(|_| crate::provider::ProviderError::Transport)?,
                    );
                    let lease_current =
                        RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                            .is_ok_and(|view| view.jobs.iter().any(|cur| cur == job_ref));
                    let cur_for_check = Arc::clone(&current);
                    let job_clone = job_ref.clone();
                    let seg_cfg = self.segmentation.clone();
                    let target_current = tokio::task::spawn_blocking(move || {
                        let cas = evertrace_capture::CasStore::open_existing(cas_dir).ok();
                        seg::job_target_is_current(
                            &cur_for_check,
                            cas.as_ref(),
                            &job_clone,
                            &seg_cfg,
                            job_clone.config_hash,
                        )
                        .unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if !lease_current || !target_current {
                        return Err(crate::provider::ProviderError::Disabled);
                    }
                    let report = self.report.read().await.clone();
                    let ok = seg::session_slice_allowed(
                        &self.writer,
                        report.as_ref(),
                        &current,
                        repo_id,
                        &obs,
                        job_ref.config_hash,
                    )
                    .await
                    .unwrap_or(false);
                    if ok {
                        Ok(())
                    } else {
                        Err(crate::provider::ProviderError::Disabled)
                    }
                }
            };
            let result = tokio::time::timeout(
                wall,
                provider.detect_session_boundaries(&input, max_output, &admission),
            )
            .await;
            match result {
                Ok(Ok(detected)) => {
                    let actual = evertrace_domain::semantic::DerivationQuotaUsage {
                        input_tokens: detected.input_tokens,
                        output_tokens: detected.output_tokens,
                        calls: 1,
                        wall_time_us: detected.wall_time_us,
                    };
                    if let Ok(now) = now_us() {
                        self.writer.record_extra_llm_usage(now, actual);
                    }
                    seg::ensure_capped_progress(&buffer, detected.decision, &self.segmentation)
                }
                Ok(Err(crate::provider::ProviderError::Disabled)) => {
                    for _ in 0..16 {
                        let snapshot = self
                            .writer
                            .project_current(true)
                            .await
                            .map_err(map_writer)?;
                        let view = RuntimeSchedulerView::from_rows(
                            snapshot.frontier(),
                            snapshot.other_rows(),
                        )
                        .map_err(|_| BackgroundSchedulerError::Store)?;
                        if !view.jobs.iter().any(|cur| cur == &job) {
                            return Ok(BackgroundProgress::default());
                        }
                        let progress = self
                            .finish_job(
                                &job,
                                snapshot.frontier(),
                                JobTerminalOutcome::Failed,
                                JobTerminalReason::StaleGeneration,
                            )
                            .await?;
                        if !progress.retryable {
                            return Ok(progress);
                        }
                    }
                    return Ok(BackgroundProgress {
                        completed: 0,
                        retryable: true,
                    });
                }
                Ok(Err(crate::provider::ProviderError::Schema)) => {
                    seg::deterministic_boundary_decision(&buffer, &self.segmentation)
                }
                Ok(Err(_)) | Err(_) => {
                    if forced_fallback {
                        seg::deterministic_boundary_decision(&buffer, &self.segmentation)
                    } else {
                        let now = now_us()?;
                        return self.requeue_session_segmentation(&job, now).await;
                    }
                }
            }
        } else {
            seg::deterministic_boundary_decision(&buffer, &self.segmentation)
        };

        let slices = Arc::new(
            seg::apply_cuts(&buffer, &decision).map_err(|_| BackgroundSchedulerError::Store)?,
        );

        for _ in 0..16 {
            let snapshot = Arc::new(
                self.writer
                    .project_current(true)
                    .await
                    .map_err(map_writer)?,
            );
            let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                .map_err(|_| BackgroundSchedulerError::Store)?;
            if !view.jobs.iter().any(|current| current == &job) {
                return Ok(BackgroundProgress::default());
            }
            let current_buffer = if snapshot.frontier() == claimed_frontier {
                Some(Arc::clone(&buffer))
            } else {
                let snap_for_buf = Arc::clone(&snapshot);
                let cas_dir = self.runtime.cas_dir.clone();
                let target_rev = job.target_revision.clone();
                let seg_cfg = self.segmentation.clone();
                let derived = tokio::task::spawn_blocking(move || {
                    let cas = evertrace_capture::CasStore::open_existing(cas_dir).ok();
                    seg::derive_session_buffer(&snap_for_buf, cas.as_ref(), &target_rev, &seg_cfg)
                })
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?
                .map_err(|_| BackgroundSchedulerError::Store)?;
                derived
                    .filter(|b| {
                        b.max_journal_seq() == job.target_watermark
                            && b.items.first().map(|i| i.obs_id)
                                == buffer.items.first().map(|i| i.obs_id)
                    })
                    .map(Arc::new)
            };
            let Some(current_buffer) = current_buffer else {
                let progress = self
                    .finish_job(
                        &job,
                        snapshot.frontier(),
                        JobTerminalOutcome::Failed,
                        JobTerminalReason::StaleGeneration,
                    )
                    .await?;
                if progress.retryable {
                    continue;
                }
                return Ok(progress);
            };
            let report = self.report.read().await.clone();
            if !seg::session_slice_allowed(
                &self.writer,
                report.as_ref(),
                &snapshot,
                current_buffer.repository_id,
                &all_obs,
                job.config_hash,
            )
            .await
            .map_err(|_| BackgroundSchedulerError::Store)?
            {
                let progress = self
                    .finish_job(
                        &job,
                        snapshot.frontier(),
                        JobTerminalOutcome::Failed,
                        JobTerminalReason::StaleGeneration,
                    )
                    .await?;
                if progress.retryable {
                    continue;
                }
                return Ok(progress);
            }
            let now = now_us()?;
            let (mut events, episodes) = if slices.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                let snap_for_ev = Arc::clone(&snapshot);
                let buf_for_ev = Arc::clone(&current_buffer);
                let slices_for_ev = Arc::clone(&slices);
                let cfg_hash = job.config_hash;
                tokio::task::spawn_blocking(move || {
                    seg::build_session_episodes_events(
                        &snap_for_ev,
                        &buf_for_ev,
                        &slices_for_ev,
                        now,
                        cfg_hash,
                        seg::KIND,
                    )
                })
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?
                .map_err(|_| BackgroundSchedulerError::Store)?
            };
            let mut terminal = job.clone();
            terminal.state = JobStatus::Succeeded;
            terminal.lease_until_us = None;
            terminal.backoff_until_us = None;
            terminal.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Succeeded,
                reason: JobTerminalReason::Completed,
                result_ref: episodes
                    .last()
                    .map(|episode| episode.episode_id.to_string())
                    .or_else(|| Some(job.target_revision.clone())),
            }));
            events.push(JournalEventDraft::runtime(
                now,
                terminal.config_hash,
                terminal.algorithm_revision.clone(),
                JournalPayload::JobState(terminal),
            ));
            let command = JournalCommand::new(CommandId::new_v7(), events)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            match self
                .writer
                .commit_if_frontier(command, now, snapshot.frontier())
                .await
            {
                Ok(_) => {
                    return Ok(BackgroundProgress {
                        completed: 1,
                        retryable: !episodes.is_empty(),
                    });
                }
                Err(WriterActorError::StaleFrontier) => continue,
                Err(error) => return Err(map_writer(error)),
            }
        }
        Ok(BackgroundProgress {
            completed: 0,
            retryable: true,
        })
    }

    async fn requeue_session_segmentation(
        &self,
        job: &DurableJob,
        now: i64,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let snapshot = self
            .writer
            .project_current(true)
            .await
            .map_err(map_writer)?;
        let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        if !view.jobs.iter().any(|current| current == job) {
            return Ok(BackgroundProgress::default());
        }
        if job.attempt >= 6 {
            return self
                .finish_job(
                    job,
                    snapshot.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::SourceUnavailable,
                )
                .await;
        }
        let mut waiting = job.clone();
        waiting.state = JobStatus::Queued;
        waiting.lease_until_us = None;
        waiting.terminal = None;
        waiting.backoff_until_us = Some(crate::segmentation::session_episode::retry_backoff_us(
            job.attempt,
            now,
        ));
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                now,
                waiting.config_hash,
                waiting.algorithm_revision.clone(),
                JournalPayload::JobState(waiting),
            )],
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, now, snapshot.frontier())
            .await
        {
            Ok(_) | Err(WriterActorError::StaleFrontier) => Ok(BackgroundProgress::default()),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn run_deep_dream(
        &self,
        claimed: ClaimedJob,
        remaining_wall_time: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        if !self
            .synthesis_repository_allowed(&claimed.current, &claimed.job)
            .await?
        {
            let frontier = self.writer.sync_frontier().await.map_err(map_writer)?;
            self.fail_stale(&claimed.job, frontier).await?;
            return Ok(BackgroundProgress {
                completed: 1,
                retryable: false,
            });
        }
        let occurred_at_us = now_us()?;
        let reserved = crate::jobs::synthesis::claim_reservation(&claimed.job);
        let remaining_calls = {
            let view = RuntimeSchedulerView::from_rows(
                claimed.current.frontier(),
                claimed.current.other_rows(),
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            let usage = self
                .writer
                .llm_daily_usage(occurred_at_us, claimed.current.frontier(), &view.jobs)
                .await
                .map_err(map_writer)?;
            self.synthesis
                .llm
                .daily_call_budget
                .saturating_add(reserved.calls)
                .saturating_sub(usage.calls)
        };
        let job_wall_time = Duration::from_millis(claimed.job.budget.max_wall_time_ms);
        let timeout_budget = remaining_wall_time.min(job_wall_time);
        let job = claimed.job;
        let job_for_exec = job.clone();
        let spent_usage =
            std::sync::Mutex::new(evertrace_domain::semantic::DerivationQuotaUsage::default());
        let dormant_ids = self.vitality.as_ref().map(|v| v.overlay().dormant_ids);
        let execution = tokio::time::timeout(
            timeout_budget,
            crate::jobs::deep_dream::execute(
                &self.writer,
                &self.synthesis,
                &self.dreaming,
                claimed.current,
                &job_for_exec,
                remaining_calls,
                &spent_usage,
                dormant_ids.as_ref(),
                |refs| {
                    let check_job = job_for_exec.clone();
                    async move {
                        self.check_job_refs_admitted(
                            &check_job,
                            &refs,
                            crate::jobs::deep_dream::is_current,
                        )
                        .await
                    }
                },
            ),
        )
        .await;
        let releases_claim = matches!(
            execution,
            Ok(Ok(_))
                | Ok(Err(crate::semantic::SemanticServiceError::BaseConflict
                    | crate::semantic::SemanticServiceError::InvalidInput))
        );
        if let Ok(spent) = spent_usage.lock() {
            let recorded = if releases_claim {
                *spent
            } else {
                crate::jobs::llm_budget::sub_quota_usage(*spent, reserved)
            };
            if let Ok(now) = now_us() {
                self.writer.record_extra_llm_usage(now, recorded);
            }
        }
        let outcome = match execution {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(crate::semantic::SemanticServiceError::Store(_))) => {
                return Err(BackgroundSchedulerError::Store);
            }
            failure => {
                let current = self
                    .writer
                    .project_current(true)
                    .await
                    .map_err(map_writer)?;
                if !RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                    .map_err(|_| BackgroundSchedulerError::Store)?
                    .jobs
                    .iter()
                    .any(|cur| cur == &job)
                {
                    return Ok(BackgroundProgress::default());
                }
                let reason = if matches!(
                    failure,
                    Ok(Err(crate::semantic::SemanticServiceError::BaseConflict
                        | crate::semantic::SemanticServiceError::InvalidInput))
                ) {
                    JobTerminalReason::StaleGeneration
                } else {
                    JobTerminalReason::SourceUnavailable
                };
                return self
                    .finish_job(
                        &job,
                        self.writer.sync_frontier().await.map_err(map_writer)?,
                        JobTerminalOutcome::Failed,
                        reason,
                    )
                    .await;
            }
        };
        let ignored_proposals = outcome.ignored_proposals;
        let progress = self.commit_source_synthesis(&job, outcome.command).await?;
        if progress.completed > 0
            && !ignored_proposals.is_empty()
            && let Some(vitality) = &self.vitality
            && let Ok(now) = now_us()
        {
            for (proposal_id, revision_id) in ignored_proposals {
                let _ = vitality.increment_proposal_ignore(
                    proposal_id.to_string(),
                    revision_id.to_string(),
                    now,
                );
            }
        }
        Ok(progress)
    }

    async fn check_job_refs_admitted(
        &self,
        job: &DurableJob,
        refs: &[String],
        target_current: fn(&CurrentFacts, &DurableJob) -> bool,
    ) -> Result<(), crate::provider::ProviderError> {
        let current = self
            .writer
            .project_current(true)
            .await
            .map_err(|_| crate::provider::ProviderError::Transport)?;
        let lease_current =
            RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                .is_ok_and(|view| view.jobs.iter().any(|cur| cur == job));
        if lease_current
            && target_current(&current, job)
            && self
                .synthesis_repository_allowed(&current, job)
                .await
                .unwrap_or(false)
        {
            let report = self.report.read().await.clone();
            if crate::session_import::blocked_source_observations(
                &self.writer,
                report.as_ref(),
                &current,
                refs,
                job.config_hash,
            )
            .await
            .is_ok_and(|blocked| blocked.is_empty())
            {
                return Ok(());
            }
        }
        Err(crate::provider::ProviderError::Disabled)
    }

    async fn run_procedure_distillation(
        &self,
        claimed: ClaimedJob,
        remaining_wall_time: Duration,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        if !self
            .synthesis_repository_allowed(&claimed.current, &claimed.job)
            .await?
        {
            let frontier = self.writer.sync_frontier().await.map_err(map_writer)?;
            self.fail_stale(&claimed.job, frontier).await?;
            return Ok(BackgroundProgress {
                completed: 1,
                retryable: false,
            });
        }
        let occurred_at_us = now_us()?;
        let job_wall_time = Duration::from_millis(claimed.job.budget.max_wall_time_ms);
        let timeout_budget = remaining_wall_time.min(job_wall_time);
        let job = claimed.job;
        let job_for_exec = job.clone();
        let execution = tokio::time::timeout(
            timeout_budget,
            crate::jobs::procedure_distillation::execute(
                &self.writer,
                &self.synthesis,
                self.dreaming.procedure_distillation_mode,
                &self.embedding,
                claimed.current,
                &job_for_exec,
                occurred_at_us,
                |refs| {
                    let check_job = job_for_exec.clone();
                    async move {
                        self.check_job_refs_admitted(
                            &check_job,
                            &refs,
                            crate::jobs::procedure_distillation::is_current,
                        )
                        .await
                    }
                },
            ),
        )
        .await;
        let execution = execution.map(|res| {
            res.map(|(command, input_tokens, output_tokens, wall_time_us)| {
                crate::jobs::asset_extraction::AssetExtractionOutcome {
                    command,
                    input_tokens,
                    output_tokens,
                    calls: 1,
                    wall_time_us,
                    corroborated_atoms: Vec::new(),
                }
            })
        });
        self.commit_asset_extraction_execution(&job, execution)
            .await
    }

    async fn commit_asset_extraction_execution(
        &self,
        job: &DurableJob,
        result: Result<
            Result<
                crate::jobs::asset_extraction::AssetExtractionOutcome,
                crate::semantic::SemanticServiceError,
            >,
            tokio::time::error::Elapsed,
        >,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let crate::jobs::asset_extraction::AssetExtractionOutcome {
            command,
            input_tokens,
            output_tokens,
            calls,
            wall_time_us,
            corroborated_atoms,
        } = match result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(crate::semantic::SemanticServiceError::Store(_))) => {
                return Err(BackgroundSchedulerError::Store);
            }
            failure => {
                let current = self
                    .writer
                    .project_current(true)
                    .await
                    .map_err(map_writer)?;
                if !RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                    .map_err(|_| BackgroundSchedulerError::Store)?
                    .jobs
                    .iter()
                    .any(|cur| cur == job)
                {
                    return Ok(BackgroundProgress::default());
                }
                let reason = if matches!(
                    failure,
                    Ok(Err(crate::semantic::SemanticServiceError::BaseConflict
                        | crate::semantic::SemanticServiceError::InvalidInput))
                ) {
                    JobTerminalReason::StaleGeneration
                } else {
                    JobTerminalReason::SourceUnavailable
                };
                return self
                    .finish_job(
                        job,
                        self.writer.sync_frontier().await.map_err(map_writer)?,
                        JobTerminalOutcome::Failed,
                        reason,
                    )
                    .await;
            }
        };
        let actual = evertrace_domain::semantic::DerivationQuotaUsage {
            input_tokens,
            output_tokens,
            calls,
            wall_time_us,
        };
        if let Ok(now) = now_us() {
            self.writer.record_extra_llm_usage(now, actual);
        }
        let progress = self.commit_source_synthesis(job, command).await?;
        if progress.completed > 0
            && !corroborated_atoms.is_empty()
            && let Some(vitality) = &self.vitality
            && let Ok(now) = now_us()
        {
            let keys = corroborated_atoms
                .into_iter()
                .map(|id| (evertrace_store::VitalityObjectKind::Atom, id.to_string()));
            let _ = vitality.record_corroboration(keys, now);
        }
        Ok(progress)
    }

    async fn commit_source_synthesis(
        &self,
        job: &DurableJob,
        command: JournalCommand,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let id = command.command_id();
        let expected = command
            .events()
            .iter()
            .map(|event| event.payload.clone())
            .collect::<Vec<_>>();
        for _ in 0..3 {
            if self
                .writer
                .committed_command(id)
                .await
                .map_err(map_writer)?
                .is_some_and(|committed| committed.payloads == expected)
            {
                return Ok(BackgroundProgress {
                    completed: 1,
                    retryable: false,
                });
            }
            let snapshot = self
                .writer
                .project_current(true)
                .await
                .map_err(map_writer)?;
            let jobs = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                .map_err(|_| BackgroundSchedulerError::Store)?;
            if !jobs.jobs.iter().any(|current| current == job) {
                return Ok(BackgroundProgress::default());
            }
            let target_current = if job.kind == crate::jobs::asset_extraction::KIND {
                crate::jobs::asset_extraction::is_current(&snapshot, job)
            } else if job.kind == crate::jobs::procedure_distillation::KIND {
                crate::jobs::procedure_distillation::is_current(&snapshot, job)
            } else if job.kind == crate::jobs::deep_dream::KIND {
                crate::jobs::deep_dream::is_current(&snapshot, job)
                    && now_us()? < job.lease_until_us.unwrap_or(0)
            } else {
                crate::jobs::synthesis::synthesis_target_is_current(&snapshot, job)
            };
            if !target_current || !self.synthesis_repository_allowed(&snapshot, job).await? {
                let frontier = self.writer.sync_frontier().await.map_err(map_writer)?;
                self.fail_stale(job, frontier).await?;
                return Ok(BackgroundProgress {
                    completed: 1,
                    retryable: false,
                });
            }
            let result = self
                .writer
                .commit_if_frontier(command.clone(), now_us()?, snapshot.frontier())
                .await;
            if result.is_ok()
                || self
                    .writer
                    .committed_command(id)
                    .await
                    .map_err(map_writer)?
                    .is_some_and(|committed| committed.payloads == expected)
            {
                return Ok(BackgroundProgress {
                    completed: 1,
                    retryable: false,
                });
            }
            if let Err(error) = result
                && !matches!(error, WriterActorError::StaleFrontier)
            {
                return Err(map_writer(error));
            }
        }
        Ok(BackgroundProgress {
            completed: 0,
            retryable: true,
        })
    }

    async fn synthesis_repository_allowed(
        &self,
        snapshot: &CurrentFacts,
        job: &DurableJob,
    ) -> Result<bool, BackgroundSchedulerError> {
        let (ids, mut obs_refs) = if job.kind == crate::jobs::procedure_distillation::KIND {
            let Some((repo_id, refs)) =
                crate::jobs::procedure_distillation::target_repository_and_refs(snapshot, job)
            else {
                return Ok(false);
            };
            (BTreeSet::from([repo_id]), refs)
        } else if job.kind == crate::jobs::deep_dream::KIND {
            let Some((repo_id, refs)) =
                crate::jobs::deep_dream::target_repository_and_refs(snapshot, job)
            else {
                return Ok(false);
            };
            (BTreeSet::from([repo_id]), refs)
        } else {
            let episode_rows = snapshot
                .other_data_rows()
                .filter(|row| {
                    row.object_kind.as_deref() == Some("work_episode")
                        && row.current_revision_id.as_deref() == Some(job.target_revision.as_str())
                })
                .collect::<Vec<_>>();
            let ids = episode_rows
                .iter()
                .filter_map(|row| row.repository_id.as_deref())
                .map(str::parse)
                .collect::<Result<BTreeSet<_>, _>>()
                .map_err(|_| BackgroundSchedulerError::Store)?;
            let mut refs = Vec::new();
            for row in episode_rows {
                if let Some(payload_json) = row.payload_json.as_deref()
                    && let Ok(JournalPayload::WorkEpisodeRecorded(episode)) =
                        serde_json::from_str::<JournalPayload>(payload_json)
                {
                    refs.extend(
                        episode
                            .source_observation_refs
                            .iter()
                            .map(ToString::to_string),
                    );
                }
            }
            (ids, refs)
        };
        let report = self.report.read().await.clone();
        if !crate::repository::blocked_repositories(
            &self.writer,
            ids,
            report.as_ref(),
            self.runtime.effective_config_hash,
        )
        .await
        .map_err(map_writer)?
        .is_empty()
        {
            return Ok(false);
        }
        if !obs_refs.is_empty() {
            obs_refs.sort();
            obs_refs.dedup();
            for chunk in obs_refs.chunks(64) {
                let blocked = crate::session_import::blocked_source_observations(
                    &self.writer,
                    report.as_ref(),
                    snapshot,
                    chunk,
                    self.runtime.effective_config_hash,
                )
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?;
                if !blocked.is_empty() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    async fn run_gc_round(&self) -> Result<usize, BackgroundSchedulerError> {
        let jobs = self.writer.queued_gc_jobs().await.map_err(map_writer)?;
        let Some(job) = jobs.first() else {
            return Ok(0);
        };
        let mut rounds = self.gc_rounds.lock().await;
        rounds.retain(|id, _| jobs.iter().any(|job| job.job_id == *id));
        let data_dir = self
            .runtime
            .data_dir()
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let interrupted = data_dir
            .join("maintenance")
            .join(format!("gc-{}.json", job.job_id))
            .try_exists()
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut failed = interrupted;
        if !failed && !rounds.contains_key(&job.job_id) {
            let mut progress = self.gc_cursor.lock().await;
            let cursor = progress
                .take()
                .filter(|cursor| !cursor.finished())
                .unwrap_or_else(|| evertrace_capture::cas::CasGcCursor::new(0));
            match self.writer.mark_gc_page(self.runtime.clone(), cursor).await {
                Ok(page) => {
                    let finished = page.cursor.finished();
                    let empty = page.round.candidate_count() == 0;
                    *progress = Some(page.cursor);
                    if empty && !finished {
                        return Ok(0);
                    }
                    rounds.insert(job.job_id, page.round);
                    if !empty {
                        return Ok(0);
                    }
                }
                Err(_) => failed = true,
            }
        }
        if !failed
            && rounds.get(&job.job_id).is_some_and(|round| {
                round.candidate_count() != 0 && std::time::Instant::now() < round.ready_at()
            })
        {
            return Ok(0);
        }
        let Some(claimed) = self.claim_job(job).await? else {
            return Ok(0);
        };
        if !failed {
            let round = rounds
                .remove(&job.job_id)
                .ok_or(BackgroundSchedulerError::Store)?;
            failed = self
                .writer
                .sweep_gc(self.runtime.clone(), job.job_id, round)
                .await
                .is_err();
        }
        let mut terminal = claimed.job;
        terminal.state = if failed {
            JobStatus::Failed
        } else {
            JobStatus::Succeeded
        };
        terminal.lease_until_us = None;
        terminal.backoff_until_us = None;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: if failed {
                JobTerminalOutcome::Failed
            } else {
                JobTerminalOutcome::Succeeded
            },
            reason: if failed {
                JobTerminalReason::IntegrityFailure
            } else {
                JobTerminalReason::Completed
            },
            result_ref: Some(job.job_id.to_string()),
        }));
        let at = now_us()?;
        self.writer
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        at,
                        terminal.config_hash,
                        terminal.algorithm_revision.clone(),
                        JournalPayload::JobState(terminal),
                    )],
                )
                .map_err(|_| BackgroundSchedulerError::Store)?,
                at,
            )
            .await
            .map_err(map_writer)?;
        Ok(1)
    }

    async fn run_backup_create(
        &self,
        claimed: ClaimedJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let requests = self
            .backup_requests
            .as_ref()
            .ok_or(BackgroundSchedulerError::Store)?;
        let (reply, response) = oneshot::channel();
        requests
            .send(QuiescedBackupRequest {
                backup_job_id: claimed.job.job_id,
                reply,
            })
            .await
            .map_err(|_| BackgroundSchedulerError::Writer)?;
        let result = response
            .await
            .map_err(|_| BackgroundSchedulerError::Writer)?;
        self.finish_backup_job(claimed.job, result).await
    }

    async fn run_backup_verify(
        &self,
        claimed: ClaimedJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let backup_job_id = JobId::from_str(&claimed.job.target_revision)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let data_dir = self
            .runtime
            .data_dir()
            .map_err(|_| BackgroundSchedulerError::Store)?
            .to_owned();
        let prepared = tokio::task::spawn_blocking(move || {
            evertrace_store::backup::prepare_backup_verification(&data_dir, backup_job_id)
        })
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let result = match prepared {
            Ok(verification) => {
                evertrace_store::backup::complete_backup_verification(verification).await
            }
            Err(error) => Err(error),
        };
        self.finish_backup_job(claimed.job, result).await
    }

    async fn finish_backup_job(
        &self,
        leased: DurableJob,
        result: Result<BackupSummary, BackupError>,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let snapshot = self
            .writer
            .project_current(true)
            .await
            .map_err(map_writer)?;
        let current = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?
            .jobs
            .into_iter()
            .find(|job| job.job_id == leased.job_id)
            .ok_or(BackgroundSchedulerError::Store)?;
        if current.state != JobStatus::Leased
            || current.target_generation != leased.target_generation
            || current.attempt != leased.attempt
            || current.kind != leased.kind
        {
            return Err(BackgroundSchedulerError::Store);
        }
        let mut terminal = current;
        terminal.lease_until_us = None;
        terminal.backoff_until_us = None;
        terminal.terminal = Some(Box::new(match result {
            Ok(summary) => {
                terminal.state = JobStatus::Succeeded;
                JobTerminalAudit {
                    outcome: JobTerminalOutcome::Succeeded,
                    reason: JobTerminalReason::Completed,
                    result_ref: Some(summary.backup_job_id.to_string()),
                }
            }
            Err(error) => {
                terminal.state = JobStatus::Failed;
                JobTerminalAudit {
                    outcome: JobTerminalOutcome::Failed,
                    reason: match error {
                        BackupError::Corrupt | BackupError::IdentityChanged => {
                            JobTerminalReason::IntegrityFailure
                        }
                        BackupError::ResourceExhausted => JobTerminalReason::BudgetExhausted,
                        BackupError::InvalidInput => JobTerminalReason::Unsupported,
                        BackupError::Io => JobTerminalReason::SourceUnavailable,
                    },
                    result_ref: None,
                }
            }
        }));
        let occurred_at_us = now_us()?;
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                occurred_at_us,
                terminal.config_hash,
                terminal.algorithm_revision.clone(),
                JournalPayload::JobState(terminal),
            )],
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
            .await
        {
            Ok(outcome) => Ok(BackgroundProgress {
                completed: usize::from(!outcome.replayed),
                retryable: false,
            }),
            Err(WriterActorError::StaleFrontier) => Ok(BackgroundProgress {
                completed: 0,
                retryable: true,
            }),
            Err(error) => Err(map_writer(error)),
        }
    }

    pub async fn run(
        self,
        mut wakeup: watch::Receiver<u64>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), BackgroundSchedulerError> {
        let mut durable = self.writer.subscribe_background_frontier();
        let mut run_at = tokio::time::Instant::now();
        let mut pending_debounce_at: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                changed = wakeup.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    self.capture_cursor.lock().await.notified();
                    let now = tokio::time::Instant::now();
                    run_at = now;
                    pending_debounce_at = Some(now + OBSERVATION_DEBOUNCE_RECHECK);
                }
                changed = durable.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    self.capture_cursor.lock().await.notified();
                    run_at = tokio::time::Instant::now();
                }
                _ = tokio::time::sleep_until(run_at) => {
                    let started_at = tokio::time::Instant::now();
                    if pending_debounce_at.is_some_and(|due| started_at >= due) {
                        pending_debounce_at = None;
                    }
                    let outcome = tokio::select! {
                        result = self.run_once_with_wake() => result?,
                        _ = wait_for_shutdown(&mut shutdown) => return Ok(()),
                    };
                    let progress = outcome.progress;
                    let next_wake_at = outcome.next_wake_at;
                    let next_run_at = tokio::select! {
                        // A pending notification already requires another round; avoid
                        // reading a sleep snapshot that would immediately be discarded.
                        biased;
                        _ = wait_for_shutdown(&mut shutdown) => return Ok(()),
                        changed = wakeup.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            self.capture_cursor.lock().await.notified();
                            let now = tokio::time::Instant::now();
                            pending_debounce_at = Some(now + OBSERVATION_DEBOUNCE_RECHECK);
                            now
                        }
                        changed = durable.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            self.capture_cursor.lock().await.notified();
                            tokio::time::Instant::now()
                        }
                        result = async {
                            if let Some(wake_at) = next_wake_at {
                                Ok::<_, BackgroundSchedulerError>(wake_at)
                            } else if progress.retryable {
                                Ok(if progress.completed > 0 {
                                    tokio::time::Instant::now()
                                } else {
                                    tokio::time::Instant::now() + RETRY_DELAY
                                })
                            } else {
                                self.next_wake_after(progress.retryable).await
                            }
                        } => result?,
                    };
                    run_at = match pending_debounce_at {
                        Some(debounce_at) => next_run_at.min(debounce_at),
                        None => next_run_at,
                    };
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    async fn next_wake_after(
        &self,
        retryable: bool,
    ) -> Result<tokio::time::Instant, BackgroundSchedulerError> {
        let snapshot = Arc::new(
            self.writer
                .project_current(false)
                .await
                .map_err(map_writer)?,
        );
        let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        if self.import.has_runnable_import_job(&view).await {
            return Ok(if retryable {
                tokio::time::Instant::now()
            } else {
                tokio::time::Instant::now() + RETRY_DELAY
            });
        }
        if self.last_import_seg_plan.lock().await.is_some() && self.llm_cooldown().is_none() {
            return Ok(tokio::time::Instant::now());
        }
        let dreaming = self.dreaming_for_wake().await?;
        let wake_at = tokio::time::Instant::now();
        let wake_now = now_us()?;
        let mut idle = self.idle.lock().await;
        idle.refresh_async(&snapshot, &view).await?;
        self.next_wake_from_current(
            &snapshot, &view, &idle, &dreaming, retryable, wake_at, wake_now,
        )
        .await
    }

    fn llm_cooldown(&self) -> Option<Duration> {
        crate::provider::llm_transport_cooldown_remaining(&self.synthesis.llm)
    }

    async fn dreaming_for_wake(&self) -> Result<DreamingConfig, BackgroundSchedulerError> {
        if let Some(config) = &self.config {
            Ok(config
                .admit()
                .await
                .map_err(|_| BackgroundSchedulerError::Writer)?
                .config()
                .dreaming
                .clone())
        } else {
            Ok(self.dreaming.clone())
        }
    }

    async fn segmentation_for_wake(
        &self,
    ) -> Result<
        (
            evertrace_domain::config::SessionSegmentationConfig,
            [u8; 32],
        ),
        BackgroundSchedulerError,
    > {
        if let Some(config) = &self.config {
            let admitted = config
                .admit()
                .await
                .map_err(|_| BackgroundSchedulerError::Writer)?;
            Ok((admitted.config().segmentation.clone(), admitted.hash()))
        } else {
            Ok((
                self.segmentation.clone(),
                self.runtime.effective_config_hash,
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn next_wake_from_current(
        &self,
        snapshot: &Arc<CurrentFacts>,
        view: &RuntimeSchedulerView,
        idle: &SynthesisIdle,
        dreaming: &DreamingConfig,
        retryable: bool,
        wake_at: tokio::time::Instant,
        now: i64,
    ) -> Result<tokio::time::Instant, BackgroundSchedulerError> {
        let artifact_wake_at = {
            let scan = self.artifact_scan.lock().await;
            scan.2.then_some(scan.0)
        };
        let llm_cooldown = self.llm_cooldown();
        let session_wake_at = if dreaming.idle_enabled
            && dreaming.max_llm_tasks_per_run != 0
            && llm_cooldown.is_none()
        {
            let (segmentation, config_hash) = self.segmentation_for_wake().await?;
            let candidates = self
                .cached_session_candidates(snapshot, view, &segmentation)
                .await?;
            crate::segmentation::session_episode::next_quiet_wake_delay_from_candidates(
                &candidates,
                view,
                &segmentation,
                config_hash,
                now,
            )
            .map(|delay| wake_at + delay)
        } else {
            None
        };
        let mut next = Self::next_wake_at_from_current(
            view,
            idle,
            dreaming,
            retryable,
            wake_at,
            now,
            artifact_wake_at,
            session_wake_at,
            llm_cooldown,
        );
        if dreaming.forgetting_enabled
            && let Some(vitality) = &self.vitality
        {
            let interval_us = i64::try_from(
                dreaming
                    .forgetting_sweep_interval
                    .seconds()
                    .saturating_mul(1_000_000),
            )
            .unwrap_or(i64::MAX);
            let due_us = vitality.last_sweep_at_us().saturating_add(interval_us);
            let remaining_us = u64::try_from(due_us.saturating_sub(now)).unwrap_or(0);
            next = next.min(wake_at + Duration::from_micros(remaining_us));
        }
        let ready_roots = self
            .report
            .read()
            .await
            .as_ref()
            .map(|report| {
                report
                    .session_catalog_roots()
                    .iter()
                    .filter(|root| root.state == evertrace_codex::SessionCatalogRootState::Ready)
                    .map(|root| root.root_kind)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !ready_roots.is_empty() && has_active_session_for_poll(snapshot, &ready_roots)? {
            next = next.min(wake_at + ACTIVE_SESSION_POLL_INTERVAL);
        }
        Ok(next)
    }

    #[allow(clippy::too_many_arguments)]
    fn next_wake_at_from_current(
        view: &RuntimeSchedulerView,
        idle: &SynthesisIdle,
        dreaming: &DreamingConfig,
        retryable: bool,
        wake_at: tokio::time::Instant,
        now: i64,
        artifact_wake_at: Option<tokio::time::Instant>,
        session_wake_at: Option<tokio::time::Instant>,
        llm_cooldown: Option<Duration>,
    ) -> tokio::time::Instant {
        let lease_at = view
            .jobs
            .iter()
            .filter(|job| job.state == JobStatus::Leased)
            .filter_map(|job| job.lease_until_us)
            .map(|deadline| {
                wake_at
                    + Duration::from_micros(
                        u64::try_from(deadline.saturating_sub(now)).unwrap_or(0),
                    )
            })
            .min();
        let mut next_wake_at =
            wake_at + Duration::from_secs(dreaming.integrity_sweep_interval.seconds());
        if let Some(artifact_wake_at) = artifact_wake_at {
            next_wake_at = next_wake_at.min(artifact_wake_at);
        }
        if let Some(session_wake_at) = session_wake_at {
            next_wake_at = next_wake_at.min(session_wake_at);
        }
        if let Some(cooldown) = llm_cooldown {
            next_wake_at = next_wake_at.min(wake_at + cooldown);
        } else {
            if let Some(idle_delay) = idle
                .episodes
                .values()
                .filter(|episode| {
                    crate::jobs::synthesis::synthesis_trigger(episode).is_some()
                        || episode.lifecycle_status
                            == evertrace_domain::work::EpisodeLifecycle::Open
                            && episode.source_watermark != 0
                })
                .filter_map(|episode| idle.delay(episode, dreaming, now))
                .filter(|delay| !delay.is_zero())
                .min()
            {
                next_wake_at = next_wake_at.min(wake_at + idle_delay);
            }
            if let Some(source_delay) = idle
                .source_scopes
                .iter()
                .filter_map(|(repository, worktree)| {
                    idle.source_delay(*repository, *worktree, dreaming, now)
                })
                .filter(|delay| !delay.is_zero())
                .min()
            {
                next_wake_at = next_wake_at.min(wake_at + source_delay);
            }
        }
        if let Some(backoff) = view
            .jobs
            .iter()
            .filter(|job| {
                (is_capture_job(job)
                    || (llm_cooldown.is_none() && is_synthesis_llm_job_kind(&job.kind)))
                    && matches!(job.state, JobStatus::Queued | JobStatus::Failed)
            })
            .filter_map(|job| job.backoff_until_us)
            .filter(|due| *due > now)
            .map(|due| Duration::from_micros((due - now) as u64))
            .min()
        {
            next_wake_at = next_wake_at.min(wake_at + backoff);
        }
        if retryable {
            next_wake_at = next_wake_at.min(wake_at + RETRY_DELAY);
        }
        if let Some(lease_at) = lease_at {
            next_wake_at = next_wake_at.min(lease_at);
        }
        next_wake_at
    }

    async fn run_support_closure(
        &self,
        snapshot: &CurrentFacts,
        job: &DurableJob,
    ) -> Result<usize, BackgroundSchedulerError> {
        let closure = support_context(snapshot, job)?;
        let semantic = evertrace_store::SemanticCurrentView::from_rows(
            snapshot.frontier(),
            snapshot.other_rows(),
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let knowledge = semantic
            .proposals
            .values()
            .filter(|proposal| proposal.status == ProposalStatus::Accepted)
            .map(|proposal| proposal.proposal_revision_id)
            .collect::<std::collections::BTreeSet<_>>();
        let authorized = |contract: &GlobalSuccessorSupportContract| {
            contract
                .authorization_revision_refs
                .iter()
                .all(|id| knowledge.contains(id))
        };
        let contract = &closure.contract;
        let proven = proven_support_roots(
            &semantic,
            &closure.contracts,
            &contract.support_revision_refs,
            authorized,
        );
        let (surviving, missing) = contract
            .support_revision_refs
            .iter()
            .copied()
            .partition(|revision| proven.contains(revision));
        let occurred_at_us = now_us()?;
        let action = support_closure_result(
            job,
            contract,
            &closure.current,
            surviving,
            missing,
            authorized(contract),
            occurred_at_us,
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut terminal = job.clone();
        terminal.state = JobStatus::Succeeded;
        terminal.lease_until_us = None;
        use evertrace_domain::semantic::GlobalSupportState;
        let mut publication = None;
        let mut version = job.algorithm_revision.as_str();
        let result = match action.disposition {
            JobResultDisposition::Apply => {
                let validation = action.validation.ok_or(BackgroundSchedulerError::Store)?;
                if matches!(
                    validation.state,
                    GlobalSupportState::Insufficient | GlobalSupportState::Valid
                ) && snapshot.other_data_rows().any(|row| {
                    row.object_kind.as_deref() == Some("procedure_revision")
                        && row.current_revision_id.as_deref() == Some(&job.target_revision)
                }) {
                    if validation.state == GlobalSupportState::Insufficient {
                        let refs = validation
                            .invalid_or_missing_refs
                            .iter()
                            .map(ToString::to_string)
                            .collect();
                        publication =
                            crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
                                snapshot.frontier(),
                                snapshot.other_rows(),
                            )
                            .and_then(|view| view.support_review_hold(&validation, refs))
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                        if publication.is_some() {
                            version = evertrace_store::projections::PROCEDURE_SUPPORT_HOLD_REVISION;
                        }
                    } else {
                        match self
                            .writer
                            .procedure_restoration(
                                evertrace_store::projections::ProcedureRestorationTrigger::Support(
                                    Box::new(validation.clone()),
                                ),
                                snapshot.frontier(),
                            )
                            .await
                        {
                            Ok(Some((state, revision))) => {
                                publication = Some(state);
                                version = revision.unwrap_or(version);
                            }
                            Ok(None) => {}
                            Err(WriterActorError::StaleFrontier) => return Ok(0),
                            Err(error) => return Err(map_writer(error)),
                        }
                    }
                }
                terminal.terminal = Some(Box::new(JobTerminalAudit {
                    outcome: JobTerminalOutcome::Succeeded,
                    reason: JobTerminalReason::Completed,
                    result_ref: Some(validation.validation_revision_id.to_string()),
                }));
                JournalPayload::GlobalSupportValidationRecorded(Box::new(validation))
            }
            JobResultDisposition::StaleAudit(audit) => {
                terminal.state = JobStatus::Failed;
                terminal.terminal = Some(Box::new(JobTerminalAudit {
                    outcome: JobTerminalOutcome::Failed,
                    reason: JobTerminalReason::StaleGeneration,
                    result_ref: Some(job.target_revision.clone()),
                }));
                JournalPayload::StaleGenerationAudit(audit)
            }
        };
        let mut events = vec![JournalEventDraft::runtime(
            occurred_at_us,
            job.config_hash,
            version,
            result,
        )];
        if let Some(publication) = publication {
            events.push(JournalEventDraft::runtime(
                occurred_at_us,
                job.config_hash,
                &job.algorithm_revision,
                publication,
            ));
        }
        events.push(JournalEventDraft::runtime(
            occurred_at_us,
            job.config_hash,
            &job.algorithm_revision,
            JournalPayload::JobState(terminal),
        ));
        let command = JournalCommand::new(CommandId::new_v7(), events)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
            .await
        {
            Ok(outcome) => Ok(usize::from(!outcome.replayed)),
            Err(WriterActorError::StaleFrontier) => Ok(0),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn run_capture_reconciliation(
        &self,
        mut claimed: ClaimedJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let report_guard = claimed
            .report
            .take()
            .ok_or(BackgroundSchedulerError::Store)?;
        let observation_id = SourceObservationId::from_str(&claimed.job.target_revision)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let expected_kind = match claimed.job.kind.as_str() {
            "physical_normalization" => DirtyTargetKind::PhysicalNormalization,
            "capture_reconciliation" => DirtyTargetKind::CaptureReconciliation,
            _ => return Err(BackgroundSchedulerError::Store),
        };
        let frontier = claimed
            .current
            .reconciliation_frontier_for_observations(&[observation_id])
            .map_err(|_| BackgroundSchedulerError::Store)?;
        if frontier.items.is_empty() {
            return self
                .finish_job(
                    &claimed.job,
                    claimed.current.frontier(),
                    JobTerminalOutcome::Succeeded,
                    JobTerminalReason::Completed,
                )
                .await;
        }
        let Some(item) = frontier.items.iter().find(|item| {
            item.target_kind == expected_kind
                && item.source_event_seq == claimed.job.target_watermark
                && item.target_id == claimed.job.target_revision
        }) else {
            return self
                .finish_job(
                    &claimed.job,
                    claimed.current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                )
                .await;
        };
        if claimed.job.algorithm_revision != CAPTURE_ALGORITHM_REVISION
            || claimed.job.config_hash != self.runtime.effective_config_hash
        {
            return self
                .finish_job(
                    &claimed.job,
                    claimed.current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::Unsupported,
                )
                .await;
        }
        let adapter_manifests =
            resolve_capture_manifests(item, report_guard.as_ref(), &self.runtime)
                .ok_or(BackgroundSchedulerError::Store)?;
        let reconciliation = reconcile_observations_once(
            ReconcileInput {
                runtime_snapshot: self.runtime.clone(),
                adapter_manifests,
                liveness: Vec::new(),
                reconciled_gaps: Vec::new(),
                reconciled_outages: Vec::new(),
                independent_source_reconciliations: Vec::new(),
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: CAPTURE_ALGORITHM_REVISION.into(),
                occurred_at_us: now_us()?,
                max_items: claimed.job.budget.max_items as usize,
            },
            &self.writer,
            &[observation_id],
        )
        .await;
        drop(report_guard);
        let snapshot = self
            .writer
            .project_current(true)
            .await
            .map_err(map_writer)?;
        let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let current = view
            .jobs
            .into_iter()
            .find(|job| {
                job.job_id == claimed.job.job_id
                    && job.state == JobStatus::Leased
                    && job.attempt == claimed.job.attempt
                    && job.target_generation == claimed.job.target_generation
            })
            .ok_or(BackgroundSchedulerError::Store)?;
        let active = snapshot
            .reconciliation_frontier_for_observations(&[observation_id])
            .map_err(|_| BackgroundSchedulerError::Store)?
            .items;
        let (outcome, reason) = if active.is_empty() {
            (JobTerminalOutcome::Succeeded, JobTerminalReason::Completed)
        } else {
            match reconciliation {
                Ok(_) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::SourceUnavailable,
                ),
                Err(ReconcileError::StaleFrontier) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                ),
                Err(
                    ReconcileError::InvalidInput
                    | ReconcileError::Spool
                    | ReconcileError::Projection
                    | ReconcileError::Manifest
                    | ReconcileError::Domain
                    | ReconcileError::Commit
                    | ReconcileError::Acknowledgement
                    | ReconcileError::Busy,
                ) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::IntegrityFailure,
                ),
            }
        };
        self.finish_job(&current, snapshot.frontier(), outcome, reason)
            .await
    }

    async fn try_run_physical_normalization_direct(
        &self,
        selected: &DurableJob,
    ) -> Result<Option<BackgroundProgress>, BackgroundSchedulerError> {
        let Ok(observation_id) = SourceObservationId::from_str(&selected.target_revision) else {
            return Ok(None);
        };
        if let Some(config) = &self.config {
            let claimed = config
                .admit_job()
                .await
                .map_err(|_| BackgroundSchedulerError::Writer)?;
            if claimed.effective.hash() != self.runtime.effective_config_hash {
                return Ok(Some(BackgroundProgress::default()));
            }
        }
        let report_guard = Arc::clone(&self.report).read_owned().await;
        let Some(state) = self
            .writer
            .physical_normalization_state(selected.job_id, observation_id)
            .await
            .map_err(map_writer)?
        else {
            return Ok(None);
        };
        if state.reconciliation.items.is_empty() {
            return Ok(None);
        }
        let Some(current) = state.job.as_ref() else {
            return Ok(Some(BackgroundProgress::default()));
        };
        if current.state != JobStatus::Queued
            || current.target_generation != selected.target_generation
        {
            return Ok(Some(BackgroundProgress::default()));
        }
        if !capture_job_is_current(current, self.runtime.effective_config_hash) {
            return Ok(None);
        }
        let Some(item) = state.reconciliation.items.iter().find(|item| {
            item.target_kind == DirtyTargetKind::PhysicalNormalization
                && item.target_id == current.target_revision
                && item.source_event_seq == current.target_watermark
                && current.target_generation == item.source_event_seq.max(1)
        }) else {
            return Ok(None);
        };
        let is_weak = match (state.observation.as_deref(), state.receipt.as_deref()) {
            (Some(observation), Some(receipt)) => {
                evertrace_store::is_weak_session_import_observation(&observation, &receipt)
            }
            _ => false,
        };
        if is_weak {
            return self
                .commit_terminal_job(
                    current,
                    state.frontier,
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::Unsupported,
                )
                .await
                .map(Some);
        }
        let Some(adapter_manifests) =
            resolve_capture_manifests(item, report_guard.as_ref(), &self.runtime)
        else {
            return Ok(Some(BackgroundProgress::default()));
        };
        let occurred_at_us = now_us()?;
        let next_attempt = current
            .attempt
            .checked_add(1)
            .ok_or(BackgroundSchedulerError::Store)?;
        let lease_until_us = occurred_at_us
            .checked_add(
                i64::try_from(current.budget.max_wall_time_ms.min(5_000))
                    .map_err(|_| BackgroundSchedulerError::Store)?
                    .saturating_mul(1_000),
            )
            .ok_or(BackgroundSchedulerError::Store)?;
        let lease_command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope::default(),
                causation_id: None,
                correlation_id: None,
                effective_config_hash: current.config_hash,
                algorithm_revision: current.algorithm_revision.clone(),
                payload: JournalPayload::JobLease(JobLease {
                    job_id: current.job_id,
                    target_generation: current.target_generation,
                    attempt: next_attempt,
                    lease_until_us,
                }),
            }],
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(lease_command, occurred_at_us, state.frontier)
            .await
        {
            Ok(_) => {}
            Err(WriterActorError::StaleFrontier) => {
                return Ok(Some(BackgroundProgress::default()));
            }
            Err(error) => return Err(map_writer(error)),
        }
        let reconciliation = reconcile_observations_once(
            ReconcileInput {
                runtime_snapshot: self.runtime.clone(),
                adapter_manifests,
                liveness: Vec::new(),
                reconciled_gaps: Vec::new(),
                reconciled_outages: Vec::new(),
                independent_source_reconciliations: Vec::new(),
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: CAPTURE_ALGORITHM_REVISION.into(),
                occurred_at_us: now_us()?,
                max_items: current.budget.max_items as usize,
            },
            &self.writer,
            &[observation_id],
        )
        .await;
        drop(report_guard);
        let Some(post) = self
            .writer
            .physical_normalization_state(current.job_id, observation_id)
            .await
            .map_err(map_writer)?
        else {
            return Err(BackgroundSchedulerError::Store);
        };
        let leased = post
            .job
            .filter(|job| {
                job.job_id == current.job_id
                    && job.state == JobStatus::Leased
                    && job.attempt == next_attempt
                    && job.target_generation == current.target_generation
            })
            .ok_or(BackgroundSchedulerError::Store)?;
        let (outcome, reason) = if post.reconciliation.items.is_empty() {
            (JobTerminalOutcome::Succeeded, JobTerminalReason::Completed)
        } else {
            match reconciliation {
                Ok(_) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::SourceUnavailable,
                ),
                Err(ReconcileError::StaleFrontier) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                ),
                Err(
                    ReconcileError::InvalidInput
                    | ReconcileError::Spool
                    | ReconcileError::Projection
                    | ReconcileError::Manifest
                    | ReconcileError::Domain
                    | ReconcileError::Commit
                    | ReconcileError::Acknowledgement
                    | ReconcileError::Busy,
                ) => (
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::IntegrityFailure,
                ),
            }
        };
        let progress = self
            .finish_job(&leased, post.frontier, outcome, reason)
            .await?;
        Ok(Some(progress))
    }

    async fn enqueue_procedure_consumers(
        &self,
        snapshot: &CurrentFacts,
        runtime: &RuntimeSchedulerView,
    ) -> Result<bool, BackgroundSchedulerError> {
        let at = now_us()?;
        let deadline = Instant::now() + Duration::from_millis(250);
        let Some(mut candidates) = crate::procedure::procedure_usage_candidates(snapshot, deadline)
        else {
            return Ok(false);
        };
        let Some(last_jobs) = procedure_usage_last_jobs(runtime, deadline) else {
            return Ok(false);
        };
        candidates.rows.sort_by_key(|row| {
            last_jobs
                .get(row.object_id.as_deref().unwrap_or_default())
                .copied()
        });
        let report = self.report.read().await.clone();
        let budget = procedure_usage_budget();
        let mut events = Vec::new();
        for row in candidates.rows {
            if Instant::now() >= deadline || events.len() == PER_LANE_LIMIT {
                break;
            }
            let target = row
                .object_id
                .as_ref()
                .ok_or(BackgroundSchedulerError::Store)?;
            let jobs = runtime
                .jobs
                .iter()
                .filter(|job| {
                    job.kind == PROCEDURE_USAGE_JOB_KIND && job.target_revision == *target
                })
                .collect::<Vec<_>>();
            if jobs
                .iter()
                .any(|job| matches!(job.state, JobStatus::Queued | JobStatus::Leased))
            {
                continue;
            }
            let json = row
                .payload_json
                .as_deref()
                .ok_or(BackgroundSchedulerError::Store)?;
            if budget
                .max_bytes
                .is_some_and(|limit| json.len() as u64 > limit)
            {
                continue;
            }
            let JournalPayload::ProcedureUsageRecorded(usage) =
                serde_json::from_str(json).map_err(|_| BackgroundSchedulerError::Store)?
            else {
                return Err(BackgroundSchedulerError::Store);
            };
            if usage.stage < evertrace_domain::procedure::ProcedureUsageStage::Returned
                || usage.route_decision
                    != evertrace_domain::procedure::ProcedureUsageRouteDecision::Apply
                || usage.outcome_supported == evertrace_domain::procedure::ProcedureTruth::True
            {
                continue;
            }
            if !crate::repository::blocked_repositories(
                &self.writer,
                usage.local_context.repository_id.into_iter().collect(),
                report.as_ref(),
                self.runtime.effective_config_hash,
            )
            .await
            .map_err(map_writer)?
            .is_empty()
            {
                continue;
            }
            let task = row
                .task_id
                .as_deref()
                .ok_or(BackgroundSchedulerError::Store)?;
            let contextual_watermark = [None, row.workstream_id.as_deref()]
                .into_iter()
                .filter_map(|stream| {
                    candidates
                        .context_watermarks
                        .get(&(task.to_owned(), stream.map(str::to_owned)))
                        .copied()
                })
                .max()
                .unwrap_or(0);
            let packet = crate::procedure::ProcedureUsageCurrentView::execution_rows(
                snapshot,
                usage.procedure_usage_id,
                &budget,
                deadline,
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            if let Some(packet) = &packet {
                let control = crate::procedure::ProcedureUsageCurrentView::from_execution_rows(
                    snapshot.frontier(),
                    packet,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?;
                if !control
                    .pending_usage_ids()
                    .any(|id| id == usage.procedure_usage_id)
                {
                    continue;
                }
            }
            let pinned_watermark =
                if usage.stage >= evertrace_domain::procedure::ProcedureUsageStage::Completion {
                    row.source_event_seq
                } else {
                    0
                };
            let watermark = packet
                .as_ref()
                .map(|rows| crate::procedure::procedure_input_watermark_rows(rows))
                .unwrap_or(contextual_watermark)
                .max(pinned_watermark)
                .max(1);
            if jobs.iter().any(|job| {
                job.config_hash == self.runtime.effective_config_hash
                    && job.budget == budget
                    && job.target_watermark >= watermark
            }) {
                continue;
            }
            let kind = PROCEDURE_USAGE_JOB_KIND;
            events.push(JournalEventDraft::runtime(
                at,
                self.runtime.effective_config_hash,
                kind,
                JournalPayload::JobState(DurableJob {
                    job_id: JobId::new_v7(),
                    idempotency_key: format!("{kind}:{target}"),
                    target_revision: target.clone(),
                    target_watermark: watermark,
                    target_generation: watermark,
                    kind: kind.into(),
                    algorithm_revision: kind.into(),
                    model_id: None,
                    priority: 0,
                    state: JobStatus::Queued,
                    attempt: 1,
                    backoff_until_us: None,
                    config_hash: self.runtime.effective_config_hash,
                    budget: budget.clone(),
                    terminal: None,
                    lease_until_us: None,
                }),
            ));
        }
        if events.is_empty() {
            return Ok(false);
        }
        let command = JournalCommand::new(CommandId::new_v7(), events)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, at, snapshot.frontier())
            .await
        {
            Ok(_) => Ok(true),
            Err(WriterActorError::StaleFrontier) => Ok(false),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn run_procedure_consumer(
        &self,
        claimed: ClaimedJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let lease = claimed
            .job
            .lease_until_us
            .ok_or(BackgroundSchedulerError::Store)?;
        let deadline = Instant::now() + Duration::from_millis(claimed.job.budget.max_wall_time_ms);
        for _ in 0..3 {
            let snapshot = self
                .writer
                .project_current(true)
                .await
                .map_err(map_writer)?;
            let runtime =
                RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                    .map_err(|_| BackgroundSchedulerError::Store)?;
            if !runtime.jobs.iter().any(|job| job == &claimed.job) {
                return Ok(BackgroundProgress::default());
            }
            let at = now_us()?;
            let context = crate::semantic::ProposalCommandContext {
                command_id: CommandId::new_v7(),
                occurred_at_us: at,
                effective_config_hash: claimed.job.config_hash,
                algorithm_revision: claimed.job.kind.clone(),
            };
            let mut exhausted = false;
            let mut result = {
                let id = claimed
                    .job
                    .target_revision
                    .parse()
                    .map_err(|_| BackgroundSchedulerError::Store)?;
                match crate::procedure::ProcedureUsageCurrentView::execution_rows(
                    &snapshot,
                    id,
                    &claimed.job.budget,
                    deadline,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?
                {
                    Some(packet) => {
                        let view =
                            crate::procedure::ProcedureUsageCurrentView::from_execution_rows(
                                snapshot.frontier(),
                                &packet,
                            )
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                        let report = self.report.read().await.clone();
                        if !crate::repository::blocked_repositories(
                            &self.writer,
                            view.usage_repository(id).into_iter().collect(),
                            report.as_ref(),
                            claimed.job.config_hash,
                        )
                        .await
                        .map_err(map_writer)?
                        .is_empty()
                        {
                            return Ok(BackgroundProgress {
                                completed: 0,
                                retryable: true,
                            });
                        }
                        let cas = evertrace_capture::CasStore::open_existing(&self.runtime.cas_dir)
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                        let mut command = view
                            .compile_usage_command(
                                &packet,
                                &cas,
                                context.clone(),
                                id,
                                self.stable_min_outcome_supported,
                                deadline,
                            )
                            .map_err(|_| BackgroundSchedulerError::Store)?;
                        if command.is_none()
                            && Instant::now() < deadline
                            && let Some((usage, result, negative)) = view
                                .compile_pinned_usage_failure(context.clone(), id)
                                .map_err(|_| BackgroundSchedulerError::Store)?
                        {
                            use evertrace_domain::{
                                error::ErrorCode,
                                query::{ExactFieldsQuery, ExactReadQuery, MetadataReadOutcome},
                            };
                            let query = ExactReadQuery::Fields(ExactFieldsQuery {
                                revision_ref: usage.to_string(),
                            });
                            match self
                                .writer
                                .read_stored_fields_context(
                                    Box::new(query),
                                    Default::default(),
                                    deadline,
                                    claimed.job.config_hash,
                                )
                                .await
                                .map_err(map_writer)?
                            {
                                MetadataReadOutcome::Page(facts)
                                    if facts.state.frontier == snapshot.frontier() =>
                                {
                                    let result_ref = result.to_string();
                                    if facts.selected.is_some()
                                        && facts.selected_revision_current == Some(true)
                                        && !facts.source_suppressed
                                        && facts.rows.iter().any(|row| {
                                            row.object_kind.as_deref() == Some("result_evidence")
                                                && row.current_revision_id.as_deref()
                                                    == Some(result_ref.as_str())
                                        })
                                    {
                                        let rows = facts.rows.iter().collect::<Vec<_>>();
                                        let authority =
                                            crate::repository::RepositoryReadAuthority::observed(
                                                report.as_ref(),
                                            );
                                        match crate::search::detail::check_source_access(
                                            &self.writer,
                                            &authority,
                                            &facts.rows,
                                            &rows,
                                            deadline,
                                        )
                                        .await
                                        {
                                            Ok(()) => command = Some(negative),
                                            Err(ErrorCode::Untrusted) => {}
                                            Err(ErrorCode::ResourceExhausted) => exhausted = true,
                                            Err(_) => return Err(BackgroundSchedulerError::Store),
                                        }
                                    }
                                }
                                MetadataReadOutcome::Page(_) | MetadataReadOutcome::Conflict(_) => {
                                    continue;
                                }
                                MetadataReadOutcome::TooLarge => exhausted = true,
                            }
                        }
                        command
                    }
                    None => {
                        exhausted = true;
                        None
                    }
                }
            };
            if now_us()? >= lease {
                break;
            }
            if Instant::now() >= deadline {
                exhausted = true;
                result = None;
            }
            let mut events = result
                .map(|command| command.events().to_vec())
                .unwrap_or_default();
            let mut terminal = claimed.job.clone();
            terminal.state = if exhausted {
                JobStatus::Failed
            } else {
                JobStatus::Succeeded
            };
            terminal.lease_until_us = None;
            terminal.terminal = Some(Box::new(JobTerminalAudit {
                outcome: if exhausted {
                    JobTerminalOutcome::Failed
                } else {
                    JobTerminalOutcome::Succeeded
                },
                reason: if exhausted {
                    JobTerminalReason::BudgetExhausted
                } else {
                    JobTerminalReason::Completed
                },
                result_ref: Some(terminal.target_revision.clone()),
            }));
            events.push(JournalEventDraft::runtime(
                at,
                claimed.job.config_hash,
                claimed.job.kind.clone(),
                JournalPayload::JobState(terminal),
            ));
            let command = JournalCommand::new(context.command_id, events)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            let expected = command
                .events()
                .iter()
                .map(|event| event.payload.clone())
                .collect::<Vec<_>>();
            let result = self
                .writer
                .commit_if_frontier(command, at, snapshot.frontier())
                .await;
            if result.is_ok()
                || self
                    .writer
                    .committed_command(context.command_id)
                    .await
                    .map_err(map_writer)?
                    .is_some_and(|command| command.payloads == expected)
            {
                return Ok(BackgroundProgress {
                    completed: 1,
                    retryable: false,
                });
            }
            if let Err(error) = result
                && !matches!(error, WriterActorError::StaleFrontier)
            {
                return Err(map_writer(error));
            }
        }
        Ok(BackgroundProgress {
            completed: 0,
            retryable: true,
        })
    }

    async fn run_core_automatic(
        &self,
        job: DurableJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        use crate::semantic::scenario_core::{compile_automatic_core, core_automatic_inputs};
        let snapshot = self.writer.project_objects().await.map_err(map_writer)?;
        if !RuntimeSchedulerView::from_snapshot(&snapshot)
            .map_err(|_| BackgroundSchedulerError::Store)?
            .jobs
            .contains(&job)
        {
            return Ok(BackgroundProgress::default());
        }
        let ineligible = || {
            self.finish_job(
                &job,
                snapshot.frontier,
                JobTerminalOutcome::Failed,
                JobTerminalReason::StaleGeneration,
            )
        };
        if !self.core_automatic_enabled {
            return ineligible().await;
        }
        let view = evertrace_store::SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let target: RevisionId = job
            .target_revision
            .parse()
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let Some(proposal) = view
            .proposal_revisions
            .get(&target)
            .filter(|p| view.proposals.get(&p.proposal_id) == Some(*p))
        else {
            return ineligible().await;
        };
        let Some(inputs) = core_automatic_inputs(&snapshot, &view, proposal, now_us()?)
            .map_err(|_| BackgroundSchedulerError::Store)?
        else {
            return ineligible().await;
        };
        let lease = job.lease_until_us.ok_or(BackgroundSchedulerError::Store)?;
        let remaining_us = u64::try_from(lease.saturating_sub(now_us()?)).unwrap_or(0);
        let deadline = Instant::now()
            + Duration::from_micros(remaining_us)
                .min(Duration::from_millis(job.budget.max_wall_time_ms));
        let failed =
            |reason| self.finish_job(&job, snapshot.frontier, JobTerminalOutcome::Failed, reason);
        if remaining_us == 0 {
            return failed(JobTerminalReason::BudgetExhausted).await;
        }
        let user_source = inputs
            .atom
            .user_authorization_provenance
            .as_ref()
            .ok_or(BackgroundSchedulerError::Store)?
            .user_source_observation_ref;
        let governance = crate::HumanGovernanceService::new(self.writer.clone(), job.config_hash)
            .with_session_report(Arc::clone(&self.report));
        let source_gate = governance
            .core_automatic_sources_readable(
                snapshot.frontier,
                target,
                (
                    inputs.atom.revision_id,
                    inputs.original_acceptance,
                    inputs.support_validation,
                    user_source,
                ),
                &self.runtime.cas_dir,
                deadline,
            )
            .await;
        let at = now_us()?;
        if Instant::now() >= deadline || at >= lease {
            return failed(JobTerminalReason::BudgetExhausted).await;
        }
        let Ok(Some(protected_observations_verified)) = source_gate else {
            return failed(JobTerminalReason::SourceUnavailable).await;
        };
        if !inputs.atom.validity_interval.contains(at) {
            return ineligible().await;
        }
        let accepted = compile_automatic_core(
            &view,
            proposal,
            crate::semantic::ProposalCommandContext {
                command_id: CommandId::new_v7(),
                occurred_at_us: at,
                effective_config_hash: job.config_hash,
                algorithm_revision: CORE_AUTOMATIC_JOB.into(),
            },
            job.job_id,
            inputs,
            protected_observations_verified,
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut terminal = job.clone();
        terminal.state = JobStatus::Succeeded;
        terminal.lease_until_us = None;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(accepted.membership.membership_revision_id.to_string()),
        }));
        let mut events = accepted.command.events().to_vec();
        events.push(JournalEventDraft::runtime(
            at,
            job.config_hash,
            CORE_AUTOMATIC_JOB,
            JournalPayload::JobState(terminal),
        ));
        let command = JournalCommand::new(accepted.command.command_id(), events)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, at, snapshot.frontier)
            .await
        {
            Ok(outcome) => Ok(BackgroundProgress {
                completed: usize::from(!outcome.replayed),
                retryable: false,
            }),
            Err(WriterActorError::StaleFrontier) => Ok(BackgroundProgress {
                completed: 0,
                retryable: true,
            }),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn run_procedure_promotion(
        &self,
        claimed: ClaimedJob,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let revision = claimed
            .job
            .target_revision
            .parse()
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let lease_until_us = claimed
            .job
            .lease_until_us
            .ok_or(BackgroundSchedulerError::Store)?;
        let remaining_lease = Duration::from_micros(
            u64::try_from(lease_until_us.saturating_sub(now_us()?)).unwrap_or(0),
        );
        let deadline = Instant::now()
            + remaining_lease.min(Duration::from_millis(claimed.job.budget.max_wall_time_ms));
        let view = crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
            claimed.current.frontier(),
            claimed.current.other_rows(),
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut cohorts = view
            .promotion_cohorts(
                self.stable_min_outcome_supported,
                now_us()?,
                Some(revision),
                1,
                deadline,
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let Some(cohort) = cohorts.pop() else {
            if Instant::now() >= deadline {
                return Ok(BackgroundProgress {
                    completed: 0,
                    retryable: true,
                });
            }
            return self
                .finish_job(
                    &claimed.job,
                    claimed.current.frontier(),
                    JobTerminalOutcome::Failed,
                    JobTerminalReason::StaleGeneration,
                )
                .await;
        };
        for _ in 0..3 {
            let snapshot = self
                .writer
                .project_current(true)
                .await
                .map_err(map_writer)?;
            let runtime =
                RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
                    .map_err(|_| BackgroundSchedulerError::Store)?;
            if !runtime.jobs.iter().any(|job| job == &claimed.job) {
                return Ok(BackgroundProgress::default());
            }
            let view = crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
                snapshot.frontier(),
                snapshot.other_rows(),
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            let occurred_at_us = now_us()?;
            let promotion = crate::procedure::promote_procedure_from_cohort(
                &view,
                crate::semantic::ProposalCommandContext {
                    command_id: CommandId::new_v7(),
                    occurred_at_us,
                    effective_config_hash: claimed.job.config_hash,
                    algorithm_revision: PROCEDURE_PROMOTION_JOB_KIND.into(),
                },
                revision,
                self.stable_min_outcome_supported,
                &cohort.usage_revision_refs,
            );
            let promotion = match promotion {
                Ok(Some(command)) => command,
                Ok(None) | Err(crate::semantic::SemanticServiceError::InvalidInput) => {
                    return self
                        .finish_job(
                            &claimed.job,
                            snapshot.frontier(),
                            JobTerminalOutcome::Failed,
                            JobTerminalReason::StaleGeneration,
                        )
                        .await;
                }
                Err(_) => return Err(BackgroundSchedulerError::Store),
            };
            if Instant::now() >= deadline || occurred_at_us >= lease_until_us {
                break;
            }
            let mut terminal = claimed.job.clone();
            terminal.state = JobStatus::Succeeded;
            terminal.lease_until_us = None;
            terminal.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Succeeded,
                reason: JobTerminalReason::Completed,
                result_ref: Some(terminal.target_revision.clone()),
            }));
            let mut events = promotion.events().to_vec();
            events.push(JournalEventDraft::runtime(
                occurred_at_us,
                claimed.job.config_hash,
                PROCEDURE_PROMOTION_JOB_KIND,
                JournalPayload::JobState(terminal),
            ));
            let command = JournalCommand::new(promotion.command_id(), events)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            let id = command.command_id();
            let expected = command
                .events()
                .iter()
                .map(|event| event.payload.clone())
                .collect::<Vec<_>>();
            let result = self
                .writer
                .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
                .await;
            if result.is_ok()
                || self
                    .writer
                    .committed_command(id)
                    .await
                    .map_err(map_writer)?
                    .is_some_and(|committed| committed.payloads == expected)
            {
                return Ok(BackgroundProgress {
                    completed: 1,
                    retryable: false,
                });
            }
            if let Err(error) = result
                && !matches!(error, WriterActorError::StaleFrontier)
            {
                return Err(map_writer(error));
            }
        }
        Ok(BackgroundProgress {
            completed: 0,
            retryable: true,
        })
    }

    async fn finish_job(
        &self,
        job: &DurableJob,
        frontier: u64,
        outcome: JobTerminalOutcome,
        reason: JobTerminalReason,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        if job.state != JobStatus::Leased || job.terminal.is_some() {
            return Err(BackgroundSchedulerError::Store);
        }
        self.commit_terminal_job(job, frontier, outcome, reason)
            .await
    }

    async fn commit_terminal_job(
        &self,
        job: &DurableJob,
        frontier: u64,
        outcome: JobTerminalOutcome,
        reason: JobTerminalReason,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        let occurred_at_us = now_us()?;
        let mut terminal = job.clone();
        terminal.state = match outcome {
            JobTerminalOutcome::Succeeded => JobStatus::Succeeded,
            JobTerminalOutcome::Failed => JobStatus::Failed,
        };
        terminal.lease_until_us = None;
        terminal.backoff_until_us = None;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome,
            reason,
            result_ref: Some(job.target_revision.clone()),
        }));
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                occurred_at_us,
                job.config_hash,
                job.algorithm_revision.clone(),
                JournalPayload::JobState(terminal),
            )],
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, occurred_at_us, frontier)
            .await
        {
            Ok(outcome) => Ok(BackgroundProgress {
                completed: usize::from(!outcome.replayed),
                retryable: false,
            }),
            Err(WriterActorError::StaleFrontier) => Ok(BackgroundProgress {
                completed: 0,
                retryable: true,
            }),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn claim_job(
        &self,
        selected: &DurableJob,
    ) -> Result<Option<ClaimedJob>, BackgroundSchedulerError> {
        self.claim_job_with_idle(selected, None).await
    }

    async fn claim_job_with_idle(
        &self,
        selected: &DurableJob,
        idle: Option<&mut SynthesisIdle>,
    ) -> Result<Option<ClaimedJob>, BackgroundSchedulerError> {
        if let Some(config) = &self.config {
            let claimed = config
                .admit_job()
                .await
                .map_err(|_| BackgroundSchedulerError::Writer)?;
            if claimed.effective.hash() != self.runtime.effective_config_hash {
                return Ok(None);
            }
        }
        let report = if is_capture_job(selected) {
            Some(Arc::clone(&self.report).read_owned().await)
        } else {
            None
        };
        let snapshot = Arc::new(
            self.writer
                .project_current(false)
                .await
                .map_err(map_writer)?,
        );
        let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let Some(current) = view.jobs.iter().find(|job| job.job_id == selected.job_id) else {
            return Ok(None);
        };
        if current.state != JobStatus::Queued
            || current.target_generation != selected.target_generation
        {
            return Ok(None);
        }
        let cas = evertrace_capture::CasStore::open_existing(self.runtime.cas_dir.clone()).ok();
        if !job_target_is_current(
            &snapshot,
            &view,
            current,
            self.runtime.effective_config_hash,
            cas.as_ref(),
            &self.segmentation,
        )
        .map_err(|_| BackgroundSchedulerError::Store)?
        {
            let occurred_at_us = now_us()?;
            let mut stale = current.clone();
            stale.state = JobStatus::Failed;
            stale.lease_until_us = None;
            stale.backoff_until_us = None;
            stale.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason: JobTerminalReason::StaleGeneration,
                result_ref: Some(stale.target_revision.clone()),
            }));
            let command = JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    occurred_at_us,
                    stale.config_hash,
                    stale.algorithm_revision.clone(),
                    JournalPayload::JobState(stale),
                )],
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            match self
                .writer
                .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
                .await
            {
                Ok(_) | Err(WriterActorError::StaleFrontier) => {}
                Err(error) => return Err(map_writer(error)),
            }
            return Ok(None);
        }
        if matches!(
            current.kind.as_str(),
            "semantic_synthesis_v1"
                | crate::jobs::deep_dream::KIND
                | crate::jobs::asset_extraction::KIND
                | crate::jobs::procedure_distillation::KIND
                | crate::segmentation::refinement::KIND
        ) {
            let ready = if let Some(idle) = idle {
                idle.refresh_async(&snapshot, &view).await?;
                idle.job_ready(&snapshot, current, &self.dreaming, now_us()?)
            } else {
                let mut guard = self.idle.lock().await;
                guard.refresh_async(&snapshot, &view).await?;
                guard.job_ready(&snapshot, current, &self.dreaming, now_us()?)
            };
            if !ready {
                return Ok(None);
            }
        } else if current.kind == crate::segmentation::session_episode::KIND
            && !self.dreaming.idle_enabled
        {
            return Ok(None);
        }
        if let Some(report) = report.as_ref() {
            let observation_id = SourceObservationId::from_str(&current.target_revision)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            let expected_kind = match current.kind.as_str() {
                "physical_normalization" => DirtyTargetKind::PhysicalNormalization,
                "capture_reconciliation" => DirtyTargetKind::CaptureReconciliation,
                _ => return Err(BackgroundSchedulerError::Store),
            };
            let frontier = snapshot
                .reconciliation_frontier_for_observations(&[observation_id])
                .map_err(|_| BackgroundSchedulerError::Store)?;
            if !capture_job_is_current(current, self.runtime.effective_config_hash) {
                return Ok(None);
            }
            if !frontier.items.is_empty()
                && !frontier.items.iter().any(|item| {
                    item.target_kind == expected_kind
                        && item.target_id == current.target_revision
                        && item.source_event_seq == current.target_watermark
                        && resolve_capture_manifests(item, report.as_ref(), &self.runtime).is_some()
                })
            {
                return Ok(None);
            }
        }
        let occurred_at_us = now_us()?;
        let llm_job = is_synthesis_llm_job_kind(&current.kind);
        if llm_job
            && current
                .backoff_until_us
                .is_some_and(|deadline| deadline > occurred_at_us)
        {
            return Ok(None);
        }
        let needs_model = current.kind != crate::segmentation::session_episode::KIND
            || current.model_id.is_some();
        let _llm_admission_gate = if llm_job && needs_model {
            Some(self.writer.lock_llm_admission().await)
        } else {
            None
        };
        if llm_job && needs_model {
            let forced_session_fallback = current.kind
                == crate::segmentation::session_episode::KIND
                && crate::segmentation::session_episode::derive_session_buffer(
                    &snapshot,
                    cas.as_ref(),
                    &current.target_revision,
                    &self.segmentation,
                )
                .ok()
                .flatten()
                .is_some_and(|buffer| {
                    crate::segmentation::session_episode::buffer_forces_deterministic_fallback(
                        &buffer,
                        &self.segmentation,
                    )
                });
            let llm = &self.synthesis.llm;
            if !llm.enabled && !forced_session_fallback {
                return Ok(None);
            }
            if current.attempt >= 6 && !forced_session_fallback {
                fail_exhausted_llm_job(&self.writer, current, snapshot.frontier(), occurred_at_us)
                    .await?;
                return Ok(None);
            }
            if !forced_session_fallback
                && defer_llm_budget(&self.writer, current, &view, llm, occurred_at_us).await?
            {
                return Ok(None);
            }
        }
        let lease_until_us = occurred_at_us
            .checked_add(
                i64::try_from(if llm_job {
                    current.budget.max_wall_time_ms
                } else {
                    current.budget.max_wall_time_ms.min(5_000)
                })
                .map_err(|_| BackgroundSchedulerError::Store)?
                .saturating_mul(1_000),
            )
            .ok_or(BackgroundSchedulerError::Store)?;
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope::default(),
                causation_id: None,
                correlation_id: None,
                effective_config_hash: current.config_hash,
                algorithm_revision: current.algorithm_revision.clone(),
                payload: JournalPayload::JobLease(JobLease {
                    job_id: current.job_id,
                    target_generation: current.target_generation,
                    attempt: current
                        .attempt
                        .checked_add(1)
                        .ok_or(BackgroundSchedulerError::Store)?,
                    lease_until_us,
                }),
            }],
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
            .await
        {
            Ok(_) => {
                drop(view);
                drop(snapshot);
                let current = self
                    .writer
                    .project_current(false)
                    .await
                    .map_err(map_writer)?;
                let view =
                    RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                        .map_err(|_| BackgroundSchedulerError::Store)?;
                let job = view
                    .jobs
                    .into_iter()
                    .find(|job| job.job_id == selected.job_id)
                    .filter(|job| {
                        job.state == JobStatus::Leased
                            && job.target_generation == selected.target_generation
                    })
                    .ok_or(BackgroundSchedulerError::Store)?;
                Ok(Some(ClaimedJob {
                    current,
                    job,
                    report,
                }))
            }
            Err(WriterActorError::StaleFrontier) => Ok(None),
            Err(error) => Err(map_writer(error)),
        }
    }

    async fn fail_stale(
        &self,
        job: &DurableJob,
        frontier: u64,
    ) -> Result<(), BackgroundSchedulerError> {
        self.commit_terminal_job(
            job,
            frontier,
            JobTerminalOutcome::Failed,
            JobTerminalReason::StaleGeneration,
        )
        .await
        .map(drop)
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() || shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn import_job_is_current(job: &DurableJob, effective_config_hash: [u8; 32]) -> bool {
    job.kind == "session_import_v1"
        && job.algorithm_revision == "session_import_v1"
        && job.model_id.is_none()
        && job.config_hash == effective_config_hash
        && job.budget == session_import_job_budget()
}

fn capture_job_budget() -> JobBudget {
    JobBudget {
        max_items: 2,
        max_bytes: None,
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 250,
    }
}

fn capture_job_is_current(job: &DurableJob, effective_config_hash: [u8; 32]) -> bool {
    is_capture_job(job)
        && job.algorithm_revision == CAPTURE_ALGORITHM_REVISION
        && job.model_id.is_none()
        && job.config_hash == effective_config_hash
        && job.budget == capture_job_budget()
}

fn job_status_tag(state: JobStatus) -> u8 {
    match state {
        JobStatus::Queued => 0,
        JobStatus::Leased => 1,
        JobStatus::Succeeded => 2,
        JobStatus::Failed => 3,
    }
}

fn capture_target_covered_indexed(
    jobs_by_target: &BTreeMap<&str, Vec<&DurableJob>>,
    dirty: &evertrace_store::DirtyTarget,
    effective_config_hash: [u8; 32],
) -> bool {
    let Some(target_jobs) = jobs_by_target.get(dirty.target_id.as_str()) else {
        return false;
    };
    let kind = match dirty.target_kind {
        DirtyTargetKind::PhysicalNormalization => "physical_normalization",
        DirtyTargetKind::CaptureReconciliation => "capture_reconciliation",
        _ => return false,
    };
    let idempotency_key = format!("{kind}:{}", dirty.target_id);
    let matching = |job: &&DurableJob| {
        job.kind == kind
            && job.idempotency_key == idempotency_key
            && job.target_revision == dirty.target_id
            && job.target_watermark == dirty.source_watermark
            && job.target_generation == dirty.source_watermark.max(1)
            && capture_job_is_current(job, effective_config_hash)
    };
    if target_jobs
        .iter()
        .any(|job| matches!(job.state, JobStatus::Queued | JobStatus::Leased) && !matching(job))
    {
        return false;
    }
    target_jobs
        .iter()
        .any(|job| matching(job) && !capture_stale_retry(job))
}

fn capture_stale_retry(job: &DurableJob) -> bool {
    job.state == JobStatus::Failed
        && job
            .terminal
            .as_ref()
            .is_some_and(|terminal| terminal.reason == JobTerminalReason::StaleGeneration)
}

fn is_capture_job(job: &DurableJob) -> bool {
    matches!(
        job.kind.as_str(),
        "physical_normalization" | "capture_reconciliation"
    )
}

fn has_active_session_for_poll(
    snapshot: &CurrentFacts,
    ready_root_kinds: &[evertrace_codex::SessionCatalogRootKind],
) -> Result<bool, BackgroundSchedulerError> {
    let sessions = evertrace_store::session_import::SessionImportCurrentView::from_rows(
        snapshot.frontier(),
        snapshot.other_rows(),
    )
    .map_err(|_| BackgroundSchedulerError::Store)?;
    Ok(sessions.sessions.values().any(|current| {
        crate::session_import::is_active_prospective_session(current, ready_root_kinds)
    }))
}

fn native_generation_manifest(manifest_id: &str, max_generation: u64) -> Option<CodexCapabilities> {
    let generation = manifest_id
        .strip_prefix("native-hook-v1-generation-")?
        .parse::<u64>()
        .ok()?;
    (generation > 0 && generation <= max_generation)
        .then(|| CodexCapabilities::for_native_generation(generation).ok())
        .flatten()
}

fn capture_item_manifest_matches(
    item: &evertrace_store::ReconciliationWorkItem,
    report: &CodexCapabilities,
) -> bool {
    if report.validate().is_err() {
        return false;
    }
    let manifest_id = report.adapter_manifest_id.as_str();
    let receipts = item.dependencies.iter().filter_map(|dependency| {
        if let JournalPayload::SourceReceiptRecorded(receipt) = &dependency.payload {
            Some(receipt.adapter_manifest_ref.as_str())
        } else {
            None
        }
    });
    let mut count = 0_usize;
    for receipt_manifest in receipts {
        count += 1;
        if receipt_manifest != manifest_id {
            return false;
        }
    }
    count != 0
}

fn resolve_capture_manifests(
    item: &evertrace_store::ReconciliationWorkItem,
    current: Option<&CodexCapabilities>,
    runtime: &RuntimeSnapshot,
) -> Option<Vec<CodexCapabilities>> {
    let mut sources = BTreeMap::<_, BTreeSet<_>>::new();
    for dependency in &item.dependencies {
        if let JournalPayload::SourceReceiptRecorded(receipt) = &dependency.payload {
            sources
                .entry(receipt.adapter_manifest_ref.as_str())
                .or_default()
                .insert(receipt.source_receipt_id);
        }
    }
    if sources.len() <= 1 {
        return resolve_capture_report(item, current, runtime).map(|report| vec![report]);
    }
    for dependency in &item.dependencies {
        if let JournalPayload::SourceObservationRecorded(observation) = &dependency.payload
            && !sources
                .values()
                .any(|ids| ids.contains(&observation.source_receipt_ref))
        {
            return None;
        }
    }
    let mut manifests = Vec::with_capacity(sources.len());
    for (manifest, receipt_ids) in sources {
        let mut selected = item.clone();
        selected
            .dependencies
            .retain(|dependency| match &dependency.payload {
                JournalPayload::SourceReceiptRecorded(receipt) => {
                    receipt.adapter_manifest_ref == manifest
                }
                JournalPayload::SourceObservationRecorded(observation) => {
                    receipt_ids.contains(&observation.source_receipt_ref)
                }
                _ => true,
            });
        let report = resolve_capture_report(&selected, current, runtime)?;
        manifests.push(report);
    }
    Some(manifests)
}

fn resolve_capture_report(
    item: &evertrace_store::ReconciliationWorkItem,
    current: Option<&CodexCapabilities>,
    runtime: &RuntimeSnapshot,
) -> Option<CodexCapabilities> {
    if let Some(report) = current.filter(|report| capture_item_manifest_matches(item, report)) {
        return Some(report.clone());
    }
    if item.target_kind != DirtyTargetKind::PhysicalNormalization {
        return None;
    }
    let manifest_id = item.dependencies.iter().find_map(|dependency| {
        if let JournalPayload::SourceReceiptRecorded(receipt) = &dependency.payload {
            Some(receipt.adapter_manifest_ref.as_str())
        } else {
            None
        }
    })?;
    let report = native_generation_manifest(manifest_id, runtime.generation)?;
    capture_item_manifest_matches(item, &report).then_some(report)
}

async fn fail_exhausted_llm_job(
    writer: &WriterHandle,
    current: &DurableJob,
    frontier: u64,
    at: i64,
) -> Result<(), BackgroundSchedulerError> {
    if current.state != JobStatus::Queued
        || current.attempt < 6
        || current.terminal.is_some()
        || !is_synthesis_llm_job_kind(&current.kind)
    {
        return Err(BackgroundSchedulerError::Store);
    }
    let mut terminal = current.clone();
    terminal.state = JobStatus::Failed;
    terminal.backoff_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Failed,
        reason: JobTerminalReason::Unsupported,
        result_ref: Some(current.target_revision.clone()),
    }));
    let command = JournalCommand::new(
        CommandId::new_v7(),
        vec![JournalEventDraft::runtime(
            at,
            current.config_hash,
            current.algorithm_revision.clone(),
            JournalPayload::JobState(terminal),
        )],
    )
    .map_err(|_| BackgroundSchedulerError::Store)?;
    match writer.commit_if_frontier(command, at, frontier).await {
        Ok(_) | Err(WriterActorError::StaleFrontier) => Ok(()),
        Err(error) => Err(map_writer(error)),
    }
}

async fn defer_llm_budget(
    writer: &WriterHandle,
    current: &DurableJob,
    view: &RuntimeSchedulerView,
    llm: &evertrace_domain::config::LlmConfig,
    at: i64,
) -> Result<bool, BackgroundSchedulerError> {
    if current
        .backoff_until_us
        .is_some_and(|deadline| deadline > at)
    {
        return Ok(true);
    }
    let usage = writer
        .llm_daily_usage(at, view.frontier, &view.jobs)
        .await
        .map_err(map_writer)?;
    let reserved = crate::jobs::synthesis::claim_reservation(current);
    if crate::jobs::llm_budget::quota_allows_additional(llm, usage, reserved) {
        return Ok(false);
    }
    // An in-flight leased job holds a worst-case reservation that may settle well below budget;
    // defer claiming without parking this job until the next UTC day.
    if view.jobs.iter().any(|job| {
        job.job_id != current.job_id
            && job.state == JobStatus::Leased
            && job.model_id.is_some()
            && is_synthesis_llm_job_kind(&job.kind)
    }) {
        return Ok(true);
    }
    let mut waiting = current.clone();
    waiting.backoff_until_us = Some((at / 86_400_000_000 + 1).saturating_mul(86_400_000_000));
    let command = JournalCommand::new(
        CommandId::new_v7(),
        vec![JournalEventDraft::runtime(
            at,
            current.config_hash,
            current.algorithm_revision.clone(),
            JournalPayload::JobState(waiting),
        )],
    )
    .map_err(|_| BackgroundSchedulerError::Store)?;
    match writer.commit_if_frontier(command, at, view.frontier).await {
        Ok(_) | Err(WriterActorError::StaleFrontier) => Ok(true),
        Err(error) => Err(map_writer(error)),
    }
}

pub fn select_jobs(
    view: &RuntimeSchedulerView,
    capture_state: CaptureAdmissionState,
) -> Result<Vec<ScheduledJob>, BackgroundSchedulerError> {
    select_jobs_from(&view.jobs, capture_state)
}

fn select_jobs_from<'a>(
    jobs: impl IntoIterator<Item = &'a DurableJob>,
    capture_state: CaptureAdmissionState,
) -> Result<Vec<ScheduledJob>, BackgroundSchedulerError> {
    let now = now_us()?;
    let mut active = BTreeMap::<(String, String), DurableJob>::new();
    for job in jobs.into_iter().filter(|job| {
        job.state == JobStatus::Queued
            && (!is_synthesis_llm_job_kind(&job.kind)
                || job.backoff_until_us.is_none_or(|deadline| deadline <= now))
            && executable_job(job)
    }) {
        let key = (job.kind.clone(), job.idempotency_key.clone());
        if let Some(existing) = active.get(&key) {
            if existing.target_generation == job.target_generation {
                return Err(BackgroundSchedulerError::Store);
            }
            if existing.target_generation > job.target_generation {
                continue;
            }
        }
        active.insert(key, job.clone());
    }
    let pause_optional = capture_state != CaptureAdmissionState::Normal;
    let mut candidates = active
        .into_values()
        .filter_map(|job| {
            let lane = job_lane(&job);
            (!pause_optional
                || lane == BackgroundLane::Critical
                || job.kind == "objects_projection")
                .then_some(ScheduledJob { lane, job })
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        left.lane
            .cmp(&right.lane)
            .then_with(|| left.job.priority.cmp(&right.job.priority))
            .then_with(|| {
                if left.job.kind == "semantic_synthesis_v1"
                    && right.job.kind == "semantic_synthesis_v1"
                {
                    right.job.target_watermark.cmp(&left.job.target_watermark)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| left.job.idempotency_key.cmp(&right.job.idempotency_key))
            .then_with(|| left.job.job_id.cmp(&right.job.job_id))
    });
    let mut lane_counts = BTreeMap::new();
    let mut selected = Vec::new();
    let mut synthesis_buckets: Vec<(String, std::collections::VecDeque<ScheduledJob>)> = Vec::new();
    for candidate in candidates {
        if candidate.lane == BackgroundLane::Synthesis {
            if let Some((_, queue)) = synthesis_buckets
                .iter_mut()
                .find(|(kind, _)| kind == &candidate.job.kind)
            {
                queue.push_back(candidate);
            } else {
                let mut queue = std::collections::VecDeque::new();
                let kind = candidate.job.kind.clone();
                queue.push_back(candidate);
                synthesis_buckets.push((kind, queue));
            }
            continue;
        }
        let count = lane_counts.entry(candidate.lane).or_insert(0_usize);
        if *count == PER_LANE_LIMIT {
            continue;
        }
        *count += 1;
        selected.push(candidate);
        if selected.len() == TOTAL_LIMIT {
            break;
        }
    }
    let mut synthesis_selected = Vec::new();
    while synthesis_selected.len() < PER_LANE_LIMIT
        && selected.len() + synthesis_selected.len() < TOTAL_LIMIT
    {
        let mut progressed = false;
        for (_, queue) in &mut synthesis_buckets {
            if synthesis_selected.len() >= PER_LANE_LIMIT
                || selected.len() + synthesis_selected.len() >= TOTAL_LIMIT
            {
                break;
            }
            if let Some(candidate) = queue.pop_front() {
                synthesis_selected.push(candidate);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    let (parallel_synthesis, serial_synthesis): (Vec<_>, Vec<_>) = synthesis_selected
        .into_iter()
        .partition(|candidate| is_parallel_synthesis_job(&candidate.job));
    selected.extend(serial_synthesis);
    selected.extend(parallel_synthesis);
    Ok(selected)
}

fn executable_job(job: &DurableJob) -> bool {
    matches!(
        job.kind.as_str(),
        "support_closure"
            | CORE_AUTOMATIC_JOB
            | "objects_projection"
            | "physical_normalization"
            | "capture_reconciliation"
            | CAPTURE_ARTIFACT_JOB_KIND
            | "session_import_v1"
            | "capability_inventory_v1"
            | "semantic_synthesis_v1"
            | crate::jobs::deep_dream::KIND
            | crate::jobs::asset_extraction::KIND
            | crate::jobs::procedure_distillation::KIND
            | crate::segmentation::refinement::KIND
            | crate::segmentation::session_episode::KIND
            | PROCEDURE_PROMOTION_JOB_KIND
            | PROCEDURE_USAGE_JOB_KIND
            | QUIESCED_BACKUP_CREATE_JOB_KIND
            | QUIESCED_BACKUP_VERIFY_JOB_KIND
            | evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND
    )
}

fn job_lane(job: &DurableJob) -> BackgroundLane {
    match job.kind.as_str() {
        "support_closure"
        | "capture_reconciliation"
        | CAPTURE_ARTIFACT_JOB_KIND
        | CORE_AUTOMATIC_JOB => BackgroundLane::Critical,
        "objects_projection"
        | "physical_normalization"
        | PROCEDURE_PROMOTION_JOB_KIND
        | PROCEDURE_USAGE_JOB_KIND => BackgroundLane::Deterministic,
        "session_import_v1" => BackgroundLane::Import,
        "semantic_synthesis_v1"
        | crate::jobs::deep_dream::KIND
        | crate::jobs::asset_extraction::KIND
        | crate::jobs::procedure_distillation::KIND
        | crate::segmentation::refinement::KIND
        | crate::segmentation::session_episode::KIND => BackgroundLane::Synthesis,
        _ => BackgroundLane::Maintenance,
    }
}

struct SupportContext {
    contract: GlobalSuccessorSupportContract,
    current: GlobalSupportValidationEvent,
    contracts: BTreeMap<RevisionId, GlobalSuccessorSupportContract>,
}

fn support_context(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Result<SupportContext, BackgroundSchedulerError> {
    use BackgroundSchedulerError::Store;
    let successor = job
        .target_revision
        .parse::<RevisionId>()
        .map_err(|_| Store)?;
    let mut contracts = BTreeMap::new();
    let mut current = None;
    for row in snapshot.other_data_rows().filter(|row| {
        matches!(
            row.object_kind.as_deref(),
            Some("global_support_contract" | "global_support_validation")
        )
    }) {
        let payload: JournalPayload =
            serde_json::from_str(row.payload_json.as_deref().ok_or(Store)?).map_err(|_| Store)?;
        match payload {
            JournalPayload::GlobalSupportContractRecorded(value) => {
                let id = value
                    .successor_revision_or_membership_ref
                    .parse()
                    .map_err(|_| Store)?;
                if contracts.insert(id, *value).is_some() {
                    return Err(Store);
                }
            }
            JournalPayload::GlobalSupportValidationRecorded(value)
                if value.successor_ref == job.target_revision =>
            {
                let seq = row.source_event_seq;
                if current.as_ref().is_none_or(|(seen, _)| seq > *seen) {
                    current = Some((seq, *value));
                }
            }
            _ => {}
        }
    }
    let contract = contracts.get(&successor).ok_or(Store)?.clone();
    let (_, current) = current.ok_or(Store)?;
    if current.support_contract_ref != contract.support_contract_revision_id
        || job.idempotency_key
            != format!(
                "support:{}:{}",
                contract.support_contract_revision_id, job.target_generation
            )
    {
        return Err(Store);
    }
    Ok(SupportContext {
        contract,
        current,
        contracts,
    })
}

fn proven_support_roots(
    semantic: &evertrace_store::SemanticCurrentView,
    contracts: &BTreeMap<RevisionId, GlobalSuccessorSupportContract>,
    roots: &[RevisionId],
    authorized: impl Fn(&GlobalSuccessorSupportContract) -> bool,
) -> std::collections::BTreeSet<RevisionId> {
    use evertrace_domain::semantic::{AtomScope, EpistemicStatus};
    use std::collections::BTreeSet;
    let conflicts = semantic.unresolved_conflicts();
    let mut visited = BTreeSet::new();
    let mut proven = BTreeSet::new();
    let mut walk = roots.to_vec();
    let mut ready = Vec::new();
    let mut depending = BTreeMap::<RevisionId, Vec<RevisionId>>::new();
    let mut remaining = BTreeMap::<RevisionId, usize>::new();
    while let Some(id) = walk.pop() {
        if !visited.insert(id) {
            continue;
        }
        if visited.len() > evertrace_store::projections::READ_DEPENDENCY_LIMIT {
            return BTreeSet::new();
        }
        let Some(atom) = semantic.atom_revisions.get(&id).filter(|atom| {
            atom.lifecycle_status == AtomLifecycleStatus::Active
                && !matches!(
                    atom.epistemic_status,
                    EpistemicStatus::Disputed | EpistemicStatus::Refuted
                )
                && !conflicts.contains(&id)
                && semantic
                    .atoms
                    .get(&atom.atom_id)
                    .is_some_and(|head| head.revision_id == id)
        }) else {
            continue;
        };
        let (required, dependencies) = if let Some(contract) = contracts.get(&id) {
            let threshold = &contract.support_threshold_snapshot;
            if threshold.require_authorization && !authorized(contract) {
                continue;
            }
            (
                usize::from(threshold.minimum_surviving_support),
                &contract.support_revision_refs,
            )
        } else if atom.scope == AtomScope::Global {
            continue;
        } else {
            (
                atom.supports_revision_refs.len(),
                &atom.supports_revision_refs,
            )
        };
        if required == 0 {
            proven.insert(id);
            ready.push(id);
        } else {
            remaining.insert(id, required);
            for dependency in dependencies {
                depending.entry(*dependency).or_default().push(id);
                walk.push(*dependency);
            }
        }
    }
    while let Some(support) = ready.pop() {
        for owner in depending.remove(&support).into_iter().flatten() {
            let Some(needed) = remaining.get_mut(&owner) else {
                continue;
            };
            *needed -= 1;
            if *needed == 0 {
                remaining.remove(&owner);
                proven.insert(owner);
                ready.push(owner);
            }
        }
    }
    proven
}

#[derive(Default)]
struct SynthesisIdle {
    last_frontier: Option<u64>,
    last_receipts_version: Option<u64>,
    receipts: BTreeMap<String, (u64, Option<String>, Option<String>)>,
    attribution_rows: BTreeMap<String, u64>,
    episode_rows: BTreeMap<String, u64>,
    scoped: BTreeMap<
        (
            Option<evertrace_domain::ids::RepositoryId>,
            Option<evertrace_domain::ids::WorktreeId>,
        ),
        i64,
    >,
    repositories: BTreeMap<evertrace_domain::ids::RepositoryId, i64>,
    worktrees: BTreeMap<evertrace_domain::ids::WorktreeId, i64>,
    local: BTreeMap<evertrace_domain::ids::WorkEpisodeId, i64>,
    observations: BTreeMap<
        evertrace_domain::ids::SourceObservationId,
        std::collections::BTreeSet<evertrace_domain::ids::WorkEpisodeId>,
    >,
    episodes: BTreeMap<evertrace_domain::ids::WorkEpisodeId, evertrace_domain::work::WorkEpisode>,
    source_scopes: std::collections::BTreeSet<(
        evertrace_domain::ids::RepositoryId,
        evertrace_domain::ids::WorktreeId,
    )>,
    #[cfg(test)]
    decoded_receipts: usize,
}

impl SynthesisIdle {
    fn update_attribution_and_episodes(
        &mut self,
        snapshot: &CurrentFacts,
    ) -> Result<bool, BackgroundSchedulerError> {
        let attribution_rows = snapshot
            .other_data_rows()
            .filter(|row| {
                matches!(
                    row.object_kind.as_deref(),
                    Some("operation" | "work_binding")
                )
            })
            .map(|row| (row.row_id.clone(), row.source_event_seq))
            .collect::<BTreeMap<_, _>>();
        let episode_rows = snapshot
            .other_data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
            .map(|row| (row.row_id.clone(), row.source_event_seq))
            .collect::<BTreeMap<_, _>>();
        let mut episode_attribution_changed = false;
        if episode_rows != self.episode_rows {
            let episodes = crate::jobs::synthesis::current_synthesis_episodes(snapshot)
                .map_err(|_| BackgroundSchedulerError::Store)?;
            episode_attribution_changed = episodes.len() != self.episodes.len()
                || episodes.iter().any(|(id, episode)| {
                    self.episodes.get(id).is_none_or(|old| {
                        (old.task_id, old.workstream_id) != (episode.task_id, episode.workstream_id)
                            || old.source_observation_refs != episode.source_observation_refs
                    })
                });
            self.episodes = episodes;
            self.episode_rows = episode_rows;
        }
        let mut observations_changed = false;
        if episode_attribution_changed || attribution_rows != self.attribution_rows {
            let mut observations = BTreeMap::<_, std::collections::BTreeSet<_>>::new();
            let bindings = evertrace_store::WorkBindingCurrentView::from_rows(
                snapshot.frontier(),
                snapshot.other_rows(),
            )
            .map_err(|_| BackgroundSchedulerError::Store)?;
            let mut operations = BTreeMap::new();
            for row in snapshot
                .other_data_rows()
                .filter(|row| row.object_kind.as_deref() == Some("operation"))
            {
                let JournalPayload::OperationDerived(operation) = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(BackgroundSchedulerError::Store)?,
                )
                .map_err(|_| BackgroundSchedulerError::Store)?
                else {
                    return Err(BackgroundSchedulerError::Store);
                };
                operation
                    .validate()
                    .map_err(|_| BackgroundSchedulerError::Store)?;
                let existing = operations
                    .entry(operation.operation_id)
                    .or_insert_with(|| operation.clone());
                if existing.operation_revision < operation.operation_revision {
                    *existing = operation;
                }
            }
            for (id, binding) in bindings.bindings {
                if binding.assignment_status != evertrace_domain::work::AssignmentStatus::Resolved {
                    continue;
                }
                let Some(episode) = binding
                    .primary_binding
                    .episode_id
                    .and_then(|id| self.episodes.get(&id))
                else {
                    continue;
                };
                if binding.primary_binding.task_id != Some(episode.task_id)
                    || binding.primary_binding.workstream_id != Some(episode.workstream_id)
                {
                    continue;
                }
                let Some(operation) = operations.get(&id) else {
                    continue;
                };
                for observation in operation
                    .input_source_observation_refs
                    .iter()
                    .chain(&operation.result_source_observation_refs)
                {
                    observations
                        .entry(*observation)
                        .or_default()
                        .insert(episode.episode_id);
                }
            }
            for episode in self.episodes.values() {
                for observation in &episode.source_observation_refs {
                    observations
                        .entry(*observation)
                        .or_default()
                        .insert(episode.episode_id);
                }
            }
            observations_changed = observations != self.observations;
            self.observations = observations;
            self.attribution_rows = attribution_rows;
        }
        Ok(observations_changed)
    }

    fn apply_idle_summary(
        &mut self,
        summary: evertrace_store::SourceReceiptIdleSummary,
        receipts_version: u64,
        frontier: u64,
    ) {
        self.receipts.clear();
        self.scoped = summary.scoped;
        self.repositories = summary.repositories;
        self.worktrees = summary.worktrees;
        self.source_scopes = summary.source_scopes;
        self.local.clear();
        for (obs_id, recorded_at_us) in summary.local_obs_times {
            if let Some(episodes) = self.observations.get(&obs_id) {
                for episode in episodes {
                    self.local
                        .entry(*episode)
                        .and_modify(|time| *time = (*time).max(recorded_at_us))
                        .or_insert(recorded_at_us);
                }
            }
        }
        self.last_receipts_version = Some(receipts_version);
        self.last_frontier = Some(frontier);
    }

    fn refresh_receipts_in_memory(
        &mut self,
        snapshot: &CurrentFacts,
        observations_changed: bool,
    ) -> Result<(), BackgroundSchedulerError> {
        let receipt_rows = snapshot
            .source_receipts()
            .map(|(receipt, seq)| {
                (
                    format!(
                        "object:evidence:source_receipt:{}",
                        receipt.source_receipt_id
                    ),
                    (
                        seq,
                        receipt.repository_instance_id.map(|id| id.to_string()),
                        receipt.worktree_instance_id.map(|id| id.to_string()),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let rebuild = observations_changed
            || self
                .receipts
                .iter()
                .any(|(id, seq)| receipt_rows.get(id) != Some(seq));
        if rebuild {
            self.receipts.clear();
            self.scoped.clear();
            self.repositories.clear();
            self.worktrees.clear();
            self.local.clear();
            self.source_scopes.clear();
        }
        for (receipt, seq) in snapshot.source_receipts() {
            let row_id = format!(
                "object:evidence:source_receipt:{}",
                receipt.source_receipt_id
            );
            let stamp = (
                seq,
                receipt.repository_instance_id.map(|id| id.to_string()),
                receipt.worktree_instance_id.map(|id| id.to_string()),
            );
            if self.receipts.get(&row_id) == Some(&stamp) {
                continue;
            }
            receipt
                .validate()
                .map_err(|_| BackgroundSchedulerError::Store)?;
            if receipt.source_kind.is_session_transcript()
                && receipt.observation_role == evertrace_domain::evidence::ObservationRole::Message
                && let (Some(repository), Some(worktree)) =
                    (receipt.repository_instance_id, receipt.worktree_instance_id)
            {
                self.source_scopes.insert((repository, worktree));
            }
            #[cfg(test)]
            {
                self.decoded_receipts += 1;
            }
            self.record(
                (receipt.repository_instance_id, receipt.worktree_instance_id),
                receipt.source_observation_id,
                receipt.recorded_at_us,
            );
            self.receipts.insert(row_id, stamp);
        }
        Ok(())
    }

    fn prepare_cold_idle_refresh(
        &mut self,
        snapshot: &CurrentFacts,
    ) -> Result<Option<(u64, BTreeSet<SourceObservationId>)>, BackgroundSchedulerError> {
        if snapshot.is_cold_backed()
            && self.last_frontier == Some(snapshot.frontier())
            && snapshot.frontier() > 0
        {
            return Ok(None);
        }
        let observations_changed = self.update_attribution_and_episodes(snapshot)?;
        if !snapshot.is_cold_backed() {
            self.refresh_receipts_in_memory(snapshot, observations_changed)?;
            return Ok(None);
        }
        let version = snapshot.source_receipts_version();
        if !observations_changed && self.last_receipts_version == Some(version) {
            self.last_frontier = Some(snapshot.frontier());
            return Ok(None);
        }
        Ok(Some((
            version,
            self.observations.keys().copied().collect::<BTreeSet<_>>(),
        )))
    }

    async fn refresh_async(
        &mut self,
        snapshot: &Arc<CurrentFacts>,
        _runtime: &RuntimeSchedulerView,
    ) -> Result<(), BackgroundSchedulerError> {
        let Some((version, wanted)) = self.prepare_cold_idle_refresh(snapshot)? else {
            return Ok(());
        };
        let snap = Arc::clone(snapshot);
        let summary =
            tokio::task::spawn_blocking(move || snap.source_receipt_idle_summary(&wanted))
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?
                .map_err(|_| BackgroundSchedulerError::Store)?;
        self.apply_idle_summary(summary, version, snapshot.frontier());
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn refresh(
        &mut self,
        snapshot: &CurrentFacts,
        _runtime: &RuntimeSchedulerView,
    ) -> Result<(), BackgroundSchedulerError> {
        let Some((version, wanted)) = self.prepare_cold_idle_refresh(snapshot)? else {
            return Ok(());
        };
        let summary = snapshot
            .source_receipt_idle_summary(&wanted)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        self.apply_idle_summary(summary, version, snapshot.frontier());
        Ok(())
    }

    fn record(
        &mut self,
        scope: (
            Option<evertrace_domain::ids::RepositoryId>,
            Option<evertrace_domain::ids::WorktreeId>,
        ),
        observation: evertrace_domain::ids::SourceObservationId,
        recorded_at_us: i64,
    ) {
        if scope != (None, None) {
            self.scoped
                .entry(scope)
                .and_modify(|time| *time = (*time).max(recorded_at_us))
                .or_insert(recorded_at_us);
        }
        if let Some(repository) = scope.0 {
            self.repositories
                .entry(repository)
                .and_modify(|time| *time = (*time).max(recorded_at_us))
                .or_insert(recorded_at_us);
        }
        if let Some(worktree) = scope.1 {
            self.worktrees
                .entry(worktree)
                .and_modify(|time| *time = (*time).max(recorded_at_us))
                .or_insert(recorded_at_us);
        }
        if let Some(episodes) = self.observations.get(&observation) {
            for episode in episodes {
                self.local
                    .entry(*episode)
                    .and_modify(|time| *time = (*time).max(recorded_at_us))
                    .or_insert(recorded_at_us);
            }
        }
    }

    fn delay(
        &self,
        episode: &evertrace_domain::work::WorkEpisode,
        config: &evertrace_domain::config::DreamingConfig,
        now: i64,
    ) -> Option<Duration> {
        if !config.idle_enabled {
            return None;
        }
        if episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Closed {
            return Some(Duration::ZERO);
        }
        let scope_time = match (episode.repository_instance_id, episode.worktree_instance_id) {
            (Some(repo), Some(tree)) => [
                (Some(repo), None),
                (Some(repo), Some(tree)),
                (None, Some(tree)),
            ]
            .iter()
            .filter_map(|key| self.scoped.get(key).copied())
            .max(),
            (Some(repo), None) => self.repositories.get(&repo).copied(),
            (None, Some(tree)) => self.worktrees.get(&tree).copied(),
            (None, None) => None,
        };
        let last = scope_time
            .into_iter()
            .chain(self.local.get(&episode.episode_id).copied())
            .max()?;
        let idle_us = i64::try_from(config.idle_after.seconds().saturating_mul(1_000_000)).ok()?;
        Some(Duration::from_micros(
            last.saturating_add(idle_us).saturating_sub(now).max(0) as u64,
        ))
    }

    fn source_delay(
        &self,
        repository: evertrace_domain::ids::RepositoryId,
        worktree: evertrace_domain::ids::WorktreeId,
        config: &evertrace_domain::config::DreamingConfig,
        now: i64,
    ) -> Option<Duration> {
        if !config.idle_enabled {
            return None;
        }
        let last = [
            (Some(repository), None),
            (Some(repository), Some(worktree)),
            (None, Some(worktree)),
        ]
        .iter()
        .filter_map(|key| self.scoped.get(key))
        .max()?;
        let idle_us = i64::try_from(config.idle_after.seconds().saturating_mul(1_000_000)).ok()?;
        Some(Duration::from_micros(
            last.saturating_add(idle_us).saturating_sub(now).max(0) as u64,
        ))
    }

    fn job_ready(
        &self,
        snapshot: &CurrentFacts,
        job: &DurableJob,
        config: &evertrace_domain::config::DreamingConfig,
        now: i64,
    ) -> bool {
        if job.kind == crate::segmentation::session_episode::KIND {
            return config.idle_enabled;
        }
        if job.kind == crate::segmentation::refinement::KIND {
            return self
                .episodes
                .values()
                .find(|episode| episode.revision_id.to_string() == job.target_revision)
                .and_then(|episode| self.delay(episode, config, now))
                .is_some_and(|delay| delay.is_zero());
        }
        if job.kind == crate::jobs::procedure_distillation::KIND {
            if !config.idle_enabled {
                return false;
            }
            return job
                .target_revision
                .parse::<evertrace_domain::ids::RepositoryId>()
                .ok()
                .is_some_and(|repo_id| {
                    self.repositories.get(&repo_id).is_none_or(|last| {
                        last.saturating_add(
                            config.idle_after.seconds().saturating_mul(1_000_000) as i64
                        ) <= now
                    })
                });
        }
        if job.kind == crate::jobs::deep_dream::KIND {
            if crate::jobs::deep_dream::is_manual_job(job) {
                return true;
            }
            if !config.idle_enabled || !config.deep_enabled {
                return false;
            }
            return job
                .target_revision
                .parse::<evertrace_domain::ids::RepositoryId>()
                .ok()
                .is_some_and(|repo_id| {
                    self.repositories.get(&repo_id).is_none_or(|last| {
                        last.saturating_add(
                            config.idle_after.seconds().saturating_mul(1_000_000) as i64
                        ) <= now
                    })
                });
        }
        let _ = snapshot;
        self.episodes
            .values()
            .find(|episode| episode.revision_id.to_string() == job.target_revision)
            .and_then(|episode| self.delay(episode, config, now))
            .is_some_and(|delay| delay.is_zero())
    }

    fn ready_episodes<'a>(
        &'a self,
        config: &'a evertrace_domain::config::DreamingConfig,
        now: i64,
    ) -> impl Iterator<Item = evertrace_domain::work::WorkEpisode> + 'a {
        self.episodes
            .values()
            .filter(move |episode| {
                self.delay(episode, config, now)
                    .is_some_and(|delay| delay.is_zero())
            })
            .cloned()
    }

    fn ready_episode_ids<'a>(
        &'a self,
        config: &'a DreamingConfig,
        now: i64,
    ) -> impl Iterator<Item = evertrace_domain::ids::WorkEpisodeId> + 'a {
        self.episodes
            .values()
            .filter(move |episode| {
                episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Open
                    && episode.source_watermark != 0
                    && self
                        .delay(episode, config, now)
                        .is_some_and(|delay| delay.is_zero())
            })
            .map(|episode| episode.episode_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn select(
        &self,
        snapshot: &CurrentFacts,
        view: &RuntimeSchedulerView,
        capture: CaptureAdmissionState,
        ordinary_pending: bool,
        config: &evertrace_domain::config::DreamingConfig,
        cas: Option<&evertrace_capture::CasStore>,
        segmentation: &evertrace_domain::config::SessionSegmentationConfig,
        now: i64,
    ) -> Result<Vec<ScheduledJob>, BackgroundSchedulerError> {
        let mut selectable = Vec::new();
        for job in &view.jobs {
            if job.state != JobStatus::Queued {
                continue;
            }
            if ordinary_pending
                && job_lane(job) != BackgroundLane::Critical
                && !matches!(
                    job.kind.as_str(),
                    "objects_projection"
                        | QUIESCED_BACKUP_CREATE_JOB_KIND
                        | QUIESCED_BACKUP_VERIFY_JOB_KIND
                )
            {
                continue;
            }
            let ready =
                !is_synthesis_llm_job_kind(&job.kind) || self.job_ready(snapshot, job, config, now);
            if ready {
                selectable.push(job);
                continue;
            }
            if !config.idle_enabled || job.kind == crate::segmentation::session_episode::KIND {
                continue;
            }
            let target_present = if matches!(
                job.kind.as_str(),
                crate::jobs::procedure_distillation::KIND | crate::jobs::deep_dream::KIND
            ) {
                job.target_revision
                    .parse::<evertrace_domain::ids::RepositoryId>()
                    .is_ok_and(|repo_id| self.repositories.contains_key(&repo_id))
            } else {
                self.episodes.values().any(|episode| {
                    episode.revision_id.to_string() == job.target_revision
                        && episode.revision_generation == job.target_generation
                        && episode.source_watermark == job.target_watermark
                })
            };
            if !target_present
                && !job_target_is_current(snapshot, view, job, job.config_hash, cas, segmentation)
                    .map_err(|_| BackgroundSchedulerError::Store)?
            {
                selectable.push(job);
            }
        }
        select_jobs_from(selectable, capture)
    }
}

fn now_us() -> Result<i64, BackgroundSchedulerError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| BackgroundSchedulerError::Store)?;
    i64::try_from(duration.as_micros()).map_err(|_| BackgroundSchedulerError::Store)
}

pub(crate) fn map_writer(error: WriterActorError) -> BackgroundSchedulerError {
    tracing::error!(target: "evertrace_lifecycle", reason = %error, "background writer operation failed");
    match error {
        WriterActorError::Stopped => BackgroundSchedulerError::Writer,
        _ => BackgroundSchedulerError::Store,
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;
    use evertrace_domain::{ids::*, revision::RevisionId, work::*};

    fn empty_current(frontier: u64) -> CurrentFacts {
        CurrentFacts::try_from(evertrace_store::ProjectionSnapshot {
            frontier,
            rows: Vec::new(),
        })
        .unwrap()
    }

    fn current_with_receipt(
        snapshot: &evertrace_store::ProjectionSnapshot,
        receipt: &evertrace_domain::evidence::SourceReceipt,
        receipt_seq: u64,
        frontier: u64,
    ) -> Result<CurrentFacts, evertrace_store::StoreError> {
        use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass};

        let mut rows = snapshot
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() != Some("source_receipt"))
            .cloned()
            .collect::<Vec<_>>();
        let id = receipt.source_receipt_id.to_string();
        rows.push(ObjectRow {
            row_id: format!("object:evidence:source_receipt:{id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Evidence),
            object_kind: Some("source_receipt".into()),
            object_id: Some(id.clone()),
            current_revision_id: Some(id),
            lifecycle: Some("immutable".into()),
            epistemic: Some("observed".into()),
            authority: Some("none".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: receipt
                .repository_instance_id
                .map(|value| value.to_string()),
            worktree_id: receipt.worktree_instance_id.map(|value| value.to_string()),
            task_id: receipt.task_id.map(|value| value.to_string()),
            workstream_id: None,
            session_id: Some(receipt.source_session_ref.clone()),
            payload_json: Some(
                JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone()))
                    .canonical_json()?
                    .into(),
            ),
            source_event_seq: receipt_seq,
            projection_generation: 1,
        });
        CurrentFacts::try_from(evertrace_store::ProjectionSnapshot { frontier, rows })
    }

    #[test]
    fn capture_scan_is_finite_and_rescans_notifications_without_starvation() {
        let candidates = || (0..81).map(|index| format!("target-{index:03}"));
        let mut scan = CaptureScan::default();
        let (first, retry) = scan.page(candidates());
        assert!(retry);
        assert_eq!(first.len(), 40);
        scan.notified();
        scan.notified();
        let (second, retry) = scan.page(candidates().skip(40));
        assert!(retry);
        assert_eq!(second.first().unwrap(), "target-040");
        assert_eq!(second.last().unwrap(), "target-079");
        let (last, retry) = scan.page(candidates().skip(80));
        assert_eq!(last, vec!["target-080"]);
        assert!(retry, "a mid-round notification schedules one full rescan");
        assert!(scan.after.is_none());
        assert!(!scan.rescan_pending);
        let (rescan, retry) = scan.page(std::iter::once("target--new".into()).chain(candidates()));
        assert!(retry);
        assert_eq!(rescan[0], "target--new");
        assert!(scan.page(candidates()).1);
        assert!(!scan.page(candidates()).1);
        assert!(scan.after.is_none());
    }

    #[test]
    fn capture_scan_conflict_revisits_failed_earlier_page() {
        let candidates = || (0..81).map(|index| format!("target-{index:03}"));
        let mut scan = CaptureScan::default();
        scan.page(candidates());
        scan.rescan_pending = true;
        assert_eq!(scan.page(candidates()).0[0], "target-040");
        assert!(scan.page(candidates()).1);
        assert_eq!(scan.page(candidates()).0[0], "target-000");
        scan.page(candidates());
        scan.page(candidates());
        scan.rescan_pending = true;
        assert_eq!(scan.page(candidates()).0[0], "target-000");
    }

    #[tokio::test]
    async fn cached_wake_deadline_is_not_reanchored_after_calculation_elapsed() {
        let wake_at = tokio::time::Instant::now();
        let view = RuntimeSchedulerView {
            frontier: 0,
            jobs: Vec::new(),
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let deadline = BackgroundScheduler::next_wake_at_from_current(
            &view,
            &SynthesisIdle::default(),
            &DreamingConfig::default(),
            true,
            wake_at,
            0,
            None,
            None,
            None,
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(deadline, wake_at + RETRY_DELAY);
        assert!(deadline.saturating_duration_since(tokio::time::Instant::now()) < RETRY_DELAY);
    }

    #[test]
    fn llm_cooldown_ignores_short_synthesis_backoff_without_delaying_capture_wake() {
        let wake_at = tokio::time::Instant::now();
        let now_us = 1_000_000_000_i64;
        let synth_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: "semantic_synthesis_v1:test".into(),
            target_revision: RevisionId::new_v7().to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: crate::jobs::synthesis::KIND.into(),
            algorithm_revision: crate::jobs::synthesis::KIND.into(),
            model_id: Some("test".into()),
            priority: 5,
            state: JobStatus::Failed,
            attempt: 2,
            backoff_until_us: Some(now_us + 5_000_000),
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: Some(1024),
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: Some(1),
                max_wall_time_ms: 1000,
            },
            terminal: None,
            lease_until_us: None,
        };
        let capture_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: "capture:test".into(),
            kind: "physical_normalization".into(),
            algorithm_revision: "physical_normalization".into(),
            model_id: None,
            backoff_until_us: Some(now_us + 15_000_000),
            ..synth_job.clone()
        };
        let view_only_synth = RuntimeSchedulerView {
            frontier: 1,
            jobs: vec![synth_job.clone()],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let cooldown = Duration::from_secs(300);
        let d_synth = BackgroundScheduler::next_wake_at_from_current(
            &view_only_synth,
            &SynthesisIdle::default(),
            &DreamingConfig::default(),
            false,
            wake_at,
            now_us,
            None,
            None,
            Some(cooldown),
        );
        assert_eq!(d_synth, wake_at + cooldown);

        let view_both = RuntimeSchedulerView {
            frontier: 1,
            jobs: vec![synth_job, capture_job],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let d_both = BackgroundScheduler::next_wake_at_from_current(
            &view_both,
            &SynthesisIdle::default(),
            &DreamingConfig::default(),
            false,
            wake_at,
            now_us,
            None,
            None,
            Some(cooldown),
        );
        assert_eq!(d_both, wake_at + Duration::from_secs(15));
    }

    #[tokio::test]
    async fn exhausted_llm_budget_preserves_the_job_and_resumes_after_reopen_next_day() {
        let temp =
            std::env::temp_dir().join(format!("evertrace-review-budget-{}", JobId::new_v7()));
        std::fs::create_dir(&temp).unwrap();
        evertrace_capture::DeviceKeyStore::new(temp.join("keys"))
            .load_or_create()
            .unwrap();
        let store = temp.join("store");
        let (handle, actor) =
            crate::spawn_writer(crate::open_writer(&store).await.unwrap(), 8).unwrap();
        let day = 86_400_000_000;
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: "deep-dream-budget-cohort".into(),
            target_revision: RepositoryId::new_v7().to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: crate::jobs::deep_dream::KIND.into(),
            algorithm_revision: crate::jobs::deep_dream::KIND.into(),
            model_id: Some("test".into()),
            priority: 5,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 16,
                max_bytes: Some(16384),
                max_input_tokens: Some(8192),
                max_output_tokens: Some(2048),
                max_calls: Some(1),
                max_wall_time_ms: 1000,
            },
            terminal: None,
            lease_until_us: None,
        };
        let mut waiting = job.clone();
        waiting.job_id = JobId::new_v7();
        waiting.kind = crate::jobs::asset_extraction::KIND.into();
        waiting.algorithm_revision = crate::jobs::asset_extraction::KIND.into();
        waiting.target_revision = RevisionId::new_v7().to_string();
        waiting.idempotency_key = format!(
            "{}:{}",
            crate::jobs::asset_extraction::KIND,
            evertrace_domain::ids::SemanticDigestId::new_v7()
        );
        let command = |at, payloads: Vec<JournalPayload>| {
            JournalCommand::new(
                CommandId::new_v7(),
                payloads
                    .into_iter()
                    .map(|payload| {
                        JournalEventDraft::runtime(
                            at,
                            [1; 32],
                            crate::jobs::deep_dream::KIND,
                            payload,
                        )
                    })
                    .collect(),
            )
            .unwrap()
        };
        handle
            .commit(
                command(
                    day + 1,
                    vec![
                        JournalPayload::JobState(job.clone()),
                        JournalPayload::JobState(waiting.clone()),
                    ],
                ),
                day + 1,
            )
            .await
            .unwrap();
        handle
            .commit(
                command(
                    day + 2,
                    vec![JournalPayload::JobLease(JobLease {
                        job_id: job.job_id,
                        target_generation: 1,
                        attempt: 2,
                        lease_until_us: day + 1000,
                    })],
                ),
                day + 2,
            )
            .await
            .unwrap();
        let mut spent = job;
        spent.attempt = 2;
        spent.state = JobStatus::Failed;
        spent.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::SourceUnavailable,
            result_ref: None,
        }));
        handle
            .commit(
                command(day + 3, vec![JournalPayload::JobState(spent)]),
                day + 3,
            )
            .await
            .unwrap();
        let llm = evertrace_domain::config::LlmConfig {
            enabled: true,
            daily_call_budget: 1,
            ..Default::default()
        };
        let mut inflight_view =
            RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let mut inflight_job = waiting.clone();
        inflight_job.job_id = JobId::new_v7();
        inflight_job.state = JobStatus::Leased;
        inflight_view.jobs.push(inflight_job);
        let frontier_before_inflight = inflight_view.frontier;
        assert!(
            defer_llm_budget(&handle, &waiting, &inflight_view, &llm, day + 4)
                .await
                .unwrap()
        );
        assert_eq!(
            handle.project().await.unwrap().frontier,
            frontier_before_inflight,
            "in-flight leased job must not park queued job until next UTC day"
        );
        let view = RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        assert!(
            defer_llm_budget(&handle, &waiting, &view, &llm, day + 4)
                .await
                .unwrap()
        );
        let snapshot = handle.project().await.unwrap();
        let view = RuntimeSchedulerView::from_snapshot(&snapshot).unwrap();
        let held = view
            .jobs
            .iter()
            .find(|value| value.job_id == waiting.job_id)
            .unwrap();
        assert_eq!(held.state, JobStatus::Queued);
        assert_eq!(held.attempt, 1);
        assert!(held.lease_until_us.is_none() && held.terminal.is_none());
        assert_eq!(held.backoff_until_us, Some(day * 2));
        assert!(
            defer_llm_budget(&handle, held, &view, &llm, day + 5)
                .await
                .unwrap()
        );
        assert_eq!(handle.project().await.unwrap().frontier, snapshot.frontier);
        let mut cancelled = Box::pin(handle.llm_daily_usage(day + 5, view.frontier, &view.jobs));
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(cancelled.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        handle.read_diagnostics().await.unwrap();
        drop(cancelled);
        handle.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        let (handle, actor) =
            crate::spawn_writer(crate::open_writer(&store).await.unwrap(), 8).unwrap();
        let view = RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let held = view
            .jobs
            .iter()
            .find(|value| value.job_id == waiting.job_id)
            .unwrap();
        assert!(
            !defer_llm_budget(&handle, held, &view, &llm, day * 2 + 1)
                .await
                .unwrap()
        );
        handle
            .commit(
                command(
                    day * 2 + 1,
                    vec![JournalPayload::JobLease(JobLease {
                        job_id: held.job_id,
                        target_generation: held.target_generation,
                        attempt: held.attempt + 1,
                        lease_until_us: day * 2 + 1000,
                    })],
                ),
                day * 2 + 1,
            )
            .await
            .unwrap();
        let view = RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let claimed = view
            .jobs
            .iter()
            .find(|value| value.job_id == waiting.job_id)
            .unwrap();
        assert_eq!(claimed.state, JobStatus::Leased);
        assert_eq!(claimed.attempt, 2);
        assert_eq!(
            handle
                .llm_daily_usage(day * 3 + 1, view.frontier, &view.jobs)
                .await
                .unwrap()
                .calls,
            1,
            "an unfinished prior-day claim remains reserved"
        );
        let mut exhausted = claimed.clone();
        exhausted.state = JobStatus::Queued;
        exhausted.lease_until_us = None;
        exhausted.attempt = 6;
        handle
            .commit(
                command(
                    day * 3 + 2,
                    vec![JournalPayload::JobState(exhausted.clone())],
                ),
                day * 3 + 2,
            )
            .await
            .unwrap();
        let frontier = handle.project().await.unwrap().frontier;
        fail_exhausted_llm_job(&handle, &exhausted, frontier, day * 3 + 3)
            .await
            .unwrap();
        let view = RuntimeSchedulerView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let stopped = view
            .jobs
            .iter()
            .find(|job| job.job_id == exhausted.job_id)
            .unwrap();
        assert_eq!(stopped.state, JobStatus::Failed);
        assert_eq!(stopped.attempt, 6);
        assert!(stopped.lease_until_us.is_none());
        assert_eq!(
            stopped.terminal.as_ref().unwrap().reason,
            JobTerminalReason::Unsupported
        );
        handle.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        std::fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn procedure_usage_fairness_serves_targets_beyond_a_changing_first_lane() {
        let rows = (0..PER_LANE_LIMIT + 2)
            .map(|index| evertrace_store::ObjectRow {
                object_id: Some(format!("usage:{index:02}")),
                source_event_seq: 1,
                projection_generation: 1,
                ..evertrace_store::ObjectRow::default()
            })
            .collect::<Vec<_>>();
        let mut runtime = RuntimeSchedulerView {
            frontier: 1,
            jobs: vec![],
            dirty: vec![],
            outbox: vec![],
        };
        let mut served = std::collections::BTreeSet::new();
        for round in 0..2 {
            let mut candidates = rows.iter().collect::<Vec<_>>();
            let last_jobs =
                procedure_usage_last_jobs(&runtime, Instant::now() + Duration::from_secs(1))
                    .unwrap();
            candidates.sort_by_key(|row| last_jobs.get(row.object_id.as_deref().unwrap()).copied());
            for row in candidates.into_iter().take(PER_LANE_LIMIT) {
                let target = row.object_id.clone().unwrap();
                served.insert(target.clone());
                runtime.jobs.push(DurableJob {
                    job_id: JobId::new_v7(),
                    idempotency_key: format!("{PROCEDURE_USAGE_JOB_KIND}:{target}"),
                    target_revision: target,
                    target_watermark: round + 1,
                    target_generation: round + 1,
                    kind: PROCEDURE_USAGE_JOB_KIND.into(),
                    algorithm_revision: PROCEDURE_USAGE_JOB_KIND.into(),
                    model_id: None,
                    priority: 0,
                    state: JobStatus::Succeeded,
                    attempt: 1,
                    backoff_until_us: None,
                    config_hash: [1; 32],
                    budget: procedure_usage_budget(),
                    terminal: Some(Box::new(JobTerminalAudit {
                        outcome: JobTerminalOutcome::Succeeded,
                        reason: JobTerminalReason::Completed,
                        result_ref: None,
                    })),
                    lease_until_us: None,
                });
            }
        }
        assert_eq!(
            served.len(),
            rows.len(),
            "new evidence for early targets cannot monopolize each enqueue batch"
        );
    }

    fn episode() -> WorkEpisode {
        let stream = Workstream {
            workstream_id: WorkstreamId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            task_id: TaskId::new_v7(),
            repository_instance_id: None,
            worktree_instance_ids: vec![],
            active_worktree_instance_id: None,
            worktree_lineage_refs: vec![],
            parent_workstream_id: None,
            dependency_workstream_ids: vec![],
            status: WorkstreamStatus::Active,
            root_goal: "quiet target".into(),
            workstream_goal: "quiet target".into(),
            target_family: "test".into(),
            hypothesis_or_failure_family: "test".into(),
            acceptance_boundary: "bounded selection".into(),
            phase_contract: PhaseContract {
                local_goal: "test".into(),
                phase_kind: PhaseKind::Analyze,
                phase_label: "test".into(),
                primary_targets: vec!["test".into()],
                entry_conditions: vec!["test".into()],
                acceptance_boundary: "test".into(),
                expected_state_transition: "test".into(),
            },
            active_episode_id: None,
            execution_lane_ids: vec![],
            source_watermark: 0,
        };
        let mut episode = crate::work::new_episode(&stream, None, 9).unwrap();
        episode.pending_delta_stats.selected_token_count = 1024;
        episode
    }

    fn row(kind: &str, id: String, payload: JournalPayload) -> evertrace_store::ObjectRow {
        evertrace_store::ObjectRow {
            row_id: id,
            object_kind: Some(kind.into()),
            payload_json: Some(payload.canonical_json().unwrap().into()),
            source_event_seq: 9,
            projection_generation: 1,
            ..evertrace_store::ObjectRow::default()
        }
    }

    #[test]
    fn scoped_idle_filters_before_both_limits_and_rechecks_activity() {
        let mut idle = SynthesisIdle::default();
        let config = evertrace_domain::config::DreamingConfig {
            idle_after: evertrace_domain::config::DurationValue::from_seconds(1).unwrap(),
            ..Default::default()
        };
        let now = 10_000_000;
        let observation = SourceObservationId::from_digest([1; 32]);
        let active_repo = RepositoryId::new_v7();
        for _ in 0..9 {
            let mut episode = episode();
            episode.repository_instance_id = Some(active_repo);
            idle.episodes.insert(episode.episode_id, episode);
        }
        let mut quiet = episode();
        quiet.source_watermark = 100;
        quiet.repository_instance_id = Some(RepositoryId::new_v7());
        idle.episodes.insert(quiet.episode_id, quiet.clone());
        idle.record((Some(active_repo), None), observation, now);
        idle.record((quiet.repository_instance_id, None), observation, 1);

        // Closed episodes in an active repository are immediately ready when idle dreaming is
        // enabled, while open episodes in the same repository still respect `idle_after`.
        let mut closed_in_active = episode();
        closed_in_active.repository_instance_id = Some(active_repo);
        closed_in_active.lifecycle_status = evertrace_domain::work::EpisodeLifecycle::Closed;
        assert_eq!(
            idle.delay(&closed_in_active, &config, now),
            Some(Duration::ZERO)
        );
        let disabled = evertrace_domain::config::DreamingConfig {
            idle_enabled: false,
            ..config.clone()
        };
        assert_eq!(idle.delay(&closed_in_active, &disabled, now), None);
        let planner = crate::SynthesisPlanner::new(evertrace_domain::config::LlmConfig::default());
        let planned = planner
            .durable_jobs_for_episodes(
                idle.ready_episodes(&config, now),
                [1; 32],
                &Default::default(),
                8,
                Duration::from_secs(600),
            )
            .unwrap();
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].target_revision, quiet.revision_id.to_string());
        let mut all = planner
            .durable_jobs_for_episodes(
                idle.episodes.values().cloned(),
                [1; 32],
                &Default::default(),
                32,
                Duration::from_secs(600),
            )
            .unwrap();
        for job in &mut all {
            job.priority = if job.target_revision == quiet.revision_id.to_string() {
                100
            } else {
                0
            };
        }
        let view = RuntimeSchedulerView {
            frontier: 9,
            jobs: all,
            dirty: vec![],
            outbox: vec![],
        };
        assert_eq!(
            idle.select(
                &empty_current(100),
                &view,
                CaptureAdmissionState::Normal,
                false,
                &config,
                None,
                &evertrace_domain::config::SessionSegmentationConfig::default(),
                now
            )
            .unwrap()
            .len(),
            1
        );
        let mut stale_view = view.clone();
        let mut stale = planned[0].clone();
        stale.job_id = JobId::new_v7();
        stale.target_revision = RevisionId::new_v7().to_string();
        stale.idempotency_key = format!("semantic_synthesis:{}:0:100", stale.target_revision);
        stale_view.jobs.push(stale.clone());
        let selected = idle
            .select(
                &empty_current(100),
                &stale_view,
                CaptureAdmissionState::Normal,
                false,
                &config,
                None,
                &evertrace_domain::config::SessionSegmentationConfig::default(),
                now,
            )
            .unwrap();
        assert_eq!(selected.len(), 2);
        assert!(
            selected
                .iter()
                .any(|entry| entry.job.job_id == stale.job_id)
        );
        idle.record((quiet.repository_instance_id, None), observation, now);
        assert!(!idle.job_ready(&empty_current(100), &planned[0], &config, now));
        let tree_a = WorktreeId::new_v7();
        let tree_b = WorktreeId::new_v7();
        quiet.worktree_instance_id = Some(tree_a);
        idle.scoped.remove(&(quiet.repository_instance_id, None));
        idle.record((quiet.repository_instance_id, Some(tree_a)), observation, 1);
        idle.record(
            (quiet.repository_instance_id, Some(tree_b)),
            observation,
            now,
        );
        assert!(idle.delay(&quiet, &config, now).unwrap().is_zero());
        quiet.worktree_instance_id = None;
        assert!(!idle.delay(&quiet, &config, now).unwrap().is_zero());
        quiet.worktree_instance_id = Some(tree_a);
        idle.record((quiet.repository_instance_id, None), observation, now);
        assert!(!idle.delay(&quiet, &config, now).unwrap().is_zero());
        quiet.repository_instance_id = None;
        quiet.worktree_instance_id = None;
        assert!(idle.delay(&quiet, &config, now).is_none());
    }

    #[test]
    fn local_binding_and_receipt_metadata_survive_unrelated_frontiers() {
        use evertrace_domain::evidence::*;
        let source = SourceInstanceId::parse("idle-test").unwrap();
        let revision = SourceRevision::parse("one").unwrap();
        let identity = SourceRecordIdentity::parse("one").unwrap();
        let receipt = SourceReceipt {
            source_receipt_id: source_receipt_id(&source, &revision, &identity).unwrap(),
            source_observation_id: source_observation_id(&source, &revision, &identity).unwrap(),
            source_instance_id: source,
            source_revision: revision,
            source_record_identity: identity,
            source_kind: EvidenceSourceKind::CodexHook,
            identity_domain: "idle-test".into(),
            source_ref: "source:idle".into(),
            source_session_ref: "session:idle".into(),
            identity_strength: IdentityStrength::SynthesizedBestEffort,
            source_sequence: 0,
            source_sequence_origin: Some(0),
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            source_byte_range: None,
            spool_byte_range: EvidenceByteRange { start: 0, end: 1 },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::Intent,
            unsupported_record_classification: None,
            capture_completeness: CaptureCompleteness::Partial,
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: "ab".repeat(32),
            protected_length: 1,
            original_length: 1,
            protected_presentation: None,
            protected_secret_digest: None,
            redaction_spans: vec![],
            adapter_revision: 1,
            adapter_manifest_ref: "manifest:idle".into(),
            eligible_event_manifest_ref: "events:idle".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: 0,
            event_time_provenance: None,
            recorded_at_us: 1,
            lifecycle: None,
        };
        receipt.validate().unwrap();
        let episode = episode();
        let observation = receipt.source_observation_id;
        let operation_id = OperationId::new_v7();
        let operation = Operation {
            source_local_pairing: None,
            operation_id,
            host_occurrence_id: HostOccurrenceId::from_digest([2; 32]),
            execution_lane_id: None,
            operation_kind: OperationKind::Observe,
            input_source_observation_refs: vec![observation],
            result_source_observation_refs: vec![],
            pairing_state: PairingState::UnmatchedIntent,
            scope_effect_ids: vec![],
            artifact_refs: vec![],
            operation_resolver_version: 1,
            operation_revision: 1,
            previous_operation_revision: None,
        };
        let binding = WorkBindingRevision {
            work_binding_revision_id: WorkBindingRevisionId::new_v7(),
            operation_id,
            revision_generation: 1,
            predecessor_revision_id: None,
            primary_binding: PrimaryWorkBinding {
                task_id: Some(episode.task_id),
                workstream_id: Some(episode.workstream_id),
                episode_id: Some(episode.episode_id),
                ..Default::default()
            },
            secondary_bindings: vec![],
            scope_effect_refs: vec![],
            assignment_status: AssignmentStatus::Resolved,
            evidence_refs: vec![observation.to_string()],
            resolver_version: 1,
        };
        let mut snapshot = evertrace_store::ProjectionSnapshot {
            frontier: 9,
            rows: vec![
                row(
                    "work_episode",
                    episode.revision_id.to_string(),
                    JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone())),
                ),
                row(
                    "operation",
                    operation_id.to_string(),
                    JournalPayload::OperationDerived(Box::new(operation)),
                ),
                row(
                    "work_binding",
                    format!(
                        "object:work:work_binding:{}",
                        binding.work_binding_revision_id
                    ),
                    JournalPayload::WorkBindingRecorded(Box::new(binding)),
                ),
            ],
        };
        let mut idle = SynthesisIdle::default();
        snapshot.rows.push(row(
            "source_receipt",
            "receipt".into(),
            JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
        ));
        let current = current_with_receipt(&snapshot, &receipt, 9, 9).unwrap();
        idle.refresh(
            &current,
            &RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows()).unwrap(),
        )
        .unwrap();
        let config = evertrace_domain::config::DreamingConfig::default();
        assert!(
            idle.delay(&episode, &config, 2_000_000_000)
                .unwrap()
                .is_zero()
        );
        idle.record(
            (None, None),
            SourceObservationId::from_digest([3; 32]),
            i64::MAX,
        );
        assert!(
            idle.delay(&episode, &config, 2_000_000_000)
                .unwrap()
                .is_zero()
        );
        for frontier in 10..13 {
            let current = current_with_receipt(&snapshot, &receipt, 9, frontier).unwrap();
            idle.refresh(
                &current,
                &RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows()).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(idle.decoded_receipts, 1);
        let mut future = receipt.clone();
        future.event_time_us = i64::MAX;
        assert!(current_with_receipt(&snapshot, &future, 13, 13).is_err());
        let mut fresh = receipt;
        fresh.recorded_at_us = 2_000_000_000;
        let current = current_with_receipt(&snapshot, &fresh, 14, 14).unwrap();
        idle.refresh(
            &current,
            &RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows()).unwrap(),
        )
        .unwrap();
        assert_eq!(idle.decoded_receipts, 2);
        assert!(
            !idle
                .delay(&episode, &config, 2_000_000_000)
                .unwrap()
                .is_zero()
        );
    }

    #[tokio::test]
    async fn parallel_episode_window_runs_concurrently_and_yields_in_completion_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut in_flight: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = usize> + Send>>> =
            Vec::new();
        for (id, delay_ms) in [(1_usize, 80_u64), (2, 15), (3, 45)] {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            in_flight.push(Box::pin(async move {
                let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now_active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                id
            }));
        }
        let mut order = Vec::new();
        while let Some(done) = next_ready_future(&mut in_flight).await {
            order.push(done);
        }
        assert_eq!(order, vec![2, 3, 1]);
        assert_eq!(peak.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn select_jobs_interleaves_synthesis_kinds_without_starvation() {
        let make = |kind: &str, key: &str, priority: i16, watermark: u64| DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: key.into(),
            target_revision: RevisionId::new_v7().to_string(),
            target_watermark: watermark,
            target_generation: 1,
            kind: kind.into(),
            algorithm_revision: kind.into(),
            model_id: Some("test-model".into()),
            priority,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: Some(1024),
                max_input_tokens: Some(1024),
                max_output_tokens: Some(256),
                max_calls: Some(1),
                max_wall_time_ms: 5_000,
            },
            terminal: None,
            lease_until_us: None,
        };
        let mut jobs = Vec::new();
        for idx in 1..=10 {
            jobs.push(make(
                crate::jobs::synthesis::KIND,
                &format!("semantic_synthesis_v1:ep-{idx}"),
                0,
                idx,
            ));
        }
        for idx in 1..=3 {
            jobs.push(make(
                crate::jobs::asset_extraction::KIND,
                &format!("asset_extraction_v1:dig-{idx}"),
                2,
                idx,
            ));
        }
        jobs.push(make(
            crate::segmentation::session_episode::KIND,
            "session_episode_segmentation_v1:tail",
            8,
            1,
        ));
        let selected = select_jobs_from(jobs.iter(), CaptureAdmissionState::Normal).unwrap();
        assert_eq!(selected.len(), PER_LANE_LIMIT);
        let count_kind = |kind: &str| selected.iter().filter(|s| s.job.kind == kind).count();
        assert_eq!(count_kind(crate::jobs::synthesis::KIND), 4);
        assert_eq!(count_kind(crate::jobs::asset_extraction::KIND), 3);
        assert_eq!(count_kind(crate::segmentation::session_episode::KIND), 1);
    }

    #[test]
    fn manual_deep_dream_bypasses_idle_and_deep_enabled_while_scheduled_respects_them() {
        let repo = RepositoryId::new_v7();
        let facts = empty_current(1);
        let mut idle = SynthesisIdle::default();
        idle.repositories.insert(repo, 10_000_000);
        let disabled = DreamingConfig {
            idle_enabled: false,
            deep_enabled: false,
            ..DreamingConfig::default()
        };
        let mut scheduled = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("{}:{repo}:10", crate::jobs::deep_dream::KIND),
            target_revision: repo.to_string(),
            target_watermark: 10,
            target_generation: 1,
            kind: crate::jobs::deep_dream::KIND.into(),
            algorithm_revision: crate::jobs::deep_dream::KIND.into(),
            model_id: Some("test-model".into()),
            priority: 4,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 6,
                max_bytes: Some(256 * 1024),
                max_input_tokens: Some(8192),
                max_output_tokens: Some(2048),
                max_calls: Some(1),
                max_wall_time_ms: 1000,
            },
            terminal: None,
            lease_until_us: None,
        };
        assert!(!idle.job_ready(&facts, &scheduled, &disabled, 10_000_001));
        let enabled = DreamingConfig::default();
        assert!(!idle.job_ready(&facts, &scheduled, &enabled, 10_000_001));
        assert!(idle.job_ready(
            &facts,
            &scheduled,
            &enabled,
            10_000_000 + (enabled.idle_after.seconds() as i64) * 1_000_000,
        ));

        scheduled.idempotency_key =
            format!("{}{repo}:req-1", crate::jobs::deep_dream::MANUAL_KEY_PREFIX);
        assert!(idle.job_ready(&facts, &scheduled, &disabled, 10_000_001));
    }

    #[test]
    fn active_session_poll_detects_open_prospective_sessions_only() {
        use evertrace_domain::evidence::SourceRevision;
        use evertrace_store::session_import::{
            MetadataState, ProspectiveSourceOrigin, SessionAccessDecision, SessionBodyState,
            SessionImportCurrent, SessionMetadata, WorkspaceResolutionKind, current_row,
        };

        let make_facts = |origin: Option<ProspectiveSourceOrigin>,
                          workspace_kind: WorkspaceResolutionKind,
                          body_state: SessionBodyState,
                          access_decision: Option<SessionAccessDecision>| {
            let repo = RepositoryId::new_v7();
            let is_repo = workspace_kind == WorkspaceResolutionKind::Repository;
            let current = SessionImportCurrent {
                session_id: "sess-1".into(),
                source_instance_id: Some("session-pi:sess-1".into()),
                metadata: SessionMetadata {
                    source_path: "/tmp/sessions/sess-1.jsonl".into(),
                    source_format: crate::session_import::PI_SOURCE_FORMAT.into(),
                    started_at_us: Some(1),
                    ended_at_us: None,
                    host: Some("pi".into()),
                    model_profile: None,
                    title: None,
                    is_subagent: false,
                    source_missing: false,
                    workspace_hint: Some("/tmp/repo".into()),
                    repository_hint: None,
                    worktree_hint: None,
                    workspace_resolution_kind: workspace_kind,
                    resolved_repository_instance_id: is_repo.then_some(repo),
                    resolved_worktree_instance_id: is_repo.then(WorktreeId::new_v7),
                    repository_read_restrictions: Some(if is_repo { vec![repo] } else { vec![] }),
                    prospective_origin: origin,
                    file_size: 128,
                    file_mtime_us: 1,
                    source_fingerprint: evertrace_capture::CasDigest::for_protected_bytes(b"fp-1")
                        .to_string(),
                    source_revision: SourceRevision::parse("rev-1").unwrap(),
                    parser_version: 1,
                    metadata_state: MetadataState::Indexed,
                },
                access_decision,
                body_state,
                revision: 1,
                source_event_seq: 1,
            };
            let row = current_row(&current, 1).unwrap();
            CurrentFacts::try_from(evertrace_store::ProjectionSnapshot {
                frontier: 1,
                rows: vec![row],
            })
            .unwrap()
        };

        let open = ProspectiveSourceOrigin {
            snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
            observed_end: 0,
            record_start: Some(0),
            closed: false,
        };
        let closed = ProspectiveSourceOrigin {
            closed: true,
            ..open.clone()
        };

        let pi_roots = [evertrace_codex::SessionCatalogRootKind::PiSessions];
        let codex_roots = [evertrace_codex::SessionCatalogRootKind::CodexSessions];
        let open_facts = make_facts(
            Some(open.clone()),
            WorkspaceResolutionKind::Repository,
            SessionBodyState::Imported,
            None,
        );
        assert!(has_active_session_for_poll(&open_facts, &pi_roots).unwrap());
        assert!(!has_active_session_for_poll(&open_facts, &codex_roots).unwrap());
        assert!(
            !has_active_session_for_poll(
                &make_facts(
                    Some(closed),
                    WorkspaceResolutionKind::Repository,
                    SessionBodyState::Imported,
                    None,
                ),
                &pi_roots,
            )
            .unwrap()
        );
        assert!(
            !has_active_session_for_poll(
                &make_facts(
                    Some(open.clone()),
                    WorkspaceResolutionKind::NonRepository,
                    SessionBodyState::Imported,
                    Some(SessionAccessDecision::Revoked),
                ),
                &pi_roots,
            )
            .unwrap()
        );
        assert!(
            !has_active_session_for_poll(
                &make_facts(
                    Some(open),
                    WorkspaceResolutionKind::Repository,
                    SessionBodyState::BlockedUntrusted,
                    None,
                ),
                &pi_roots,
            )
            .unwrap()
        );
        assert!(
            !has_active_session_for_poll(
                &make_facts(
                    None,
                    WorkspaceResolutionKind::Repository,
                    SessionBodyState::Imported,
                    None,
                ),
                &pi_roots,
            )
            .unwrap()
        );
    }
}

fn is_synthesis_llm_job_kind(kind: &str) -> bool {
    matches!(
        kind,
        "semantic_synthesis_v1"
            | crate::jobs::deep_dream::KIND
            | crate::jobs::asset_extraction::KIND
            | crate::jobs::procedure_distillation::KIND
            | crate::segmentation::refinement::KIND
            | crate::segmentation::session_episode::KIND
    )
}

fn is_parallel_synthesis_job(job: &DurableJob) -> bool {
    job.kind == crate::jobs::synthesis::KIND || job.kind == crate::jobs::asset_extraction::KIND
}

async fn next_ready_future<T>(
    in_flight: &mut Vec<std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>>,
) -> Option<T> {
    if in_flight.is_empty() {
        return None;
    }
    std::future::poll_fn(|cx| {
        for idx in 0..in_flight.len() {
            if let std::task::Poll::Ready(output) = in_flight[idx].as_mut().poll(cx) {
                drop(in_flight.swap_remove(idx));
                return std::task::Poll::Ready(Some(output));
            }
        }
        std::task::Poll::Pending
    })
    .await
}
