use evertrace_domain::ids::{CommandId, JobId, RepositoryId, RequestId};
use evertrace_engine::{
    CodexCapabilities, HealthDispatchError, RecoveryActionOutcome,
    RecoveryBarrierLocator as EngineRecoveryLocator, RecoveryError, RecoveryRequest,
    SynthesisPlanner, WriterActorError,
    jobs::deep_dream,
    repository::{NativeHostPeer, observe_session_source_report, resolve_disk_transcript_path},
    semantic::SemanticServiceError,
    session_import::{SessionImportAdminOutcome, SessionImportServiceError},
};
use evertrace_protocol::{
    command::{
        ConfigWriteCommand, ObserveSessionSourceCommand, RecoveryBarrierLocator,
        RequestRecoveryCommand, RunHostCanaryCommand, RunRegisteredHostCanaryCommand,
        SessionImportAdminCommand,
    },
    dto::{ClientKind, HealthMode, PROTOCOL_VERSION},
    error::ErrorCode,
    response::{
        ConfigDocumentResponse, ConfigReloadResponse, DeepDreamTriggerResponse,
        DeepDreamTriggerStatus, HealthResponse, RecoveryActionResponse, RecoveryTerminalResponse,
        Response, SessionSourceObservedResponse,
    },
};
use evertrace_store::{
    CommittedCommand, JobStatus, JournalCommand, JournalEventDraft, JournalPayload, StoreError,
};
use tokio::sync::watch;

use super::{RequestServices, hex, notify_session_import};

pub(super) fn handle_health(req: RequestServices) -> Result<Response, ErrorCode> {
    let snapshot = req.services.engine.health().map_err(|error| match error {
        HealthDispatchError::MaintenanceMode => ErrorCode::MaintenanceMode,
    })?;
    Ok(Response::Health(HealthResponse {
        protocol_version: PROTOCOL_VERSION,
        mode: HealthMode::Normal,
        config_version: req.config_snapshot.config().config_version,
        effective_config_hash: hex(&req.config_snapshot.hash()),
        algorithm_revision: snapshot.algorithm_revision,
        host_canary: req.host_canary.current(),
    }))
}

pub(super) async fn handle_run_host_canary(
    req: RequestServices,
    request: RunHostCanaryCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Cli {
        return Err(ErrorCode::Untrusted);
    }
    let diagnostic = req
        .host_canary
        .run(evertrace_engine::HostCanaryRequest {
            host_executable: request.host_executable,
            host_config: request.host_config,
        })
        .await;
    Ok(Response::HostCanary(diagnostic))
}

pub(super) async fn handle_run_registered_host_canary(
    req: RequestServices,
    request: RunRegisteredHostCanaryCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Cli && !req.verified_web {
        return Err(ErrorCode::Untrusted);
    }
    if req.context.client_kind != ClientKind::Cli && request.host_config.is_some() {
        return Err(ErrorCode::Untrusted);
    }
    let diagnostic = req
        .host_canary
        .run_registered(&request.host_id, request.host_config.as_deref())
        .await
        .map_err(|_| ErrorCode::InvalidInput)?;
    Ok(Response::HostCanary(diagnostic))
}

pub(super) async fn handle_recovery_barrier(
    req: RequestServices,
    locator: RecoveryBarrierLocator,
) -> Result<Response, ErrorCode> {
    let result = req
        .recovery_service
        .handle(EngineRecoveryLocator {
            spool_record_id: locator.spool_record_id,
            recovery_capture_request_id: locator.recovery_capture_request_id,
            pending_revision_id: locator.pending_revision_id,
        })
        .await
        .map_err(map_recovery_error)?;
    Ok(Response::RecoveryTerminal(RecoveryTerminalResponse {
        recovery_capture_request_id: result.recovery_capture_request_id,
        pending_revision_id: result.pending_revision_id,
        terminal_revision_id: result.terminal_revision_id,
        status: result.status,
        recovery_bundle_id: result.recovery_bundle_id,
        durable_terminal_proven: true,
    }))
}

pub(super) async fn handle_request_recovery(
    req: RequestServices,
    request: RequestRecoveryCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Cli && !req.verified_web {
        return Err(ErrorCode::Untrusted);
    }
    let result = req
        .recovery_action_service
        .handle(RecoveryRequest {
            request_id: req.request_id,
            recovery_bundle_id: request.recovery_bundle_id,
            target_worktree_instance_id: request.target_worktree_instance_id,
            application_kind: request.application_kind,
        })
        .await
        .map_err(map_recovery_error)?;
    let response = match result {
        RecoveryActionOutcome::Application {
            recovery_application_id,
            application_status,
            replayed,
        } => RecoveryActionResponse {
            recovery_application_id: Some(recovery_application_id),
            application_status: Some(application_status),
            replayed,
            unsupported_reason: None,
        },
        RecoveryActionOutcome::Unsupported(reason) => RecoveryActionResponse {
            recovery_application_id: None,
            application_status: None,
            replayed: false,
            unsupported_reason: Some(reason),
        },
    };
    Ok(Response::RecoveryAction(response))
}

pub(super) fn merge_verified_hook_config_root(
    report: &mut CodexCapabilities,
    peer: Option<evertrace_protocol::dto::PeerCredentials>,
    transcript_path: &str,
    data_dir: &std::path::Path,
    config_path: &std::path::Path,
    deadline: std::time::Instant,
) -> bool {
    peer.is_some_and(|peer| {
        evertrace_engine::repository::merge_verified_hook_config_root(
            report,
            NativeHostPeer {
                pid: peer.pid,
                uid: peer.uid,
                gid: peer.gid,
            },
            transcript_path,
            data_dir,
            config_path,
            deadline,
        )
    })
}

pub(super) async fn handle_observe_session_source(
    req: RequestServices,
    observation: ObserveSessionSourceCommand,
) -> Result<Response, ErrorCode> {
    let deadline = req.observation_deadline.ok_or(ErrorCode::Internal)?;
    let (response, report) =
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
            let thread_locator = observation
                .agent_id
                .as_deref()
                .unwrap_or(&observation.session_id)
                .to_owned();
            let current_report = req.services.session_catalog_report.read().await.clone();
            let has_current = current_report.is_some();
            let mut base_report = current_report
                .unwrap_or_else(|| CodexCapabilities::unobserved("native-hook-session-source-v1"));
            let learned_hook_root = merge_verified_hook_config_root(
                &mut base_report,
                req.context.peer_credentials,
                &observation.transcript_path,
                &req.services.data_dir,
                &req.services.config_path,
                deadline,
            );
            let check_report =
                (!base_report.session_catalog_roots().is_empty()).then_some(&base_report);
            if req
                .session_catalog
                .native_session_source_observed(
                    &thread_locator,
                    &observation.transcript_path,
                    check_report,
                    deadline,
                )
                .await
                .map_err(|_| ErrorCode::Untrusted)?
            {
                let persist = if has_current {
                    learned_hook_root.then_some(base_report)
                } else {
                    let source_reference =
                        format!("native_session_source_observation:{}", req.request_id);
                    if let Ok(observed) = observe_session_source_report(
                        &observation.transcript_path,
                        &observation.session_id,
                        observation.agent_id.as_deref(),
                        &source_reference,
                        deadline,
                    ) {
                        for root in observed.session_catalog_roots {
                            base_report.merge_session_root(root);
                        }
                        Some(base_report)
                    } else {
                        learned_hook_root.then_some(base_report)
                    }
                };
                return Ok((
                    Response::SessionSourceObserved(SessionSourceObservedResponse {
                        changed: false,
                    }),
                    persist,
                ));
            }
            let source_reference = format!("native_session_source_observation:{}", req.request_id);
            let disk_transcript = resolve_disk_transcript_path(&observation.transcript_path);
            let observed = match observe_session_source_report(
                &observation.transcript_path,
                &observation.session_id,
                observation.agent_id.as_deref(),
                &source_reference,
                deadline,
            ) {
                Ok(report) => report,
                Err(_)
                    if observation.fresh_session_cwd.is_some()
                        && std::fs::symlink_metadata(&disk_transcript)
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    let fresh_cwd = observation.fresh_session_cwd.as_deref().unwrap_or("");
                    let mut permit = req
                        .session_catalog
                        .acquire_source_observation_permit(deadline)
                        .await
                        .map_err(|_| ErrorCode::Untrusted)?;
                    req.session_catalog
                        .register_pending_fresh_session_with_permit(
                            &base_report,
                            &thread_locator,
                            &observation.transcript_path,
                            fresh_cwd,
                            observation.has_parent_session.unwrap_or(false),
                            &mut permit,
                        )
                        .map_err(|_| ErrorCode::Untrusted)?;
                    let persist = learned_hook_root.then_some(base_report);
                    return Ok((
                        Response::SessionSourceObserved(SessionSourceObservedResponse {
                            changed: false,
                        }),
                        persist,
                    ));
                }
                Err(_) => return Err(ErrorCode::Untrusted),
            };
            let prev_roots = base_report.session_catalog_roots().len();
            let mut effective_report = base_report;
            for root in observed.session_catalog_roots {
                effective_report.merge_session_root(root);
            }
            if learned_hook_root
                || !has_current
                || effective_report.session_catalog_roots().len() > prev_roots
            {
                let mut slot = req.services.session_catalog_report.write().await;
                super::merge_session_catalog_report(&mut slot, effective_report.clone());
                drop(slot);
                notify_session_import(&req.services.session_import_wakeup);
            }
            let permit = req
                .session_catalog
                .acquire_source_observation_permit(deadline)
                .await
                .map_err(|_| ErrorCode::Untrusted)?;
            let changed = req
                .session_catalog
                .observe_native_session_source_with_permit(
                    req.request_id,
                    &effective_report,
                    &thread_locator,
                    &observation.transcript_path,
                    &source_reference,
                    observation.fresh_session_cwd.as_deref(),
                    observation.has_parent_session.unwrap_or(false),
                    permit,
                )
                .await
                .map_err(|reason| {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        ?reason,
                        "native source observation rejected"
                    );
                    ErrorCode::Untrusted
                })?;
            Ok((
                Response::SessionSourceObserved(SessionSourceObservedResponse { changed }),
                Some(effective_report),
            ))
        })
        .await
        .map_err(|_| ErrorCode::Untrusted)??;
    if let Some(report) = report {
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
            let mut slot = req.services.session_catalog_report.write().await;
            super::merge_session_catalog_report(&mut slot, report);
        })
        .await
        .map_err(|_| ErrorCode::Untrusted)?;
    }
    notify_session_import(&req.services.session_import_wakeup);
    Ok(response)
}

pub(super) fn handle_config_read(req: RequestServices) -> Result<Response, ErrorCode> {
    if !matches!(req.context.client_kind, ClientKind::Cli | ClientKind::Web) {
        return Err(ErrorCode::Untrusted);
    }
    let (source, file_hash) = req
        .services
        .config_reload
        .read_editable()
        .map_err(|_| ErrorCode::InvalidInput)?;
    let (active, pending) = req.services.config_reload.status();
    Ok(Response::ConfigDocument(ConfigDocumentResponse {
        source,
        file_hash,
        active_hash: hex(&active),
        pending_hash: pending.map(|value| hex(&value)),
    }))
}

pub(super) async fn handle_config_write(
    req: RequestServices,
    write: ConfigWriteCommand,
) -> Result<Response, ErrorCode> {
    let source = config_reload_source(req.context.client_kind, req.verified_web)?;
    let result = req
        .services
        .config_reload
        .write_optimistic_with_source(
            &write.source,
            &write.expected_file_hash,
            source,
            Some(req.request_id),
        )
        .await
        .map_err(|err| map_config_reload_error(err, &req.services.shutdown))?;
    notify_session_import(&req.services.session_import_wakeup);
    tracing::info!(target: "evertrace_lifecycle", outcome = ?result.outcome, "configuration result");
    Ok(map_config_reload(result))
}

pub(super) async fn handle_config_reload(req: RequestServices) -> Result<Response, ErrorCode> {
    let source = config_reload_source(req.context.client_kind, req.verified_web)?;
    let result = req
        .services
        .config_reload
        .reload_with_request_id(source, Some(req.request_id))
        .await
        .map_err(|err| map_config_reload_error(err, &req.services.shutdown))?;
    if result.outcome == evertrace_engine::ConfigReloadOutcome::Applied {
        notify_session_import(&req.services.session_import_wakeup);
    }
    tracing::info!(target: "evertrace_lifecycle", outcome = ?result.outcome, "configuration result");
    Ok(map_config_reload(result))
}

const MAX_SESSION_IMPORT_ADMIN_ATTEMPTS: usize = 4;

pub(super) async fn handle_session_import_admin(
    req: RequestServices,
    command: SessionImportAdminCommand,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Cli && !req.verified_web {
        return Err(ErrorCode::Untrusted);
    }
    let occurred_at_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(ErrorCode::Internal)?;
    let mut outcome = None;
    for _ in 0..MAX_SESSION_IMPORT_ADMIN_ATTEMPTS {
        match req
            .session_import_admin
            .handle(
                req.request_id,
                &command.session_id,
                command.action,
                occurred_at_us,
            )
            .await
        {
            Ok(result) => {
                outcome = Some(result);
                break;
            }
            Err(SessionImportServiceError::StaleFrontier) => continue,
            Err(SessionImportServiceError::Corrupt) => return Err(ErrorCode::StoreCorrupt),
            Err(SessionImportServiceError::Writer) => return Err(ErrorCode::Internal),
            Err(
                SessionImportServiceError::Unavailable | SessionImportServiceError::InvalidCommand,
            ) => return Err(ErrorCode::InvalidInput),
        }
    }
    let outcome = outcome.ok_or(ErrorCode::Conflict)?;
    if matches!(
        outcome,
        SessionImportAdminOutcome::Queued | SessionImportAdminOutcome::Partial { changed: 1.., .. }
    ) {
        notify_session_import(&req.services.session_import_wakeup);
    }
    Ok(Response::SessionImportAdmin(outcome))
}

const MAX_DEEP_DREAM_TRIGGER_ATTEMPTS: usize = 4;

pub(super) async fn handle_trigger_deep_dream(
    req: RequestServices,
    repository_id: Option<RepositoryId>,
) -> Result<Response, ErrorCode> {
    if req.context.client_kind != ClientKind::Cli && !req.verified_web {
        return Err(ErrorCode::Untrusted);
    }
    let command_id =
        CommandId::from_uuid(req.request_id.as_uuid()).map_err(|_| ErrorCode::InvalidInput)?;
    if let Some(committed) = req
        .services
        .writer
        .committed_command(command_id)
        .await
        .map_err(map_writer_error)?
    {
        let response = replayed_deep_dream_response(&committed, req.request_id, repository_id)?;
        notify_session_import(&req.services.session_import_wakeup);
        return Ok(response);
    }

    let config = req.config_snapshot.config();
    if !config.llm.enabled {
        return Ok(Response::DeepDreamTriggered(DeepDreamTriggerResponse {
            status: DeepDreamTriggerStatus::LlmUnavailable,
            queued_job_ids: Vec::new(),
            skipped_repositories: 0,
        }));
    }

    let effective_config_hash = req.config_snapshot.hash();
    let planner = SynthesisPlanner::new(config.llm.clone());
    let report = req.services.session_catalog_report.read().await.clone();
    let causation = deep_dream_trigger_causation(repository_id);

    for _ in 0..MAX_DEEP_DREAM_TRIGGER_ATTEMPTS {
        let snapshot = req
            .services
            .writer
            .read_handle()
            .project_current()
            .await
            .map_err(map_store_error)?;
        let (jobs, status, skipped_repositories) = deep_dream::plan_manual_jobs(
            &req.services.writer,
            &snapshot,
            report.as_ref(),
            effective_config_hash,
            &planner,
            &config.dreaming,
            repository_id,
            req.request_id,
        )
        .await
        .map_err(map_deep_dream_error)?;
        if jobs.is_empty() {
            return Ok(Response::DeepDreamTriggered(DeepDreamTriggerResponse {
                status,
                queued_job_ids: Vec::new(),
                skipped_repositories,
            }));
        }
        let occurred_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|value| i64::try_from(value.as_micros()).ok())
            .ok_or(ErrorCode::Internal)?;
        let queued_job_ids: Vec<JobId> = jobs.iter().map(|job| job.job_id).collect();
        let events = jobs
            .into_iter()
            .map(|job| {
                let mut event = JournalEventDraft::runtime(
                    occurred_at_us,
                    job.config_hash,
                    job.algorithm_revision.clone(),
                    JournalPayload::JobState(job),
                );
                event.causation_id = Some(causation.clone());
                event
            })
            .collect();
        let command =
            JournalCommand::new(command_id, events).map_err(|_| ErrorCode::InvalidInput)?;
        match req
            .services
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier())
            .await
        {
            Ok(_) => {
                notify_session_import(&req.services.session_import_wakeup);
                return Ok(Response::DeepDreamTriggered(DeepDreamTriggerResponse {
                    status,
                    queued_job_ids,
                    skipped_repositories,
                }));
            }
            Err(WriterActorError::StaleFrontier) => continue,
            Err(WriterActorError::IdempotencyConflict) => {
                if let Some(committed) = req
                    .services
                    .writer
                    .committed_command(command_id)
                    .await
                    .map_err(map_writer_error)?
                {
                    let response =
                        replayed_deep_dream_response(&committed, req.request_id, repository_id)?;
                    notify_session_import(&req.services.session_import_wakeup);
                    return Ok(response);
                }
                return Err(ErrorCode::IdempotencyConflict);
            }
            Err(error) => return Err(map_writer_error(error)),
        }
    }
    Err(ErrorCode::Conflict)
}

fn deep_dream_trigger_causation(repository_id: Option<RepositoryId>) -> String {
    match repository_id {
        Some(repo) => format!("deep_dream_trigger:{repo}"),
        None => "deep_dream_trigger:all".to_owned(),
    }
}

fn replayed_deep_dream_response(
    committed: &CommittedCommand,
    request_id: RequestId,
    repository_id: Option<RepositoryId>,
) -> Result<Response, ErrorCode> {
    let expected_causation = deep_dream_trigger_causation(repository_id);
    if committed.first_causation_id.as_deref() != Some(expected_causation.as_str())
        || committed.payloads.is_empty()
    {
        return Err(ErrorCode::IdempotencyConflict);
    }
    let mut queued_job_ids = Vec::with_capacity(committed.payloads.len());
    for payload in &committed.payloads {
        let JournalPayload::JobState(job) = payload else {
            return Err(ErrorCode::IdempotencyConflict);
        };
        let expected_key = format!(
            "{}{}:{request_id}",
            deep_dream::MANUAL_KEY_PREFIX,
            job.target_revision
        );
        if job.kind != deep_dream::KIND
            || job.state != JobStatus::Queued
            || job.idempotency_key != expected_key
        {
            return Err(ErrorCode::IdempotencyConflict);
        }
        if let Some(repo) = repository_id
            && (committed.payloads.len() != 1 || job.target_revision != repo.to_string())
        {
            return Err(ErrorCode::IdempotencyConflict);
        }
        queued_job_ids.push(job.job_id);
    }
    Ok(Response::DeepDreamTriggered(DeepDreamTriggerResponse {
        status: DeepDreamTriggerStatus::Queued,
        queued_job_ids,
        skipped_repositories: 0,
    }))
}

fn map_writer_error(error: WriterActorError) -> ErrorCode {
    match error {
        WriterActorError::InvalidInput => ErrorCode::InvalidInput,
        WriterActorError::IdempotencyConflict => ErrorCode::IdempotencyConflict,
        WriterActorError::StaleFrontier => ErrorCode::Conflict,
        WriterActorError::StoreCorrupt => ErrorCode::StoreCorrupt,
        WriterActorError::Stopped | WriterActorError::Store => ErrorCode::Internal,
    }
}

fn map_store_error(error: StoreError) -> ErrorCode {
    match error {
        StoreError::InvalidInput => ErrorCode::InvalidInput,
        StoreError::IdempotencyConflict => ErrorCode::IdempotencyConflict,
        StoreError::StaleFrontier => ErrorCode::Conflict,
        StoreError::StoreCorrupt => ErrorCode::StoreCorrupt,
        _ => ErrorCode::Internal,
    }
}

fn map_deep_dream_error(error: SemanticServiceError) -> ErrorCode {
    match error {
        SemanticServiceError::InvalidInput | SemanticServiceError::UnsupportedTarget => {
            ErrorCode::InvalidInput
        }
        SemanticServiceError::ImmutableConflict | SemanticServiceError::BaseConflict => {
            ErrorCode::Conflict
        }
        SemanticServiceError::Store(error) => map_store_error(error),
    }
}

fn config_reload_source(
    client_kind: ClientKind,
    verified_web: bool,
) -> Result<evertrace_engine::ConfigReloadSource, ErrorCode> {
    if client_kind != ClientKind::Cli && !verified_web {
        return Err(ErrorCode::Untrusted);
    }
    Ok(if verified_web {
        evertrace_engine::ConfigReloadSource::Web
    } else {
        evertrace_engine::ConfigReloadSource::Cli
    })
}

fn map_config_reload(result: evertrace_engine::ConfigReloadResult) -> Response {
    use evertrace_engine::ConfigReloadOutcome as EngineOutcome;
    use evertrace_protocol::dto::ConfigReloadOutcome as WireOutcome;
    Response::ConfigReload(ConfigReloadResponse {
        active_hash: result.active_hash,
        pending_hash: result.pending_hash,
        outcome: match result.outcome {
            EngineOutcome::Prepared => WireOutcome::Prepared,
            EngineOutcome::Applied => WireOutcome::Applied,
            EngineOutcome::Rejected => WireOutcome::Rejected,
            EngineOutcome::RestartRequired => WireOutcome::RestartRequired,
        },
    })
}

fn map_config_reload_error(
    error: evertrace_engine::ConfigReloadError,
    _shutdown: &watch::Sender<bool>,
) -> ErrorCode {
    match error {
        evertrace_engine::ConfigReloadError::Conflict => ErrorCode::Conflict,
        evertrace_engine::ConfigReloadError::Busy => ErrorCode::ResourceExhausted,
        evertrace_engine::ConfigReloadError::Invalid => ErrorCode::InvalidInput,
    }
}

fn map_recovery_error(error: RecoveryError) -> ErrorCode {
    match error {
        RecoveryError::GateInactive | RecoveryError::NotAdmitted => ErrorCode::Untrusted,
        RecoveryError::PendingUnavailable => ErrorCode::PendingImport,
        RecoveryError::FenceBusy | RecoveryError::StaleCurrent => ErrorCode::Conflict,
        RecoveryError::Spool | RecoveryError::Budget | RecoveryError::Deadline => {
            ErrorCode::ResourceExhausted
        }
        RecoveryError::InvalidInput | RecoveryError::InvalidSuccessor => ErrorCode::InvalidInput,
        RecoveryError::Store => ErrorCode::StoreCorrupt,
        RecoveryError::Protection
        | RecoveryError::Cas
        | RecoveryError::InvalidBundle
        | RecoveryError::Probe => ErrorCode::Internal,
    }
}

#[cfg(test)]
mod deep_dream_tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{Arc, atomic::AtomicBool},
    };

    use evertrace_domain::{
        ids::{CommandId, RepositoryId, RequestId},
        repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
    };
    use evertrace_engine::{
        CodexCapabilities, ConfigReloadService, EngineService, HostCanaryService, McpActionService,
        McpBindingAuthority, RecallCueService, RecoveryActionService, RecoveryBarrierService,
        RuntimeMode, WriterTask, open_writer,
        session_import::{SessionCatalogService, SessionImportAdminService},
        spawn_writer,
    };
    use evertrace_protocol::{
        command::Command,
        dto::{ClientKind, ConnectionContext, PeerCredentials},
        error::ErrorCode,
        response::{DeepDreamTriggerResponse, DeepDreamTriggerStatus, Response},
    };
    use evertrace_store::{
        JobStatus, JournalCommand, JournalEventDraft, JournalPayload, RuntimeSchedulerView,
    };
    use tokio::sync::{RwLock, watch};

    use crate::server::{DaemonServices, handle_command};

    struct TestDaemon {
        _dir: tempfile::TempDir,
        repo_path: PathBuf,
        services: Arc<DaemonServices>,
        wakeup_rx: watch::Receiver<u64>,
        writer_task: Option<WriterTask>,
    }

    impl TestDaemon {
        async fn new(llm_enabled: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let data_dir = dir.path().join("data");
            let repo_path = dir.path().join("repo");
            let pi_dir = dir.path().join("pi");
            fs::create_dir_all(&data_dir).unwrap();
            fs::create_dir_all(&repo_path).unwrap();
            fs::create_dir_all(&pi_dir).unwrap();
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&pi_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let trust_file = pi_dir.join("trust.json");
            fs::write(
                &trust_file,
                format!(
                    "{{{}:true}}",
                    serde_json::to_string(repo_path.to_str().unwrap()).unwrap()
                ),
            )
            .unwrap();
            fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600)).unwrap();

            let config_path = dir.path().join("config.toml");
            let llm_section = if llm_enabled {
                concat!(
                    "[llm]\n",
                    "enabled = true\n",
                    "provider = \"openai_compatible\"\n",
                    "base_url = \"http://127.0.0.1:9999/v1\"\n",
                    "model = \"test-model\"\n",
                    "api_key_env = \"EVERTRACE_TEST_KEY\"\n",
                )
            } else {
                "[llm]\nenabled = false\n"
            };
            let toml = format!(
                "config_version = 1\n[runtime]\ndata_dir = {}\n{llm_section}",
                serde_json::to_string(data_dir.to_str().unwrap()).unwrap(),
            );
            fs::write(&config_path, &toml).unwrap();

            let engine = Arc::new(EngineService::from_toml(&toml, RuntimeMode::Normal).unwrap());
            let writer = open_writer(&data_dir).await.unwrap();
            let (writer_handle, writer_task) = spawn_writer(writer, 16).unwrap();
            let config_reload = Arc::new(
                ConfigReloadService::new(
                    Arc::clone(&engine),
                    writer_handle.clone(),
                    data_dir.clone(),
                    config_path.clone(),
                )
                .unwrap(),
            );
            let runtime_snapshot = Arc::new(config_reload.initialize_runtime().await.unwrap());
            evertrace_engine::initialize_runtime_spool(&runtime_snapshot).unwrap();

            let mut report = CodexCapabilities::unobserved("deep-dream-dispatch-test");
            report.merge_verified_pi_config_root(&pi_dir).unwrap();
            let session_catalog_report = Arc::new(RwLock::new(Some(report)));

            let mcp_bindings =
                McpBindingAuthority::from_device_key_dir(&runtime_snapshot.device_key_dir).unwrap();
            let host_canary = HostCanaryService::new(
                writer_handle.clone(),
                data_dir.clone(),
                config_path.clone(),
                runtime_snapshot.effective_config_hash,
                mcp_bindings.clone(),
            );
            let session_import_admin = SessionImportAdminService::new(
                writer_handle.clone(),
                Arc::clone(&session_catalog_report),
                runtime_snapshot.effective_config_hash,
            );
            let session_catalog = SessionCatalogService::new(
                writer_handle.clone(),
                runtime_snapshot.effective_config_hash,
            );
            let mcp_service = McpActionService::open(
                mcp_bindings.clone(),
                &data_dir,
                writer_handle.clone(),
                runtime_snapshot.as_ref().clone(),
            )
            .await
            .unwrap();
            let recovery_service = RecoveryBarrierService::new(
                runtime_snapshot.as_ref().clone(),
                writer_handle.clone(),
            );
            let recall_cue_service = RecallCueService::new(
                writer_handle.clone(),
                runtime_snapshot.recall_cue_gate,
                runtime_snapshot.recall_cue_adapter_manifest_id.clone(),
                runtime_snapshot.generation,
                runtime_snapshot.effective_config_hash,
                &data_dir,
            );
            let recovery_action_service = RecoveryActionService::new(
                runtime_snapshot.as_ref().clone(),
                writer_handle.clone(),
                recovery_service.mutation_fence(),
            );
            let (shutdown, _) = watch::channel(false);
            let (wakeup_tx, wakeup_rx) = watch::channel(0_u64);

            let services = Arc::new(DaemonServices {
                config_path,
                data_dir,
                browse_only: false,
                engine,
                config_reload,
                shutdown,
                recovery_service,
                recovery_action_service,
                mcp_bindings,
                host_canary,
                mcp_service,
                recall_cue_service,
                session_catalog_report,
                session_catalog,
                session_import_admin,
                writer: writer_handle,
                runtime_snapshot,
                session_import_wakeup: wakeup_tx,
                maintenance_active: Arc::new(AtomicBool::new(false)),
                dispatch_gate: Arc::new(RwLock::new(())),
                vitality: None,
                configured: std::sync::RwLock::new(None),
            });
            Self {
                _dir: dir,
                repo_path,
                services,
                wakeup_rx,
                writer_task: Some(writer_task),
            }
        }

        async fn seed_repository(&self) -> RepositoryId {
            let repo_id = RepositoryId::new_v7();
            let path = self.repo_path.to_str().unwrap().to_owned();
            let repo = RepositoryInstance {
                repository_id: repo_id,
                repository_revision: 1,
                predecessor_revision: None,
                current_path: path.clone(),
                path_history: vec![PathObservation {
                    path,
                    first_observed_at_us: 1_000,
                    last_observed_at_us: 1_000,
                    evidence_refs: vec!["test:repo".into()],
                }],
                git_common_dir_path: Some(format!("{}/git", self.repo_path.to_str().unwrap())),
                common_dir_filesystem: Some(FilesystemIdentity {
                    device: 1,
                    inode: 2,
                }),
                object_format: Some(GitObjectFormat::Sha1),
                remote_fingerprints: Vec::new(),
                derived_from: None,
                identity_evidence_refs: vec!["test:repo".into()],
                recorded_at_us: 1_000,
                user_disabled: false,
                capability_state: None,
            };
            let event = JournalEventDraft::runtime(
                1_000,
                self.services.runtime_snapshot.effective_config_hash,
                "deep-dream-test-v1",
                JournalPayload::RepositoryInstanceRecorded(Box::new(repo)),
            );
            let command = JournalCommand::new(CommandId::new_v7(), vec![event]).unwrap();
            let snap = self
                .services
                .writer
                .read_handle()
                .project_current()
                .await
                .unwrap();
            self.services
                .writer
                .commit_if_frontier(command, 1_000, snap.frontier())
                .await
                .unwrap();
            repo_id
        }

        async fn shutdown(mut self) {
            drop(self.services);
            if let Some(task) = self.writer_task.take() {
                task.shutdown_and_join().await.unwrap();
            }
        }
    }

    fn context(client_kind: ClientKind, verified_peer: bool) -> ConnectionContext {
        ConnectionContext {
            connection_id: "test-conn".into(),
            client_kind,
            peer_credentials: verified_peer.then_some(PeerCredentials {
                pid: 1000,
                uid: 1000,
                gid: 1000,
            }),
            connection_lifetime: Arc::new(()),
            mcp_returned: None,
        }
    }

    #[tokio::test]
    async fn trigger_deep_dream_enforces_client_authorization_and_llm_availability() {
        let daemon = TestDaemon::new(false).await;
        let cmd = Command::TriggerDeepDream {
            repository_id: None,
        };

        for (kind, peer) in [
            (ClientKind::Hook, true),
            (ClientKind::Mcp, true),
            (ClientKind::Web, false),
        ] {
            let err = handle_command(
                Arc::clone(&daemon.services),
                context(kind, peer),
                RequestId::new_v7(),
                cmd.clone(),
            )
            .await
            .unwrap_err();
            assert_eq!(err, ErrorCode::Untrusted);
        }

        for (kind, peer) in [(ClientKind::Cli, false), (ClientKind::Web, true)] {
            let response = handle_command(
                Arc::clone(&daemon.services),
                context(kind, peer),
                RequestId::new_v7(),
                cmd.clone(),
            )
            .await
            .unwrap();
            assert_eq!(
                response,
                Response::DeepDreamTriggered(DeepDreamTriggerResponse {
                    status: DeepDreamTriggerStatus::LlmUnavailable,
                    queued_job_ids: Vec::new(),
                    skipped_repositories: 0,
                })
            );
        }
        assert_eq!(*daemon.wakeup_rx.borrow(), 0);
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn trigger_deep_dream_queues_wakes_deduplicates_and_replays_cleanly() {
        let daemon = TestDaemon::new(true).await;
        let repo_id = daemon.seed_repository().await;
        let unknown_repo = RepositoryId::new_v7();

        let unknown_resp = handle_command(
            Arc::clone(&daemon.services),
            context(ClientKind::Cli, false),
            RequestId::new_v7(),
            Command::TriggerDeepDream {
                repository_id: Some(unknown_repo),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            unknown_resp,
            Response::DeepDreamTriggered(DeepDreamTriggerResponse {
                status: DeepDreamTriggerStatus::NoEligibleRepositories,
                queued_job_ids: Vec::new(),
                skipped_repositories: 0,
            })
        );
        assert_eq!(*daemon.wakeup_rx.borrow(), 0);

        let first_req = RequestId::new_v7();
        let queued_resp = handle_command(
            Arc::clone(&daemon.services),
            context(ClientKind::Web, true),
            first_req,
            Command::TriggerDeepDream {
                repository_id: Some(repo_id),
            },
        )
        .await
        .unwrap();
        let Response::DeepDreamTriggered(first) = queued_resp else {
            panic!("expected DeepDreamTriggered response");
        };
        assert_eq!(first.status, DeepDreamTriggerStatus::Queued);
        assert_eq!(first.queued_job_ids.len(), 1);
        assert_eq!(first.skipped_repositories, 0);
        assert_eq!(*daemon.wakeup_rx.borrow(), 1);

        let snapshot = daemon
            .services
            .writer
            .read_handle()
            .project_current()
            .await
            .unwrap();
        let view =
            RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows()).unwrap();
        let job = view
            .jobs
            .iter()
            .find(|job| job.job_id == first.queued_job_ids[0])
            .expect("queued manual deep_dream_v1 job must exist");
        assert_eq!(job.kind, evertrace_engine::jobs::deep_dream::KIND);
        assert!(evertrace_engine::jobs::deep_dream::is_manual_job(job));
        assert_eq!(job.target_revision, repo_id.to_string());
        assert_eq!(job.state, JobStatus::Queued);

        // Distinct request for the same active repo deduplicates to AlreadyActive without wakeup.
        let dup_resp = handle_command(
            Arc::clone(&daemon.services),
            context(ClientKind::Cli, false),
            RequestId::new_v7(),
            Command::TriggerDeepDream {
                repository_id: Some(repo_id),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            dup_resp,
            Response::DeepDreamTriggered(DeepDreamTriggerResponse {
                status: DeepDreamTriggerStatus::AlreadyActive,
                queued_job_ids: Vec::new(),
                skipped_repositories: 1,
            })
        );
        assert_eq!(*daemon.wakeup_rx.borrow(), 1);

        // Replaying the exact same request_id returns the original queued job IDs idempotently.
        let replay_resp = handle_command(
            Arc::clone(&daemon.services),
            context(ClientKind::Web, true),
            first_req,
            Command::TriggerDeepDream {
                repository_id: Some(repo_id),
            },
        )
        .await
        .unwrap();
        assert_eq!(replay_resp, Response::DeepDreamTriggered(first));

        // Reusing the same request_id with a different repository_id is rejected fail-closed.
        let conflict = handle_command(
            Arc::clone(&daemon.services),
            context(ClientKind::Cli, false),
            first_req,
            Command::TriggerDeepDream {
                repository_id: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(conflict, ErrorCode::IdempotencyConflict);

        daemon.shutdown().await;
    }
}
