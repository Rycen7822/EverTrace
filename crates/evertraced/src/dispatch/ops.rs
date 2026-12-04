use evertrace_engine::{
    CodexCapabilities, HealthDispatchError, RecoveryActionOutcome,
    RecoveryBarrierLocator as EngineRecoveryLocator, RecoveryError, RecoveryRequest,
    repository::{
        NativeHostPeer, is_pi_transcript_path, observe_session_source_report,
        observe_verified_pi_hook_config_root,
    },
    session_import::SessionImportAdminOutcome,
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
        ConfigDocumentResponse, ConfigReloadResponse, HealthResponse, RecoveryActionResponse,
        RecoveryTerminalResponse, Response, SessionSourceObservedResponse,
    },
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
    let diagnostic = req
        .host_canary
        .run_registered(&request.host_id)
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

pub(super) async fn handle_observe_session_source(
    mut req: RequestServices,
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
                .unwrap_or_else(|| CodexCapabilities::unobserved("pi-hook-session-source-v1"));
            let mut learned_pi_root = false;
            if let Some(peer) = req.context.peer_credentials
                && is_pi_transcript_path(&observation.transcript_path)
                && let Some(agent_dir) = observe_verified_pi_hook_config_root(
                    NativeHostPeer {
                        pid: peer.pid,
                        uid: peer.uid,
                        gid: peer.gid,
                    },
                    &req.services.data_dir,
                    &req.services.config_path,
                    deadline,
                )
            {
                learned_pi_root = base_report
                    .merge_verified_pi_config_root(&agent_dir)
                    .is_ok();
            }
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
                    learned_pi_root.then_some(base_report)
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
                        learned_pi_root.then_some(base_report)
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
                        && std::fs::symlink_metadata(&observation.transcript_path)
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    let fresh_cwd = observation.fresh_session_cwd.as_deref().unwrap_or("");
                    let mut permit = req.observation_permit.take().ok_or(ErrorCode::Internal)?;
                    req.session_catalog
                        .register_pending_fresh_pi_session_with_permit(
                            &base_report,
                            &thread_locator,
                            &observation.transcript_path,
                            fresh_cwd,
                            &mut permit,
                        )
                        .map_err(|_| ErrorCode::Untrusted)?;
                    let persist = (has_current && learned_pi_root).then_some(base_report);
                    return Ok((
                        Response::SessionSourceObserved(SessionSourceObservedResponse {
                            changed: false,
                        }),
                        persist,
                    ));
                }
                Err(_) => return Err(ErrorCode::Untrusted),
            };
            let mut effective_report = base_report;
            for root in observed.session_catalog_roots {
                effective_report.merge_session_root(root);
            }
            let permit = req.observation_permit.take().ok_or(ErrorCode::Internal)?;
            let changed = req
                .session_catalog
                .observe_native_session_source_with_permit(
                    req.request_id,
                    &effective_report,
                    &thread_locator,
                    &observation.transcript_path,
                    &source_reference,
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
    let outcome = req
        .session_import_admin
        .handle(
            req.request_id,
            &command.session_id,
            command.action,
            occurred_at_us,
        )
        .await
        .map_err(|_| ErrorCode::InvalidInput)?;
    if matches!(
        outcome,
        SessionImportAdminOutcome::Queued | SessionImportAdminOutcome::Partial { changed: 1.., .. }
    ) {
        notify_session_import(&req.services.session_import_wakeup);
    }
    Ok(Response::SessionImportAdmin(outcome))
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
