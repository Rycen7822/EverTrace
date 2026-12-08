use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use evertrace_engine::{
    ConfigReloadService, EngineService, HostCanaryService, McpActionService, McpBindingAuthority,
    RecallCueService, RecoveryActionService, RecoveryBarrierService, WriterHandle, WriterTask,
    recall::spawn_recall_worker_with_config,
    session_import::{SessionCatalogService, SessionImportAdminService},
};
use evertrace_protocol::{
    command::Command as ProtocolCommand,
    dto::{ClientKind, ConnectionContext, HealthMode, HumanGovernanceRequest, PROTOCOL_VERSION},
    error::ErrorCode,
    response::{HealthResponse, Response},
};
use tokio::{
    sync::{RwLock, mpsc, watch},
    task::JoinHandle,
};

use crate::dispatch::{RequestServices, dispatch_command, hex, notify_session_import};

pub(crate) struct ConfiguredServices {
    pub config_hash: [u8; 32],
    pub mcp_service: McpActionService,
    pub recovery_service: RecoveryBarrierService,
    pub recovery_action_service: RecoveryActionService,
    pub recall_cue_service: RecallCueService,
    pub session_import_admin: SessionImportAdminService,
    pub session_catalog: SessionCatalogService,
    pub host_canary: HostCanaryService,
}

pub(crate) struct DaemonServices {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub browse_only: bool,
    pub engine: Arc<EngineService>,
    pub config_reload: Arc<ConfigReloadService>,
    pub shutdown: watch::Sender<bool>,
    pub recovery_service: RecoveryBarrierService,
    pub recovery_action_service: RecoveryActionService,
    pub mcp_bindings: McpBindingAuthority,
    pub host_canary: HostCanaryService,
    pub mcp_service: McpActionService,
    pub recall_cue_service: RecallCueService,
    pub session_catalog_report: Arc<RwLock<Option<evertrace_engine::CodexCapabilities>>>,
    pub session_catalog: SessionCatalogService,
    pub session_import_admin: SessionImportAdminService,
    pub writer: WriterHandle,
    pub runtime_snapshot: Arc<evertrace_engine::RuntimeSnapshot>,
    pub session_import_wakeup: watch::Sender<u64>,
    pub maintenance_active: Arc<AtomicBool>,
    pub dispatch_gate: Arc<RwLock<()>>,
    pub vitality: Option<Arc<evertrace_store::VitalityStore>>,
    pub configured: std::sync::RwLock<Option<Arc<ConfiguredServices>>>,
}

impl DaemonServices {
    fn configured_for(
        &self,
        config: &evertrace_engine::EffectiveConfig,
    ) -> Result<Arc<ConfiguredServices>, ErrorCode> {
        let hash = config.hash();
        if let Ok(guard) = self.configured.read()
            && let Some(cached) = guard.as_ref()
            && cached.config_hash == hash
        {
            return Ok(Arc::clone(cached));
        }
        let built = Arc::new(ConfiguredServices {
            config_hash: hash,
            mcp_service: self
                .mcp_service
                .for_config(config)
                .map_err(|_| ErrorCode::Internal)?,
            recovery_service: self
                .recovery_service
                .for_config(config)
                .map_err(|_| ErrorCode::Internal)?,
            recovery_action_service: self
                .recovery_action_service
                .for_config(config)
                .map_err(|_| ErrorCode::Internal)?,
            recall_cue_service: self.recall_cue_service.for_config(config),
            session_import_admin: self.session_import_admin.for_config(config),
            session_catalog: self.session_catalog.for_config(config),
            host_canary: self.host_canary.for_config(config),
        });
        if let Ok(mut guard) = self.configured.write() {
            *guard = Some(Arc::clone(&built));
        }
        Ok(built)
    }
}

pub(crate) struct RuntimeHandles {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub browse_only: bool,
    pub config_reload: Arc<ConfigReloadService>,
    pub runtime_snapshot: Arc<evertrace_engine::RuntimeSnapshot>,
    pub current_session_catalog_report: Arc<RwLock<Option<evertrace_engine::CodexCapabilities>>>,
    pub recovery_action_service: RecoveryActionService,
    pub maintenance_active: Arc<AtomicBool>,
    pub dispatch_gate: Arc<RwLock<()>>,
    pub session_import_wakeup_tx: watch::Sender<u64>,
    pub backup_request_rx: mpsc::Receiver<evertrace_engine::QuiescedBackupRequest>,
    pub ingest_task: Option<JoinHandle<Result<(), evertrace_engine::IngestError>>>,
    pub server_task: Option<JoinHandle<Result<(), evertrace_protocol::error::ProtocolError>>>,
    pub writer_handle: Option<WriterHandle>,
    pub writer_task: Option<WriterTask>,
    pub recall_worker: Option<JoinHandle<()>>,
    pub background_scheduler_task:
        Option<JoinHandle<Result<(), evertrace_engine::BackgroundSchedulerError>>>,
    pub vitality: Option<Arc<evertrace_store::VitalityStore>>,
}

pub(crate) async fn handle_command(
    services: Arc<DaemonServices>,
    context: ConnectionContext,
    request_id: evertrace_protocol::dto::RequestId,
    command: ProtocolCommand,
) -> Result<Response, ErrorCode> {
    let web_only = matches!(
        &command,
        ProtocolCommand::HumanGovernance(request) if request.is_web_only_action()
    );
    let web_read = matches!(
        &command,
        ProtocolCommand::Health
            | ProtocolCommand::ConfigRead
            | ProtocolCommand::HumanGovernance(HumanGovernanceRequest::Read { .. })
    );
    let web_durable = command.is_durable_web_action();
    let verified_web = context.client_kind == ClientKind::Web && context.peer_credentials.is_some();
    if (web_only && !verified_web)
        || (context.client_kind == ClientKind::Web && (!verified_web || !(web_read || web_durable)))
    {
        return Err(ErrorCode::Untrusted);
    }

    let observation_deadline = match &command {
        ProtocolCommand::ObserveSessionSource(observation) => {
            if context.client_kind != ClientKind::Hook || !observation.validate() {
                return Err(ErrorCode::Untrusted);
            }
            Some(Instant::now() + Duration::from_secs(2))
        }
        _ => None,
    };
    let observation_permit = if let Some(deadline) = observation_deadline {
        Some(
            services
                .session_catalog
                .acquire_source_observation_permit(deadline)
                .await
                .map_err(|_| ErrorCode::Untrusted)?,
        )
    } else {
        None
    };

    if observation_permit.is_none() && services.maintenance_active.load(Ordering::Acquire) {
        if !matches!(&command, ProtocolCommand::Health) {
            return Err(ErrorCode::MaintenanceMode);
        }
        let config = services
            .config_reload
            .admit()
            .await
            .map_err(|_| ErrorCode::MaintenanceMode)?;
        let snapshot = services
            .engine
            .health()
            .map_err(|_| ErrorCode::MaintenanceMode)?;
        return Ok(Response::Health(HealthResponse {
            protocol_version: PROTOCOL_VERSION,
            mode: HealthMode::Maintenance,
            config_version: config.config().config_version,
            effective_config_hash: hex(&config.hash()),
            algorithm_revision: snapshot.algorithm_revision,
            host_canary: services.host_canary.current(),
        }));
    }

    let _dispatch = if let Some(deadline) = observation_deadline {
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&services.dispatch_gate).read_owned(),
        )
        .await
        .map_err(|_| ErrorCode::Untrusted)?
    } else {
        Arc::clone(&services.dispatch_gate).read_owned().await
    };
    if services.maintenance_active.load(Ordering::Acquire) {
        return Err(ErrorCode::MaintenanceMode);
    }

    let config_snapshot = if let Some(deadline) = observation_deadline {
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            services.config_reload.admit(),
        )
        .await
        .map_err(|_| ErrorCode::Untrusted)?
    } else {
        services.config_reload.admit().await
    }
    .map_err(|_| ErrorCode::MaintenanceMode)?;

    let configured = services.configured_for(&config_snapshot)?;
    let req = RequestServices {
        mcp_service: configured.mcp_service.clone(),
        recovery_service: configured.recovery_service.clone(),
        recovery_action_service: configured.recovery_action_service.clone(),
        recall_cue_service: configured.recall_cue_service.clone(),
        session_import_admin: configured.session_import_admin.clone(),
        session_catalog: configured.session_catalog.clone(),
        host_canary: configured.host_canary.clone(),
        config_snapshot,
        context,
        request_id,
        verified_web,
        observation_deadline,
        observation_permit,
        services,
    };
    dispatch_command(req, command).await
}

pub(crate) async fn run_event_loop<F>(
    handles: &mut RuntimeHandles,
    shutdown_signal: &mut Pin<&mut F>,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: Future<Output = Result<(), std::io::Error>>,
{
    let mut config_poll = tokio::time::interval(Duration::from_secs(1));
    config_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_watch_failure = None;
    loop {
        tokio::select! {
            _ = config_poll.tick() => {
                match handles.config_reload.watch_once().await {
                    Ok(Some(result)) => {
                        last_watch_failure = None;
                        match result.outcome {
                            evertrace_engine::ConfigReloadOutcome::Applied =>
                                tracing::info!(target: "evertrace_lifecycle", "configuration watch applied"),
                            evertrace_engine::ConfigReloadOutcome::RestartRequired =>
                                tracing::info!(target: "evertrace_lifecycle", "configuration watch restart required"),
                            _ => tracing::warn!(target: "evertrace_lifecycle", "configuration watch rejected"),
                        }
                        notify_session_import(&handles.session_import_wakeup_tx);
                    }
                    Err(error) => {
                        let kind = match error {
                            evertrace_engine::ConfigReloadError::Busy => "busy",
                            evertrace_engine::ConfigReloadError::Conflict => "conflict",
                            evertrace_engine::ConfigReloadError::Invalid => "invalid",
                        };
                        if last_watch_failure != Some(kind) {
                            tracing::warn!(target: "evertrace_lifecycle", reason = kind, "configuration watch failed");
                        }
                        last_watch_failure = Some(kind);
                    }
                    Ok(None) => { last_watch_failure = None; }
                }
            }
            result = async { handles.ingest_task.as_mut().expect("ingest task").await }, if handles.ingest_task.is_some() => {
                let _ = handles.ingest_task.take();
                return match result {
                    Ok(Ok(())) => Err("ordinary ingest stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = handles.server_task.as_mut().expect("server task present") => {
                let _ = handles.server_task.take();
                return match result {
                    Ok(Ok(())) => Err("server stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = handles.writer_task.as_mut().expect("writer task present") => {
                return match result {
                    Ok(Ok(())) => Err("writer stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = async { handles.recall_worker.as_mut().expect("recall worker").await }, if handles.recall_worker.is_some() => {
                let _ = handles.recall_worker.take();
                return match result {
                    Ok(()) => Err("recall worker stopped unexpectedly".into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = async {
                handles
                    .background_scheduler_task
                    .as_mut()
                    .expect("scheduler")
                    .await
            }, if handles.background_scheduler_task.is_some() => {
                let _ = handles.background_scheduler_task.take();
                return match result {
                    Ok(Ok(())) => Err("background scheduler stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            Some(request) = handles.backup_request_rx.recv() => {
                handles.maintenance_active.store(true, Ordering::Release);
                let dispatch = Arc::clone(&handles.dispatch_gate).write_owned().await;
                handles.recovery_action_service.quiesce_and_drain().await;
                if let Some(handle) = handles.recall_worker.take() {
                    handle.abort();
                    let _ = handle.await;
                }
                let result = match handles.config_reload.backup_runtime(&handles.runtime_snapshot).await {
                    Ok(runtime) => {
                        let Some(handle) = handles.writer_handle.as_ref() else {
                            request.complete_fatal();
                            return Err("writer unavailable during backup".into());
                        };
                        handle
                            .create_backup(request.backup_job_id(), handles.config_path.clone(), runtime)
                            .await
                            .map_err(|_| ())
                    }
                    Err(_) => Err(()),
                };
                let Ok(result) = result else {
                    request.complete_fatal();
                    drop(dispatch);
                    return Err("writer failed to reopen after backup".into());
                };
                let Some(handle) = handles.writer_handle.as_ref() else {
                    request.complete_fatal();
                    return Err("writer unavailable after backup".into());
                };
                if !handles.browse_only {
                    handles.recall_worker = Some(spawn_recall_worker_with_config(
                        handle.clone(),
                        handles.runtime_snapshot.as_ref().clone(),
                        handles.data_dir.clone(),
                        Some(Arc::clone(&handles.config_reload)),
                        Some(Arc::clone(&handles.current_session_catalog_report)),
                    ));
                }
                if !handles.recovery_action_service.resume_after_quiesce() {
                    handles.maintenance_active.store(false, Ordering::Release);
                    drop(dispatch);
                    return Err("recovery action service failed to resume".into());
                }
                handles.maintenance_active.store(false, Ordering::Release);
                drop(dispatch);
                request.complete(result);
            }
            signal = &mut *shutdown_signal => {
                return signal.map_err(Into::into);
            }
        }
    }
}
