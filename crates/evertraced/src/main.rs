#![forbid(unsafe_code)]
#![deny(warnings)]

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod mcp_output;

use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use evertrace_engine::semantic::{HumanAtomAuthoring, HumanAuthoringTarget};
use evertrace_engine::{
    BackgroundScheduler, EngineService, HealthDispatchError,
    HumanActionOutcome as EngineHumanActionOutcome, HumanBackupSummary as EngineHumanBackupSummary,
    HumanBackupValidationResult as EngineHumanBackupValidationResult,
    HumanCompetingDetail as EngineHumanCompetingDetail,
    HumanForgetPreview as EngineHumanForgetPreview, HumanGovernanceError, HumanGovernanceService,
    HumanItemCategory as EngineHumanItemCategory, HumanJobDetail as EngineHumanJobDetail,
    HumanJobState as EngineHumanJobState, HumanJobTerminalReason as EngineHumanJobTerminalReason,
    HumanNegativeDecision as EngineHumanNegativeDecision,
    HumanObjectFamily as EngineHumanObjectFamily,
    HumanProposalDecision as EngineHumanProposalDecision, HumanRelatedRequest,
    HumanRelationKind as EngineHumanRelationKind,
    HumanRepositoryPurgePreview as EngineHumanRepositoryPurgePreview,
    HumanRowClass as EngineHumanRowClass, HumanSupportDetail as EngineHumanSupportDetail,
    HumanSurface as EngineHumanSurface, HumanSystemDetail as EngineHumanSystemDetail,
    McpActionService, McpBindingAuthority, McpBindingIssue, McpServiceAction, McpServiceRequest,
    RecallCueOutcome, RecallCueService, RecoveryActionOutcome, RecoveryActionService,
    RecoveryBarrierLocator as EngineRecoveryLocator, RecoveryBarrierService, RecoveryError,
    RecoveryRequest, RecoveryUnsupportedReason as EngineUnsupportedReason, RuntimeMode,
    SessionImportWorker, open_writer,
    recall::spawn_recall_worker_with_config,
    repository::{observe_session_catalog_report, observe_session_source_report},
    session_import::{
        SessionCatalogService, SessionImportAdminAction as EngineSessionImportAdminAction,
        SessionImportAdminOutcome, SessionImportAdminService,
    },
    WebManagementOutcomeQuery as EngineWebOutcomeQuery,
    spawn_writer,
};
use evertrace_protocol::{
    LocalServer, ServerOptions,
    command::{Command as ProtocolCommand, RecallCueCommand, SessionImportAdminAction},
    dto::{
        ClientKind, DeletionPreviewStatus, HealthMode, HumanActionRequest, HumanActionResult,
        HumanActionStatus, HumanBackupSummary, HumanBackupTableState, HumanBackupValidationResult,
        HumanCompetingDetail, HumanDegradedReason, HumanExportDownloadResult,
        HumanExportFileEntry, HumanForgetPreview, HumanGovernanceRequest, HumanGovernanceResponse,
        HumanItemCategory, HumanItemKind, HumanJobBudget, HumanJobDetail, HumanJobState,
        HumanJobTerminalReason, HumanNegativeReviewMetadata, HumanObjectFamily,
        HumanProposalMetadata, HumanProposalReview, HumanReadRequest, HumanRelationKind,
        HumanRepositoryPurgePreview, HumanRowClass, HumanSnapshotItem, HumanSnapshotStatus,
        HumanSupportDetail, HumanSurface, HumanSystemDetail, NegativeReviewDecision,
        PROTOCOL_VERSION, ProposalHumanDecision, RegisteredHostInfo, RepositoryAccessAction,
        RepositoryAccessEntry, RepositoryAccessWorktree, RepositoryInventoryRef,
        WebManagementOutcomeQuery, WebManagementOutcomeResult,
    },
    error::ErrorCode,
    resolve_data_dir,
    response::{
        HealthResponse, McpBindingIssuedResponse, RecallCueResponse, RecoveryActionResponse,
        RecoveryTerminalResponse, RecoveryUnsupportedReason, Response, SessionImportAdminResponse,
    },
};
use tokio::sync::{RwLock, mpsc, watch};
use tracing_subscriber::{Layer, layer::SubscriberExt};

fn is_web_launcher(peer: evertrace_protocol::dto::PeerCredentials) -> bool {
    let Ok(daemon) = env::current_exe() else {
        return false;
    };
    let Ok(owner) = fs::metadata(&daemon) else {
        return false;
    };
    let Ok(launcher) = fs::symlink_metadata(daemon.with_file_name("evertrace")) else {
        return false;
    };
    if !launcher.is_file() || launcher.uid() != owner.uid() || launcher.mode() & 0o6022 != 0 {
        return false;
    }
    fs::metadata(format!("/proc/{}/exe", peer.pid))
        .is_ok_and(|exe| (exe.dev(), exe.ino()) == (launcher.dev(), launcher.ino()))
}

fn lifecycle_filter<S>(engine: Arc<EngineService>) -> impl tracing_subscriber::layer::Filter<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    // Dynamic interest is essential: a disabled callsite must become enabled
    // after a reload. Never enable arbitrary dependency/body logging.
    tracing_subscriber::filter::dynamic_filter_fn(move |metadata, _| {
        metadata.target() == "evertrace_lifecycle" && *metadata.level() <= engine.log_level()
    })
}

#[tokio::main]
async fn main() {
    // Exact single-argument version report for the same-package launcher check.
    // It runs before any configuration read, Engine construction, tracing
    // subscriber or Store access, and it enables no other daemon entry point.
    let mut arguments = env::args_os().skip(1);
    if arguments.next().as_deref() == Some(std::ffi::OsStr::new("--version"))
        && arguments.next().is_none()
    {
        println!("evertraced {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Err(error) = run().await {
        eprintln!("evertraced: {error}");
        std::process::exit(1);
    }
}

fn map_host_canary(
    value: evertrace_engine::HostCanaryDiagnostic,
) -> evertrace_protocol::dto::HostCanaryDiagnostic {
    use evertrace_engine::HostCanaryStatus as Source;
    use evertrace_protocol::dto::HostCanaryStatus as Target;
    evertrace_protocol::dto::HostCanaryDiagnostic {
        scope: match value.scope {
            evertrace_engine::HostCanaryScope::Installed => {
                evertrace_protocol::dto::HostCanaryScope::Installed
            }
            evertrace_engine::HostCanaryScope::Candidate {
                check_id,
                generation,
            } => evertrace_protocol::dto::HostCanaryScope::Candidate {
                check_id,
                generation,
            },
        },
        status: match value.status {
            Source::NotRun => Target::NotRun,
            Source::Running => Target::Running,
            Source::Unavailable => Target::Unavailable,
            Source::BudgetExceeded => Target::BudgetExceeded,
            Source::EvidenceMissing => Target::EvidenceMissing,
            Source::TimedOut => Target::TimedOut,
            Source::IdentityChanged => Target::IdentityChanged,
            Source::Interrupted => Target::Interrupted,
            Source::Observed => Target::Observed,
        },
        native_delivery_observed: value.native_delivery_observed,
        mcp_claim_consumed: value.mcp_claim_consumed,
        capture_receipt_observed: value.capture_receipt_observed,
        // Only the fixed display projection crosses the protocol boundary;
        // the evaluated report/evidence remains owned by this daemon.
        qualification: value.qualification.map(|value| {
            serde_json::from_value(
                serde_json::to_value(value).expect("qualification serialization"),
            )
            .expect("closed qualification DTO matches adapter codes")
        }),
    }
}

fn map_config_reload(result: evertrace_engine::ConfigReloadResult) -> Response {
    Response::ConfigReload(evertrace_protocol::response::ConfigReloadResponse {
        active_hash: result.active_hash,
        pending_hash: result.pending_hash,
        outcome: match result.outcome {
            evertrace_engine::ConfigReloadOutcome::Prepared => {
                evertrace_protocol::dto::ConfigReloadOutcome::Prepared
            }
            evertrace_engine::ConfigReloadOutcome::Applied => {
                evertrace_protocol::dto::ConfigReloadOutcome::Applied
            }
            evertrace_engine::ConfigReloadOutcome::Rejected => {
                evertrace_protocol::dto::ConfigReloadOutcome::Rejected
            }
            evertrace_engine::ConfigReloadOutcome::RestartRequired => {
                evertrace_protocol::dto::ConfigReloadOutcome::RestartRequired
            }
        },
    })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let raw = env::args_os().skip(1).collect::<Vec<_>>();
    if raw
        .first()
        .is_some_and(|value| value == "--verify-package-native")
    {
        if raw.len() != 4 || raw[2] != "--cas" {
            return Err("usage: evertraced --verify-package-native PATH --cas PATH".into());
        }
        evertrace_engine::maintenance::verify_package_native(
            std::path::Path::new(&raw[1]),
            std::path::Path::new(&raw[3]),
        )
        .await?;
        println!("candidate native verified");
        return Ok(());
    }
    let args = StartupArgs::parse()?;
    let config_path = config_path(args.config)?;
    let source = fs::read_to_string(&config_path)?;
    let mode = if args.maintenance {
        RuntimeMode::Maintenance
    } else {
        RuntimeMode::Normal
    };
    let engine = Arc::new(EngineService::from_toml(&source, mode)?);
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(lifecycle_filter(Arc::clone(&engine))),
    );
    tracing::subscriber::set_global_default(subscriber)?;
    tracing::info!(target: "evertrace_lifecycle", "daemon starting");
    if args.candidate.is_some() && engine.effective_config().config().llm.enabled {
        return Err("candidate daemon requires llm.enabled=false".into());
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = resolve_data_dir(&engine.data_dir(), home.as_deref(), |name| {
        env::var_os(name)
    })?;
    if args.candidate.is_some() {
        let candidate_config = std::path::absolute(&config_path)?;
        // At most the explicit config may pre-exist; reject any native/other
        // user asset before publishing runtime or opening a writer.
        for entry in fs::read_dir(&data_dir)? {
            if entry?.path() != candidate_config {
                return Err("candidate daemon requires a fresh disposable root".into());
            }
        }
    }
    // Signal setup can fail: do it before spawning any writer or producer.
    // Keep this receiver alive during startup and maintenance awaits.
    let shutdown_signal = wait_for_signal()?;
    tokio::pin!(shutdown_signal);
    let mut writer = open_writer(&data_dir).await?;
    evertrace_engine::semantic::reconcile_support_on_startup(
        &mut writer,
        engine.effective_config().hash(),
    )
    .await?;
    writer
        .recover_interrupted_recall_retrievals(engine.effective_config().hash())
        .await?;
    let (writer_handle, writer_task) = spawn_writer(writer, 64)?;
    let mut writer_handle = Some(writer_handle);
    let mut writer_task = Some(writer_task);
    // Startup constructs every service and completes every recovery step
    // before a single producer task is spawned. A failure therefore stops and
    // joins the writer through one cleanup arm; no producer task can be
    // orphaned by an early `?`.
    let candidate = args.candidate;
    let startup = async {
        let config_reload = Arc::new(evertrace_engine::ConfigReloadService::new(
            Arc::clone(&engine),
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            data_dir.clone(),
            std::path::absolute(&config_path)?,
        )?);
        let runtime_snapshot = config_reload.initialize_runtime().await?;
        evertrace_engine::initialize_runtime_spool(&runtime_snapshot)?;
        let current_session_catalog_report = Arc::new(RwLock::new(None));
        let mcp_bindings =
            McpBindingAuthority::from_device_key_dir(&runtime_snapshot.device_key_dir)?;
        let mut host_canary = evertrace_engine::HostCanaryService::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            data_dir.clone(),
            std::path::absolute(&config_path)?,
            runtime_snapshot.effective_config_hash,
            mcp_bindings.clone(),
        );
        if let Some((check_id, generation)) = candidate.as_ref() {
            let executable = env::current_exe()?;
            host_canary = host_canary.with_candidate(
                check_id.clone(),
                *generation,
                executable
                    .parent()
                    .ok_or("candidate package unavailable")?
                    .to_owned(),
            )?;
        }
        let session_import_admin = SessionImportAdminService::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            Arc::clone(&current_session_catalog_report),
            runtime_snapshot.effective_config_hash,
        );
        let session_catalog = SessionCatalogService::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.effective_config_hash,
        );
        let handler_session_catalog_service = session_catalog.clone();
        let session_import_worker = SessionImportWorker::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.clone(),
            Arc::clone(&current_session_catalog_report),
        )?;
        evertrace_engine::semantic::HumanAcceptanceService::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.effective_config_hash,
            Some(runtime_snapshot.clone()),
            engine.effective_config().config().global_promotion.clone(),
        )
        .reconcile_reserved_once()
        .await?;
        let (session_import_wakeup_tx, session_import_wakeup_rx) = watch::channel(0_u64);
        let (session_import_shutdown_tx, session_import_shutdown_rx) = watch::channel(false);
        let (backup_request_tx, backup_request_rx) = mpsc::channel(1);
        let dispatch_gate = Arc::new(RwLock::new(()));
        let scheduler = BackgroundScheduler::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            session_catalog.clone(),
            session_import_worker,
            Arc::clone(&current_session_catalog_report),
            runtime_snapshot.clone(),
            engine.synthesis_planner(),
            engine.effective_config().config().dreaming.clone(),
        )
        .with_execution_canary(host_canary.clone())
        .with_dispatch(Arc::clone(&dispatch_gate))
        .with_backup_requests(backup_request_tx)
        .with_inventory(evertrace_engine::jobs::InventoryWorker::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.clone(),
            mcp_bindings.clone(),
        ))
        .with_config(Arc::clone(&config_reload));
        let mcp_service = McpActionService::open(
            mcp_bindings.clone(),
            &data_dir,
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.clone(),
        )
        .await?
        .with_session_report(Arc::clone(&current_session_catalog_report));
        let recovery_service = RecoveryBarrierService::new(
            runtime_snapshot.clone(),
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
        );
        let recall_cue_service = RecallCueService::new(
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.recall_cue_gate,
            runtime_snapshot.recall_cue_adapter_manifest_id.clone(),
            runtime_snapshot.generation,
            runtime_snapshot.effective_config_hash,
            &data_dir,
        )
        .with_session_report(Arc::clone(&current_session_catalog_report));
        let recovery_action_service = RecoveryActionService::new(
            runtime_snapshot.clone(),
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            recovery_service.mutation_fence(),
        )
        .with_session_report(Arc::clone(&current_session_catalog_report));
        recovery_service.reconcile_pending_on_startup().await?;
        recovery_action_service
            .reconcile_pending_on_startup()
            .await?;
        let options =
            ServerOptions::new(env!("CARGO_PKG_VERSION")).with_web_launcher(is_web_launcher);
        let server = LocalServer::bind(&data_dir, options)?;
        let ingestor = evertrace_engine::EvidenceIngestor::new(
            runtime_snapshot.clone(),
            writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
            runtime_snapshot.effective_config_hash,
            "ordinary-hook-ingest-v1",
        )?
        .with_config(Arc::clone(&config_reload))
        .with_execution_canary(host_canary.clone())
        .with_scheduler_wakeup(session_import_wakeup_tx.clone());
        Ok::<_, Box<dyn std::error::Error>>((
            config_reload,
            runtime_snapshot,
            current_session_catalog_report,
            handler_session_catalog_service,
            mcp_bindings,
            host_canary,
            session_import_admin,
            session_import_wakeup_tx,
            session_import_wakeup_rx,
            session_import_shutdown_tx,
            session_import_shutdown_rx,
            backup_request_rx,
            dispatch_gate,
            scheduler,
            mcp_service,
            recovery_service,
            recall_cue_service,
            recovery_action_service,
            server,
            ingestor,
        ))
    }
    .await;
    let (
        config_reload,
        runtime_snapshot,
        current_session_catalog_report,
        handler_session_catalog_service,
        mcp_bindings,
        host_canary,
        session_import_admin,
        session_import_wakeup_tx,
        session_import_wakeup_rx,
        session_import_shutdown_tx,
        session_import_shutdown_rx,
        mut backup_request_rx,
        dispatch_gate,
        scheduler,
        mcp_service,
        recovery_service,
        recall_cue_service,
        recovery_action_service,
        server,
        ingestor,
    ) = match startup {
        Ok(values) => values,
        Err(error) => {
            let _ = stop_writer(&mut writer_handle, &mut writer_task).await;
            return Err(error);
        }
    };
    let runtime_snapshot = Arc::new(runtime_snapshot);
    let mut recall_worker = Some(spawn_recall_worker_with_config(
        writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
        runtime_snapshot.as_ref().clone(),
        data_dir.clone(),
        Some(Arc::clone(&config_reload)),
        Some(Arc::clone(&current_session_catalog_report)),
    ));
    let mut background_scheduler_task = Some(tokio::spawn(
        scheduler.run(session_import_wakeup_rx, session_import_shutdown_rx),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let maintenance_active = Arc::new(AtomicBool::new(false));
    let handler_ingestor = ingestor.clone();
    let mut ingest_task = Some(tokio::spawn(ingestor.run(
        Arc::clone(&dispatch_gate),
        session_import_shutdown_tx.subscribe(),
    )));
    let handler_engine = Arc::clone(&engine);
    let handler_recovery_action_service = recovery_action_service.clone();
    let handler_mcp_bindings = mcp_bindings;
    let handler_mcp_service = mcp_service;
    let handler_session_catalog_report = Arc::clone(&current_session_catalog_report);
    let handler_session_catalog = handler_session_catalog_service;
    let handler_session_import_admin = session_import_admin;
    let handler_writer = writer_handle.as_ref().ok_or("writer unavailable")?.clone();
    let handler_runtime_snapshot = Arc::clone(&runtime_snapshot);
    let handler_session_import_wakeup = session_import_wakeup_tx.clone();
    let handler_maintenance_active = Arc::clone(&maintenance_active);
    let handler_dispatch_gate = Arc::clone(&dispatch_gate);
    let handler_shutdown = shutdown_tx.clone();
    let handler_config_reload = Arc::clone(&config_reload);
    let mut task = Some(tokio::spawn(server.run_dispatch_with_context(
        shutdown_rx,
        move |context, request_id, command| {
            let handler_engine = Arc::clone(&handler_engine);
            let config_reload = Arc::clone(&handler_config_reload);
            let config_shutdown = handler_shutdown.clone();
            let recovery_service = recovery_service.clone();
            let recovery_action_service = handler_recovery_action_service.clone();
            let mcp_bindings = handler_mcp_bindings.clone();
            let host_canary = host_canary.clone();
            let mcp_service = handler_mcp_service.clone();
            let recall_cue_service = recall_cue_service.clone();
            let session_catalog_report = Arc::clone(&handler_session_catalog_report);
            let session_catalog = handler_session_catalog.clone();
            let session_import_admin = handler_session_import_admin.clone();
            let writer = handler_writer.clone();
            let source_ingestor = matches!(&command, ProtocolCommand::ObserveProcessSource { .. })
                .then(|| handler_ingestor.clone());
            let runtime_snapshot = Arc::clone(&handler_runtime_snapshot);
            let session_import_wakeup = handler_session_import_wakeup.clone();
            let maintenance_active = Arc::clone(&handler_maintenance_active);
            let dispatch_gate = Arc::clone(&handler_dispatch_gate);
            async move {
                // Only the inherited launcher socket admits closed durable Web actions.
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
                let verified_web = context.client_kind == ClientKind::Web
                    && context.web_launcher
                    && context.peer_credentials.is_some();
                if (web_only && !verified_web)
                    || (context.client_kind == ClientKind::Web
                        && (context.peer_credentials.is_none()
                            || !(web_read || (web_durable && verified_web))))
                {
                    return Err(ErrorCode::Untrusted);
                }
                let observation_deadline = match &command {
                    ProtocolCommand::ObserveProcessSource { .. } => {
                        if context.client_kind != ClientKind::Hook || context.peer_credentials.is_none() {
                            return Err(ErrorCode::Untrusted);
                        }
                        Some(Instant::now() + Duration::from_secs(2))
                    }
                    ProtocolCommand::ObserveSessionSource(observation) => {
                        if context.client_kind != ClientKind::Hook || !observation.validate() {
                            return Err(ErrorCode::Untrusted);
                        }
                        Some(Instant::now() + Duration::from_secs(2))
                    }
                    _ => None,
                };
                let mut observation_permit = if let Some(deadline) = observation_deadline {
                    Some(
                        session_catalog.acquire_source_observation_permit(deadline)
                        .await
                        .map_err(|_| ErrorCode::Untrusted)?,
                    )
                } else {
                    None
                };
                if observation_permit.is_none() && maintenance_active.load(Ordering::Acquire) {
                    if !matches!(&command, ProtocolCommand::Health) {
                        return Err(ErrorCode::MaintenanceMode);
                    }
                    let config = config_reload.admit().await.map_err(|_| ErrorCode::MaintenanceMode)?;
                    let snapshot = handler_engine.health().map_err(|_| ErrorCode::MaintenanceMode)?;
                    return Ok(Response::Health(HealthResponse {
                        protocol_version: PROTOCOL_VERSION,
                        mode: HealthMode::Maintenance,
                        config_version: config.config().config_version,
                        effective_config_hash: hex(&config.hash()),
                        algorithm_revision: snapshot.algorithm_revision,
                        host_canary: host_canary.current().map(map_host_canary),
                    }));
                }
                let _dispatch = if let Some(deadline) = observation_deadline {
                    tokio::time::timeout_at(
                        tokio::time::Instant::from_std(deadline),
                        dispatch_gate.read_owned(),
                    )
                    .await
                    .map_err(|_| ErrorCode::Untrusted)?
                } else {
                    dispatch_gate.read_owned().await
                };
                if maintenance_active.load(Ordering::Acquire) {
                    return Err(ErrorCode::MaintenanceMode);
                }
                let config_snapshot = if let Some(deadline) = observation_deadline {
                    tokio::time::timeout_at(
                        tokio::time::Instant::from_std(deadline),
                        config_reload.admit(),
                    )
                    .await
                    .map_err(|_| ErrorCode::Untrusted)?
                } else {
                    config_reload.admit().await
                }
                .map_err(|_| ErrorCode::MaintenanceMode)?;
                let mcp_service = mcp_service.for_config(&config_snapshot).map_err(|_| ErrorCode::Internal)?;
                let recovery_service = recovery_service.for_config(&config_snapshot).map_err(|_| ErrorCode::Internal)?;
                let recovery_action_service = recovery_action_service.for_config(&config_snapshot).map_err(|_| ErrorCode::Internal)?;
                let recall_cue_service = recall_cue_service.for_config(&config_snapshot);
                let session_import_admin = session_import_admin.for_config(&config_snapshot);
                let session_catalog = session_catalog.for_config(&config_snapshot);
                let host_canary = host_canary.for_config(&config_snapshot);
                match command {
                    ProtocolCommand::RunHostCanary(request) => {
                        if context.client_kind != ClientKind::Cli { return Err(ErrorCode::Untrusted); }
                        Ok(Response::HostCanary(map_host_canary(host_canary.run(evertrace_engine::HostCanaryRequest {
                            host_executable: request.host_executable, host_config: request.host_config,
                        }).await)))
                    }
                    ProtocolCommand::RunRegisteredHostCanary(request) => {
                        if context.client_kind != ClientKind::Cli && !verified_web {
                            return Err(ErrorCode::Untrusted);
                        }
                        let diagnostic = host_canary
                            .run_registered(&request.host_id)
                            .await
                            .map_err(|_| ErrorCode::InvalidInput)?;
                        Ok(Response::HostCanary(map_host_canary(diagnostic)))
                    }
                    ProtocolCommand::RunExecutionCanary(request) => {
                        if context.client_kind != ClientKind::Cli { return Err(ErrorCode::Untrusted); }
                        let request = evertrace_engine::ExecutionCanaryRequest {
                            source_endpoint: request.source_endpoint.into(),
                            source_executable: request.source_executable.into(),
                        };
                        Ok(Response::HostCanary(map_host_canary(host_canary.run_execution_source(request).await)))
                    }
                    ProtocolCommand::RunProcessCanary(request) => {
                        if context.client_kind != ClientKind::Cli { return Err(ErrorCode::Untrusted); }
                        let request = evertrace_engine::ProcessCanaryRequest {
                            sources: [
                                request.root_source.parse().map_err(|_| ErrorCode::InvalidInput)?,
                                request.resumed_source.parse().map_err(|_| ErrorCode::InvalidInput)?,
                                request.forked_source.parse().map_err(|_| ErrorCode::InvalidInput)?,
                            ],
                        };
                        Ok(Response::HostCanary(map_host_canary(host_canary.run_process_source(request).await)))
                    }
                    ProtocolCommand::Health => {
                        let snapshot = handler_engine.health().map_err(|error| match error {
                            HealthDispatchError::MaintenanceMode => ErrorCode::MaintenanceMode,
                        })?;
                        Ok(Response::Health(HealthResponse {
                            protocol_version: PROTOCOL_VERSION,
                            mode: HealthMode::Normal,
                            config_version: config_snapshot.config().config_version,
                            effective_config_hash: hex(&config_snapshot.hash()),
                            algorithm_revision: snapshot.algorithm_revision,
                            host_canary: host_canary.current().map(map_host_canary),
                        }))
                    }
                    ProtocolCommand::RecoveryBarrier(locator) => {
                        let result = recovery_service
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
                    ProtocolCommand::RequestRecovery(request) => {
                        if context.client_kind != ClientKind::Cli && !verified_web {
                            return Err(ErrorCode::Untrusted);
                        }
                        let result = recovery_action_service
                            .handle(RecoveryRequest {
                                request_id,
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
                                unsupported_reason: Some(map_unsupported_reason(reason)),
                            },
                        };
                        Ok(Response::RecoveryAction(response))
                    }
                    ProtocolCommand::IssueMcpBinding(issue) => {
                        if context.client_kind != ClientKind::Hook {
                            return Err(ErrorCode::Untrusted);
                        }
                        let observed = observe_session_catalog_report(
                            issue.transcript_path.as_deref(),
                            &issue.session_id,
                            &issue.tool_use_id,
                            issue.agent_id.as_deref(),
                        )
                        .ok();
                        let grant = mcp_bindings
                            .issue_with_report(McpBindingIssue {
                                session_id: issue.session_id,
                                turn_id: issue.turn_id,
                                tool_use_id: issue.tool_use_id,
                                agent_id: issue.agent_id,
                                action: issue.original_input.action.as_str().into(),
                                workspace: issue.original_input.workspace,
                                input: issue.original_input.input,
                                refs: issue.original_input.refs,
                                launcher_protocol_revision: issue.launcher_protocol_revision,
                            }, observed.clone().map(Arc::new))
                            .map_err(|_| ErrorCode::Untrusted)?;
                        *session_catalog_report.write().await = observed;
                        let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                        session_import_wakeup.send_replace(next);
                        Ok(Response::McpBindingIssued(McpBindingIssuedResponse {
                            bound_workspace: grant.bound_workspace,
                            expires_at_us: grant.expires_at_us,
                        }))
                    }
                    ProtocolCommand::ObserveProcessSource { source_observation_id } => {
                        let deadline = observation_deadline.ok_or(ErrorCode::Internal)?;
                        let peer = context.peer_credentials.ok_or(ErrorCode::Untrusted)?;
                        let ingestor = source_ingestor.ok_or(ErrorCode::Internal)?;
                        let changed = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),
                            ingestor.observe_process_source(source_observation_id, peer.pid, deadline))
                            .await.map_err(|_| ErrorCode::Untrusted)?
                            .map_err(|_| ErrorCode::Internal)?;
                        Ok(Response::ProcessSourceObserved(
                            evertrace_protocol::response::ProcessSourceObservedResponse { changed }))
                    }
                    ProtocolCommand::ObserveSessionSource(observation) => {
                        let deadline = observation_deadline.ok_or(ErrorCode::Internal)?;
                        let (response, report) = tokio::time::timeout_at(
                            tokio::time::Instant::from_std(deadline),
                            async {
                                let thread_locator = observation
                                    .agent_id
                                    .as_deref()
                                    .unwrap_or(&observation.session_id)
                                    .to_owned();
                                let current_report = session_catalog_report.read().await.clone();
                                if session_catalog
                                    .native_session_source_observed(
                                        &thread_locator,
                                        &observation.transcript_path,
                                        current_report.as_ref(),
                                        deadline,
                                    )
                                    .await
                                    .map_err(|_| ErrorCode::Untrusted)?
                                {
                                    return Ok((
                                        Response::SessionSourceObserved(
                                            evertrace_protocol::response::SessionSourceObservedResponse {
                                                changed: false,
                                            },
                                        ),
                                        None,
                                    ));
                                }
                                let source_reference =
                                    format!("native_session_source_observation:{request_id}");
                                let report = observe_session_source_report(
                                    &observation.transcript_path,
                                    &observation.session_id,
                                    observation.agent_id.as_deref(),
                                    &source_reference,
                                    deadline,
                                )
                                .map_err(|_| ErrorCode::Untrusted)?;
                                let permit = observation_permit.take().ok_or(ErrorCode::Internal)?;
                                let changed = session_catalog
                                    .observe_native_session_source_with_permit(
                                        request_id,
                                        &report,
                                        &thread_locator,
                                        &observation.transcript_path,
                                        &source_reference,
                                        permit,
                                    )
                                    .await
                                    .map_err(|reason| {
                                        tracing::warn!(target: "evertrace_lifecycle", ?reason, "native source observation rejected");
                                        ErrorCode::Untrusted
                                    })?;
                                Ok((
                                    Response::SessionSourceObserved(
                                        evertrace_protocol::response::SessionSourceObservedResponse {
                                            changed,
                                        },
                                    ),
                                    Some(report),
                                ))
                            },
                        )
                        .await
                        .map_err(|_| ErrorCode::Untrusted)??;
                        if let Some(report) = report {
                            tokio::time::timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                async {
                                    *session_catalog_report.write().await = Some(report);
                                },
                            )
                            .await
                            .map_err(|_| ErrorCode::Untrusted)?;
                        }
                        let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                        session_import_wakeup.send_replace(next);
                        Ok(response)
                    }
                    ProtocolCommand::ConfigRead => {
                        if context.client_kind != ClientKind::Cli
                            && context.client_kind != ClientKind::Web
                        {
                            return Err(ErrorCode::Untrusted);
                        }
                        let (source, file_hash) =
                            config_reload.read_editable().map_err(|_| ErrorCode::InvalidInput)?;
                        let (active, pending) = config_reload.status();
                        Ok(Response::ConfigDocument(
                            evertrace_protocol::response::ConfigDocumentResponse {
                                source,
                                file_hash,
                                active_hash: hex(&active),
                                pending_hash: pending.map(|value| hex(&value)),
                            },
                        ))
                    }
                    ProtocolCommand::ConfigWrite(write) => {
                        if context.client_kind != ClientKind::Cli && !verified_web {
                            return Err(ErrorCode::Untrusted);
                        }
                        let reload_source = if verified_web {
                            evertrace_engine::ConfigReloadSource::Web
                        } else {
                            evertrace_engine::ConfigReloadSource::Tui
                        };
                        let result = config_reload
                            .write_optimistic_with_source(
                                &write.source,
                                &write.expected_file_hash,
                                reload_source,
                                Some(request_id),
                            )
                            .await
                            .map_err(|error| match error {
                                evertrace_engine::ConfigReloadError::Stopped => {
                                    let _ = config_shutdown.send(true);
                                    ErrorCode::InvalidInput
                                }
                                evertrace_engine::ConfigReloadError::Conflict => ErrorCode::Conflict,
                                evertrace_engine::ConfigReloadError::Busy => ErrorCode::ResourceExhausted,
                                evertrace_engine::ConfigReloadError::Invalid => ErrorCode::InvalidInput,
                            })?;
                        let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                        session_import_wakeup.send_replace(next);
                        tracing::info!(target: "evertrace_lifecycle", outcome = ?result.outcome, "configuration result");
                        Ok(map_config_reload(result))
                    }
                    ProtocolCommand::ConfigReload => {
                        if context.client_kind != ClientKind::Cli && !verified_web {
                            return Err(ErrorCode::Untrusted);
                        }
                        let source = if verified_web {
                            evertrace_engine::ConfigReloadSource::Web
                        } else {
                            evertrace_engine::ConfigReloadSource::Cli
                        };
                        let result = config_reload
                            .reload_with_request_id(source, Some(request_id))
                            .await
                            .map_err(|error| {
                                if matches!(error, evertrace_engine::ConfigReloadError::Stopped) {
                                    let _ = config_shutdown.send(true);
                                }
                                ErrorCode::InvalidInput
                            })?;
                        if result.outcome == evertrace_engine::ConfigReloadOutcome::Applied {
                            let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                            session_import_wakeup.send_replace(next);
                        }
                        tracing::info!(target: "evertrace_lifecycle", outcome = ?result.outcome, "configuration result");
                        Ok(map_config_reload(result))
                    }
                    ProtocolCommand::McpCall(call) => {
                        if context.client_kind != ClientKind::Mcp {
                            return Err(ErrorCode::Untrusted);
                        }
                        let output_action = call.input.action;
                        let action = match call.input.action {
                            evertrace_protocol::mcp::McpAction::Search => McpServiceAction::Search,
                            evertrace_protocol::mcp::McpAction::Get => McpServiceAction::Get,
                            evertrace_protocol::mcp::McpAction::Add => McpServiceAction::Add,
                            evertrace_protocol::mcp::McpAction::Organize => {
                                McpServiceAction::Organize
                            }
                        };
                        let result = mcp_service
                            .for_native_peer(
                                context.peer_credentials.map(|peer| evertrace_engine::repository::NativeHostPeer {
                                    pid: peer.pid, uid: peer.uid, gid: peer.gid,
                                }),
                                std::sync::Arc::downgrade(&context.connection_lifetime),
                            )
                            .handle(
                                &context.connection_id,
                                McpServiceRequest {
                                    request_id,
                                    action,
                                    workspace: call.input.workspace,
                                    input: call.input.input,
                                    refs: call.input.refs,
                                    client_cwd: call.client_cwd,
                                },
                            )
                            .await
                            .map_err(|_| ErrorCode::Internal)?;
                        let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                        session_import_wakeup.send_replace(next);
                        let target_bytes = match output_action {
                            evertrace_protocol::mcp::McpAction::Search => {
                                config_snapshot.config().search.search_token_budget as usize * 4
                            }
                            evertrace_protocol::mcp::McpAction::Get => {
                                config_snapshot.config().search.get_token_budget as usize * 4
                            }
                            _ => 2_400,
                        };
                        let result = mcp_output::present_result(result, output_action, target_bytes);
                        Ok(Response::McpResult(Box::new(result)))
                    }
                    ProtocolCommand::McpReturned { request_id: original_request } => {
                        let Some((expected, revisions)) = context.mcp_returned else {
                            return Err(ErrorCode::Untrusted);
                        };
                        if context.client_kind != ClientKind::Mcp || expected != original_request {
                            return Err(ErrorCode::Untrusted);
                        }
                        mcp_service.confirm_procedure_return(original_request, request_id, &revisions)
                            .await.map_err(|_| ErrorCode::Internal)?;
                        Ok(Response::McpReturned)
                    }
                    ProtocolCommand::SessionImportAdmin(command) => {
                        if context.client_kind != ClientKind::Cli && !verified_web {
                            return Err(ErrorCode::Untrusted);
                        }
                        let action = match command.action {
                            SessionImportAdminAction::QueueImport => {
                                EngineSessionImportAdminAction::QueueImport
                            }
                            SessionImportAdminAction::RevokeAccess => {
                                EngineSessionImportAdminAction::RevokeAccess
                            }
                        };
                        let occurred_at_us = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .and_then(|value| i64::try_from(value.as_micros()).ok())
                            .ok_or(ErrorCode::Internal)?;
                        let session_id = command.session_id;
                        let outcome = session_import_admin
                            .handle(request_id, &session_id, action, occurred_at_us)
                            .await
                            .map_err(|_| ErrorCode::InvalidInput)?;
                        if matches!(outcome, SessionImportAdminOutcome::Queued | SessionImportAdminOutcome::Partial { changed: 1.., .. }) {
                            let next = (*session_import_wakeup.borrow()).wrapping_add(1);
                            session_import_wakeup.send_replace(next);
                        }
                        Ok(Response::SessionImportAdmin(match outcome {
                            SessionImportAdminOutcome::Partial { changed, unavailable, remaining } =>
                                SessionImportAdminResponse::Partial { changed, unavailable, remaining },
                            SessionImportAdminOutcome::Queued => SessionImportAdminResponse::Queued,
                            SessionImportAdminOutcome::Revoked => {
                                SessionImportAdminResponse::Revoked
                            }
                            SessionImportAdminOutcome::NoDelta => {
                                SessionImportAdminResponse::NoDelta
                            }
                        }))
                    }
                    ProtocolCommand::HumanGovernance(command) => {
                        if !matches!(context.client_kind, ClientKind::Cli | ClientKind::Web) {
                            return Err(ErrorCode::Untrusted);
                        }
                        if !command.validate() {
                            return Err(ErrorCode::InvalidInput);
                        }
                        // Kernel facts never construct a governance/view context.
                        if matches!(&command, HumanGovernanceRequest::Read { request: HumanReadRequest::State }) {
                            let state = EngineService::read_state(writer.read_handle(), config_snapshot.hash())
                                .await.map_err(|_| ErrorCode::Internal)?;
                            return Ok(Response::HumanGovernance(HumanGovernanceResponse::State {
                                state: Box::new(state),
                            }));
                        }
                        // Neutral retained reads use this daemon's native user configuration, not the
                        // most recently observed Host. Session/import and bound MCP keep their own reports.
                        let retained_read_report = Arc::new(RwLock::new(None));
                        if let HumanGovernanceRequest::Read { request: HumanReadRequest::ReadRevisionPair { query } } = &command {
                            let page = EngineService::read_revision_pair(
                                writer.clone(), query.clone(), config_snapshot.hash(), Arc::clone(&retained_read_report),
                                runtime_snapshot.cas_dir.clone(),
                            ).await?;
                            return Ok(Response::HumanGovernance(HumanGovernanceResponse::RevisionPair { page: Box::new(page) }));
                        }
                        if let HumanGovernanceRequest::Read { request: HumanReadRequest::ReadExact { query } } = &command {
                            use evertrace_protocol::dto::{ExactReadQuery, MetadataReadOutcome};
                            let reply = match query.as_ref() {
                                ExactReadQuery::Fields(fields) => HumanGovernanceResponse::StoredFields {
                                    page: Box::new(EngineService::read_exact_fields(writer.clone(), Box::new(fields.clone()),
                                        config_snapshot.hash(), Arc::clone(&retained_read_report)).await?),
                                },
                                ExactReadQuery::Record(record) => match EngineService::read_exact_record(
                                    writer.clone(), Box::new(record.clone()), config_snapshot.hash(),
                                    Arc::clone(&retained_read_report), runtime_snapshot.cas_dir.clone(),
                                ).await? {
                                    MetadataReadOutcome::Page(page) => HumanGovernanceResponse::RecordWindow { page },
                                    MetadataReadOutcome::Conflict(current_frontier) => HumanGovernanceResponse::Conflict {
                                        current_frontier, current_revision_ref: None,
                                    },
                                    MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
                                },
                                ExactReadQuery::SourceText(source) => match EngineService::read_exact_source(
                                    writer.clone(), Box::new(source.clone()), config_snapshot.hash(),
                                    Arc::clone(&retained_read_report), runtime_snapshot.cas_dir.clone(),
                                ).await? {
                                    MetadataReadOutcome::Page(page) => HumanGovernanceResponse::SourceWindow { page },
                                    MetadataReadOutcome::Conflict(current_frontier) => HumanGovernanceResponse::Conflict {
                                        current_frontier, current_revision_ref: None,
                                    },
                                    MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
                                },
                            };
                            return Ok(Response::HumanGovernance(reply));
                        }
                        if let HumanGovernanceRequest::Read { request: HumanReadRequest::ReadBatch { query } } = &command {
                            let outcome = EngineService::read_metadata_batch(
                                writer.clone(), query.clone(), config_snapshot.hash(), &config_snapshot.config().llm,
                                Arc::clone(&retained_read_report),
                            ).await.map_err(|error| match error {
                                evertrace_engine::WriterActorError::InvalidInput => ErrorCode::InvalidInput,
                                _ => ErrorCode::Internal,
                            })?;
                            use evertrace_protocol::dto::MetadataReadOutcome;
                            return Ok(Response::HumanGovernance(match outcome {
                                MetadataReadOutcome::Page(page) => HumanGovernanceResponse::MetadataBatch { page },
                                MetadataReadOutcome::Conflict(frontier) => HumanGovernanceResponse::Conflict {
                                    current_frontier: frontier, current_revision_ref: None,
                                },
                                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
                            }));
                        }
                        if let HumanGovernanceRequest::Read { request: HumanReadRequest::Jobs { query } } = &command {
                            let data_dir = runtime_snapshot.data_dir().map_err(|_| ErrorCode::Internal)?;
                            let page = EngineService::read_jobs(writer.clone(), query.clone(), config_snapshot.hash(), data_dir)
                                .await.map_err(|_| ErrorCode::Internal)?;
                            use evertrace_protocol::dto::MetadataReadOutcome;
                            return Ok(Response::HumanGovernance(match page {
                                MetadataReadOutcome::Page(page) => HumanGovernanceResponse::Jobs { page },
                                MetadataReadOutcome::Conflict(frontier) => HumanGovernanceResponse::Conflict {
                                    current_frontier: frontier, current_revision_ref: None,
                                },
                                MetadataReadOutcome::TooLarge => return Err(ErrorCode::ResourceExhausted),
                            }));
                        }
                        if let HumanGovernanceRequest::Read {
                            request: HumanReadRequest::CompiledProjections { query, expected_frontier, after, limit },
                        } = &command {
                            let result = evertrace_engine::CompiledProjectionReader::new(
                                writer.clone(), config_snapshot.hash(), Arc::clone(&retained_read_report),
                                runtime_snapshot.cas_dir.clone(),
                            ).read(query.clone(), *expected_frontier, after.as_deref(), *limit).await?;
                            return Ok(Response::HumanGovernance(match result {
                                Ok(page) => HumanGovernanceResponse::CompiledProjections { page: Box::new(page) },
                                Err(current_frontier) => HumanGovernanceResponse::Conflict {
                                    current_revision_ref: None, current_frontier,
                                },
                            }));
                        }
                        if let HumanGovernanceRequest::Read {
                            request: HumanReadRequest::ReviewRecords { automatic, expected_frontier, after, limit },
                        } = &command {
                            let outcome = if *automatic {
                                Box::pin(EngineService::read_automatic_acceptances(
                                    writer.clone(), *expected_frontier, after.clone(), *limit, config_snapshot.hash(),
                                    Arc::clone(&retained_read_report),
                                )).await?
                            } else {
                                Box::pin(EngineService::read_pending_reviews(
                                    writer.clone(), *expected_frontier, after.clone(), *limit,
                                )).await?
                            };
                            return Ok(Response::HumanGovernance(match outcome {
                                Ok(page) => HumanGovernanceResponse::ReviewRecords { page: Box::new(page) },
                                Err(current_frontier) => HumanGovernanceResponse::Conflict {
                                    current_frontier, current_revision_ref: None,
                                },
                            }));
                        }
                        let human_governance = HumanGovernanceService::with_acceptance(
                            writer,
                            runtime_snapshot.effective_config_hash,
                            runtime_snapshot.as_ref().clone(),
                            config_snapshot.config().global_promotion.clone(),
                        )
                        .with_session_report(Arc::clone(&session_catalog_report))
                        .with_inventory_bindings(mcp_bindings.clone())
                        .for_config(&config_snapshot)
                        .map_err(|_| ErrorCode::Internal)?;
                        let response = match command {
                            HumanGovernanceRequest::Export { selections } => {
                                let result = human_governance.with_session_report(retained_read_report)
                                    .export(selections.into_iter().map(|item| evertrace_engine::HumanExportSelection {
                                        object_ref: item.object_ref,
                                        expected_revision_ref: item.expected_revision_ref,
                                    }).collect()).await;
                                let export_id = result.path.as_deref()
                                    .and_then(|p| std::path::Path::new(p).file_name())
                                    .and_then(|n| n.to_str())
                                    .map(str::to_owned);
                                let path = if context.client_kind == ClientKind::Web {
                                    None
                                } else {
                                    result.path
                                };
                                HumanGovernanceResponse::Export {
                                    result: evertrace_protocol::dto::HumanExportResult {
                                        status: match result.status {
                                            evertrace_engine::HumanExportStatus::Published => evertrace_protocol::dto::HumanExportStatus::Published,
                                            evertrace_engine::HumanExportStatus::PublicationUncertain =>
                                                evertrace_protocol::dto::HumanExportStatus::PublicationUncertain,
                                            evertrace_engine::HumanExportStatus::Conflict => evertrace_protocol::dto::HumanExportStatus::Conflict,
                                            evertrace_engine::HumanExportStatus::Denied => evertrace_protocol::dto::HumanExportStatus::Denied,
                                            evertrace_engine::HumanExportStatus::Failed => evertrace_protocol::dto::HumanExportStatus::Failed,
                                        },
                                        path,
                                        export_id,
                                        frontier: result.frontier,
                                        object_count: result.object_count,
                                        total_bytes: result.total_bytes,
                                        reason: result.reason.map(str::to_owned),
                                    },
                                }
                            }
                            HumanGovernanceRequest::Read { request } => match request {
                                // Kernel reads are dispatched before constructing the facade.
                                HumanReadRequest::State | HumanReadRequest::Jobs { .. }
                                    | HumanReadRequest::ReadBatch { .. } | HumanReadRequest::ReadExact { .. }
                                    | HumanReadRequest::ReadRevisionPair { .. }
                                    | HumanReadRequest::CompiledProjections { .. }
                                    | HumanReadRequest::ReviewRecords { .. }
                                        => return Err(ErrorCode::Internal),
                                HumanReadRequest::Search {query} => {
                                    let page = human_governance.search(query).await.map_err(map_human_error)?;
                                    match page.cursor_conflict_frontier() {
                                        Some(current_frontier) => HumanGovernanceResponse::Conflict {
                                            current_frontier, current_revision_ref: None,
                                        },
                                        None => HumanGovernanceResponse::Search { page: Box::new(page) },
                                    }
                                }
                                HumanReadRequest::BrowseMemories {
                                    query,
                                    expected_frontier,
                                    after,
                                    limit,
                                } => {
                                    match human_governance
                                        .browse_memories(query, expected_frontier, after.as_deref(), limit)
                                        .await
                                        .map_err(map_human_error)?
                                    {
                                        Ok(value) => {
                                            let HumanGovernanceResponse::Snapshot {
                                                diagnostics, frontier, status, degraded_reasons, items, next_cursor,
                                            } = map_human_page(value.page) else {
                                                return Err(ErrorCode::Internal);
                                            };
                                            HumanGovernanceResponse::MemoryPage {
                                                diagnostics, frontier, status, degraded_reasons, items, next_cursor,
                                                query: value.query,
                                                total_count: value.total_count,
                                                matching_count: value.matching_count,
                                                scope_available: value.scope_available,
                                                counts_complete: value.counts_complete,
                                                unresolved_scope_count: value.unresolved_scope_count,
                                            }
                                        }
                                        Err(frontier) => HumanGovernanceResponse::Conflict {
                                            current_frontier: frontier,
                                            current_revision_ref: None,
                                        },
                                    }
                                }
                                HumanReadRequest::List {
                                    surface,
                                    system_selection,
                                    explorer_selection,
                                    expected_frontier,
                                    after,
                                    limit,
                                } => match if surface == HumanSurface::System {
                                    human_governance.list_system(&config_snapshot, host_canary.current(),
                                        system_selection.is_some(), expected_frontier, after.as_deref(), limit).await
                                } else { human_governance.list_selected(
                                        map_human_surface(surface),
                                        expected_frontier,
                                        after.as_deref(),
                                        limit,
                                        explorer_selection.map(|value| match value {
                                            evertrace_protocol::dto::HumanExplorerListSelection::Memories =>
                                                evertrace_engine::HumanExplorerListSelection::Memories,
                                            evertrace_protocol::dto::HumanExplorerListSelection::Capture =>
                                                evertrace_engine::HumanExplorerListSelection::Capture,
                                        }),
                                    ).await }
                                    .map_err(map_human_error)?
                                {
                                    Ok(page) => map_human_page(page),
                                    Err(current_frontier) => {
                                        HumanGovernanceResponse::Conflict {
                                            current_frontier,
                                            current_revision_ref: None,
                                        }
                                    }
                                },
                                HumanReadRequest::Detail {
                                    surface,
                                    object_ref,
                                    expected_frontier,
                                    expected_revision_ref,
                                } => match human_governance
                                        .detail(
                                            map_human_surface(surface),
                                            &object_ref,
                                            expected_frontier,
                                            expected_revision_ref.as_deref(),
                                        )
                                        .await
                                        .map_err(map_human_error)?
                                    {
                                        Ok(page) => map_human_page(page),
                                        Err((current_frontier, current_revision_ref)) => {
                                            HumanGovernanceResponse::Conflict {
                                                current_frontier,
                                                current_revision_ref,
                                            }
                                        }
                                    },
                                HumanReadRequest::ProposalReview {
                                    proposal_id, expected_revision_id, expected_frontier, expected_digest, atom_edit, procedure_edit,
                                } => {
                                    if context.client_kind != ClientKind::Web || expected_digest.is_some() && !context.web_launcher {
                                        return Err(ErrorCode::Untrusted);
                                    }
                                    Box::pin(read_proposal_review(
                                        &human_governance, proposal_id, expected_revision_id,
                                        expected_frontier, expected_digest.as_deref(),
                                        web_edit_input(atom_edit.as_deref(), procedure_edit.as_deref()),
                                    )).await.map_err(map_human_error)?
                                }
                                HumanReadRequest::WebCreationScope { scope, expected_frontier } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let available = Box::pin(human_governance.web_creation_scope_available(scope, expected_frontier))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::ProposalCreationScope { available }
                                }
                                request @ (HumanReadRequest::WebCorrectionOutcome { .. } | HumanReadRequest::WebCreationOutcome { .. }) => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let (request_id, target) = match request {
                                        HumanReadRequest::WebCorrectionOutcome { request_id, atom_id, base_revision_id } =>
                                            (request_id, HumanAuthoringTarget::Correct(atom_id, base_revision_id)),
                                        HumanReadRequest::WebCreationOutcome { request_id, scope } =>
                                            (request_id, HumanAuthoringTarget::Create(scope)),
                                        _ => unreachable!(),
                                    };
                                    let outcome = Box::pin(human_governance.acceptance().reviewed_web_authoring_outcome(
                                        &human_governance, request_id, target,
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebNegativeReviewEvidence { negative_evidence_id, expected_frontier } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let review = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .web_negative_review_evidence(negative_evidence_id, expected_frontier))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::NegativeReviewEvidence {
                                        review: review.map(|value| Box::new(evertrace_protocol::dto::NegativeReviewEvidence {
                                            review_revision_id: value.review_revision_id, status: value.status,
                                            choices: value.choices.into_iter().map(|(decision, result_revisions)| {
                                                evertrace_protocol::dto::NegativeReviewEvidenceChoice {
                                                    decision: map_negative_decision(decision), result_revisions,
                                                }
                                            }).collect(),
                                        })),
                                    }
                                }
                                HumanReadRequest::WebNegativeRevisionOutcome {
                                    request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .reviewed_web_negative_outcome(
                                            request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                            EngineHumanNegativeDecision::RequestRevision,
                                        )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebNegativeReviewOutcome {
                                    request_id, expected_frontier, negative_evidence_id, expected_review_revision_id, decision,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .reviewed_web_negative_outcome(
                                            request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                            engine_negative_decision(decision),
                                        )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebCompetingChoices { expected_frontier, expected_group_revision_id } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let selection = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .web_competing_choices(expected_frontier, expected_group_revision_id))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::CompetingChoices { selection: selection.map(map_competing_detail) }
                                }
                                HumanReadRequest::WebCompetingOutcome {
                                    request_id, expected_frontier, expected_group_revision_id, chosen_attempt_id,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .reviewed_web_competing_outcome(
                                            request_id, expected_frontier, expected_group_revision_id, chosen_attempt_id,
                                        )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebProcedureSuspendOutcome { request_id, expected_frontier, expected_revision_id } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .reviewed_web_procedure_suspend_outcome(request_id, expected_frontier, expected_revision_id))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebMarkNewAttemptAvailability {
                                    expected_frontier, expected_attempt_revision_id,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let available = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .web_mark_new_attempt_available(expected_frontier, expected_attempt_revision_id))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::MarkNewAttemptAvailability { available }
                                }
                                HumanReadRequest::WebMarkNewAttemptOutcome {
                                    request_id, expected_frontier, expected_attempt_revision_id,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.with_session_report(retained_read_report)
                                        .reviewed_web_mark_new_attempt_outcome(request_id, expected_frontier, expected_attempt_revision_id))
                                        .await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebSupportActionEligibility { expected_frontier, expected_validation_revision_id } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let (replace, deprecate) = Box::pin(human_governance.web_support_actions(
                                        expected_frontier, expected_validation_revision_id,
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::SupportActionEligibility { replace, deprecate }
                                }
                                HumanReadRequest::WebSupportReplacementOutcome {
                                    request_id: reviewed_id, expected_frontier, expected_validation_revision_id, support_revisions,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.reviewed_web_support_replacement_outcome(
                                        reviewed_id, expected_frontier, expected_validation_revision_id, &support_revisions,
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebSupportDeprecationOutcome {
                                    request_id, expected_frontier, expected_validation_revision_id,
                                } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.reviewed_web_support_deprecation_outcome(
                                        request_id, expected_frontier, expected_validation_revision_id,
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebAcceptanceOutcome { request_id, expected_frontier, review } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.acceptance().reviewed_web_outcome(
                                        &human_governance, request_id, expected_frontier,
                                        (review.proposal_id, review.expected_revision_id, &review.expected_digest), None,
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::WebProposalDispositionOutcome { request_id, expected_frontier, review, decision } => {
                                    if context.client_kind != ClientKind::Web { return Err(ErrorCode::Untrusted); }
                                    let outcome = Box::pin(human_governance.acceptance().web_disposition_outcome(
                                        &human_governance, request_id, expected_frontier,
                                        (review.proposal_id, review.expected_revision_id, &review.expected_digest), decision.waiting_on(),
                                    )).await.map_err(map_human_error)?;
                                    HumanGovernanceResponse::Action { result: map_human_action(outcome) }
                                }
                                HumanReadRequest::Diagnostics => {
                                    let (frontier, diagnostic) = human_governance
                                        .diagnostics(&config_snapshot, host_canary.current())
                                        .await
                                        .map_err(map_human_error)?;
                                    let registered_hosts = host_canary
                                        .registered_hosts()
                                        .into_iter()
                                        .map(|host| RegisteredHostInfo {
                                            host_id: host.host_id,
                                            label: host.label,
                                            wiring_verified: host.wiring_verified,
                                        })
                                        .collect();
                                    HumanGovernanceResponse::Diagnostics {
                                        frontier,
                                        diagnostics: Box::new(map_diagnostics(diagnostic)),
                                        registered_hosts,
                                    }
                                }
                                HumanReadRequest::RepositoryAccessOverview { after, limit } => {
                                    let overview = human_governance
                                        .repository_access_overview(after, limit)
                                        .await
                                        .map_err(map_human_error)?;
                                    let items = overview
                                        .items
                                        .into_iter()
                                        .map(|item| RepositoryAccessEntry {
                                            repository_id: item.repository_id,
                                            repository_revision: item.repository_revision,
                                            display_name: item.display_name,
                                            user_disabled: item.user_disabled,
                                            trust_revoked: item.trust_revoked,
                                            read_allowed: item.read_allowed,
                                            purged: item.purged,
                                            revalidated_inventory_ref: item.revalidated_inventory_ref,
                                            worktrees: item
                                                .worktrees
                                                .into_iter()
                                                .map(|wt| RepositoryAccessWorktree {
                                                    worktree_id: wt.worktree_id,
                                                    worktree_revision: wt.worktree_revision,
                                                    kind: wt.kind,
                                                    label: wt.label,
                                                    has_path: wt.has_path,
                                                })
                                                .collect(),
                                            latest_inventory_refs: item
                                                .latest_inventory_refs
                                                .into_iter()
                                                .map(|inv| RepositoryInventoryRef {
                                                    job_id: inv.job_id,
                                                    worktree_id: inv.worktree_id,
                                                    repository_revision: inv.repository_revision,
                                                    recorded_at_us: inv.recorded_at_us,
                                                })
                                                .collect(),
                                            active_inventory_jobs: item.active_inventory_jobs,
                                        })
                                        .collect();
                                    HumanGovernanceResponse::RepositoryAccessOverview {
                                        frontier: overview.frontier,
                                        items,
                                        next_cursor: overview.next_cursor,
                                    }
                                }
                                HumanReadRequest::ForgetPreview { target } => {
                                    let preview = human_governance
                                        .forget_preview(target)
                                        .await
                                        .map_err(map_human_error)?;
                                    HumanGovernanceResponse::ForgetPreview {
                                        frontier: preview.frontier,
                                        status: map_deletion_preview_status(preview.status),
                                        preview: preview
                                            .preview
                                            .map(|p| Box::new(map_forget_preview(p))),
                                        current_revision_ref: preview.current_revision_ref,
                                    }
                                }
                                HumanReadRequest::RepositoryPurgePreview {
                                    repository_id,
                                    expected_repository_revision,
                                } => {
                                    let preview = human_governance
                                        .repository_purge_preview(
                                            repository_id,
                                            expected_repository_revision,
                                        )
                                        .await
                                        .map_err(map_human_error)?;
                                    HumanGovernanceResponse::RepositoryPurgePreview {
                                        frontier: preview.frontier,
                                        status: map_deletion_preview_status(preview.status),
                                        preview: preview
                                            .preview
                                            .map(|p| Box::new(map_repository_purge_preview(p))),
                                        current_revision_ref: preview.current_revision_ref,
                                    }
                                }
                                HumanReadRequest::ExportDownload {
                                    export_id,
                                    file_name,
                                    offset,
                                    length,
                                } => {
                                    use evertrace_engine::HumanExportDownloadFailure as Fail;
                                    let result = human_governance
                                        .with_session_report(retained_read_report)
                                        .read_export_download(
                                            &export_id,
                                            file_name.as_deref(),
                                            offset,
                                            length,
                                        )
                                        .await
                                        .map_err(|failure| match failure {
                                            Fail::InvalidInput => ErrorCode::InvalidInput,
                                            Fail::NotFound => ErrorCode::NotFound,
                                            Fail::Denied => ErrorCode::Untrusted,
                                            Fail::Conflict => ErrorCode::Conflict,
                                            Fail::Limit => ErrorCode::ResourceExhausted,
                                            Fail::Corrupt => ErrorCode::StoreCorrupt,
                                            Fail::Io => ErrorCode::Internal,
                                        })?;
                                    HumanGovernanceResponse::ExportDownload {
                                        result: Box::new(HumanExportDownloadResult {
                                            export_id: result.export_id,
                                            files: result
                                                .files
                                                .into_iter()
                                                .map(|f| HumanExportFileEntry {
                                                    file_name: f.file_name,
                                                    size_bytes: f.size_bytes,
                                                })
                                                .collect(),
                                            file_name: result.file_name,
                                            offset: result.offset,
                                            total_bytes: result.total_bytes,
                                            data_base64: evertrace_protocol::dto::encode_base64(
                                                &result.bytes,
                                            ),
                                            has_more: result.has_more,
                                        }),
                                    }
                                }
                                HumanReadRequest::WebManagementOutcome { request_id: qid, query } => {
                                    let engine_query = match query {
                                        WebManagementOutcomeQuery::SessionImport { session_id, action } => {
                                            EngineWebOutcomeQuery::SessionImport { session_id, action }
                                        }
                                        WebManagementOutcomeQuery::RepositoryAccess {
                                            repository_id,
                                            expected_repository_revision,
                                            action,
                                        } => EngineWebOutcomeQuery::RepositoryAccess {
                                            repository_id,
                                            expected_repository_revision,
                                            action: map_repo_access_action(action),
                                        },
                                        WebManagementOutcomeQuery::ForgetObject {
                                            target,
                                            expected_deletion_generation,
                                        } => EngineWebOutcomeQuery::ForgetObject {
                                            target,
                                            expected_deletion_generation,
                                        },
                                        WebManagementOutcomeQuery::PurgeRepository {
                                            repository_id,
                                            expected_repository_revision,
                                            expected_deletion_generation,
                                        } => EngineWebOutcomeQuery::PurgeRepository {
                                            repository_id,
                                            expected_repository_revision,
                                            expected_deletion_generation,
                                        },
                                        WebManagementOutcomeQuery::MaintenanceJob { job_kind } => {
                                            EngineWebOutcomeQuery::MaintenanceJob { kind: job_kind }
                                        }
                                        WebManagementOutcomeQuery::Recovery {
                                            recovery_bundle_id,
                                            target_worktree_instance_id,
                                        } => EngineWebOutcomeQuery::Recovery {
                                            recovery_bundle_id,
                                            target_worktree_instance_id,
                                        },
                                        WebManagementOutcomeQuery::ConfigReload => {
                                            EngineWebOutcomeQuery::ConfigReload
                                        }
                                    };
                                    let outcome = human_governance
                                        .web_management_outcome(qid, engine_query)
                                        .await
                                        .map_err(map_human_error)?;
                                    HumanGovernanceResponse::WebManagementOutcome {
                                        result: Box::new(WebManagementOutcomeResult {
                                            status: outcome.status,
                                            current_revision_ref: outcome.current_revision_ref,
                                            audit_event_ref: outcome.audit_event_ref,
                                            reason: outcome.reason,
                                            job_id: outcome.job_id,
                                            job_status: outcome.job_status.map(map_human_job_state),
                                            job_terminal_reason: outcome
                                                .job_terminal_reason
                                                .map(map_human_job_terminal_reason),
                                            deletion_phase: outcome.deletion_phase,
                                            purge_stage: outcome.purge_stage,
                                            recovery_application_id: outcome.recovery_application_id,
                                            recovery_status: outcome.recovery_status,
                                            config_outcome: outcome
                                                .config_outcome
                                                .map(map_config_reload_outcome),
                                            config_source: outcome
                                                .config_source
                                                .map(map_config_reload_source),
                                            config_hash: outcome.config_hash,
                                        }),
                                    }
                                }
                                HumanReadRequest::Related {
                                    relation,
                                    source_stable_key,
                                    expected_source_revision_ref,
                                    expected_frontier,
                                    after,
                                    limit,
                                } => match human_governance
                                    .related(HumanRelatedRequest {
                                        relation: match relation {
                                            HumanRelationKind::ProposalEvidence => {
                                                EngineHumanRelationKind::ProposalEvidence
                                            }
                                            HumanRelationKind::SupportDependencies => {
                                                EngineHumanRelationKind::SupportDependencies
                                            }
                                        },
                                        source_stable_key: &source_stable_key,
                                        expected_source_revision_ref: &expected_source_revision_ref,
                                        expected_frontier,
                                        after: after.as_deref(),
                                        limit,
                                    })
                                    .await
                                    .map_err(map_human_error)?
                                {
                                    Ok(page) => map_human_page(page),
                                    Err((current_frontier, current_revision_ref)) => {
                                        HumanGovernanceResponse::Conflict {
                                            current_frontier,
                                            current_revision_ref,
                                        }
                                    }
                                },
                            },
                            HumanGovernanceRequest::Act {
                                expected_frontier,
                                action,
                            } => {
                                let outcome = match action {
                                    action @ (HumanActionRequest::WebCorrectAtom { .. } | HumanActionRequest::WebCreateAtom { .. }) => {
                                        let intent = match action {
                                            HumanActionRequest::WebCorrectAtom { intent } => HumanAtomAuthoring::Correct(*intent),
                                            HumanActionRequest::WebCreateAtom { intent } => HumanAtomAuthoring::Create(*intent),
                                            _ => unreachable!(),
                                        };
                                        Box::pin(human_governance.acceptance().submit_web_authoring(
                                            &human_governance, request_id, expected_frontier, intent,
                                        )).await
                                    }
                                    HumanActionRequest::WebAccept { review, atom_edit, procedure_edit, reauthorize, keep_core_atom } => Box::pin(
                                        accept_web_review(&human_governance, request_id, expected_frontier, review,
                                            web_edit_input(atom_edit.as_deref(), procedure_edit.as_deref()), reauthorize, keep_core_atom,
                                        )
                                    ).await,
                                    HumanActionRequest::WebProposalDisposition { review, decision } => Box::pin(dispose_web_review(
                                        &human_governance, request_id, expected_frontier, review, decision,
                                    )).await,
                                    HumanActionRequest::Proposal {
                                        proposal_id,
                                        expected_revision_id,
                                        expected_fingerprint,
                                        decision,
                                        edited_payload,
                                    } => {
                                        let decision = match (decision, edited_payload) {
                                            (ProposalHumanDecision::Accept, None) => {
                                                Ok(EngineHumanProposalDecision::Accept)
                                            }
                                            (
                                                ProposalHumanDecision::EditAndAccept,
                                                Some(payload),
                                            ) => Ok(EngineHumanProposalDecision::EditAndAccept(
                                                payload,
                                            )),
                                            (ProposalHumanDecision::Reauthorize, None) => {
                                                Ok(EngineHumanProposalDecision::Reauthorize)
                                            }
                                            (ProposalHumanDecision::MergeAndAccept, None) => {
                                                Ok(EngineHumanProposalDecision::MergeAndAccept)
                                            }
                                            (ProposalHumanDecision::Defer, None) => {
                                                Ok(EngineHumanProposalDecision::Defer)
                                            }
                                            (ProposalHumanDecision::Reject, None) => {
                                                Ok(EngineHumanProposalDecision::Reject)
                                            }
                                            _ => Err(HumanGovernanceError::InvalidInput),
                                        };
                                        match decision {
                                            Ok(decision) => {
                                                human_governance
                                                    .decide_proposal(
                                                        request_id,
                                                        expected_frontier,
                                                        proposal_id,
                                                        expected_revision_id,
                                                        &expected_fingerprint,
                                                        decision,
                                                    )
                                                    .await
                                            }
                                            Err(error) => Err(error),
                                        }
                                    }
                                    HumanActionRequest::NegativeReview {
                                        negative_evidence_id,
                                        expected_review_revision_id,
                                        decision,
                                    } => {
                                        human_governance.review_negative(
                                            request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                            engine_negative_decision(decision),
                                        ).await
                                    }
                                    HumanActionRequest::SupportReplacement {
                                        expected_validation_revision_id,
                                        edited_payload,
                                    } => {
                                        human_governance
                                            .submit_support_replacement(
                                                request_id,
                                                expected_frontier,
                                                expected_validation_revision_id,
                                                *edited_payload,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::WebNegativeRevision { negative_evidence_id, expected_review_revision_id } => Box::pin(
                                        human_governance.with_session_report(retained_read_report)
                                            .submit_web_negative(
                                                request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                                EngineHumanNegativeDecision::RequestRevision,
                                            )
                                    ).await,
                                    HumanActionRequest::WebNegativeReview { negative_evidence_id, expected_review_revision_id, decision } =>
                                        Box::pin(human_governance.with_session_report(retained_read_report).submit_web_negative(
                                            request_id, expected_frontier, negative_evidence_id, expected_review_revision_id,
                                            engine_negative_decision(decision),
                                        )).await,
                                    HumanActionRequest::WebProcedureSuspend { expected_revision_id } => Box::pin(
                                        human_governance.with_session_report(retained_read_report)
                                            .submit_web_procedure_suspend(request_id, expected_frontier, expected_revision_id)
                                    ).await,
                                    HumanActionRequest::WebSupportReplace { expected_validation_revision_id, support_revisions } => Box::pin(
                                        human_governance.submit_web_support_replacement(
                                            request_id, expected_frontier, expected_validation_revision_id, support_revisions,
                                        )
                                    ).await,
                                    HumanActionRequest::WebSupportDeprecate { expected_validation_revision_id, reason } => Box::pin(
                                        human_governance.submit_web_support_deprecate(
                                            request_id, expected_frontier, expected_validation_revision_id, reason,
                                        )
                                    ).await,
                                    HumanActionRequest::SupportDeprecate {
                                        expected_validation_revision_id,
                                        reason,
                                    } => {
                                        human_governance
                                            .submit_support_deprecate(
                                                request_id,
                                                expected_frontier,
                                                expected_validation_revision_id,
                                                reason,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::WebResolveCompeting { expected_group_revision_id, chosen_attempt_id } =>
                                        Box::pin(human_governance.with_session_report(retained_read_report)
                                            .submit_web_competing(
                                                request_id, expected_frontier, expected_group_revision_id, chosen_attempt_id,
                                            )
                                        ).await,
                                    HumanActionRequest::ResolveCompetingSelected {
                                        expected_group_revision_id,
                                        chosen_attempt_id,
                                    } => {
                                        human_governance
                                            .resolve_competing_selected(
                                                request_id,
                                                expected_frontier,
                                                expected_group_revision_id,
                                                chosen_attempt_id,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::WebMarkNewAttempt { expected_attempt_revision_id } => Box::pin(
                                        human_governance.with_session_report(retained_read_report)
                                            .submit_web_mark_new_attempt(request_id, expected_frontier, expected_attempt_revision_id)
                                    ).await,
                                    HumanActionRequest::MarkNewAttempt {
                                        expected_attempt_revision_id,
                                    } => {
                                        human_governance
                                            .mark_new_attempt(
                                                request_id,
                                                expected_frontier,
                                                expected_attempt_revision_id,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::ForgetObject {
                                        target,
                                        expected_revision_ids,
                                        expected_deletion_generation,
                                    } => {
                                        human_governance
                                            .forget_object(
                                                request_id,
                                                expected_frontier,
                                                target,
                                                expected_revision_ids,
                                                expected_deletion_generation,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::PurgeRepository {
                                        repository_id,
                                        repository_confirmation,
                                        expected_repository_revision,
                                        expected_deletion_generation,
                                    } => {
                                        human_governance
                                            .purge_repository(
                                                request_id,
                                                expected_frontier,
                                                repository_id,
                                                &repository_confirmation,
                                                expected_repository_revision,
                                                expected_deletion_generation,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::RepositoryAccess {
                                        repository_id, expected_repository_revision, action, worktree_id, inventory_ref,
                                    } => {
                                        human_governance.repository_access(request_id, expected_frontier,
                                            evertrace_engine::HumanRepositoryAccess {
                                                repository_id, expected_repository_revision, worktree_id, inventory_ref,
                                                action: map_repo_access_action(action),
                                            }).await
                                    }
                                    HumanActionRequest::CreateBackup => {
                                        human_governance
                                            .create_backup(request_id, expected_frontier)
                                            .await
                                    }
                                    HumanActionRequest::CollectGarbage => {
                                        human_governance.collect_garbage(request_id, expected_frontier).await
                                    }
                                    HumanActionRequest::VerifyBackup { backup_job_id } => {
                                        human_governance
                                            .verify_backup(
                                                request_id,
                                                expected_frontier,
                                                backup_job_id,
                                            )
                                            .await
                                    }
                                    HumanActionRequest::Unavailable { action } => {
                                        Ok(EngineHumanActionOutcome::Unavailable {
                                            reason: match action {
                                                evertrace_protocol::dto::HumanUnavailableAction::SupportGovernance =>
                                                    "support_governance_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::SegmentationCorrection =>
                                                    "segmentation_correction_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::LaneCorrection => "lane_correction_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::ResumeCorrection => "resume_correction_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::LineageCorrection =>
                                                    "lineage_correction_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::ForgetOrPurge => "forget_or_purge_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::ConfigurationWrite =>
                                                    "configuration_write_unavailable",
                                                evertrace_protocol::dto::HumanUnavailableAction::BackupRestoreOrGc => "offline_cli_or_future_s33",
                                            },
                                        })
                                    }
                                }
                                .map_err(map_human_error)?;
                                HumanGovernanceResponse::Action {
                                    result: map_human_action(outcome),
                                }
                            }
                        };
                        // Keep the shared human DTO contract authoritative for every client.
                        if !response.validate() { return Err(ErrorCode::Internal); }
                        Ok(Response::HumanGovernance(response))
                    }
                    ProtocolCommand::RecallCue(command) => {
                        if context.client_kind != ClientKind::Hook {
                            return Err(ErrorCode::Untrusted);
                        }
                        let outcome = match command {
                            RecallCueCommand::Authorize { snapshot } => {
                                recall_cue_service.authorize(&snapshot).await
                            }
                            RecallCueCommand::Outcome { snapshot, outcome } => {
                                recall_cue_service.outcome(&snapshot, outcome).await
                            }
                        }
                        .map_err(|_| ErrorCode::Untrusted)?;
                        Ok(Response::RecallCue(match outcome {
                            RecallCueOutcome::Authorized => RecallCueResponse::Authorized,
                            RecallCueOutcome::OutcomeAccepted => RecallCueResponse::OutcomeAccepted,
                        }))
                    }
                }
            }
        },
    )));
    let mut config_poll = tokio::time::interval(std::time::Duration::from_secs(1));
    config_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_watch_failure = None;
    let outcome: Result<(), Box<dyn std::error::Error>> = loop {
        tokio::select! {
            _ = config_poll.tick() => {
                match config_reload.watch_once().await {
                    Ok(Some(result)) => {
                        last_watch_failure = None;
                        match result.outcome {
                            evertrace_engine::ConfigReloadOutcome::Applied =>
                                tracing::info!(target: "evertrace_lifecycle", "configuration watch applied"),
                            evertrace_engine::ConfigReloadOutcome::RestartRequired =>
                                tracing::info!(target: "evertrace_lifecycle", "configuration watch restart required"),
                            _ => tracing::warn!(target: "evertrace_lifecycle", "configuration watch rejected"),
                        }
                        let next = (*session_import_wakeup_tx.borrow()).wrapping_add(1);
                        session_import_wakeup_tx.send_replace(next);
                    }
                    Err(evertrace_engine::ConfigReloadError::Stopped) => {
                        tracing::error!(target: "evertrace_lifecycle", "configuration watch stopped: uncertain commit");
                        let _ = shutdown_tx.send(true);
                    }
                    Err(error) => {
                        let kind = match error {
                            evertrace_engine::ConfigReloadError::Busy => "busy",
                            _ => "invalid",
                        };
                        if last_watch_failure != Some(kind) {
                            tracing::warn!(target: "evertrace_lifecycle", reason = kind, "configuration watch failed");
                        }
                        last_watch_failure = Some(kind);
                    }
                    Ok(None) => { last_watch_failure = None; },
                }
            }
            result = ingest_task.as_mut().expect("ingest task present") => {
                let _ = ingest_task.take();
                break match result {
                    Ok(Ok(())) => Err("ordinary ingest stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = task.as_mut().expect("server task present") => {
                let _ = task.take();
                break match result {
                    Ok(Ok(())) => Err("server stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = writer_task.as_mut().expect("writer task present") => {
                break match result {
                    Ok(Ok(())) => Err("writer stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = recall_worker.as_mut().expect("recall worker present") => {
                let _ = recall_worker.take();
                break match result {
                    Ok(()) => Err("recall worker stopped unexpectedly".into()),
                    Err(error) => Err(error.into()),
                };
            }
            result = background_scheduler_task
                .as_mut()
                .expect("background scheduler present") => {
                let _ = background_scheduler_task.take();
                break match result {
                    Ok(Ok(())) => Err("background scheduler stopped unexpectedly".into()),
                    Ok(Err(error)) => Err(error.into()),
                    Err(error) => Err(error.into()),
                };
            }
            Some(request) = backup_request_rx.recv() => {
                maintenance_active.store(true, Ordering::Release);
                let dispatch = Arc::clone(&dispatch_gate).write_owned().await;
                recovery_action_service.quiesce_and_drain().await;
                if let Some(handle) = recall_worker.take() {
                    handle.abort();
                    let _ = handle.await;
                }
                let result = match config_reload.backup_runtime(&runtime_snapshot).await {
                    Ok(runtime) => {
                        let Some(handle) = writer_handle.as_ref() else {
                            request.complete_fatal();
                            break Err("writer unavailable during backup".into());
                        };
                        handle.create_backup(
                        request.backup_job_id(),
                        config_path.clone(),
                        runtime,
                    )
                    .await.map_err(|_| ())
                    },
                    Err(_) => Err(()),
                };
                let result = match result {
                    Ok(result) => result,
                    Err(_) => {
                        request.complete_fatal();
                        drop(dispatch);
                        break Err("writer failed to reopen after backup".into());
                    }
                };
                let Some(handle) = writer_handle.as_ref() else {
                    request.complete_fatal();
                    break Err("writer unavailable after backup".into());
                };
                recall_worker = Some(spawn_recall_worker_with_config(
                    handle.clone(),
                    runtime_snapshot.as_ref().clone(),
                    data_dir.clone(),
                    Some(Arc::clone(&config_reload)),
                    Some(Arc::clone(&current_session_catalog_report)),
                ));
                if !recovery_action_service.resume_after_quiesce() {
                    maintenance_active.store(false, Ordering::Release);
                    drop(dispatch);
                    break Err("recovery action service failed to resume".into());
                }
                maintenance_active.store(false, Ordering::Release);
                drop(dispatch);
                request.complete(result);
            }
            signal = &mut shutdown_signal => {
                break signal.map_err(Into::into);
            }
        }
    };
    // One teardown for every terminal condition: stop admission everywhere,
    // drain or abort the current round of producers, then unconditionally stop
    // and join the writer before propagating the first saved error.
    let _ = shutdown_tx.send(true);
    let _ = session_import_shutdown_tx.send(true);
    if let Some(handle) = ingest_task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = background_scheduler_task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = recall_worker.take() {
        handle.abort();
        let _ = handle.await;
    }
    recovery_action_service.shutdown_and_drain().await;
    let writer_outcome = stop_writer(&mut writer_handle, &mut writer_task).await;
    outcome?;
    writer_outcome?;
    tracing::info!(target: "evertrace_lifecycle", "daemon stopped");
    Ok(())
}

/// Stop admission out-of-band, drain accepted requests and join exactly once.
async fn stop_writer(
    writer_handle: &mut Option<evertrace_engine::WriterHandle>,
    writer_task: &mut Option<evertrace_engine::WriterTask>,
) -> Result<(), evertrace_engine::WriterActorError> {
    drop(writer_handle.take());
    if let Some(task) = writer_task.take() {
        return task.shutdown_and_join().await;
    }
    Ok(())
}

const fn map_unsupported_reason(reason: EngineUnsupportedReason) -> RecoveryUnsupportedReason {
    match reason {
        EngineUnsupportedReason::UnsupportedApplicationKind => {
            RecoveryUnsupportedReason::UnsupportedApplicationKind
        }
        EngineUnsupportedReason::AmbiguousPatchContent => {
            RecoveryUnsupportedReason::AmbiguousPatchContent
        }
        EngineUnsupportedReason::UnsupportedPatchShape => {
            RecoveryUnsupportedReason::UnsupportedPatchShape
        }
        EngineUnsupportedReason::RedactedContent => RecoveryUnsupportedReason::RedactedContent,
        EngineUnsupportedReason::IncompleteBundle => RecoveryUnsupportedReason::IncompleteBundle,
        EngineUnsupportedReason::TargetUnavailable => RecoveryUnsupportedReason::TargetUnavailable,
        EngineUnsupportedReason::PatchPreflightFailed => {
            RecoveryUnsupportedReason::PatchPreflightFailed
        }
        EngineUnsupportedReason::PhysicalPreflightUnavailable => {
            RecoveryUnsupportedReason::PhysicalPreflightUnavailable
        }
        EngineUnsupportedReason::PhysicalPreflightRaced => {
            RecoveryUnsupportedReason::PhysicalPreflightRaced
        }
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

fn map_human_surface(surface: HumanSurface) -> EngineHumanSurface {
    match surface {
        HumanSurface::Inbox => EngineHumanSurface::Inbox,
        HumanSurface::Explorer => EngineHumanSurface::Explorer,
        HumanSurface::System => EngineHumanSurface::System,
    }
}

fn map_semantic_detail(
    detail: evertrace_engine::HumanSemanticDetail,
) -> evertrace_protocol::dto::HumanSemanticDetail {
    use evertrace_protocol::dto::HumanSemanticContent as Content;
    evertrace_protocol::dto::HumanSemanticDetail {
        object_ref: detail.object_ref,
        revision_ref: detail.revision_ref,
        preview: detail.preview,
        original_bytes: detail.original_bytes,
        state: detail.state,
        content: detail.content.map(|content| match content {
            evertrace_engine::HumanSemanticContent::Digest(value) => Content::Digest(value),
            evertrace_engine::HumanSemanticContent::Atom(value) => Content::Atom(value),
            evertrace_engine::HumanSemanticContent::Procedure(value) => Content::Procedure(value),
            evertrace_engine::HumanSemanticContent::CoreMembership(value) => {
                Content::CoreMembership(value)
            }
        }),
    }
}

use evertrace_protocol::dto::{
    HumanContentState, RevisionId, RevisionProposal, RevisionProposalId, WebAcceptanceIntent,
    WebAtomEdit, WebProcedureEdit, WebProcedureEditPreview, WebProposalEdit,
};

fn web_edit_input<'a>(
    atom: Option<&'a WebAtomEdit>,
    procedure: Option<&'a WebProcedureEdit>,
) -> Option<WebProposalEdit<'a>> {
    atom.map(WebProposalEdit::Atom)
        .or_else(|| procedure.map(WebProposalEdit::Procedure))
}

async fn resolve_web_edit(
    service: &HumanGovernanceService,
    proposal: &RevisionProposal,
    frontier: u64,
    edit: WebProposalEdit<'_>,
) -> Result<Option<WebAcceptanceIntent>, HumanGovernanceError> {
    match edit {
        WebProposalEdit::Atom(edit) => Ok(WebAcceptanceIntent::for_atom_edit(
            proposal,
            frontier,
            Box::new(edit.clone()),
        )),
        WebProposalEdit::Procedure(edit) => {
            let Some(draft) = edit.edited_draft(proposal) else {
                return Ok(None);
            };
            let Some(coverage) = service
                .web_procedure_edit_coverage(proposal, &draft, frontier)
                .await?
            else {
                return Ok(None);
            };
            Ok(WebAcceptanceIntent::for_procedure_edit(
                proposal,
                frontier,
                Box::new(edit.clone()),
                &coverage,
            ))
        }
    }
}

#[derive(Default)]
struct WebReview {
    stable_key: Option<String>,
    restricted: Option<(HumanProposalMetadata, HumanContentState)>,
    review: Option<HumanProposalReview>,
    base: Option<evertrace_protocol::dto::HumanSemanticDetail>,
    core_anchor: Option<Box<evertrace_protocol::dto::HumanSemanticDetail>>,
    digest: Option<String>,
    accept: Option<WebAcceptanceIntent>,
    can_keep_core_atom: bool,
    can_edit: bool,
    can_dispose: bool,
}

async fn prepare_web_review(
    service: &HumanGovernanceService,
    id: RevisionProposalId,
    revision: RevisionId,
    expected_frontier: u64,
    expected_digest: Option<&str>,
    include_metadata: bool,
) -> Result<Result<(u64, WebReview), u64>, HumanGovernanceError> {
    use evertrace_protocol::dto::{web_disposition_available, web_review_confirmation};

    let (frontier, selected) = match Box::pin(service.web_proposal_review(
        id,
        revision,
        expected_frontier,
        include_metadata,
    ))
    .await?
    {
        Ok(value) => value,
        Err(frontier) => return Ok(Err(frontier)),
    };
    if expected_digest.is_some() && frontier != expected_frontier {
        return Ok(Err(frontier));
    }
    let base = selected.base.map(map_semantic_detail);
    let core_anchor = selected.core_anchor.map(map_semantic_detail);
    let mut result = WebReview {
        stable_key: selected.stable_key,
        restricted: selected
            .restricted
            .map(|(summary, state)| (map_proposal_metadata(summary), state)),
        review: selected.review.map(map_proposal_review),
        ..WebReview::default()
    };
    if let Some(review) = &result.review {
        let proposal = &review.proposal;
        if let Some((digest, intent)) =
            web_review_confirmation(review, base.as_ref(), frontier, core_anchor.as_ref())
        {
            if expected_digest.is_some_and(|expected| expected != digest) {
                return Ok(Err(frontier));
            }
            result.digest = Some(digest);
            if selected.acceptance_current {
                result.accept = intent;
                result.can_keep_core_atom =
                    WebAcceptanceIntent::core_conflict_digest(proposal, frontier).is_some();
            }
        }
        result.can_edit = selected.base_current
            && review.plain_accept_eligible
            && review.reauthorization.is_none()
            && (WebAtomEdit::available(proposal) || WebProcedureEdit::draft(proposal).is_some());
        result.can_dispose =
            selected.base_current && web_disposition_available(review, base.as_ref());
    }
    if include_metadata {
        result.base = base;
        result.core_anchor = core_anchor.map(Box::new);
    }
    Ok(Ok((frontier, result)))
}

async fn read_proposal_review(
    service: &HumanGovernanceService,
    id: RevisionProposalId,
    revision: RevisionId,
    frontier: u64,
    expected_digest: Option<&str>,
    edit: Option<WebProposalEdit<'_>>,
) -> Result<HumanGovernanceResponse, HumanGovernanceError> {
    let (frontier, mut selected) = match Box::pin(prepare_web_review(
        service,
        id,
        revision,
        frontier,
        expected_digest,
        true,
    ))
    .await?
    {
        Ok(value) => value,
        Err(current_frontier) => {
            return Ok(HumanGovernanceResponse::Conflict {
                current_frontier,
                current_revision_ref: None,
            });
        }
    };
    let mut atom_edit_preview = None;
    let mut procedure_edit_preview = None;
    if let Some(edit) = edit {
        let review = selected
            .review
            .as_ref()
            .filter(|_| selected.can_edit)
            .ok_or(HumanGovernanceError::InvalidInput)?;
        let proposal = &review.proposal;
        let intent = Box::pin(resolve_web_edit(service, proposal, frontier, edit))
            .await?
            .ok_or(HumanGovernanceError::InvalidInput)?;
        selected.digest = Some(intent.digest_hex());
        match edit {
            WebProposalEdit::Atom(edit) => {
                let draft = edit
                    .edited_draft(proposal)
                    .ok_or(HumanGovernanceError::Store)?;
                atom_edit_preview = Some(Box::new(draft));
            }
            WebProposalEdit::Procedure(edit) => {
                let draft = edit
                    .edited_draft(proposal)
                    .ok_or(HumanGovernanceError::Store)?;
                let coverage = *intent
                    .procedure_coverage
                    .ok_or(HumanGovernanceError::Store)?;
                procedure_edit_preview =
                    Some(Box::new(WebProcedureEditPreview { draft, coverage }));
            }
        }
    }
    let web_accept_available =
        edit.is_none() && (selected.accept.is_some() || selected.can_keep_core_atom);
    let web_support_repair = web_accept_available
        && selected.review.as_ref().is_some_and(|review| {
            review.proposal.atom_support_replacement().is_some()
                || review.proposal.procedure_support_replacement().is_some()
        });
    let (restricted_proposal, content_state) = match selected.restricted {
        Some((summary, state)) => (Some(Box::new(summary)), state),
        None if selected.review.is_some() => (None, HumanContentState::Ready),
        None => (None, HumanContentState::Missing),
    };
    Ok(HumanGovernanceResponse::ProposalReview {
        frontier,
        stable_key: selected.stable_key,
        content_state,
        restricted_proposal,
        review: selected.review.map(Box::new),
        proposal_base: selected.base.map(Box::new),
        web_support_repair,
        web_disposition_available: edit.is_none() && selected.can_dispose,
        confirmation_digest: selected.digest,
        web_accept_available,
        web_edit_available: selected.can_edit,
        atom_edit_preview,
        core_anchor: selected.core_anchor,
        procedure_edit_preview,
    })
}

async fn accept_web_review(
    service: &HumanGovernanceService,
    request_id: evertrace_protocol::dto::RequestId,
    frontier: u64,
    review: evertrace_protocol::dto::ProposalConfirmation,
    edit: Option<WebProposalEdit<'_>>,
    reauthorize: bool,
    keep_core_atom: Option<evertrace_protocol::dto::RevisionId>,
) -> Result<EngineHumanActionOutcome, HumanGovernanceError> {
    let acceptance = service.acceptance();
    let (id, revision, digest) = (
        review.proposal_id,
        review.expected_revision_id,
        review.expected_digest,
    );
    if let EngineHumanActionOutcome::Applied {
        current_revision_ref,
        ..
    } = Box::pin(acceptance.reviewed_web_outcome(
        service,
        request_id,
        frontier,
        (id, revision, &digest),
        Some((edit, reauthorize, keep_core_atom)),
    ))
    .await?
    {
        return Ok(EngineHumanActionOutcome::NoDelta {
            current_revision_ref,
        });
    }
    let conflict = || EngineHumanActionOutcome::Conflict {
        current_revision_ref: None,
    };
    let unavailable = || EngineHumanActionOutcome::Unavailable {
        reason: "web_acceptance_unavailable_for_proposal",
    };
    let (current_frontier, selected) = match Box::pin(prepare_web_review(
        service,
        id,
        revision,
        frontier,
        edit.is_none().then_some(digest.as_str()),
        false,
    ))
    .await?
    {
        Ok(value) => value,
        Err(_) => return Ok(conflict()),
    };
    if current_frontier != frontier {
        return Ok(conflict());
    }
    let Some(review) = selected.review else {
        return Ok(unavailable());
    };
    let proposal = &review.proposal;
    let intent = if let Some(edit) = edit {
        if !selected.can_edit {
            return Ok(unavailable());
        }
        let Some(intent) = Box::pin(resolve_web_edit(service, proposal, frontier, edit))
            .await?
            .filter(|intent| intent.digest_hex() == digest)
        else {
            return Ok(conflict());
        };
        intent
    } else {
        if selected.accept.is_none() && !selected.can_keep_core_atom {
            return Ok(unavailable());
        }
        let intent = if let Some(keep) = keep_core_atom {
            WebAcceptanceIntent::for_core_conflict(proposal, frontier, keep)
                .filter(|intent| intent.digest_hex() == digest)
        } else {
            selected.accept
        };
        let Some(intent) = intent.filter(|intent| intent.reauthorization.is_some() == reauthorize)
        else {
            return Ok(EngineHumanActionOutcome::Unavailable {
                reason: "web_acceptance_action_does_not_match_review",
            });
        };
        intent
    };
    drop(review);
    Box::pin(acceptance.accept_reviewed_web(service, request_id, id, revision, intent)).await
}

async fn dispose_web_review(
    service: &HumanGovernanceService,
    request_id: evertrace_protocol::dto::RequestId,
    frontier: u64,
    review: evertrace_protocol::dto::ProposalConfirmation,
    decision: evertrace_protocol::dto::WebProposalDisposition,
) -> Result<EngineHumanActionOutcome, HumanGovernanceError> {
    let acceptance = service.acceptance();
    let (id, revision, digest) = (
        review.proposal_id,
        review.expected_revision_id,
        review.expected_digest.as_str(),
    );
    let lookup = || {
        acceptance.web_disposition_outcome(
            service,
            request_id,
            frontier,
            (id, revision, digest),
            decision.waiting_on(),
        )
    };
    let retry = |outcome| match outcome {
        EngineHumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } => Some(EngineHumanActionOutcome::NoDelta {
            current_revision_ref,
        }),
        _ => None,
    };
    if let Some(outcome) = retry(Box::pin(lookup()).await?) {
        return Ok(outcome);
    }
    let selected = Box::pin(prepare_web_review(
        service,
        id,
        revision,
        frontier,
        Some(digest),
        false,
    ))
    .await?;
    let outcome = match selected {
        Ok((_, selected)) if selected.can_dispose => {
            let review = selected.review.ok_or(HumanGovernanceError::Store)?;
            Box::pin(acceptance.dispose_reviewed_web(
                request_id,
                frontier,
                &review.proposal,
                digest,
                decision.waiting_on(),
            ))
            .await?
        }
        Err(_) => EngineHumanActionOutcome::Conflict {
            current_revision_ref: None,
        },
        _ => EngineHumanActionOutcome::Unavailable {
            reason: "web_disposition_unavailable_for_proposal",
        },
    };
    if matches!(outcome, EngineHumanActionOutcome::Conflict { .. })
        && let Some(committed) = retry(Box::pin(lookup()).await?)
    {
        return Ok(committed);
    }
    Ok(outcome)
}

fn map_competing_detail(detail: EngineHumanCompetingDetail) -> HumanCompetingDetail {
    HumanCompetingDetail {
        expected_group_revision_id: detail.expected_group_revision_id,
        eligible_attempt_ids: detail.eligible_attempt_ids,
    }
}

fn map_human_page(page: evertrace_engine::HumanPage) -> HumanGovernanceResponse {
    HumanGovernanceResponse::Snapshot {
        diagnostics: page
            .diagnostics
            .map(|value| Box::new(map_diagnostics(value))),
        frontier: page.frontier,
        status: match page.status {
            evertrace_engine::HumanSnapshotStatus::Ready => HumanSnapshotStatus::Ready,
            evertrace_engine::HumanSnapshotStatus::Degraded => HumanSnapshotStatus::Degraded,
        },
        degraded_reasons: page
            .degraded_reasons
            .into_iter()
            .map(|reason| match reason {
                evertrace_engine::HumanDegradedReason::CurrentJobFailed => {
                    HumanDegradedReason::CurrentJobFailed
                }
            })
            .collect(),
        items: map_human_items(page.items),
        next_cursor: page.next_cursor,
    }
}

fn map_human_items(items: Vec<evertrace_engine::HumanSummary>) -> Vec<HumanSnapshotItem> {
    items.into_iter().map(map_human_item).collect()
}

fn map_proposal_metadata(proposal: evertrace_engine::HumanProposalSummary) -> HumanProposalMetadata {
    HumanProposalMetadata {
        proposal_id: proposal.proposal_id,
        current_revision_id: proposal.current_revision_id,
        fingerprint: proposal.fingerprint,
        target_kind: proposal.target_kind,
        target_id: proposal.target_id,
        operation: proposal.operation,
        base_revision_id: proposal.base_revision_id,
        source_cohort_refs: proposal.source_cohort_refs,
        eligibility: proposal.eligibility,
        status: proposal.status,
    }
}

fn map_proposal_review(review: evertrace_engine::HumanProposalReview) -> HumanProposalReview {
    HumanProposalReview {
        proposal: review.proposal,
        plain_accept_eligible: review.plain_accept_eligible,
        merge_and_accept_eligible: review.merge_and_accept_eligible,
        reauthorization: review.reauthorization,
        capability_coverage: review.capability_coverage,
    }
}

fn map_human_item(item: evertrace_engine::HumanSummary) -> HumanSnapshotItem {
    HumanSnapshotItem {
                reading_preview: item.reading_preview.map(|value| evertrace_protocol::dto::HumanMemoryPreview {
                    state: value.state, title: value.title, excerpt: value.excerpt,
                    origin: value.origin, truncated: value.truncated,
                }),
                semantic_detail: item.semantic_detail.map(map_semantic_detail),
                proposal_base: item.proposal_base.map(map_semantic_detail),
                item_kind: if item.proposal.is_some() {
                    HumanItemKind::RevisionProposal
                } else {
                    HumanItemKind::Generic
                },
                proposal: item.proposal.map(map_proposal_metadata),
                proposal_review: item.proposal_review.map(map_proposal_review),
                support_detail: item.support_detail.map(
                    |EngineHumanSupportDetail {
                         support_contract_revision_id,
                         successor_ref,
                         validation_revision_id,
                         state,
                         dependency_generation,
                         provenance_degraded,
                         threshold,
                         support_revision_refs,
                         authorization_revision_refs,
                         surviving_support_refs,
                         invalid_or_missing_refs,
                         trigger_refs,
                         initial_replacement_payload,
                         deprecate_available,
                     }| HumanSupportDetail {
                        support_contract_revision_id,
                        successor_ref,
                        validation_revision_id,
                        state,
                        dependency_generation,
                        provenance_degraded,
                        threshold,
                        support_revision_refs,
                        authorization_revision_refs,
                        surviving_support_refs,
                        invalid_or_missing_refs,
                        trigger_refs,
                        initial_replacement_payload,
                        deprecate_available,
                    },
                ),
                competing_detail: item.competing_detail.map(map_competing_detail),
                forget_preview: item.forget_preview.map(|p| Box::new(map_forget_preview(*p))),
                repository_purge_preview: item
                    .repository_purge_preview
                    .map(|p| Box::new(map_repository_purge_preview(*p))),
                negative_review: item
                    .negative_review
                    .map(|review| HumanNegativeReviewMetadata {
                        negative_evidence_id: review.negative_evidence_id,
                        current_review_revision_id: review.current_review_revision_id,
                        status: review.status,
                        available_decisions: review
                            .available_decisions
                            .into_iter()
                            .map(map_negative_decision)
                            .collect(),
                    }),
                system_detail: item.system_detail.map(|detail| match detail {
                    EngineHumanSystemDetail::Repository {
                        repository_id, repository_revision, user_disabled, trust_revoked, revalidated_inventory_ref, worktree_id,
                    } => HumanSystemDetail::Repository {
                        repository_id, repository_revision, user_disabled, trust_revoked, revalidated_inventory_ref, worktree_id,
                    },
                    EngineHumanSystemDetail::CapabilityInventory {
                        job_id, repository_id, repository_revision, worktree_id, cwd, state, source_count, signature_count,
                        unobserved_source_count, unknown_contract_count, asset_names,
                    } => HumanSystemDetail::CapabilityInventory {
                        job_id, repository_id, repository_revision, worktree_id, cwd, state, source_count, signature_count,
                        unobserved_source_count, unknown_contract_count, asset_names,
                    },
                    EngineHumanSystemDetail::SessionImport {
                        session_id, source_instance_id, body_state, access, workspace, repository_read_restrictions,
                    } => HumanSystemDetail::SessionImport {
                        session_id, source_instance_id, body_state, access, workspace, repository_read_restrictions,
                    },
                    EngineHumanSystemDetail::Job { detail } => {
                        let EngineHumanJobDetail {
                            native_history_cleanup_availability,
                            job_id,
                            target_revision,
                            target_watermark,
                            target_generation,
                            job_kind,
                            algorithm_revision,
                            model_id,
                            priority,
                            state,
                            attempt,
                            backoff_until_us,
                            lease_until_us,
                            config_hash,
                            budget,
                            terminal_reason,
                            terminal_result_ref,
                            backup_summary,
                            gc_report,
                        } = *detail;
                        HumanSystemDetail::Job {
                            detail: Box::new(HumanJobDetail {
                                native_history_cleanup_availability: native_history_cleanup_availability.map(
                                    |availability| match availability {
                                        evertrace_engine::HumanNativeHistoryCleanupAvailability::ExternalReaderExclusionUnverified => {
                                            evertrace_protocol::dto::HumanNativeHistoryCleanupAvailability::ExternalReaderExclusionUnverified
                                        }
                                    },
                                ),
                                job_id,
                                target_revision,
                                target_watermark,
                                target_generation,
                                job_kind,
                                algorithm_revision,
                                model_id,
                                priority,
                                state: map_human_job_state(state),
                                attempt,
                                backoff_until_us,
                                lease_until_us,
                                config_hash,
                                budget: HumanJobBudget {
                                    max_items: budget.max_items,
                                    max_bytes: budget.max_bytes,
                                    max_input_tokens: budget.max_input_tokens,
                                    max_output_tokens: budget.max_output_tokens,
                                    max_calls: budget.max_calls,
                                    max_wall_time_ms: budget.max_wall_time_ms,
                                },
                                terminal_reason: terminal_reason.map(map_human_job_terminal_reason),
                                terminal_result_ref,
                                backup_summary: backup_summary.map(map_human_backup_summary),
                                gc_summary: gc_report.map(|report| evertrace_protocol::dto::HumanGcSummary {
                                    examined_files: report.examined_files as u32,
                                    marked_candidates: report.marked_candidates as u32,
                                    deleted_count: report.deleted_count() as u32,
                                    deleted_bytes: report.deleted_bytes(),
                                    unknown_count: report.unknown_count() as u32,
                                    mark_watermark: report.mark_watermark,
                                    sweep_watermark: report.sweep_watermark,
                                    checksum: report.checksum,
                                    conservative_prune: report.conservative_prune.into_iter().map(|result| {
                                        evertrace_protocol::dto::HumanConservativePruneResult {
                                            table: result.table, bytes_removed: result.bytes_removed, old_versions: result.old_versions,
                                        }
                                    }).collect(),
                                }),
                            }),
                        }
                    }
                    EngineHumanSystemDetail::Config {
                        config_version,
                        effective_config_hash,
                        reload,
                    } => HumanSystemDetail::Config {
                        config_version,
                        effective_config_hash,
                        reload: reload.map(|detail| evertrace_protocol::dto::ConfigReloadAudit {
                            previous_config_hash: detail.previous_config_hash,
                            actor: detail.actor,
                            source: map_config_reload_source(detail.source),
                            outcome: map_config_reload_outcome(detail.outcome),
                        }),
                    },
                }),
                stable_key: item.stable_key,
                row_class: map_human_row_class(item.row_class),
                family: map_human_object_family(item.family),
                category: map_human_item_category(item.category),
                object_kind: item.object_kind,
                object_ref: item.object_ref,
                revision_ref: item.revision_ref,
                lifecycle: item.lifecycle,
                epistemic: item.epistemic,
                authority: item.authority,
                publication_state: item.publication_state,
                support_state: item.support_state,
                scope_ref: item.scope_ref,
                native_event_time_us: item.native_event_time_us,
                source_event_seq: item.source_event_seq,
            }
}

fn map_repo_access_action(
    value: RepositoryAccessAction,
) -> evertrace_engine::HumanRepositoryAccessAction {
    match value {
        RepositoryAccessAction::Disable => evertrace_engine::HumanRepositoryAccessAction::Disable,
        RepositoryAccessAction::Enable => evertrace_engine::HumanRepositoryAccessAction::Enable,
        RepositoryAccessAction::Rescan => evertrace_engine::HumanRepositoryAccessAction::Rescan,
    }
}

fn map_deletion_preview_status(
    value: evertrace_engine::DeletionPreviewStatus,
) -> DeletionPreviewStatus {
    match value {
        evertrace_engine::DeletionPreviewStatus::Available => DeletionPreviewStatus::Available,
        evertrace_engine::DeletionPreviewStatus::NoDelta => DeletionPreviewStatus::NoDelta,
        evertrace_engine::DeletionPreviewStatus::Unavailable => DeletionPreviewStatus::Unavailable,
    }
}

fn map_forget_preview(preview: EngineHumanForgetPreview) -> HumanForgetPreview {
    HumanForgetPreview {
        target: preview.target,
        current_revision_id: preview.current_revision_id,
        exact_revision_ids: preview.exact_revision_ids,
        deletion_generation: preview.deletion_generation,
        shared_source_count: preview.shared_source_count,
        suppressed_source_count: preview.suppressed_source_count,
        suppression_ref_count: preview.suppression_ref_count,
        downstream_support_revalidation_count: preview.downstream_support_revalidation_count,
        dependent_procedure_review_hold_count: preview.dependent_procedure_review_hold_count,
    }
}

fn map_repository_purge_preview(
    preview: EngineHumanRepositoryPurgePreview,
) -> HumanRepositoryPurgePreview {
    HumanRepositoryPurgePreview {
        repository_id: preview.repository_id,
        repository_revision: preview.repository_revision,
        deletion_generation: preview.deletion_generation,
        planned_exclusive_cas_count: preview.planned_exclusive_cas_count,
        shared_cas_retained_count: preview.shared_cas_retained_count,
        repository_derived_global_dependency_count: preview
            .repository_derived_global_dependency_count,
        affected_session_count: preview.affected_session_count,
        affected_evidence_receipt_capture_count: preview.affected_evidence_receipt_capture_count,
        affected_work_count: preview.affected_work_count,
        affected_atom_count: preview.affected_atom_count,
        affected_procedure_count: preview.affected_procedure_count,
        affected_experiment_run_count: preview.affected_experiment_run_count,
        affected_result_evidence_count: preview.affected_result_evidence_count,
        affected_artifact_count: preview.affected_artifact_count,
        affected_recovery_count: preview.affected_recovery_count,
        affected_recall_derived_count: preview.affected_recall_derived_count,
        relationship_only_count: preview.relationship_only_count,
        estimated_reclaimable_bytes: preview.estimated_reclaimable_bytes,
        blockers: preview.blockers,
        downstream_support_revalidation_count: preview.downstream_support_revalidation_count,
        dependent_procedure_review_hold_count: preview.dependent_procedure_review_hold_count,
    }
}

fn map_human_job_state(value: EngineHumanJobState) -> HumanJobState {
    match value {
        EngineHumanJobState::Queued => HumanJobState::Queued,
        EngineHumanJobState::Leased => HumanJobState::Leased,
        EngineHumanJobState::Succeeded => HumanJobState::Succeeded,
        EngineHumanJobState::Failed => HumanJobState::Failed,
    }
}

fn map_human_job_terminal_reason(value: EngineHumanJobTerminalReason) -> HumanJobTerminalReason {
    match value {
        EngineHumanJobTerminalReason::Completed => HumanJobTerminalReason::Completed,
        EngineHumanJobTerminalReason::StaleGeneration => HumanJobTerminalReason::StaleGeneration,
        EngineHumanJobTerminalReason::BudgetExhausted => HumanJobTerminalReason::BudgetExhausted,
        EngineHumanJobTerminalReason::SourceUnavailable => HumanJobTerminalReason::SourceUnavailable,
        EngineHumanJobTerminalReason::Unsupported => HumanJobTerminalReason::Unsupported,
        EngineHumanJobTerminalReason::SourceReplaced => HumanJobTerminalReason::SourceReplaced,
        EngineHumanJobTerminalReason::Revoked => HumanJobTerminalReason::Revoked,
        EngineHumanJobTerminalReason::IntegrityFailure => HumanJobTerminalReason::IntegrityFailure,
    }
}

fn map_config_reload_source(
    value: evertrace_engine::ConfigReloadSource,
) -> evertrace_protocol::dto::ConfigReloadSource {
    match value {
        evertrace_engine::ConfigReloadSource::Startup => {
            evertrace_protocol::dto::ConfigReloadSource::Startup
        }
        evertrace_engine::ConfigReloadSource::Watcher => {
            evertrace_protocol::dto::ConfigReloadSource::Watcher
        }
        evertrace_engine::ConfigReloadSource::Cli => evertrace_protocol::dto::ConfigReloadSource::Cli,
        evertrace_engine::ConfigReloadSource::Tui => evertrace_protocol::dto::ConfigReloadSource::Tui,
        evertrace_engine::ConfigReloadSource::Web => evertrace_protocol::dto::ConfigReloadSource::Web,
    }
}

fn map_config_reload_outcome(
    value: evertrace_engine::ConfigReloadOutcome,
) -> evertrace_protocol::dto::ConfigReloadOutcome {
    match value {
        evertrace_engine::ConfigReloadOutcome::Prepared => {
            evertrace_protocol::dto::ConfigReloadOutcome::Prepared
        }
        evertrace_engine::ConfigReloadOutcome::Applied => {
            evertrace_protocol::dto::ConfigReloadOutcome::Applied
        }
        evertrace_engine::ConfigReloadOutcome::Rejected => {
            evertrace_protocol::dto::ConfigReloadOutcome::Rejected
        }
        evertrace_engine::ConfigReloadOutcome::RestartRequired => {
            evertrace_protocol::dto::ConfigReloadOutcome::RestartRequired
        }
    }
}

fn map_diagnostics(
    value: evertrace_engine::HumanDiagnostics,
) -> evertrace_protocol::dto::HumanDiagnostics {
    use evertrace_engine::HumanDiagnosticState as S;
    use evertrace_protocol::dto::{
        HumanDiagnosticCheck, HumanDiagnosticState as T, HumanDiagnostics, HumanTableDiagnostic,
    };
    HumanDiagnostics {
        config_version: value.config_version,
        algorithm_revision: value.algorithm_revision,
        config_hash: value.config_hash,
        observed_at_us: value.observed_at_us,
        tables: value
            .tables
            .into_iter()
            .map(|table| HumanTableDiagnostic {
                schema_matches: table.schema_matches,
                version: table.version,
                checkpoint: table.checkpoint,
            })
            .collect(),
        checks: value
            .checks
            .into_iter()
            .map(|check| HumanDiagnosticCheck {
                name: check.name.to_owned(),
                state: match check.state {
                    S::Checked => T::Checked,
                    S::Unavailable => T::Unavailable,
                    S::Inconsistent => T::Inconsistent,
                    S::NotChecked => T::NotChecked,
                    S::NotRun => T::NotRun,
                    S::Disabled => T::Disabled,
                    S::Exhausted => T::Exhausted,
                    S::Historical => T::Historical,
                },
                count: check.count,
                limit: check.limit,
            })
            .collect(),
        host: value.host.map(map_host_canary),
    }
}

fn map_human_backup_summary(value: EngineHumanBackupSummary) -> HumanBackupSummary {
    let table = |state: evertrace_engine::HumanBackupTableState| HumanBackupTableState {
        version: state.version,
        frontier: state.frontier,
    };
    HumanBackupSummary {
        frontier: value.frontier,
        journal: table(value.journal),
        objects: table(value.objects),
        relations: value.relations.map(table),
        search: value.search.map(table),
        committed_source_watermark_count: value.committed_source_watermark_count,
        spool_source_watermark_count: value.spool_source_watermark_count,
        live_cas_count: value.live_cas_count,
        spool_cas_count: value.spool_cas_count,
        spool_file_count: value.spool_file_count,
        spool_generation_count: value.spool_generation_count,
        normal_spool_frame_count: value.normal_spool_frame_count,
        isolated_spool_frame_count: value.isolated_spool_frame_count,
        emergency_gap_count: value.emergency_gap_count,
        quarantine_count: value.quarantine_count,
        runtime_outbox_watermark: value.runtime_outbox_watermark,
        index_generation: value.index_generation,
        compiler_watermark: value.compiler_watermark,
        effective_config_hash: value.effective_config_hash,
        runtime_generation: value.runtime_generation,
        hook_current_generation: value.hook_current_generation,
        hook_retained_generations: value.hook_retained_generations,
        hook_pin_count: value.hook_pin_count,
        session_pinned_hook_artifact_count: value.session_pinned_hook_artifact_count,
        object_deletion_generation: value.object_deletion_generation,
        repository_purge_generation: value.repository_purge_generation,
        file_count: value.file_count,
        total_bytes: value.total_bytes,
        required_space_bytes: value.required_space_bytes,
        available_space_bytes_at_preflight: value.available_space_bytes_at_preflight,
        validation_result: match value.validation_result {
            EngineHumanBackupValidationResult::VerifiedBeforePublish => {
                HumanBackupValidationResult::VerifiedBeforePublish
            }
            EngineHumanBackupValidationResult::VerifyJobPassed => {
                HumanBackupValidationResult::VerifyJobPassed
            }
        },
    }
}

fn map_human_row_class(value: EngineHumanRowClass) -> HumanRowClass {
    match value {
        EngineHumanRowClass::Object => HumanRowClass::Object,
        EngineHumanRowClass::Runtime => HumanRowClass::Runtime,
        EngineHumanRowClass::Projection => HumanRowClass::Projection,
    }
}

fn map_human_object_family(value: EngineHumanObjectFamily) -> HumanObjectFamily {
    match value {
        EngineHumanObjectFamily::Evidence => HumanObjectFamily::Evidence,
        EngineHumanObjectFamily::Work => HumanObjectFamily::Work,
        EngineHumanObjectFamily::Atom => HumanObjectFamily::Atom,
        EngineHumanObjectFamily::Procedure => HumanObjectFamily::Procedure,
        EngineHumanObjectFamily::RevisionProposal => HumanObjectFamily::RevisionProposal,
        EngineHumanObjectFamily::Runtime => HumanObjectFamily::Runtime,
        EngineHumanObjectFamily::Projection => HumanObjectFamily::Projection,
    }
}

fn map_human_item_category(value: EngineHumanItemCategory) -> HumanItemCategory {
    match value {
        EngineHumanItemCategory::Proposal => HumanItemCategory::Proposal,
        EngineHumanItemCategory::ProposalRevision => HumanItemCategory::ProposalRevision,
        EngineHumanItemCategory::Support => HumanItemCategory::Support,
        EngineHumanItemCategory::NegativeReview => HumanItemCategory::NegativeReview,
        EngineHumanItemCategory::SegmentationCorrection => {
            HumanItemCategory::SegmentationCorrection
        }
        EngineHumanItemCategory::RecoveryCorrection => HumanItemCategory::RecoveryCorrection,
        EngineHumanItemCategory::Assignment => HumanItemCategory::Assignment,
        EngineHumanItemCategory::CompetingResolution => HumanItemCategory::CompetingResolution,
        EngineHumanItemCategory::AttemptResume => HumanItemCategory::AttemptResume,
        EngineHumanItemCategory::LaneLifecycle => HumanItemCategory::LaneLifecycle,
        EngineHumanItemCategory::CaptureIntegrity => HumanItemCategory::CaptureIntegrity,
        EngineHumanItemCategory::WorktreeLineage => HumanItemCategory::WorktreeLineage,
        EngineHumanItemCategory::ReviewHold => HumanItemCategory::ReviewHold,
        EngineHumanItemCategory::Repository => HumanItemCategory::Repository,
        EngineHumanItemCategory::Work => HumanItemCategory::Work,
        EngineHumanItemCategory::Semantic => HumanItemCategory::Semantic,
        EngineHumanItemCategory::Procedure => HumanItemCategory::Procedure,
        EngineHumanItemCategory::Research => HumanItemCategory::Research,
        EngineHumanItemCategory::RecoveryEvidence => HumanItemCategory::RecoveryEvidence,
        EngineHumanItemCategory::Evidence => HumanItemCategory::Evidence,
        EngineHumanItemCategory::Runtime => HumanItemCategory::Runtime,
        EngineHumanItemCategory::Projection => HumanItemCategory::Projection,
        EngineHumanItemCategory::SessionImport => HumanItemCategory::SessionImport,
        EngineHumanItemCategory::SemanticDerivation => HumanItemCategory::SemanticDerivation,
    }
}

fn engine_negative_decision(decision: NegativeReviewDecision) -> EngineHumanNegativeDecision {
    match decision {
        NegativeReviewDecision::ResolveAsIneffective => EngineHumanNegativeDecision::ResolveAsIneffective,
        NegativeReviewDecision::DismissAttribution => EngineHumanNegativeDecision::DismissAttribution,
        NegativeReviewDecision::ConfirmHarm => EngineHumanNegativeDecision::ConfirmHarm,
        NegativeReviewDecision::RequestRevision => EngineHumanNegativeDecision::RequestRevision,
    }
}

fn map_negative_decision(decision: EngineHumanNegativeDecision) -> NegativeReviewDecision {
    match decision {
        EngineHumanNegativeDecision::ResolveAsIneffective => {
            NegativeReviewDecision::ResolveAsIneffective
        }
        EngineHumanNegativeDecision::DismissAttribution => {
            NegativeReviewDecision::DismissAttribution
        }
        EngineHumanNegativeDecision::ConfirmHarm => NegativeReviewDecision::ConfirmHarm,
        EngineHumanNegativeDecision::RequestRevision => NegativeReviewDecision::RequestRevision,
    }
}

fn map_human_action(outcome: EngineHumanActionOutcome) -> HumanActionResult {
    match outcome {
        EngineHumanActionOutcome::Applied {
            current_revision_ref,
            audit_event_ref,
        } => HumanActionResult {
            status: HumanActionStatus::Applied,
            current_revision_ref: Some(current_revision_ref),
            audit_event_ref: Some(audit_event_ref),
            reason: None,
        },
        EngineHumanActionOutcome::NoDelta {
            current_revision_ref,
        } => HumanActionResult {
            status: HumanActionStatus::NoDelta,
            current_revision_ref: Some(current_revision_ref),
            audit_event_ref: None,
            reason: None,
        },
        EngineHumanActionOutcome::Conflict {
            current_revision_ref,
        } => HumanActionResult {
            status: HumanActionStatus::Conflict,
            current_revision_ref,
            audit_event_ref: None,
            reason: Some("optimistic_conflict".into()),
        },
        EngineHumanActionOutcome::Unknown => HumanActionResult {
            status: HumanActionStatus::Unknown,
            current_revision_ref: None,
            audit_event_ref: None,
            reason: None,
        },
        EngineHumanActionOutcome::Unavailable { reason } => HumanActionResult {
            status: HumanActionStatus::Unavailable,
            current_revision_ref: None,
            audit_event_ref: None,
            reason: Some(reason.into()),
        },
    }
}

fn map_human_error(error: HumanGovernanceError) -> ErrorCode {
    match error {
        HumanGovernanceError::InvalidInput => ErrorCode::InvalidInput,
        HumanGovernanceError::Store => ErrorCode::Internal,
    }
}

struct StartupArgs {
    config: Option<PathBuf>,
    maintenance: bool,
    candidate: Option<(String, u64)>,
}

impl StartupArgs {
    fn parse() -> Result<Self, &'static str> {
        let mut values = env::args_os().skip(1);
        let mut config = None;
        let mut maintenance = false;
        let mut candidate = None;
        while let Some(value) = values.next() {
            if value == "--config" && config.is_none() {
                config = Some(PathBuf::from(
                    values.next().ok_or("--config requires a path")?,
                ));
            } else if value == "--candidate-check" && candidate.is_none() {
                let id = values
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or("candidate id required")?;
                let generation = values
                    .next()
                    .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
                    .filter(|value| *value > 0)
                    .ok_or("candidate generation required")?;
                if id.len() > 128 {
                    return Err("invalid candidate id");
                }
                candidate = Some((id, generation));
            } else if value == "--maintenance" && !maintenance {
                maintenance = true;
            } else {
                return Err("usage: evertraced [--config PATH] [--maintenance]");
            }
        }
        if candidate.is_some() && (maintenance || config.is_none()) {
            return Err("candidate requires explicit config and normal runtime");
        }
        Ok(Self {
            config,
            maintenance,
            candidate,
        })
    }
}

fn config_path(explicit: Option<PathBuf>) -> Result<PathBuf, &'static str> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = env::var_os("EVERTRACE_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    default_config_path().ok_or("HOME unavailable for default EverTrace configuration")
}

fn default_config_path() -> Option<PathBuf> {
    env::var_os("HOME").map(|home| PathBuf::from(home).join(".evertrace/config.toml"))
}

fn wait_for_signal()
-> Result<impl std::future::Future<Output = Result<(), std::io::Error>>, std::io::Error> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(async move {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = interrupt.recv() => Ok(()),
                _ = terminate.recv() => Ok(()),
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    })
}

#[cfg(all(test, unix))]
mod shutdown_tests {
    #[tokio::test]
    async fn termination_is_retained_while_another_branch_is_awaiting() {
        let mut delivered =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        let interrupted_select = super::wait_for_signal().unwrap();
        drop(interrupted_select);
        assert!(
            std::process::Command::new("/usr/bin/kill")
                .args(["-TERM", &std::process::id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        delivered.recv().await.unwrap();
        // Re-registering after a selected branch finishes cannot recover TERM.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                super::wait_for_signal().unwrap(),
            )
            .await
            .is_err()
        );
        let signal = super::wait_for_signal().unwrap();
        // A maintenance branch can await without polling the signal future.
        // Its registered receiver must retain TERM throughout that interval.
        assert!(
            std::process::Command::new("/usr/bin/kill")
                .args(["-TERM", &std::process::id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        delivered.recv().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), signal)
            .await
            .expect("TERM received during maintenance must not be lost")
            .unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}
