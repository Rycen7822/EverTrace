#![deny(unsafe_code)]
#![deny(warnings)]

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(unsafe_code)]
mod process_tuning {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    const JEMALLOC_CONF_BYTES: &[u8; 70] =
        b"background_thread:true,narenas:2,dirty_decay_ms:2000,muzzy_decay_ms:0\0";

    // SAFETY: `tikv-jemalloc-sys` builds jemalloc with `--with-jemalloc-prefix=_rjem_`,
    // declaring a weak `const char *_rjem_malloc_conf` pointer read once on allocator
    // initialization before `_RJEM_MALLOC_CONF` is merged left-to-right. `&'static [u8; 70]`
    // has the thin-pointer ABI of `const char *` and points to a static, immutable,
    // NUL-terminated ASCII string for the process lifetime.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[unsafe(export_name = "_rjem_malloc_conf")]
    #[used]
    pub static MALLOC_CONF: &[u8; 70] = JEMALLOC_CONF_BYTES;
}

mod dispatch;
mod mcp_output;
mod server;

use std::{
    env, fs,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use evertrace_engine::{
    BackgroundScheduler, EngineService, McpActionService, McpBindingAuthority, RecallCueService,
    RecoveryActionService, RecoveryBarrierService, RuntimeMode, SessionImportWorker,
    open_writer_with_options,
    recall::spawn_recall_worker_with_config,
    session_import::{SessionCatalogService, SessionImportAdminService},
    spawn_writer,
};
use evertrace_protocol::{LocalServer, ServerOptions, resolve_data_dir};
use tokio::sync::{RwLock, mpsc, watch};
use tracing_subscriber::{Layer, layer::SubscriberExt};

use server::{DaemonServices, RuntimeHandles, handle_command, run_event_loop};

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

fn tokio_worker_threads() -> usize {
    env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get().clamp(2, 4))
                .unwrap_or(2)
        })
}

fn main() {
    let mut arguments = env::args_os().skip(1);
    if arguments.next().as_deref() == Some(std::ffi::OsStr::new("--version"))
        && arguments.next().is_none()
    {
        println!("evertraced {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(tokio_worker_threads())
        .max_blocking_threads(8)
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("evertraced: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = runtime.block_on(run()) {
        eprintln!("evertraced: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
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
    let home = env::var_os("HOME").map(PathBuf::from);
    let data_dir = resolve_data_dir(&engine.data_dir(), home.as_deref(), |name| {
        env::var_os(name)
    })?;
    let shutdown_signal = wait_for_signal()?;
    tokio::pin!(shutdown_signal);
    let mut writer = open_writer_with_options(
        &data_dir,
        evertrace_store::StoreOpenOptions {
            verify_journal: args.verify_journal,
        },
    )
    .await?;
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

    let startup = async {
        let handle = writer_handle.as_ref().ok_or("writer unavailable")?;
        let config_reload = Arc::new(evertrace_engine::ConfigReloadService::new(
            Arc::clone(&engine),
            handle.clone(),
            data_dir.clone(),
            std::path::absolute(&config_path)?,
        )?);
        let runtime_snapshot = config_reload.initialize_runtime().await?;
        evertrace_engine::initialize_runtime_spool(&runtime_snapshot)?;
        let mcp_bindings =
            McpBindingAuthority::from_device_key_dir(&runtime_snapshot.device_key_dir)?;
        let host_canary = evertrace_engine::HostCanaryService::new(
            handle.clone(),
            data_dir.clone(),
            std::path::absolute(&config_path)?,
            runtime_snapshot.effective_config_hash,
            mcp_bindings.clone(),
        );
        let initial_session_catalog_report = host_canary.bootstrap_registered_session_roots();
        let initial_wakeup = u64::from(initial_session_catalog_report.is_some());
        let current_session_catalog_report = Arc::new(RwLock::new(initial_session_catalog_report));
        let session_import_admin = SessionImportAdminService::new(
            handle.clone(),
            Arc::clone(&current_session_catalog_report),
            runtime_snapshot.effective_config_hash,
        );
        let session_catalog =
            SessionCatalogService::new(handle.clone(), runtime_snapshot.effective_config_hash);
        let session_import_worker = SessionImportWorker::new(
            handle.clone(),
            runtime_snapshot.clone(),
            Arc::clone(&current_session_catalog_report),
        )?;
        let (session_import_wakeup_tx, session_import_wakeup_rx) = watch::channel(initial_wakeup);
        let (session_import_shutdown_tx, session_import_shutdown_rx) = watch::channel(false);
        let (backup_request_tx, backup_request_rx) = mpsc::channel(1);
        let dispatch_gate = Arc::new(RwLock::new(()));
        let vitality = Arc::new(evertrace_store::VitalityStore::open(
            &data_dir,
            evertrace_store::store_file_identity(&data_dir)?,
            handle.sync_frontier().await?,
        )?);
        let scheduler = BackgroundScheduler::new(
            handle.clone(),
            session_catalog.clone(),
            session_import_worker,
            Arc::clone(&current_session_catalog_report),
            runtime_snapshot.clone(),
            engine.synthesis_planner(),
            engine.effective_config().config().dreaming.clone(),
        )
        .with_dispatch(Arc::clone(&dispatch_gate))
        .with_backup_requests(backup_request_tx)
        .with_inventory(evertrace_engine::jobs::InventoryWorker::new(
            handle.clone(),
            runtime_snapshot.clone(),
            mcp_bindings.clone(),
        ))
        .with_segmentation(engine.effective_config().config().segmentation.clone())
        .with_embedding(engine.effective_config().config().embedding.clone())
        .with_config(Arc::clone(&config_reload))
        .with_vitality(Arc::clone(&vitality));
        let mcp_service = McpActionService::open(
            mcp_bindings.clone(),
            &data_dir,
            handle.clone(),
            runtime_snapshot.clone(),
        )
        .await?
        .with_session_report(Arc::clone(&current_session_catalog_report))
        .with_vitality(Arc::clone(&vitality));
        let recovery_service =
            RecoveryBarrierService::new(runtime_snapshot.clone(), handle.clone());
        let recall_cue_service = RecallCueService::new(
            handle.clone(),
            runtime_snapshot.recall_cue_gate,
            runtime_snapshot.recall_cue_adapter_manifest_id.clone(),
            runtime_snapshot.generation,
            runtime_snapshot.effective_config_hash,
            &data_dir,
        )
        .with_session_report(Arc::clone(&current_session_catalog_report));
        let recovery_action_service = RecoveryActionService::new(
            runtime_snapshot.clone(),
            handle.clone(),
            recovery_service.mutation_fence(),
        )
        .with_session_report(Arc::clone(&current_session_catalog_report));
        recovery_service.reconcile_pending_on_startup().await?;
        let server = LocalServer::bind(&data_dir, ServerOptions::new(env!("CARGO_PKG_VERSION")))?;
        let ingestor = evertrace_engine::EvidenceIngestor::new(
            runtime_snapshot.clone(),
            handle.clone(),
            runtime_snapshot.effective_config_hash,
            "ordinary-hook-ingest-v1",
        )?
        .with_config(Arc::clone(&config_reload))
        .with_scheduler_wakeup(session_import_wakeup_tx.clone());
        Ok::<_, Box<dyn std::error::Error>>((
            config_reload,
            Arc::new(runtime_snapshot),
            current_session_catalog_report,
            session_catalog,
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
            vitality,
        ))
    }
    .await;

    let (
        config_reload,
        runtime_snapshot,
        current_session_catalog_report,
        session_catalog,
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
        vitality,
    ) = match startup {
        Ok(values) => values,
        Err(error) => {
            let _ = stop_writer(&mut writer_handle, &mut writer_task).await;
            return Err(error);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let maintenance_active = Arc::new(AtomicBool::new(false));
    let absolute_config_path = std::path::absolute(&config_path)?;
    let services = Arc::new(DaemonServices {
        config_path: absolute_config_path,
        data_dir: data_dir.clone(),
        browse_only: args.browse_only,
        engine: Arc::clone(&engine),
        config_reload: Arc::clone(&config_reload),
        shutdown: shutdown_tx.clone(),
        recovery_service,
        recovery_action_service: recovery_action_service.clone(),
        mcp_bindings,
        host_canary,
        mcp_service,
        recall_cue_service,
        session_catalog_report: Arc::clone(&current_session_catalog_report),
        session_catalog,
        session_import_admin,
        writer: writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
        runtime_snapshot: Arc::clone(&runtime_snapshot),
        session_import_wakeup: session_import_wakeup_tx.clone(),
        maintenance_active: Arc::clone(&maintenance_active),
        dispatch_gate: Arc::clone(&dispatch_gate),
        vitality: Some(Arc::clone(&vitality)),
        configured: std::sync::RwLock::new(None),
    });

    let (recall_worker, background_scheduler_task, ingest_task) = if args.browse_only {
        tracing::info!(
            target: "evertrace_lifecycle",
            "browse-only mode enabled; background scheduler, ingest, and recall workers paused"
        );
        (None, None, None)
    } else {
        (
            Some(spawn_recall_worker_with_config(
                writer_handle.as_ref().ok_or("writer unavailable")?.clone(),
                runtime_snapshot.as_ref().clone(),
                data_dir.clone(),
                Some(Arc::clone(&config_reload)),
                Some(Arc::clone(&current_session_catalog_report)),
            )),
            Some(tokio::spawn(
                scheduler.run(session_import_wakeup_rx, session_import_shutdown_rx),
            )),
            Some(tokio::spawn(ingestor.run(
                Arc::clone(&dispatch_gate),
                session_import_shutdown_tx.subscribe(),
            ))),
        )
    };
    let server_task = Some(tokio::spawn(server.run_dispatch_with_context(
        shutdown_rx,
        move |context, request_id, command| {
            handle_command(Arc::clone(&services), context, request_id, command)
        },
    )));

    let mut handles = RuntimeHandles {
        config_path,
        data_dir,
        browse_only: args.browse_only,
        config_reload,
        runtime_snapshot,
        current_session_catalog_report,
        recovery_action_service,
        maintenance_active,
        dispatch_gate,
        session_import_wakeup_tx,
        backup_request_rx,
        ingest_task,
        server_task,
        writer_handle,
        writer_task,
        recall_worker,
        background_scheduler_task,
        vitality: Some(vitality),
    };
    let outcome = run_event_loop(&mut handles, &mut shutdown_signal).await;

    let _ = shutdown_tx.send(true);
    let _ = session_import_shutdown_tx.send(true);
    if let Some(handle) = handles.ingest_task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = handles.background_scheduler_task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = handles.server_task.take() {
        let _ = handle.await;
    }
    if let Some(handle) = handles.recall_worker.take() {
        handle.abort();
        let _ = handle.await;
    }
    handles.recovery_action_service.shutdown_and_drain().await;
    if let Some(vitality) = handles.vitality.take() {
        vitality.shutdown();
    }
    let writer_outcome = stop_writer(&mut handles.writer_handle, &mut handles.writer_task).await;
    outcome?;
    writer_outcome?;
    tracing::info!(target: "evertrace_lifecycle", "daemon stopped");
    Ok(())
}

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

struct StartupArgs {
    config: Option<PathBuf>,
    maintenance: bool,
    browse_only: bool,
    verify_journal: bool,
}

impl StartupArgs {
    fn parse() -> Result<Self, &'static str> {
        let mut values = env::args_os().skip(1);
        let mut config = None;
        let mut maintenance = false;
        let mut browse_only = false;
        let mut verify_journal = false;
        while let Some(value) = values.next() {
            if value == "--config" && config.is_none() {
                config = Some(PathBuf::from(
                    values.next().ok_or("--config requires a path")?,
                ));
            } else if value == "--maintenance" && !maintenance {
                maintenance = true;
            } else if value == "--browse-only" && !browse_only {
                browse_only = true;
            } else if value == "--verify-journal" && !verify_journal {
                verify_journal = true;
            } else {
                return Err(
                    "usage: evertraced [--config PATH] [--maintenance] [--browse-only] [--verify-journal]",
                );
            }
        }
        Ok(Self {
            config,
            maintenance,
            browse_only,
            verify_journal,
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
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                super::wait_for_signal().unwrap(),
            )
            .await
            .is_err()
        );
        let signal = super::wait_for_signal().unwrap();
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
