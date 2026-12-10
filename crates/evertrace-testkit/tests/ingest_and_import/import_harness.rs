use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    config::{DreamingConfig, LlmConfig, SessionSegmentationConfig},
    evidence::SourceReceipt,
    ids::RequestId,
};
use evertrace_engine::{
    BackgroundScheduler, SessionImportBudget, SessionImportWorker, SynthesisPlanner, WriterHandle,
    WriterTask, open_writer,
    session_import::{
        SessionCatalogService, SessionImportAdminAction, SessionImportAdminOutcome,
        SessionImportAdminService, SessionImportServiceError,
    },
    spawn_writer,
};
use evertrace_store::{
    CurrentFacts, EpisodeCurrentView, JournalPayload, ProjectionSnapshot, SessionImportCurrentView,
};
use tempfile::TempDir;
use tokio::sync::RwLock;

pub(super) fn new_private_tempdir() -> TempDir {
    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    temp
}

pub(super) fn mkdir_mode(path: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

pub(super) fn init_git_repo(path: &Path) {
    mkdir_mode(path, 0o755);
    evertrace_testkit::git::init_repo(path);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

pub(super) fn append_lines(path: &Path, lines: &[String]) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

pub(super) async fn run_import_to_completion(
    worker: &SessionImportWorker,
    source_key: &str,
    max_records: usize,
) {
    let mut completed = false;
    for _ in 0..32 {
        let progress = worker
            .process_checkpoint(
                source_key,
                SessionImportBudget {
                    max_bytes: 256 * 1024,
                    max_records,
                    max_work_time: Duration::from_millis(500),
                },
            )
            .await
            .unwrap();
        if progress.completed {
            completed = true;
            break;
        }
    }
    assert!(completed, "import did not complete for {source_key}");
}

pub(super) async fn run_scheduler_to_idle(scheduler: &BackgroundScheduler) {
    for _ in 0..8 {
        let progress = scheduler.run_once().await.unwrap();
        if progress.completed == 0 && !progress.retryable {
            break;
        }
    }
}

pub(super) fn segmentation_scheduler(
    handle: &WriterHandle,
    catalog: &SessionCatalogService,
    worker: &SessionImportWorker,
    report: &Arc<RwLock<Option<CodexCapabilities>>>,
    runtime: RuntimeSnapshot,
    batch_messages: u16,
) -> BackgroundScheduler {
    BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(report),
        runtime,
        SynthesisPlanner::new(LlmConfig {
            enabled: false,
            ..Default::default()
        }),
        DreamingConfig::default(),
    )
    .with_segmentation(SessionSegmentationConfig {
        batch_messages,
        max_buffer_messages: batch_messages,
        ..Default::default()
    })
}

pub(super) fn receipts_for_source(
    snapshot: &ProjectionSnapshot,
    source_instance: &str,
) -> Vec<SourceReceipt> {
    let mut receipts = snapshot
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str() == source_instance =>
                {
                    Some(*receipt)
                }
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    receipts.sort_by_key(|receipt| receipt.source_sequence);
    receipts
}

pub(super) fn surface_texts_for_source(
    snapshot: &ProjectionSnapshot,
    source_instance: &str,
) -> Vec<String> {
    let facts = CurrentFacts::try_from(snapshot.clone()).unwrap();
    receipts_for_source(snapshot, source_instance)
        .into_iter()
        .filter_map(|receipt| {
            facts
                .evidence_surface(receipt.source_observation_id)
                .map(|(surface, _)| surface.protected_text.clone())
        })
        .collect()
}

pub(super) struct SessionImportHarness {
    root: PathBuf,
    config: [u8; 32],
    handle: WriterHandle,
    pub(super) catalog: SessionCatalogService,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    pub(super) admin: SessionImportAdminService,
    pub(super) worker: SessionImportWorker,
    task: WriterTask,
}

impl SessionImportHarness {
    pub(super) async fn open(root: &Path, config: [u8; 32], observed: CodexCapabilities) -> Self {
        let writer = open_writer(&root.join("data")).await.unwrap();
        let (handle, task) = spawn_writer(writer, 32).unwrap();
        let catalog = SessionCatalogService::new(handle.clone(), config);
        let report = Arc::new(RwLock::new(Some(observed)));
        let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), config);
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let runtime = evertrace_testkit::harness::runtime_snapshot_with_spool(root, config);
        let worker =
            SessionImportWorker::new(handle.clone(), runtime, Arc::clone(&report)).unwrap();
        Self {
            root: root.to_path_buf(),
            config,
            handle,
            catalog,
            report,
            admin,
            worker,
            task,
        }
    }

    pub(super) async fn observe_live(
        &self,
        report: &CodexCapabilities,
        session_id: &str,
        transcript: &Path,
        tag: &str,
    ) -> bool {
        self.catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                report,
                session_id,
                transcript.to_str().unwrap(),
                tag,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    }

    pub(super) async fn queue_import(
        &self,
        session_id: &str,
        occurred_at_us: i64,
    ) -> Result<SessionImportAdminOutcome, SessionImportServiceError> {
        self.admin
            .handle(
                RequestId::new_v7(),
                session_id,
                SessionImportAdminAction::QueueImport,
                occurred_at_us,
            )
            .await
    }

    pub(super) async fn snapshot(&self) -> ProjectionSnapshot {
        self.handle.project().await.unwrap()
    }

    pub(super) async fn import_view(&self) -> SessionImportCurrentView {
        SessionImportCurrentView::from_snapshot(&self.snapshot().await).unwrap()
    }

    pub(super) async fn import_all(&self, source_key: &str) {
        run_import_to_completion(&self.worker, source_key, 16).await;
    }

    pub(super) async fn drain_queued(
        &self,
        max_rounds: usize,
        budget: SessionImportBudget,
        context: &str,
    ) {
        for round in 1..=max_rounds {
            let (_, retryable) = self.worker.process_queued_once(4, budget).await.unwrap();
            if !retryable {
                return;
            }
            assert!(round < max_rounds, "{context}");
        }
    }

    pub(super) async fn run_segmentation(
        &self,
        batch_messages: u16,
    ) -> (ProjectionSnapshot, EpisodeCurrentView) {
        let runtime =
            evertrace_testkit::harness::runtime_snapshot_with_spool(&self.root, self.config);
        let scheduler = segmentation_scheduler(
            &self.handle,
            &self.catalog,
            &self.worker,
            &self.report,
            runtime,
            batch_messages,
        );
        run_scheduler_to_idle(&scheduler).await;
        drop(scheduler);
        let snapshot = self.snapshot().await;
        let episodes = EpisodeCurrentView::from_snapshot(&snapshot).unwrap();
        (snapshot, episodes)
    }

    pub(super) async fn shutdown(self) {
        let Self {
            handle,
            catalog,
            admin,
            worker,
            task,
            ..
        } = self;
        drop(worker);
        drop(admin);
        drop(catalog);
        drop(handle);
        task.await.unwrap().unwrap();
    }
}
