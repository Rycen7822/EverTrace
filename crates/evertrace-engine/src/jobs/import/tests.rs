use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use evertrace_capture::{ConfinedFileIdentity, ConfinedRoot, DeviceKeyStore, RuntimeSnapshot};
use evertrace_domain::{
    evidence::{
        EvidenceSourceKind, ObservationRole, SourceRevision, SourceRevisionMode,
        UnsupportedRecordClassification,
    },
    ids::{CommandId, RepositoryId, RequestId, WorktreeId, WorktreeSnapshotId},
};
use evertrace_store::{
    EventScope, JobStatus, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    MetadataState, ProspectiveSourceOrigin, SessionAccessDecision, SessionBodyState,
    SessionImportContext, SessionImportCurrent, SessionImportEvent, SessionImportEventKind,
    SessionMetadata, SourceKind, WorkspaceResolutionKind,
};
use tokio::sync::RwLock;

use crate::{
    WriterHandle,
    session_import::{
        AGY_SOURCE_FORMAT, MAX_RECORD_BYTES, PI_SOURCE_FORMAT, SessionCatalogService,
        SessionImportAdminAction, SessionImportAdminService,
        test_support::{
            AgySessionFixture, TempTestDir, append_bytes, make_repo_instance, make_test_runtime,
            make_worktree_instance, make_worktree_snapshot, mkdir_tree_700, write_600,
        },
    },
};

use super::{
    ImportRangeKind, SessionImportBudget, SessionImportError, SessionImportProgress,
    SessionImportWorker,
    classify::{
        capture_input, classify_record, classify_record_for_format, is_coalesceable_session_noise,
    },
    closed_origin_manual_import_allowed, import_ranges,
    oversized::{
        MAX_EOF_OVERSIZED_SCANS, MAX_OVERSIZED_PI_RECORD_BYTES, OVERSIZED_TAIL_ANCHOR_BYTES,
        OversizedLineScan, OversizedScanState, scan_oversized_line_end,
    },
};

fn test_runtime(root: &std::path::Path) -> RuntimeSnapshot {
    RuntimeSnapshot {
        snapshot_version: evertrace_capture::RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: root.join("keys"),
        cas_dir: root.join("cas"),
        spool_dir: root.join("spool"),
        main_high_watermark_bytes: 2 << 20,
        main_low_watermark_bytes: 64 << 10,
        max_main_files: 16,
        emergency_slots: 2,
        effective_config_hash: [28; 32],
        recovery_gate: evertrace_capture::RecoveryGateMode::Disabled,
        recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
        recovery_preflight_timeout_ms: 250,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_last_receipt_recovers_terminal_after_cancel_without_duplicate_commit() {
    use crate::session_import::{
        SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
    };
    use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

    let root =
        std::env::temp_dir().join(format!("evertrace-import-terminal-{}", RequestId::new_v7()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let adapter = root.join("adapter");
    let dated = adapter.join("sessions/2026/08/30");
    fs::create_dir_all(&dated).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-00000000002a";
    let source = format!("session-rollout:{session}:{session}");
    let transcript = dated.join(format!("rollout-2026-08-30T00-00-00-{session}.jsonl"));
    let header = serde_json::json!({
        "timestamp":"2026-08-30T00:00:00Z",
        "type":"session_meta",
        "payload":{"id":session,"session_id":session,"originator":"codex_cli_rs","model_provider":"openai","cwd":"/non-repository","git":null}
    });
    let message = |id: &str| {
        serde_json::json!({
            "timestamp":"2026-08-30T00:00:01Z",
            "type":"event_msg",
            "payload":{"type":"item_completed","thread_id":session,"turn_id":id,
                "item":{"type":"UserMessage","id":id,
                    "content":[{"type":"text","text":format!("terminal handoff recovery {id}")}]}}
        })
    };
    let content = format!("{}\n{}\n{}\n", header, message("last-1"), message("last-2"));
    fs::write(&transcript, &content).unwrap();
    let report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "terminal-recovery-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            session,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();
    DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();

    let reached = Arc::new(tokio::sync::Notify::new());
    let mut worker =
        SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report)).unwrap();
    worker.terminal_handoff_pause = Some(Arc::clone(&reached));
    let running_worker = worker.clone();
    let budget = SessionImportBudget {
        max_bytes: 64 * 1024,
        max_records: 8,
        max_work_time: Duration::from_millis(250),
    };
    let running =
        tokio::spawn(async move { running_worker.process_checkpoint(&source, budget).await });
    tokio::time::timeout(Duration::from_secs(10), reached.notified())
        .await
        .expect("worker did not stop after its final durable receipt");
    assert!(
        !running.is_finished(),
        "terminal handoff pause must be in flight"
    );
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());

    let interrupted = writer
        .session_import_context(&format!("session-rollout:{session}:{session}"))
        .await
        .unwrap()
        .unwrap();
    let committed_watermark = interrupted.watermark.clone().unwrap();
    assert_eq!(committed_watermark.source_sequence, content.len() as u64);
    assert_eq!(interrupted.current.body_state, SessionBodyState::Importing);
    let leased = interrupted.job.as_ref().unwrap();
    assert_eq!(leased.state, JobStatus::Leased);
    assert!(leased.terminal.is_none());
    let interrupted_job_id = leased.job_id;
    let interrupted_attempt = leased.attempt;
    let lease_until_us = leased.lease_until_us.unwrap();
    let durable_payloads = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str()
                        == format!("session-rollout:{session}:{session}") =>
                {
                    Some(serde_json::to_string(&receipt).unwrap())
                }
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(durable_payloads.len(), 3);
    let synced_frontier = writer.sync_frontier().await.unwrap();
    assert!(synced_frontier >= interrupted.frontier);
    drop(admin);
    drop(catalog);
    drop(worker);
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    if lease_until_us > now {
        tokio::time::sleep(Duration::from_micros(
            (lease_until_us - now) as u64 + 100_000,
        ))
        .await;
    }
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let recovery_runtime = test_runtime(&root);
    evertrace_capture::DurableSpool::open(
        recovery_runtime.spool_dir.clone(),
        recovery_runtime.spool_limits().unwrap(),
    )
    .unwrap();
    let resumed_worker = SessionImportWorker::new(
        writer.clone(),
        recovery_runtime.clone(),
        Arc::clone(&report),
    )
    .unwrap();
    let recovery_catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let recovery_scheduler = crate::BackgroundScheduler::new(
        writer.clone(),
        recovery_catalog,
        resumed_worker.clone(),
        Arc::clone(&report),
        recovery_runtime,
        crate::SynthesisPlanner::new(evertrace_domain::config::LlmConfig {
            enabled: false,
            ..evertrace_domain::config::LlmConfig::default()
        }),
        evertrace_domain::config::DreamingConfig::default(),
    );
    let mut completed = false;
    for _ in 0..32 {
        recovery_scheduler.run_once().await.unwrap();
        let context = writer
            .session_import_context(&format!("session-rollout:{session}:{session}"))
            .await
            .unwrap()
            .unwrap();
        if context.current.body_state == SessionBodyState::Imported {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "restart must finish the durable terminal handoff"
    );
    let recovered = writer
        .session_import_context(&format!("session-rollout:{session}:{session}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.watermark, Some(committed_watermark));
    assert_eq!(recovered.current.body_state, SessionBodyState::Imported);
    let terminal = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .filter_map(|payload| match payload {
            JournalPayload::JobState(job) if job.job_id == interrupted_job_id => Some(job),
            _ => None,
        })
        .last()
        .expect("terminal job state is durable in the journal");
    assert_eq!(terminal.job_id, interrupted_job_id);
    assert!(terminal.attempt > interrupted_attempt);
    assert_eq!(terminal.state, JobStatus::Succeeded);
    assert!(terminal.lease_until_us.is_none());
    assert!(terminal.terminal.is_some());
    let recovered_project = writer.project().await.unwrap();
    let recovered_payloads = recovered_project
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str()
                        == format!("session-rollout:{session}:{session}") =>
                {
                    Some(serde_json::to_string(&receipt).unwrap())
                }
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(recovered_payloads, durable_payloads);
    let completed_frontier = recovered.frontier;
    let successful_job_events = recovered_project
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .filter(|payload| {
            matches!(payload, JournalPayload::JobState(job)
                if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
        })
        .count();
    assert_eq!(successful_job_events, 1);
    recovery_scheduler.run_once().await.unwrap();
    let idempotent_project = writer.project().await.unwrap();
    assert_eq!(idempotent_project.frontier, completed_frontier);
    assert_eq!(
        idempotent_project
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter(|payload| {
                matches!(payload, JournalPayload::JobState(job)
                    if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
            })
            .count(),
        successful_job_events
    );
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
    fs::remove_dir_all(&root).unwrap();
    fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_partial_last_receipt_recovers_terminal_after_cancel_without_duplicate_commit() {
    use crate::repository::{
        HostTrustDecision, ProbeLimits, RepositoryResolveInput, ResolutionKind, probe_repository,
        resolve_repository, resolve_repository_source_start,
    };
    use crate::session_import::SessionCatalogService;
    use evertrace_store::repository::RepositoryCurrentView;
    use std::{
        fs, io::Write as _, os::unix::fs::PermissionsExt, process::Command, time::SystemTime,
    };

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    let root =
        std::env::temp_dir().join(format!("evertrace-split-terminal-{}", RequestId::new_v7()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    git(&workspace, &["init", "-q", "-b", "main"]);
    git(
        &workspace,
        &["commit", "--allow-empty", "-qm", "split terminal"],
    );
    let workspace = fs::canonicalize(workspace).unwrap();
    let head = git(&workspace, &["rev-parse", "HEAD"]);
    let adapter = root.join("adapter");
    let dated = adapter.join("sessions/2026/10/06");
    fs::create_dir_all(&dated).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&dated, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(workspace.to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();

    let session = "019d0000-0000-7000-8000-00000000002c";
    let source = format!("session-rollout:{session}:{session}");
    let transcript = dated.join(format!("rollout-2026-10-06T00-00-01-{session}.jsonl"));
    let header = serde_json::json!({
        "timestamp":"2026-10-06T00:01:01Z",
        "type":"session_meta",
        "payload":{"id":session,"session_id":session,"cwd":workspace,"git":{"commit_hash":head}}
    });
    fs::write(&transcript, format!("{header}\n")).unwrap();

    let at = 1_791_244_801_000_000;
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let registration_evidence = probe_repository(
        &workspace,
        HostTrustDecision::Trusted,
        &["register:split-terminal-recovery".into()],
        at - 1_000_000,
        &ProbeLimits::default(),
        &[],
        &[],
    )
    .unwrap();
    let registration = resolve_repository(&RepositoryResolveInput {
        view: &RepositoryCurrentView::default(),
        evidence: &registration_evidence,
        derived_from_hint: None,
    })
    .unwrap();
    assert_eq!(registration.kind, Some(ResolutionKind::Create));
    writer
        .commit(
            registration
                .journal_command(at - 1_000_000, [28; 32], "split-terminal-registration")
                .unwrap()
                .unwrap(),
            at - 1_000_000,
        )
        .await
        .unwrap();
    let repository_view =
        RepositoryCurrentView::from_snapshot(&writer.project().await.unwrap()).unwrap();
    let source_evidence = probe_repository(
        &workspace,
        HostTrustDecision::Trusted,
        std::slice::from_ref(&source),
        at,
        &ProbeLimits::default(),
        &repository_view.known_admin_paths(),
        &[],
    )
    .unwrap();
    let source_start = resolve_repository_source_start(
        &RepositoryResolveInput {
            view: &repository_view,
            evidence: &source_evidence,
            derived_from_hint: None,
        },
        &source,
    )
    .unwrap();
    assert_eq!(source_start.kind, Some(ResolutionKind::Successor));
    writer
        .commit_if_frontier(
            source_start
                .journal_command(at, [28; 32], "split-terminal-source-start")
                .unwrap()
                .unwrap(),
            at,
            repository_view.frontier,
        )
        .await
        .unwrap();

    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let catalog_report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "split-terminal-catalog",
        None,
    )
    .unwrap();
    catalog.refresh(&catalog_report).await.unwrap();
    let observation_request = RequestId::new_v7();
    let observation_ref = format!("native_session_source_observation:{observation_request}");
    let observation_deadline = Instant::now() + Duration::from_secs(2);
    let source_report = crate::repository::observe_session_source_report(
        transcript.to_str().unwrap(),
        session,
        None,
        &observation_ref,
        observation_deadline,
    )
    .unwrap();
    assert!(
        catalog
            .observe_native_session_source(
                observation_request,
                &source_report,
                session,
                transcript.to_str().unwrap(),
                &observation_ref,
                observation_deadline,
            )
            .await
            .unwrap()
    );
    let report = Arc::new(RwLock::new(Some(source_report.clone())));
    let started = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    let origin = started
        .current
        .metadata
        .prospective_origin
        .as_ref()
        .unwrap();
    let fence = origin.record_start.unwrap();
    assert!(!origin.closed);
    assert_eq!(origin.observed_end, fence);
    assert_eq!(started.current.access_decision, None);
    assert_eq!(
        started.current.metadata.workspace_resolution_kind,
        evertrace_store::WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(started.watermark, None);

    let suffix = ["split-last-1", "split-last-2"]
        .map(|id| {
            serde_json::json!({
                "timestamp":"2026-10-06T00:01:02Z",
                "type":"event_msg",
                "payload":{"type":"item_completed","thread_id":session,"turn_id":id,
                    "item":{"type":"UserMessage","id":id,"content":[{"type":"text","text":format!("split recovery {id}")}]},
                    "completed_at_ms":1_791_244_862_000_i64}
            })
            .to_string()
        })
        .join("\n");
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&transcript)
        .unwrap();
    writeln!(file, "{suffix}").unwrap();
    drop(file);
    let end = fs::metadata(&transcript).unwrap().len();
    assert!(catalog.refresh_active(&source_report).await.unwrap() > 0);
    let queued = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(queued.current.access_decision, None);
    assert_eq!(queued.job.as_ref().unwrap().state, JobStatus::Queued);
    assert_eq!(queued.current.body_state, SessionBodyState::Queued);

    DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();
    let reached = Arc::new(tokio::sync::Notify::new());
    let mut worker =
        SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report)).unwrap();
    worker.terminal_handoff_pause = Some(Arc::clone(&reached));
    let running_worker = worker.clone();
    let budget = SessionImportBudget {
        max_bytes: 64 * 1024,
        max_records: 8,
        max_work_time: Duration::from_millis(250),
    };
    let running_source = source.clone();
    let running = tokio::spawn(async move {
        for _ in 0..16 {
            let progress = running_worker
                .process_checkpoint(&running_source, budget)
                .await?;
            if progress.completed {
                return Ok(progress);
            }
            tokio::task::yield_now().await;
        }
        Err(SessionImportError::Budget)
    });
    if tokio::time::timeout(Duration::from_secs(10), reached.notified())
        .await
        .is_err()
    {
        let context = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        let result = if running.is_finished() {
            Some(format!("{:?}", running.await))
        } else {
            None
        };
        panic!(
            "split terminal pause missing: worker={result:?} body={:?} job={:?} watermark={:?} origin={:?}",
            context.current.body_state,
            context.job,
            context.watermark,
            context.current.metadata.prospective_origin
        );
    }
    assert!(!running.is_finished(), "terminal handoff must be paused");
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());

    let interrupted = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    let committed_watermark = interrupted.watermark.clone().unwrap();
    assert_eq!(committed_watermark.source_sequence, end);
    assert_eq!(
        committed_watermark
            .earlier_prefix
            .as_ref()
            .map(|prefix| prefix.through_byte),
        Some(0)
    );
    assert_eq!(interrupted.current.body_state, SessionBodyState::Importing);
    assert_eq!(interrupted.current.access_decision, None);
    let leased = interrupted.job.as_ref().unwrap();
    assert_eq!(leased.state, JobStatus::Leased);
    assert!(leased.terminal.is_none());
    let interrupted_job_id = leased.job_id;
    let interrupted_attempt = leased.attempt;
    let lease_until_us = leased.lease_until_us.unwrap();
    let durable_payloads = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str() == source =>
                {
                    Some(serde_json::to_string(&receipt).unwrap())
                }
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(
        durable_payloads.len(),
        3,
        "all records from byte 0 commit without skipping prefix"
    );
    let synced_frontier = writer.sync_frontier().await.unwrap();
    assert!(synced_frontier >= interrupted.frontier);
    drop(catalog);
    drop(worker);
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    if lease_until_us > now {
        tokio::time::sleep(Duration::from_micros(
            (lease_until_us - now) as u64 + 100_000,
        ))
        .await;
    }
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let recovery_runtime = test_runtime(&root);
    evertrace_capture::DurableSpool::open(
        recovery_runtime.spool_dir.clone(),
        recovery_runtime.spool_limits().unwrap(),
    )
    .unwrap();
    let resumed_worker = SessionImportWorker::new(
        writer.clone(),
        recovery_runtime.clone(),
        Arc::clone(&report),
    )
    .unwrap();
    let recovery_catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let recovery_scheduler = crate::BackgroundScheduler::new(
        writer.clone(),
        recovery_catalog,
        resumed_worker,
        Arc::clone(&report),
        recovery_runtime,
        crate::SynthesisPlanner::new(evertrace_domain::config::LlmConfig {
            enabled: false,
            ..evertrace_domain::config::LlmConfig::default()
        }),
        evertrace_domain::config::DreamingConfig::default(),
    );
    let mut recovered_partial = false;
    for _ in 0..4 {
        recovery_scheduler.run_once().await.unwrap();
        let context = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        if context.current.body_state == SessionBodyState::Imported
            && context
                .job
                .as_ref()
                .is_none_or(|job| job.state == JobStatus::Succeeded)
        {
            recovered_partial = true;
            break;
        }
    }
    assert!(
        recovered_partial,
        "restart must finish the Imported handoff: {:?}",
        writer.session_import_context(&source).await.unwrap()
    );
    let recovered = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.watermark, Some(committed_watermark));
    assert_eq!(recovered.current.body_state, SessionBodyState::Imported);
    assert_eq!(recovered.current.access_decision, None);
    let terminal = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .filter_map(|payload| match payload {
            JournalPayload::JobState(job) if job.job_id == interrupted_job_id => Some(job),
            _ => None,
        })
        .last()
        .expect("split source terminal state is durable");
    assert!(terminal.attempt > interrupted_attempt);
    assert_eq!(terminal.state, JobStatus::Succeeded);
    assert!(terminal.lease_until_us.is_none());
    assert_eq!(
        terminal.terminal.as_ref().unwrap().reason,
        JobTerminalReason::Completed
    );
    let recovered_project = writer.project().await.unwrap();
    let recovered_payloads = recovered_project
        .data_rows()
        .filter_map(|row| {
            match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str() == source =>
                {
                    Some(serde_json::to_string(&receipt).unwrap())
                }
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(recovered_payloads, durable_payloads);
    assert!(writer.sync_frontier().await.unwrap() >= recovered.frontier);
    let completed_frontier = recovered.frontier;
    let succeeded_events = recovered_project
        .data_rows()
        .filter_map(|row| row.payload_json.as_deref())
        .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
        .filter(|payload| {
            matches!(payload, JournalPayload::JobState(job)
                if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
        })
        .count();
    assert_eq!(succeeded_events, 1);
    recovery_scheduler.run_once().await.unwrap();
    let idempotent_project = writer.project().await.unwrap();
    assert_eq!(idempotent_project.frontier, completed_frontier);
    assert_eq!(
        idempotent_project
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter(|payload| {
                matches!(payload, JournalPayload::JobState(job)
                    if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
            })
            .count(),
        succeeded_events
    );
    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
    fs::remove_dir_all(&root).unwrap();
    fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
}

#[test]
fn legacy_unsupported_frame_is_narrowed_without_rewriting_input() {
    use evertrace_capture::{CaptureRuntime, CasStore, DeviceKeyStore, DurableSpool, SealedFrame};
    use evertrace_domain::evidence::{
        CaptureCompleteness, SourceRevisionMode, UnsupportedRecordClassification,
    };
    use std::{fs, os::unix::fs::PermissionsExt};
    let root = std::env::temp_dir().join(format!(
        "evertrace-import-frame-{}",
        evertrace_domain::ids::RequestId::new_v7()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = test_runtime(&root);
    DeviceKeyStore::new(root.join("keys"))
        .load_or_create()
        .unwrap();
    let current = serde_json::from_value(serde_json::json!({
        "session_id":"019d0000-0000-7000-8000-000000000028",
        "source_instance_id":"session-rollout:019d0000-0000-7000-8000-000000000028:019d0000-0000-7000-8000-000000000028",
        "revision":1,
        "access_decision":null, "body_state":"not_imported", "source_event_seq":1,
        "metadata": {
            "source_path":"2026/08/30/rollout-2026-08-30T00-00-00-019d0000-0000-7000-8000-000000000028.jsonl",
            "source_format":"codex_rollout_jsonl_v1", "started_at_us":null, "ended_at_us":null,
            "host":null, "model_profile":null, "workspace_hint":null, "repository_hint":null,
            "worktree_hint":null, "workspace_resolution_kind":"non_repository",
            "resolved_repository_instance_id":null, "resolved_worktree_instance_id":null,
            "file_size":100, "file_mtime_us":1, "source_fingerprint":"a".repeat(64),
            "source_revision":"a".repeat(64), "parser_version":1, "metadata_state":"indexed"
        }
    })).unwrap();
    for (raw, classification) in [
        (
            br#"{"type":"event_msg","payload":{"type":"unrecognized_history_event"}}"#.as_slice(),
            UnsupportedRecordClassification::UnknownRecordType,
        ),
        (
            br#"{"type":"response_item","payload":{"type":"reasoning","summary":[]}}"#.as_slice(),
            UnsupportedRecordClassification::Reasoning,
        ),
    ] {
        let mut input = capture_input(
            &current,
            raw,
            0,
            raw.len() as u64 + 1,
            SourceRevisionMode::Append,
            None,
            classify_record(raw).unwrap(),
        );
        assert_eq!(input.capture_completeness, CaptureCompleteness::Partial);
        assert_eq!(
            input.unsupported_record_classification,
            Some(classification)
        );
        input.parser_revision = 1;
        input.capture_completeness = CaptureCompleteness::Complete;
        assert!(matches!(
            CaptureRuntime::open(runtime.clone())
                .unwrap()
                .capture(input)
                .unwrap(),
            evertrace_capture::CaptureOutcome::Durable { .. }
        ));
        let spool = DurableSpool::open_read_only(
            runtime.spool_dir.clone(),
            runtime.spool_limits().unwrap(),
        )
        .unwrap();
        let decoded = spool.read_active().unwrap().pop().unwrap();
        let mut frame = SealedFrame {
            record: decoded.record,
            byte_start: 0,
            byte_end: decoded.frame_length,
        };
        let original = frame.record.record_body.clone();
        let cas = CasStore::open(runtime.cas_dir.clone()).unwrap();
        let verified = crate::capture::verify_capture_record(&frame.record, &cas).unwrap();
        assert_eq!(
            verified.body.capture_completeness,
            CaptureCompleteness::Complete
        );
        assert_eq!(
            verified.receipt.capture_completeness,
            CaptureCompleteness::Partial
        );
        assert_eq!(
            verified.observation.capture_completeness,
            CaptureCompleteness::Partial
        );
        assert!(verified.surface.is_none());
        assert_eq!(
            verified.receipt.unsupported_record_classification,
            Some(classification)
        );
        assert_eq!(frame.record.record_body, original);
        let mut other_profile = verified.body.clone();
        other_profile.parser_revision = 2;
        frame.record.record_body = evertrace_capture::encode_record_body(&other_profile).unwrap();
        assert!(matches!(
            crate::capture::verify_capture_record(&frame.record, &cas),
            Err(crate::ingest::IngestError::InvalidRecord)
        ));
        let mut other_classification = verified.body.clone();
        other_classification.unsupported_record_classification =
            Some(UnsupportedRecordClassification::Binary);
        frame.record.record_body =
            evertrace_capture::encode_record_body(&other_classification).unwrap();
        assert!(matches!(
            crate::capture::verify_capture_record(&frame.record, &cas),
            Err(crate::ingest::IngestError::InvalidRecord)
        ));
        let mut surface_claim = verified.body;
        surface_claim.surface_eligible = true;
        frame.record.record_body = serde_json::to_vec(&surface_claim).unwrap();
        assert!(crate::capture::verify_capture_record(&frame.record, &cas).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn record_ordinal_is_optional_typed_metadata_only() {
    let mut record = serde_json::json!({"type":"event_msg", "payload":{"type":"user_message", "message":"bounded"}});
    assert!(
        classify_record(&serde_json::to_vec(&record).unwrap())
            .unwrap()
            .surface_eligible
    );
    record["ordinal"] = 1.into();
    assert!(
        classify_record(&serde_json::to_vec(&record).unwrap())
            .unwrap()
            .surface_eligible
    );
    record["ordinal"] = "1".into();
    assert!(classify_record(&serde_json::to_vec(&record).unwrap()).is_err());
}

#[test]
fn response_metadata_is_typed_object_allows_forward_fields_and_never_a_message() {
    let mut record = serde_json::json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":[]}});
    for metadata in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!({"client_authored":true,"fallback_token_limit_override":4096}),
        serde_json::json!({
            "client_authored": false,
            "retained_source": {
                "id": {"message_id": "native-message", "turn_id": "native-turn", "role": "user"},
                "revision": "native-retained-revision", "complete": true
            },
            "user_input_order": 6,
            "mcp_attribution": {"status": "none"}
        }),
        serde_json::json!({
            "history_sequence": 1,
            "sampled_through_sequence": 0,
            "inherited_user_message": true,
            "client_authored": false,
            "mcp_attribution": {"status": "none"}
        }),
    ] {
        record["metadata"] = metadata;
        let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(visibility.role, ObservationRole::Other);
        assert!(visibility.surface_eligible && visibility.unsupported.is_none());
    }
    for metadata in [
        serde_json::json!({"client_authored":"true"}),
        serde_json::json!({"fallback_token_limit_override":-1}),
        serde_json::json!({"fallback_token_limit_override":"4096"}),
        serde_json::json!([]),
    ] {
        record["metadata"] = metadata;
        assert!(classify_record(&serde_json::to_vec(&record).unwrap()).is_err());
    }
    record["metadata"] = serde_json::Value::Null;
    record["unknown_outer"] = true.into();
    assert!(classify_record(&serde_json::to_vec(&record).unwrap()).is_err());

    let non_response_item = serde_json::json!({
        "type": "event_msg",
        "metadata": {"history_sequence": 1},
        "payload": {"type": "user_message", "message": "bounded"}
    });
    assert!(classify_record(&serde_json::to_vec(&non_response_item).unwrap()).is_err());
}

#[test]
fn completed_display_messages_require_exact_text_variants() {
    let mut record = serde_json::json!({
        "type":"event_msg",
        "payload":{"type":"item_completed","thread_id":"019d0000-0000-7000-8000-000000000028","turn_id":"turn","item":null}
    });
    for item in [
        serde_json::json!({
            "type":"UserMessage","id":"u","client_id":"client",
            "content":[{"type":"text","text":"text",
                "text_elements":[{"byte_range":{"start":0,"end":4},"placeholder":null}]}]
        }),
        serde_json::json!({"type":"AgentMessage","id":"a","phase":"commentary","content":[{"type":"Text","text":"text"}]}),
        serde_json::json!({
            "type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}],
            "memory_citation":null,"delivery":null,"questions":null
        }),
        serde_json::json!({
            "type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}],
            "memory_citation":{"entries":[{"path":"notes.md","lineStart":1,"lineEnd":2,"note":"source claim"}],
                "rolloutIds":["prior-rollout"]},
            "delivery":"async","questions":[{"title":"Choose","options":["one","two"]},
                {"title":"Explain","options":null},{"title":"Continue"}]
        }),
    ] {
        record["payload"]["item"] = item;
        let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(visibility.role, ObservationRole::Message);
        assert!(visibility.surface_eligible && visibility.unsupported.is_none());
    }
    for item in [
        serde_json::json!({"type":"agent_message","id":"a","content":[{"type":"Text","text":"text"}]}),
        serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"text","text":"text"}]}),
        serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":7}]}),
        serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text","encrypted_content":"opaque"}]}),
        serde_json::json!({
            "type":"UserMessage","id":"u",
            "content":[{"type":"text","text":"text"},{"type":"image","image_url":"data:image/png;base64,AA=="}]
        }),
        serde_json::json!({"type":"UserMessage","id":"u","content":[{"type":"text","text":"text","text_elements":"invalid"}]}),
        serde_json::json!({"type":"AgentMessage","id":"a","content":[]}),
        serde_json::json!({"type":"Reasoning","id":"r","summary_text":[],"raw_content":["not visible"]}),
        serde_json::json!({"type":"FunctionCallOutput","id":"f","name":"tool","output":"not a message"}),
    ] {
        record["payload"]["item"] = item;
        let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(visibility.role, ObservationRole::Other);
        assert!(!visibility.surface_eligible && visibility.unsupported.is_some());
    }
    for fields in [
        serde_json::json!({"memory_citation":"opaque"}),
        serde_json::json!({"memory_citation":{"entries":[{"path":"notes.md","lineStart":-1,"lineEnd":2,"note":"claim"}],"rolloutIds":[]}}),
        serde_json::json!({"memory_citation":{"entries":[],"rolloutIds":[7]}}),
        serde_json::json!({"memory_citation":{"entries":[],"rolloutIds":[],"authority":"accepted"}}),
        serde_json::json!({"delivery":"Async"}),
        serde_json::json!({"questions":true}),
        serde_json::json!({"questions":[{"title":7}]}),
        serde_json::json!({"questions":[{"title":"Choose","options":[7]}]}),
        serde_json::json!({"questions":[{"title":"Choose","authority":"accepted"}]}),
        serde_json::json!({"unknown_field":true}),
    ] {
        let mut item = serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}]});
        item.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        record["payload"]["item"] = item;
        let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(visibility.role, ObservationRole::Other, "{fields}");
        assert!(!visibility.surface_eligible);
        assert_eq!(
            visibility.unsupported,
            Some(UnsupportedRecordClassification::UnknownRecordType),
            "{fields}"
        );
    }
}

#[test]
fn agy_classify_and_capture_input_map_roles_timestamps_and_byte_ranges() {
    let user = serde_json::json!({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:00Z",
        "content": "<USER_REQUEST>ship it</USER_REQUEST>"
    })
    .to_string();
    let user_vis = classify_record_for_format(AGY_SOURCE_FORMAT, user.as_bytes()).unwrap();
    assert_eq!(user_vis.role, ObservationRole::Message);
    assert!(user_vis.surface_eligible && user_vis.unsupported.is_none());
    assert!(user_vis.source_time.is_some());

    let thinking = serde_json::json!({
        "step_index": 1,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:01Z",
        "thinking": "private chain"
    })
    .to_string();
    let thinking_vis = classify_record_for_format(AGY_SOURCE_FORMAT, thinking.as_bytes()).unwrap();
    assert_eq!(thinking_vis.role, ObservationRole::Other);
    assert!(!thinking_vis.surface_eligible);
    assert_eq!(
        thinking_vis.unsupported,
        Some(UnsupportedRecordClassification::Reasoning)
    );

    let checkpoint = serde_json::json!({
        "step_index": 2,
        "source": "SYSTEM",
        "type": "CHECKPOINT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:02Z",
        "content": "checkpoint"
    })
    .to_string();
    let cp_vis = classify_record_for_format(AGY_SOURCE_FORMAT, checkpoint.as_bytes()).unwrap();
    assert_eq!(cp_vis.role, ObservationRole::StateProbe);
    assert!(!cp_vis.surface_eligible);
    assert!(is_coalesceable_session_noise(AGY_SOURCE_FORMAT, cp_vis));

    let tool_planner = serde_json::json!({
        "step_index": 3,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:03Z",
        "tool_calls": [{"name": "read_file", "args": {"Path": "README.md"}}]
    })
    .to_string();
    let tool_vis = classify_record_for_format(AGY_SOURCE_FORMAT, tool_planner.as_bytes()).unwrap();
    assert_eq!(tool_vis.role, ObservationRole::Intent);
    assert!(tool_vis.surface_eligible);
    assert!(!is_coalesceable_session_noise(AGY_SOURCE_FORMAT, tool_vis));

    let generic = serde_json::json!({
        "step_index": 4,
        "source": "TOOL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:04Z",
        "content": "README ok"
    })
    .to_string();
    let generic_vis = classify_record_for_format(AGY_SOURCE_FORMAT, generic.as_bytes()).unwrap();
    assert_eq!(generic_vis.role, ObservationRole::Result);
    assert!(generic_vis.surface_eligible);
    assert!(!is_coalesceable_session_noise(
        AGY_SOURCE_FORMAT,
        generic_vis
    ));

    let conv_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    let current = SessionImportCurrent {
        source_instance_id: Some(format!("session-agy:{conv_id}")),
        session_id: conv_id.into(),
        revision: 1,
        body_state: SessionBodyState::Importing,
        access_decision: None,
        source_event_seq: 1,
        metadata: evertrace_store::SessionMetadata {
            source_path: format!("{conv_id}/.system_generated/logs/transcript.jsonl"),
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: Some(1_765_184_400_000_000),
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            title: None,
            is_subagent: false,
            source_missing: false,
            workspace_hint: Some("/work/repo".into()),
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Repository,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: None,
            prospective_origin: None,
            file_size: 400,
            file_mtime_us: 1_765_184_400_000_000,
            source_fingerprint: "fp-agy-1".into(),
            source_revision: SourceRevision::parse("rev-agy-1").unwrap(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        },
    };
    let first = capture_input(
        &current,
        user.as_bytes(),
        0,
        120,
        SourceRevisionMode::Append,
        None,
        user_vis,
    );
    let rewound = capture_input(
        &current,
        user.as_bytes(),
        240,
        360,
        SourceRevisionMode::Append,
        None,
        user_vis,
    );
    assert_eq!(first.source_kind, EvidenceSourceKind::AgySessionJsonl);
    assert_eq!(first.identity_domain, evertrace_agy::AGY_IDENTITY_DOMAIN);
    assert_eq!(first.adapter_manifest_ref, "agy-session-import-v1");
    assert_eq!(
        first.eligible_event_manifest_ref,
        "agy-session-import-events-v1"
    );
    assert_eq!(first.source_record_identity.as_deref(), Some("bytes:0-120"));
    assert_eq!(
        rewound.source_record_identity.as_deref(),
        Some("bytes:240-360")
    );
    assert_ne!(first.spool_record_id, rewound.spool_record_id);

    assert!(MAX_OVERSIZED_PI_RECORD_BYTES > MAX_RECORD_BYTES as u64);
    let dir = TempTestDir::new("evertrace-agy-t6");
    let file = dir.join("huge.jsonl");
    let test_cap = 1024_u64;
    let payload_len = (test_cap as usize) + 64;
    let mut huge = vec![b'a'; payload_len];
    huge.push(b'\n');
    huge.extend_from_slice(b"{\"type\":\"USER_INPUT\"}\n");
    write_600(&file, &huge);
    let root = ConfinedRoot::open_external_source(&dir).unwrap();
    let rel = Path::new("huge.jsonl");
    let deadline = Instant::now() + Duration::from_secs(5);
    let id = root.probe_regular_file(rel, deadline).unwrap().unwrap();
    let reader = root.open_range_reader(rel, id, deadline).unwrap();
    let mut pi_consumed = 0usize;
    assert!(matches!(
        scan_oversized_line_end(
            &reader,
            0,
            0,
            0,
            id.size,
            Some(test_cap),
            Vec::new(),
            &mut pi_consumed,
            payload_len + 128,
            deadline,
        ),
        Err(SessionImportError::Unsupported)
    ));
    let mut agy_consumed = 0usize;
    let found = scan_oversized_line_end(
        &reader,
        0,
        0,
        0,
        id.size,
        None,
        Vec::new(),
        &mut agy_consumed,
        payload_len + 128,
        deadline,
    )
    .unwrap();
    assert!(matches!(
        found,
        OversizedLineScan::Found { line_end, .. } if line_end == (payload_len + 1) as u64
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_scan_save_failure_after_ingested_records_reports_committed_progress() {
    let root = TempTestDir::new("evertrace-import-oversized-save-full");
    let sessions = mkdir_tree_700(&root, "sessions/--non-repository--");

    let session = "oversized-save-full-1";
    let source = format!("session-pi:{session}");
    let transcript = sessions.join(format!("2026-08-30T00-00-00-000Z_{session}.jsonl"));
    let header = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": session,
        "timestamp": "2026-08-30T00:00:00Z",
        "cwd": "/non-repository"
    });
    let msg = serde_json::json!({
        "type": "message",
        "id": "m1",
        "timestamp": "2026-08-30T00:00:01Z",
        "message": {"role": "user", "content": "earlier record before oversized line"}
    });
    let oversized = "x".repeat(MAX_RECORD_BYTES + 32 * 1024);
    write_600(&transcript, format!("{header}\n{msg}\n{oversized}\n"));

    let report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "oversized-save-full-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            session,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let dummy_id = ConfinedFileIdentity {
        device: 1,
        inode: 1,
        size: 1,
        mtime_seconds: 1,
        mtime_nanoseconds: 0,
        ctime_seconds: 1,
        ctime_nanoseconds: 0,
    };
    {
        let mut tracker = worker.oversized.lock().await;
        for idx in 0..crate::maintenance::PER_LANE_LIMIT {
            tracker.active.insert(
                (format!("session-pi:full-{idx}"), ImportRangeKind::Whole),
                OversizedScanState {
                    source_instance_id: Some(format!("session-pi:full-{idx}")),
                    source_revision: SourceRevision::parse("rev-dummy").unwrap(),
                    identity: dummy_id,
                    line_start: 0,
                    next_cursor: 1,
                    scanned_bytes: 1,
                    tail_anchor: Vec::new(),
                    touched_at: Instant::now(),
                    is_oversized: true,
                },
            );
        }
    }

    let budget = SessionImportBudget {
        max_bytes: MAX_RECORD_BYTES + 8 * 1024,
        max_records: 16,
        max_work_time: Duration::from_millis(250),
    };
    let progress = worker.process_checkpoint(&source, budget).await.unwrap();
    assert!(!progress.completed);
    assert!(progress.records > 0);
    assert!(progress.bytes > 0);

    let after_err = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_err.current.body_state, SessionBodyState::Partial);
    let prefix_end = format!("{header}\n{msg}\n").len() as u64;
    assert_eq!(
        after_err.watermark.as_ref().map(|wm| wm.source_sequence),
        Some(prefix_end)
    );
    assert!(
        !worker
            .oversized
            .lock()
            .await
            .active
            .contains_key(&(source.clone(), ImportRangeKind::Whole))
    );

    worker.oversized.lock().await.active.clear();
    let mut completed = false;
    for _ in 0..8 {
        if worker
            .process_checkpoint(&source, budget)
            .await
            .unwrap()
            .completed
        {
            completed = true;
            break;
        }
    }
    assert!(completed);
    assert_eq!(
        writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap()
            .current
            .body_state,
        SessionBodyState::Imported
    );

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_at_eof_oversized_scans_evict_and_never_starve_ordinary_sessions() {
    let root = TempTestDir::new("evertrace-import-incomplete-evict");
    let sessions = mkdir_tree_700(&root, "sessions/--non-repository--");

    let oversized_ids = [
        "oversized-01",
        "oversized-02",
        "oversized-03",
        "oversized-04",
        "oversized-06",
        "oversized-07",
        "oversized-08",
        "oversized-09",
    ];
    let ordinary_id = "oversized-05";
    let write_pi_file = |id: &str, body_line: &str| {
        let path = sessions.join(format!("2026-08-30T00-00-00-000Z_{id}.jsonl"));
        let header = serde_json::json!({
            "type": "session",
            "version": 3,
            "id": id,
            "timestamp": "2026-08-30T00:00:00Z",
            "cwd": "/non-repository"
        });
        write_600(&path, format!("{header}\n{body_line}"));
        path
    };

    let incomplete_tail = "z".repeat(MAX_RECORD_BYTES + 16 * 1024);
    let mut first_tx = None;
    for id in oversized_ids {
        let tx = write_pi_file(id, &incomplete_tail);
        if first_tx.is_none() {
            first_tx = Some(tx);
        }
    }
    let first_tx = first_tx.unwrap();

    let report = crate::repository::observe_session_catalog_report(
        first_tx.to_str(),
        oversized_ids[0],
        "incomplete-eof-evict-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    for id in oversized_ids {
        admin
            .handle(
                RequestId::new_v7(),
                id,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
    }

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: MAX_RECORD_BYTES + 4 * 1024,
        max_records: 16,
        max_work_time: Duration::from_millis(250),
    };
    let (processed, retryable) = worker.process_queued_once(8, budget).await.unwrap();
    assert_eq!(processed, 8);
    assert!(retryable);
    assert_eq!(worker.oversized.lock().await.active.len(), 8);

    let ordinary_msg = serde_json::json!({
        "type": "message",
        "id": "m-ord",
        "timestamp": "2026-08-30T00:00:01Z",
        "message": {"role": "user", "content": "ordinary queued session"}
    });
    write_pi_file(ordinary_id, &format!("{ordinary_msg}\n"));
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    admin
        .handle(
            RequestId::new_v7(),
            ordinary_id,
            SessionImportAdminAction::QueueImport,
            now + 1,
        )
        .await
        .unwrap();

    let (_, _) = worker.process_queued_once(8, budget).await.unwrap();
    let ordinary_ctx = writer
        .session_import_context(&format!("session-pi:{ordinary_id}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ordinary_ctx.current.body_state,
        SessionBodyState::Imported,
        "ordinary session must not be starved even with 8 active oversized scans"
    );
    assert_eq!(
        worker.oversized.lock().await.active.len(),
        1,
        "the 7 resumed IncompleteAtEof entries must be evicted from active oversized scans"
    );

    let (_, _) = worker.process_queued_once(8, budget).await.unwrap();
    let tracker = worker.oversized.lock().await;
    assert!(
        tracker.active.is_empty(),
        "all IncompleteAtEof entries must be evicted from active oversized scans"
    );
    assert_eq!(
        tracker.waiting_eof.len(),
        8,
        "all 8 EOF cursors must remain preserved in waiting_eof"
    );
    drop(tracker);

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn seed_agy_repo_session(
    writer: &WriterHandle,
    location: &crate::repository::WorkspaceGitLocation,
    sid: &str,
    rel: &str,
    identity: ConfinedFileIdentity,
    existing_repo: Option<(RepositoryId, WorktreeId)>,
    prospective_origin: Option<ProspectiveSourceOrigin>,
    occurred_at_us: i64,
) -> (String, (RepositoryId, WorktreeId)) {
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    let (repo_id, wt_id, emit_repo) = match existing_repo {
        Some((repo_id, wt_id)) => (repo_id, wt_id, false),
        None => (RepositoryId::new_v7(), WorktreeId::new_v7(), true),
    };
    let mut payloads = Vec::new();
    if emit_repo {
        payloads.push(JournalPayload::RepositoryInstanceRecorded(Box::new(
            make_repo_instance(
                repo_id,
                &ws_str,
                &location.common_dir.to_string_lossy(),
                location.common_dir_filesystem,
            ),
        )));
        payloads.push(JournalPayload::WorktreeInstanceRecorded(Box::new(
            make_worktree_instance(
                repo_id,
                wt_id,
                &ws_str,
                &location.git_dir.to_string_lossy(),
                &[],
                prospective_origin
                    .as_ref()
                    .and_then(|origin| origin.snapshot_ref),
            ),
        )));
    }
    if let Some(snapshot_ref) = prospective_origin
        .as_ref()
        .and_then(|origin| origin.snapshot_ref)
    {
        let mut snapshot = make_worktree_snapshot(snapshot_ref, wt_id);
        snapshot.branch_ref = Some("refs/heads/main".into());
        snapshot.captured_at_us = occurred_at_us;
        payloads.push(JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)));
    }
    let source_key = format!("session-agy:{sid}");
    let metadata = AgySessionFixture::agy_metadata(
        rel.to_owned(),
        identity,
        Some(ws_str),
        WorkspaceResolutionKind::Repository,
        Some(repo_id),
        Some(wt_id),
        Some(vec![repo_id]),
        prospective_origin,
        MetadataState::Indexed,
    );
    payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
        SessionImportEvent {
            source_instance_id: Some(source_key.clone()),
            session_id: sid.to_owned(),
            revision: 1,
            predecessor_revision: None,
            occurred_at_us,
            event: SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata),
            },
        },
    )));
    let events = payloads
        .into_iter()
        .map(|payload| JournalEventDraft {
            occurred_at_us,
            source_kind: SourceKind::System,
            scope: EventScope {
                session_id: Some(sid.to_owned()),
                ..EventScope::default()
            },
            causation_id: None,
            correlation_id: None,
            effective_config_hash: [28; 32],
            algorithm_revision: "session_import_test".into(),
            payload,
        })
        .collect();
    let command = JournalCommand::new(CommandId::new_v7(), events).unwrap();
    writer.commit(command, occurred_at_us).await.unwrap();
    (source_key, (repo_id, wt_id))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_eof_oversized_scan_waits_without_churn_and_resumes_from_tail_anchor() {
    let fixture = AgySessionFixture::new("evertrace-import-agy-eof-resume");
    let (_, location) = fixture.create_repo("repo");
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    fixture.write_trusted_workspaces(&[&ws_str]);

    let sid_a = "66666666-2578-4c43-856c-b2f85c301c23";
    let line0 = serde_json::json!({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:00Z",
        "content": "initial agy prompt"
    })
    .to_string();
    let incomplete_tail = format!(
        "{{\"step_index\":1,\"content\":\"{}TAIL_ANCHOR_MARKER_64",
        "x".repeat(MAX_RECORD_BYTES + 16 * 1024)
    );
    let (rel_a, tx_a) = fixture.write_transcript(sid_a, format!("{line0}\n{incomplete_tail}"));
    let report = fixture.observe_report(&tx_a, sid_a, "eof-a");

    let deadline = Instant::now() + Duration::from_secs(2);
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let id_a0 = confined
        .probe_regular_file(Path::new(&rel_a), deadline)
        .unwrap()
        .unwrap();

    let (writer, actor) = crate::spawn_writer(
        crate::open_writer(&fixture.root.join("data"))
            .await
            .unwrap(),
        16,
    )
    .unwrap();
    let (source_a, repo_ids) =
        seed_agy_repo_session(&writer, &location, sid_a, &rel_a, id_a0, None, None, 1).await;
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            sid_a,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();
    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&fixture.root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: id_a0.size as usize + 4096,
        max_records: 16,
        max_work_time: Duration::from_millis(250),
    };

    let p1 = worker.process_checkpoint(&source_a, budget).await.unwrap();
    assert_eq!(p1.records, 1);
    assert!(!p1.completed);
    {
        let tracker = worker.oversized.lock().await;
        assert!(tracker.active.is_empty());
        let saved = tracker
            .waiting_eof
            .get(&(source_a.clone(), ImportRangeKind::Whole))
            .expect("EOF scan cursor must be saved");
        assert_eq!(saved.next_cursor, id_a0.size);
        assert_eq!(saved.tail_anchor.len(), OVERSIZED_TAIL_ANCHOR_BYTES);
        assert!(saved.tail_anchor.ends_with(b"TAIL_ANCHOR_MARKER_64"));
    }

    let frontier_before = writer
        .session_import_context(&source_a)
        .await
        .unwrap()
        .unwrap()
        .frontier;
    let (processed, retryable) = worker.process_queued_once(8, budget).await.unwrap();
    assert_eq!(processed, 0);
    assert!(!retryable);
    assert_eq!(
        writer
            .session_import_context(&source_a)
            .await
            .unwrap()
            .unwrap()
            .frontier,
        frontier_before
    );
    let direct_err = worker
        .process_checkpoint(&source_a, budget)
        .await
        .unwrap_err();
    assert_eq!(direct_err, SessionImportError::Budget);
    assert_eq!(
        writer
            .session_import_context(&source_a)
            .await
            .unwrap()
            .unwrap()
            .frontier,
        frontier_before
    );

    let line2 = serde_json::json!({
        "step_index": 2,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:05Z",
        "content": "resumed after oversized eof"
    })
    .to_string();
    let appended_tail = format!("\n{line2}\n");
    append_bytes(&tx_a, &appended_tail);
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    let p2 = worker.process_checkpoint(&source_a, budget).await.unwrap();
    assert!(p2.completed);
    assert_eq!(p2.records, 2);
    assert_eq!(
        p2.bytes,
        appended_tail.len(),
        "checkpoint 2 must read only appended tail from next_cursor"
    );
    let ctx_a = writer
        .session_import_context(&source_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx_a.current.body_state, SessionBodyState::Imported);
    {
        let tracker = worker.oversized.lock().await;
        assert!(tracker.active.is_empty());
        assert!(tracker.waiting_eof.is_empty());
    }

    let sid_b = "77777777-2578-4c43-856c-b2f85c301c23";
    let (rel_b, tx_b) = fixture.write_transcript(sid_b, format!("{line0}\n{incomplete_tail}"));
    let id_b0 = confined
        .probe_regular_file(Path::new(&rel_b), deadline)
        .unwrap()
        .unwrap();
    let (source_b, _) = seed_agy_repo_session(
        &writer,
        &location,
        sid_b,
        &rel_b,
        id_b0,
        Some(repo_ids),
        None,
        2,
    )
    .await;
    admin
        .handle(
            RequestId::new_v7(),
            sid_b,
            SessionImportAdminAction::QueueImport,
            now + 1,
        )
        .await
        .unwrap();
    let pb1 = worker.process_checkpoint(&source_b, budget).await.unwrap();
    assert_eq!(pb1.records, 1);
    assert!(
        worker
            .oversized
            .lock()
            .await
            .waiting_eof
            .contains_key(&(source_b.clone(), ImportRangeKind::Whole))
    );
    {
        let mut f = fs::OpenOptions::new().write(true).open(&tx_b).unwrap();
        f.seek(SeekFrom::Start(id_b0.size - 16)).unwrap();
        f.write_all(b"REWRITTEN_PREFIX").unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(appended_tail.as_bytes()).unwrap();
        f.flush().unwrap();
    }
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    let rewrite_err = worker
        .process_checkpoint(&source_b, budget)
        .await
        .unwrap_err();
    assert_eq!(rewrite_err, SessionImportError::Changed);
    let ctx_b = writer
        .session_import_context(&source_b)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx_b.current.body_state, SessionBodyState::SourceReplaced);

    let now_inst = Instant::now();
    {
        let mut tracker = worker.oversized.lock().await;
        for idx in 0..=MAX_EOF_OVERSIZED_SCANS {
            let state = OversizedScanState {
                source_instance_id: Some(format!("session-agy:evict-{idx}")),
                source_revision: ctx_b.current.metadata.source_revision.clone(),
                identity: id_b0,
                line_start: 0,
                next_cursor: 10 + idx as u64,
                scanned_bytes: 10,
                tail_anchor: vec![b'a'; 8],
                touched_at: now_inst + Duration::from_millis(idx as u64),
                is_oversized: true,
            };
            assert!(tracker.save_eof(
                (format!("session-agy:evict-{idx}"), ImportRangeKind::Whole),
                state,
            ));
        }
        assert_eq!(tracker.waiting_eof.len(), MAX_EOF_OVERSIZED_SCANS);
        assert!(
            !tracker
                .waiting_eof
                .contains_key(&("session-agy:evict-0".into(), ImportRangeKind::Whole))
        );
        assert!(tracker.waiting_eof.contains_key(&(
            format!("session-agy:evict-{MAX_EOF_OVERSIZED_SCANS}"),
            ImportRangeKind::Whole,
        )));
    }

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_origin_worker_resumes_fence_scan_across_checkpoints_and_preserves_closed_flag() {
    let fixture = AgySessionFixture::new("evertrace-import-closed-fence-worker");
    let (_, location) = fixture.create_repo("repo");
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    fixture.write_trusted_workspaces(&[&ws_str]);

    let sid = "88888888-2578-4c43-856c-b2f85c301c23";
    let line0 = serde_json::json!({
        "step_index": 0,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:00Z",
        "content": "prefix record"
    })
    .to_string();
    let partial_span_head = concat!(
        "{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",",
        "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:01Z\",\"content\":\"head"
    );
    let (rel, tx) = fixture.write_transcript(sid, format!("{line0}\n{partial_span_head}"));
    let report = fixture.observe_report(&tx, sid, "fence-w");

    let deadline = Instant::now() + Duration::from_secs(2);
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let id0 = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let observed_end = id0.size;

    let (writer, actor) = crate::spawn_writer(
        crate::open_writer(&fixture.root.join("data"))
            .await
            .unwrap(),
        16,
    )
    .unwrap();
    let (source_key, _) = seed_agy_repo_session(
        &writer,
        &location,
        sid,
        &rel,
        id0,
        None,
        Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
            observed_end,
            record_start: None,
            closed: true,
        }),
        1,
    )
    .await;
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            sid,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();
    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&fixture.root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 16,
        max_work_time: Duration::from_millis(250),
    };

    let p1 = worker
        .process_checkpoint(&source_key, budget)
        .await
        .unwrap();
    assert_eq!(
        p1,
        SessionImportProgress {
            records: 0,
            bytes: 0,
            completed: false,
        }
    );
    let ctx1 = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    let origin1 = ctx1.current.metadata.prospective_origin.unwrap();
    assert!(origin1.closed);
    assert_eq!(origin1.record_start, None);

    append_bytes(&tx, vec![b'y'; 64 * 1024]);
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    let p2 = worker
        .process_checkpoint(&source_key, budget)
        .await
        .unwrap();
    assert_eq!(
        p2,
        SessionImportProgress {
            records: 0,
            bytes: 0,
            completed: false,
        }
    );

    let line2 = serde_json::json!({
        "step_index": 2,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": "2026-12-08T09:00:05Z",
        "content": "suffix record after closed origin"
    })
    .to_string();
    append_bytes(&tx, b"\"}\n");
    let expected_fence = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap()
        .size;
    append_bytes(&tx, format!("{line2}\n"));
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    let p3 = worker
        .process_checkpoint(&source_key, budget)
        .await
        .unwrap();
    assert_eq!(
        p3,
        SessionImportProgress {
            records: 0,
            bytes: 0,
            completed: false,
        }
    );
    let ctx3 = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    let origin3 = ctx3.current.metadata.prospective_origin.unwrap();
    assert!(origin3.closed);
    assert_eq!(origin3.record_start, Some(expected_fence));

    let mut completed = false;
    for _ in 0..8 {
        if worker
            .process_checkpoint(&source_key, budget)
            .await
            .unwrap()
            .completed
        {
            completed = true;
            break;
        }
    }
    assert!(completed);
    let final_ctx = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_ctx.current.body_state, SessionBodyState::Imported);
    let final_origin = final_ctx.current.metadata.prospective_origin.unwrap();
    assert!(final_origin.closed);
    assert_eq!(final_origin.record_start, Some(expected_fence));

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[test]
fn closed_prospective_origin_manual_suffix_import_is_scoped_to_approved_indexed_agy_repository() {
    let cases = [
        (
            AGY_SOURCE_FORMAT,
            WorkspaceResolutionKind::Repository,
            MetadataState::Indexed,
            Some(SessionAccessDecision::Approved),
            true,
        ),
        (
            "codex_rollout_jsonl_v1",
            WorkspaceResolutionKind::Repository,
            MetadataState::Indexed,
            Some(SessionAccessDecision::Approved),
            false,
        ),
        (
            PI_SOURCE_FORMAT,
            WorkspaceResolutionKind::Repository,
            MetadataState::Indexed,
            Some(SessionAccessDecision::Approved),
            false,
        ),
        (
            AGY_SOURCE_FORMAT,
            WorkspaceResolutionKind::Ambiguous,
            MetadataState::Indexed,
            Some(SessionAccessDecision::Approved),
            false,
        ),
        (
            AGY_SOURCE_FORMAT,
            WorkspaceResolutionKind::Repository,
            MetadataState::Partial,
            Some(SessionAccessDecision::Approved),
            false,
        ),
        (
            AGY_SOURCE_FORMAT,
            WorkspaceResolutionKind::Repository,
            MetadataState::Indexed,
            None,
            false,
        ),
    ];
    for (format, resolution, metadata_state, access_decision, expected_allowed) in cases {
        let context = SessionImportContext {
            frontier: 1,
            current: SessionImportCurrent {
                source_instance_id: Some("session:closed-scope".into()),
                session_id: "closed-scope".into(),
                revision: 2,
                body_state: SessionBodyState::Queued,
                access_decision,
                source_event_seq: 2,
                metadata: SessionMetadata {
                    source_format: format.into(),
                    source_path: "session.jsonl".into(),
                    started_at_us: Some(1_765_184_400_000_000),
                    ended_at_us: None,
                    host: Some("agy".into()),
                    model_profile: None,
                    title: None,
                    is_subagent: false,
                    source_missing: false,
                    workspace_hint: Some("/work/repo".into()),
                    repository_hint: None,
                    worktree_hint: None,
                    workspace_resolution_kind: resolution,
                    resolved_repository_instance_id: Some(RepositoryId::new_v7()),
                    resolved_worktree_instance_id: Some(WorktreeId::new_v7()),
                    repository_read_restrictions: None,
                    prospective_origin: Some(ProspectiveSourceOrigin {
                        snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
                        observed_end: 100,
                        record_start: Some(100),
                        closed: true,
                    }),
                    file_size: 240,
                    file_mtime_us: 1,
                    source_fingerprint: "fp-closed".into(),
                    source_revision: SourceRevision::parse("rev-closed").unwrap(),
                    parser_version: 1,
                    metadata_state,
                },
            },
            job: None,
            watermark: None,
            previous_revision: None,
            recorded_prefix_end: None,
            repository: None,
            worktree: None,
            repository_purged: false,
            incomplete_repository_history: Vec::new(),
            read_repositories: Vec::new(),
            read_worktrees: Vec::new(),
            read_snapshots: Vec::new(),
        };
        assert_eq!(
            closed_origin_manual_import_allowed(&context.current),
            expected_allowed
        );
        let ranges = import_ranges(&context).unwrap();
        let has_suffix = ranges
            .iter()
            .any(|range| range.kind == ImportRangeKind::ProspectiveSuffix);
        assert_eq!(has_suffix, expected_allowed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_chunk_exceeding_max_record_bytes_with_valid_lines_imports_cleanly() {
    let root = TempTestDir::new("evertrace-import-codex-chunk-pending");
    let dated = mkdir_tree_700(&root, "sessions/2026/08/30");
    let session = "019d0000-0000-7000-8000-00000000007b";
    let source = format!("session-rollout:{session}:{session}");
    let transcript = dated.join(format!("rollout-2026-08-30T00-00-00-{session}.jsonl"));
    let header = serde_json::json!({
        "timestamp": "2026-08-30T00:00:00Z",
        "type": "session_meta",
        "payload": {
            "id": session,
            "session_id": session,
            "originator": "codex_cli_rs",
            "model_provider": "openai",
            "cwd": "/non-repository",
            "git": null
        }
    });
    let pad = "a".repeat(300);
    let mut lines = vec![header.to_string()];
    for idx in 0..320_usize {
        lines.push(
            serde_json::json!({
                "timestamp": "2026-08-30T00:00:01Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "thread_id": session,
                    "turn_id": format!("t-{idx:03}"),
                    "item": {
                        "type": "UserMessage",
                        "id": format!("m-{idx:03}"),
                        "content": [{"type": "text", "text": format!("msg-{idx:03}-{pad}")}]
                    }
                }
            })
            .to_string(),
        );
    }
    write_600(&transcript, format!("{}\n", lines.join("\n")));

    let report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "codex-chunk-pending-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            session,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 64,
        max_work_time: Duration::from_millis(500),
    };
    let mut completed = false;
    for _ in 0..10 {
        let progress = worker.process_checkpoint(&source, budget).await.unwrap();
        if progress.completed {
            completed = true;
            break;
        }
    }
    assert!(completed);
    let ctx = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.current.body_state, SessionBodyState::Imported);
    let receipt_count = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter(|payload| {
            matches!(
                payload,
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_instance_id.as_str() == source
            )
        })
        .count();
    assert_eq!(receipt_count, 321);

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_oversized_line_ending_in_chunk_followed_by_valid_lines_preserves_trailing_records() {
    let root = TempTestDir::new("evertrace-import-pi-oversized-in-chunk");
    let sessions = mkdir_tree_700(&root, "sessions/--non-repository--");
    let session = "pi-oversized-in-chunk-1";
    let source = format!("session-pi:{session}");
    let transcript = sessions.join(format!("2026-08-30T00-00-00-000Z_{session}.jsonl"));
    let header = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": session,
        "timestamp": "2026-08-30T00:00:00Z",
        "cwd": "/non-repository"
    });
    let mk_msg = |id: &str, text: &str| {
        serde_json::json!({
            "type": "message",
            "id": id,
            "timestamp": "2026-08-30T00:00:01Z",
            "message": {"role": "user", "content": text}
        })
        .to_string()
    };
    let m1 = mk_msg("m1", "first valid message");
    let big = serde_json::json!({
        "type": "message",
        "id": "m-big",
        "timestamp": "2026-08-30T00:00:02Z",
        "message": {"role": "user", "content": "x".repeat(MAX_RECORD_BYTES + 6 * 1024)}
    })
    .to_string();
    let m2 = mk_msg("m2", "trailing message one");
    let m3 = mk_msg("m3", "trailing message two");
    let m4 = mk_msg("m4", "trailing message three");
    write_600(
        &transcript,
        format!("{header}\n{m1}\n{big}\n{m2}\n{m3}\n{m4}\n"),
    );

    let report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "pi-oversized-in-chunk-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            session,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 2,
        max_work_time: Duration::from_millis(500),
    };
    let mut completed = false;
    for _ in 0..8 {
        let progress = worker.process_checkpoint(&source, budget).await.unwrap();
        if progress.completed {
            completed = true;
            break;
        }
    }
    assert!(completed);
    let ctx = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.current.body_state, SessionBodyState::Imported);
    let receipts = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter_map(|payload| match payload {
            JournalPayload::SourceReceiptRecorded(receipt)
                if receipt.source_instance_id.as_str() == source =>
            {
                Some(receipt)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(receipts.len(), 6);
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.unsupported_record_classification.is_some())
            .count(),
        1
    );

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_oversized_line_skips_gap_and_preserves_trailing_records() {
    let root = TempTestDir::new("evertrace-import-codex-oversized");
    let dated = mkdir_tree_700(&root, "sessions/2026/12/02");
    let session = "01a23740-2cc7-7bf0-bcb8-b5184f9e8424";
    let source = format!("session-rollout:{session}:{session}");
    let transcript = dated.join(format!("rollout-2026-12-02T22-54-44-{session}.jsonl"));
    let header = serde_json::json!({
        "timestamp": "2026-12-02T14:54:44Z",
        "type": "session_meta",
        "payload": {"id": session, "session_id": session, "cwd": "/non-repository"}
    });
    let m1 = serde_json::json!({
        "timestamp": "2026-12-02T14:54:45Z",
        "type": "response_item",
        "metadata": {"history_sequence": 1, "sampled_through_sequence": 0, "client_authored": false},
        "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "before oversized"}]}
    });
    let big = serde_json::json!({
        "timestamp": "2026-12-02T14:54:46Z",
        "type": "response_item",
        "payload": {"type": "function_call_output", "call_id": "call-big", "output": "x".repeat(MAX_RECORD_BYTES + 12 * 1024)}
    });
    let m2 = serde_json::json!({
        "timestamp": "2026-12-02T14:54:47Z",
        "type": "event_msg",
        "payload": {"type": "user_message", "message": "after oversized"}
    });
    write_600(&transcript, format!("{header}\n{m1}\n{big}\n{m2}\n"));

    let report = crate::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "codex-oversized-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [29; 32]);
    catalog.refresh(&report).await.unwrap();
    let report = Arc::new(RwLock::new(Some(report)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [29; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    admin
        .handle(
            RequestId::new_v7(),
            session,
            SessionImportAdminAction::QueueImport,
            now,
        )
        .await
        .unwrap();

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [29; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let budget = SessionImportBudget {
        max_bytes: MAX_RECORD_BYTES,
        max_records: 8,
        max_work_time: Duration::from_millis(500),
    };
    let mut completed = false;
    for _ in 0..8 {
        if worker
            .process_checkpoint(&source, budget)
            .await
            .unwrap()
            .completed
        {
            completed = true;
            break;
        }
    }
    assert!(completed);
    let ctx = writer
        .session_import_context(&source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.current.body_state, SessionBodyState::Imported);
    let receipts = writer
        .project()
        .await
        .unwrap()
        .data_rows()
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter_map(|payload| match payload {
            JournalPayload::SourceReceiptRecorded(receipt)
                if receipt.source_instance_id.as_str() == source =>
            {
                Some(receipt)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(receipts.len(), 4);
    assert_eq!(
        receipts
            .iter()
            .filter(|r| {
                r.unsupported_record_classification == Some(UnsupportedRecordClassification::Binary)
            })
            .count(),
        1
    );

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_fork_prefix_cache_skips_rescans_across_mid_and_post_prefix_checkpoints() {
    let root = TempTestDir::new("evertrace-import-pi-fork-cache");
    let sessions = mkdir_tree_700(&root, "sessions/--non-repository--");
    let parent_id = "019d0000-0000-7000-8000-000000000501";
    let fork_id = "019d0000-0000-7000-8000-000000000502";
    let standalone_id = "019d0000-0000-7000-8000-000000000503";
    let parent_source = format!("session-pi:{parent_id}");
    let fork_source = format!("session-pi:{fork_id}");
    let standalone_source = format!("session-pi:{standalone_id}");

    let parent_path = sessions.join(format!("2026-08-30T00-00-00-000Z_{parent_id}.jsonl"));
    let fork_path = sessions.join(format!("2026-08-30T00-05-00-000Z_{fork_id}.jsonl"));
    let standalone_path = sessions.join(format!("2026-08-30T00-10-00-000Z_{standalone_id}.jsonl"));

    let mk_header = |sid: &str, parent: Option<&Path>| {
        let mut obj = serde_json::json!({
            "type": "session",
            "version": 3,
            "id": sid,
            "timestamp": "2026-08-30T00:00:00Z",
            "cwd": "/non-repository"
        });
        if let Some(p) = parent {
            obj["parentSession"] = serde_json::json!(p.to_str().unwrap());
        }
        obj.to_string()
    };
    let pad = "p".repeat(320);
    let mk_msg = |id: &str, text: &str| {
        serde_json::json!({
            "type": "message",
            "id": id,
            "timestamp": "2026-08-30T00:00:01Z",
            "message": {"role": "user", "content": format!("{text}-{pad}")}
        })
        .to_string()
    };

    let shared_lines: Vec<String> = (1..=10)
        .map(|i| mk_msg(&format!("s-{i:02}"), &format!("shared-{i:02}")))
        .collect();
    let child_only_lines: Vec<String> = (1..=6)
        .map(|i| mk_msg(&format!("c-{i:02}"), &format!("child-only-{i:02}")))
        .collect();

    let mut parent_all = vec![mk_header(parent_id, None)];
    parent_all.extend(shared_lines.iter().cloned());
    write_600(&parent_path, format!("{}\n", parent_all.join("\n")));

    let mut fork_all = vec![mk_header(fork_id, Some(&parent_path))];
    fork_all.extend(shared_lines.iter().cloned());
    fork_all.extend(child_only_lines.iter().cloned());
    write_600(&fork_path, format!("{}\n", fork_all.join("\n")));

    let mut standalone_all = vec![mk_header(standalone_id, None)];
    standalone_all.extend(child_only_lines.iter().cloned());
    write_600(&standalone_path, format!("{}\n", standalone_all.join("\n")));

    let observed = crate::repository::observe_session_catalog_report(
        parent_path.to_str(),
        parent_id,
        "pi-fork-cache-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 32).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 3);
    let report = Arc::new(RwLock::new(Some(observed)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    for sid in [parent_id, fork_id, standalone_id] {
        admin
            .handle(
                RequestId::new_v7(),
                sid,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
    }

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let fast_budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 64,
        max_work_time: Duration::from_millis(500),
    };
    while !worker
        .process_checkpoint(&parent_source, fast_budget)
        .await
        .unwrap()
        .completed
    {}
    while !worker
        .process_checkpoint(&standalone_source, fast_budget)
        .await
        .unwrap()
        .completed
    {}
    assert_eq!(worker.pi_fork_cache.lock().await.snapshot_counts(), (0, 0));

    let mid_budget = SessionImportBudget {
        max_bytes: 2048,
        max_records: 2,
        max_work_time: Duration::from_millis(500),
    };
    let p1 = worker
        .process_checkpoint(&fork_source, mid_budget)
        .await
        .unwrap();
    assert!(!p1.completed);
    assert_eq!(worker.pi_fork_cache.lock().await.snapshot_counts(), (1, 0));
    let (verified_1, ended_1) = worker
        .pi_fork_cache
        .lock()
        .await
        .cached_prefix_bounds(&fork_source)
        .unwrap();
    assert!(verified_1 > 0);
    assert_eq!(ended_1, None);

    let mut checkpoints = 1_usize;
    let mut saw_post_prefix = false;
    loop {
        let progress = worker
            .process_checkpoint(&fork_source, mid_budget)
            .await
            .unwrap();
        checkpoints += 1;
        if progress.completed {
            break;
        }
        if let Some((_, Some(_))) = worker
            .pi_fork_cache
            .lock()
            .await
            .cached_prefix_bounds(&fork_source)
        {
            saw_post_prefix = true;
        }
        assert!(checkpoints < 20);
    }
    assert!(checkpoints >= 4);
    assert!(saw_post_prefix);
    assert_eq!(worker.pi_fork_cache.lock().await.snapshot_counts(), (1, 0));

    let ctx = writer
        .session_import_context(&fork_source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.current.body_state, SessionBodyState::Imported);
    let snap = writer.project().await.unwrap();
    let mut receipts: Vec<_> = snap
        .data_rows()
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter_map(|payload| match payload {
            JournalPayload::SourceReceiptRecorded(receipt)
                if receipt.source_instance_id.as_str() == fork_source =>
            {
                Some(receipt)
            }
            _ => None,
        })
        .collect();
    receipts.sort_by_key(|r| r.source_sequence);
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.observation_role == ObservationRole::Message)
            .count(),
        6
    );
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.observation_role == ObservationRole::StateProbe)
            .count(),
        4
    );
    for w in receipts.windows(2) {
        assert_eq!(
            w[0].source_byte_range.as_ref().unwrap().end,
            w[1].source_byte_range.as_ref().unwrap().start
        );
    }

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_fork_prefix_cache_invalidates_when_parent_grows() {
    let root = TempTestDir::new("evertrace-import-pi-fork-invalidate");
    let sessions = mkdir_tree_700(&root, "sessions/--non-repository--");
    let parent_id = "019d0000-0000-7000-8000-000000000511";
    let fork_id = "019d0000-0000-7000-8000-000000000512";
    let parent_source = format!("session-pi:{parent_id}");
    let fork_source = format!("session-pi:{fork_id}");
    let parent_path = sessions.join(format!("2026-08-30T00-00-00-000Z_{parent_id}.jsonl"));
    let fork_path = sessions.join(format!("2026-08-30T00-05-00-000Z_{fork_id}.jsonl"));

    let parent_hdr = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": parent_id,
        "timestamp": "2026-08-30T00:00:00Z",
        "cwd": "/non-repository"
    })
    .to_string();
    let fork_hdr = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": fork_id,
        "timestamp": "2026-08-30T00:05:00Z",
        "cwd": "/non-repository",
        "parentSession": parent_path.to_str().unwrap()
    })
    .to_string();
    let pad = "q".repeat(320);
    let mk_msg = |id: &str| {
        serde_json::json!({
            "type": "message",
            "id": id,
            "timestamp": "2026-08-30T00:00:01Z",
            "message": {"role": "user", "content": format!("msg-{id}-{pad}")}
        })
        .to_string()
    };

    let initial_parent = [
        parent_hdr,
        mk_msg("p1"),
        mk_msg("p2"),
        mk_msg("p3"),
        mk_msg("p4"),
    ];
    write_600(&parent_path, format!("{}\n", initial_parent.join("\n")));
    let fork_lines = [
        fork_hdr,
        mk_msg("p1"),
        mk_msg("p2"),
        mk_msg("p3"),
        mk_msg("p4"),
        mk_msg("p5"),
        mk_msg("p6"),
        mk_msg("child-1"),
    ];
    write_600(&fork_path, format!("{}\n", fork_lines.join("\n")));

    let observed = crate::repository::observe_session_catalog_report(
        parent_path.to_str(),
        parent_id,
        "pi-fork-invalidate-test",
        None,
    )
    .unwrap();
    let (writer, actor) =
        crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 32).unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 2);
    let report = Arc::new(RwLock::new(Some(observed)));
    let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64;
    for sid in [parent_id, fork_id] {
        admin
            .handle(
                RequestId::new_v7(),
                sid,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
    }

    let worker = SessionImportWorker::new(
        writer.clone(),
        make_test_runtime(&root, [28; 32]),
        Arc::clone(&report),
    )
    .unwrap();
    let full_budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 64,
        max_work_time: Duration::from_millis(500),
    };
    while !worker
        .process_checkpoint(&parent_source, full_budget)
        .await
        .unwrap()
        .completed
    {}

    let small_budget = SessionImportBudget {
        max_bytes: 1600,
        max_records: 4,
        max_work_time: Duration::from_millis(500),
    };
    let p1 = worker
        .process_checkpoint(&fork_source, small_budget)
        .await
        .unwrap();
    assert!(!p1.completed);
    assert_eq!(worker.pi_fork_cache.lock().await.snapshot_counts(), (1, 0));

    append_bytes(
        &parent_path,
        format!("{}\n{}\n", mk_msg("p5"), mk_msg("p6")).as_bytes(),
    );
    let observed_2 = crate::repository::observe_session_catalog_report(
        parent_path.to_str(),
        parent_id,
        "pi-fork-invalidate-test",
        None,
    )
    .unwrap();
    catalog.refresh(&observed_2).await.unwrap();
    *report.write().await = Some(observed_2);
    admin
        .handle(
            RequestId::new_v7(),
            parent_id,
            SessionImportAdminAction::QueueImport,
            now + 10,
        )
        .await
        .unwrap();
    while !worker
        .process_checkpoint(&parent_source, full_budget)
        .await
        .unwrap()
        .completed
    {}

    while !worker
        .process_checkpoint(&fork_source, full_budget)
        .await
        .unwrap()
        .completed
    {}
    let (parent_scans, child_rescans) = worker.pi_fork_cache.lock().await.snapshot_counts();
    assert_eq!(parent_scans, 2);
    assert_eq!(child_rescans, 1);

    let snap = writer.project().await.unwrap();
    let msg_receipts: usize = snap
        .data_rows()
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter(|payload| {
            matches!(
                payload,
                JournalPayload::SourceReceiptRecorded(r)
                    if r.source_instance_id.as_str() == fork_source
                        && r.observation_role == ObservationRole::Message
            )
        })
        .count();
    assert_eq!(msg_receipts, 1);

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[test]
fn oversized_scan_with_confined_range_reader_pauses_resumes_and_handles_eof() {
    let dir = TempTestDir::new("evertrace-oversized-reader-scan");
    let rel = Path::new("oversized.jsonl");
    let file = dir.join("oversized.jsonl");
    let line_len = 200_usize;
    let mut bytes = vec![b'z'; line_len];
    bytes.push(b'\n');
    bytes.extend_from_slice(b"{\"type\":\"message\"}\n");
    write_600(&file, &bytes);

    let root = ConfinedRoot::open_external_source(&dir).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let id = root.probe_regular_file(rel, deadline).unwrap().unwrap();
    let reader = root.open_range_reader(rel, id, deadline).unwrap();

    let mut consumed = 0_usize;
    let paused = scan_oversized_line_end(
        &reader,
        0,
        0,
        0,
        id.size,
        Some(1024),
        Vec::new(),
        &mut consumed,
        120,
        deadline,
    )
    .unwrap();
    let (next_cursor, scanned_bytes, tail_anchor) = match paused {
        OversizedLineScan::Paused {
            next_cursor,
            scanned_bytes,
            tail_anchor,
        } => (next_cursor, scanned_bytes, tail_anchor),
        _ => panic!("expected Paused"),
    };
    assert_eq!(next_cursor, 120);
    assert_eq!(scanned_bytes, 120);
    assert_eq!(tail_anchor.len(), OVERSIZED_TAIL_ANCHOR_BYTES);

    let mut resumed_consumed = 0_usize;
    let found = scan_oversized_line_end(
        &reader,
        0,
        scanned_bytes,
        next_cursor,
        id.size,
        Some(1024),
        tail_anchor,
        &mut resumed_consumed,
        512,
        deadline,
    )
    .unwrap();
    match found {
        OversizedLineScan::Found {
            line_end,
            leftover,
            next_cursor,
        } => {
            assert_eq!(line_end, (line_len + 1) as u64);
            assert_eq!(leftover, b"{\"type\":\"message\"}\n");
            assert_eq!(next_cursor, id.size);
        }
        _ => panic!("expected Found"),
    }

    let eof_rel = Path::new("incomplete.jsonl");
    write_600(&dir.join("incomplete.jsonl"), vec![b'a'; 150]);
    let eof_id = root.probe_regular_file(eof_rel, deadline).unwrap().unwrap();
    let eof_reader = root.open_range_reader(eof_rel, eof_id, deadline).unwrap();
    let mut eof_consumed = 0_usize;
    let eof = scan_oversized_line_end(
        &eof_reader,
        0,
        0,
        0,
        eof_id.size,
        Some(1024),
        Vec::new(),
        &mut eof_consumed,
        512,
        deadline,
    )
    .unwrap();
    assert!(matches!(
        eof,
        OversizedLineScan::IncompleteAtEof {
            next_cursor: 150,
            scanned_bytes: 150,
            ..
        }
    ));
}

#[test]
fn zero_dom_codex_and_pi_classification_handles_edge_cases_and_out_of_order_keys() {
    // Pi: malformed type / non-object / trailing garbage -> Err(Unsupported)
    for bad in [
        b"[]".as_slice(),
        b"{}",
        br#"{"type":123}"#,
        br#"{"type":"session"} extra"#,
        b"\xff\xfe",
    ] {
        assert!(matches!(
            classify_record_for_format(PI_SOURCE_FORMAT, bad),
            Err(SessionImportError::Unsupported)
        ));
    }

    // Pi: empty vs non-empty, thinking-only, toolCall, bashExecution, out-of-order message before type
    let pi_thinking = concat!(
        r#"{"message":{"role":"assistant","timestamp":1700000000000,"#,
        r#""content":[{"type":"thinking","thinking":"deep"}]},"type":"message"}"#
    )
    .as_bytes();
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_thinking).unwrap();
    assert_eq!(vis.role, ObservationRole::Other);
    assert_eq!(
        vis.unsupported,
        Some(UnsupportedRecordClassification::Reasoning)
    );
    assert!(!vis.surface_eligible);
    assert_eq!(vis.source_time.unwrap().timestamp_us, 1_700_000_000_000_000);

    let pi_tool_and_text = concat!(
        r#"{"type":"message","timestamp":"2026-12-08T09:00:00Z","#,
        r#""message":{"role":"assistant","content":[{"type":"thinking","thinking":"x"},"#,
        r#"{"type":"toolCall","name":"read"},{"text":"  hi  ","type":"text"}]}}"#
    )
    .as_bytes();
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_tool_and_text).unwrap();
    assert_eq!(vis.role, ObservationRole::Message);
    assert!(vis.surface_eligible && vis.unsupported.is_none());

    let pi_tool_only = br#"{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","name":"read"}]}}"#;
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_tool_only).unwrap();
    assert_eq!(vis.role, ObservationRole::Intent);
    assert!(vis.surface_eligible);

    let pi_bash_non_bool =
        br#"{"type":"message","message":{"role":"bashExecution","excludeFromContext":"true"}}"#;
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_bash_non_bool).unwrap();
    assert_eq!(vis.role, ObservationRole::Result);
    assert!(vis.surface_eligible);

    let pi_bash_excluded =
        br#"{"type":"message","message":{"role":"bashExecution","excludeFromContext":true}}"#;
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_bash_excluded).unwrap();
    assert_eq!(vis.role, ObservationRole::Result);
    assert!(!vis.surface_eligible);

    let pi_empty_branch = br#"{"type":"branch_summary","summary":"   \n\t"}"#;
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_empty_branch).unwrap();
    assert_eq!(vis.role, ObservationRole::Other);
    assert!(!vis.surface_eligible);

    let pi_custom_msg = br#"{"type":"custom_message","content":[{"type":"text","text":"note"}]}"#;
    let vis = classify_record_for_format(PI_SOURCE_FORMAT, pi_custom_msg).unwrap();
    assert_eq!(vis.role, ObservationRole::Other);
    assert!(vis.surface_eligible);

    // Codex: out-of-order item before type, Reasoning item with missing thread_id, bulky function_call_output
    let codex_ooo = concat!(
        r#"{"payload":{"item":{"content":[{"text":"hello","type":"text"}],"#,
        r#""type":"UserMessage","id":"u1"},"turn_id":"t1","thread_id":"th1","type":"item_completed"},"#,
        r#""type":"event_msg","timestamp":"2026-12-08T09:00:00Z"}"#
    )
    .as_bytes();
    let vis = classify_record(codex_ooo).unwrap();
    assert_eq!(vis.role, ObservationRole::Message);
    assert!(vis.surface_eligible && vis.unsupported.is_none());
    assert_eq!(vis.source_time.unwrap().timestamp_us, 1_796_720_400_000_000);

    let codex_reasoning_missing_thread = br#"{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"Reasoning","summary":"x"}}}"#;
    let vis = classify_record(codex_reasoning_missing_thread).unwrap();
    assert_eq!(
        vis.unsupported,
        Some(UnsupportedRecordClassification::Reasoning)
    );
    assert!(!vis.surface_eligible);

    let codex_fco = format!(
        r#"{{"type":"response_item","payload":{{"type":"function_call_output","call_id":"c1","output":"{}"}}}}"#,
        "a".repeat(8192)
    );
    let vis = classify_record(codex_fco.as_bytes()).unwrap();
    assert_eq!(vis.role, ObservationRole::Result);
    assert!(!vis.surface_eligible);
}
