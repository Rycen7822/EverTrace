use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{CasStore, DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::{CodexCapabilities, SessionCatalogRootKind};
use evertrace_domain::{
    config::{DreamingConfig, LlmConfig, SessionSegmentationConfig},
    evidence::{
        CaptureCompleteness, EventTimeProvenance, EvidenceByteRange, EvidenceSourceKind,
        ObservationRole, SourceReceipt, UnsupportedRecordClassification,
    },
    ids::RequestId,
};
use evertrace_engine::{
    BackgroundScheduler, SessionImportBudget, SessionImportWorker, SynthesisPlanner, open_writer,
    repository::observe_session_catalog_report,
    session_import::{
        SessionCatalogService, SessionImportAdminAction, SessionImportAdminOutcome,
        SessionImportAdminService, SessionImportServiceError,
    },
    spawn_writer,
};
use evertrace_store::{
    CurrentFacts, EpisodeCurrentView, JournalPayload, ProjectionSnapshot, SessionBodyState,
    SessionImportCurrentView,
};
use tempfile::TempDir;
use tokio::sync::RwLock;

const CONFIG: [u8; 32] = [0x2a; 32];

fn runtime(root: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot_with_spool(root, CONFIG)
}

fn init_git_repo(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new("git")
        .args(["init", "-q"])
        .current_dir(path)
        .status()
        .unwrap();
    assert!(status.success(), "git init failed for {}", path.display());
    for (key, value) in [
        ("user.name", "EverTrace Test"),
        ("user.email", "test@evertrace.invalid"),
    ] {
        let status = Command::new("git")
            .args(["config", key, value])
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());
    }
    fs::write(path.join("README.md"), "pi test repo\n").unwrap();
    for args in [
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(path)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

fn new_private_tempdir() -> TempDir {
    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    temp
}

fn setup_pi_agent_dir(base: &Path, trusted_repo: &Path) -> (PathBuf, PathBuf) {
    let agent = base.join("pi-agent");
    let sessions = agent.join("sessions");
    let project_dir = sessions.join("--pi-project--");
    fs::create_dir_all(&project_dir).unwrap();
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sessions, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&project_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let trust_path = agent.join("trust.json");
    let trust = serde_json::json!({
        trusted_repo.to_string_lossy().to_string(): true,
    });
    fs::write(&trust_path, serde_json::to_vec(&trust).unwrap()).unwrap();
    fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o644)).unwrap();
    (agent, project_dir)
}

fn append_lines(path: &Path, lines: &[String]) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

async fn run_scheduler_to_idle(scheduler: &BackgroundScheduler) {
    for _ in 0..8 {
        let progress = scheduler.run_once().await.unwrap();
        if progress.completed == 0 && !progress.retryable {
            break;
        }
    }
}

fn write_pi_session(project_dir: &Path, ts_prefix: &str, id: &str, lines: &[String]) -> PathBuf {
    let path = project_dir.join(format!("{ts_prefix}_{id}.jsonl"));
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    path
}

fn pi_header_line(id: &str, cwd: &Path, parent_session: Option<&Path>) -> String {
    let mut value = serde_json::json!({
        "type": "session",
        "version": 3,
        "id": id,
        "timestamp": "2026-10-18T12:34:56.789Z",
        "cwd": cwd.to_string_lossy(),
    });
    if let Some(parent) = parent_session {
        value["parentSession"] = serde_json::Value::String(parent.to_string_lossy().into_owned());
    }
    value.to_string()
}

fn pi_user_line(id: &str, parent_id: Option<&str>, ts: &str, text: &str) -> String {
    serde_json::json!({
        "type": "message",
        "id": id,
        "parentId": parent_id,
        "timestamp": ts,
        "message": {
            "role": "user",
            "content": text,
        }
    })
    .to_string()
}

fn pi_assistant_text_line(id: &str, parent_id: Option<&str>, ts: &str, text: &str) -> String {
    serde_json::json!({
        "type": "message",
        "id": id,
        "parentId": parent_id,
        "timestamp": ts,
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": text}],
        }
    })
    .to_string()
}

async fn run_import_to_completion(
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

fn receipts_for_source(snapshot: &ProjectionSnapshot, source_instance: &str) -> Vec<SourceReceipt> {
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

fn surface_texts_for_source(snapshot: &ProjectionSnapshot, source_instance: &str) -> Vec<String> {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_observation_driven_discovery_blobs_skip_and_incremental_append() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_agent, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let session_id = "019d0000-0000-7000-8000-000000000101";
    let blobs_dir = project_dir.join(format!("{session_id}-blobs"));
    fs::create_dir_all(&blobs_dir).unwrap();
    fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(blobs_dir.join("attachment.bin"), b"binary-blob").unwrap();

    let transcript = write_pi_session(
        &project_dir,
        "2026-10-18T12-34-56-789Z",
        session_id,
        &[
            pi_header_line(session_id, &repo, None),
            pi_user_line("u1", None, "2026-10-18T12:35:00.000Z", "first pi prompt"),
            pi_assistant_text_line(
                "a1",
                Some("u1"),
                "2026-10-18T12:35:01.000Z",
                "first pi reply",
            ),
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    // D7: before observing any Pi transcript, refresh fails closed (Unavailable).
    let empty_report = CodexCapabilities::unobserved("pi-unobserved-test");
    assert_eq!(
        catalog.refresh(&empty_report).await,
        Err(SessionImportServiceError::Unavailable)
    );

    let observed =
        observe_session_catalog_report(transcript.to_str(), session_id, "pi-tool-observe-1", None)
            .unwrap();
    assert_eq!(observed.session_catalog_roots().len(), 1);
    assert_eq!(
        observed.session_catalog_roots()[0].root_kind,
        SessionCatalogRootKind::PiSessions
    );
    assert_eq!(
        observed.session_catalog_roots()[0].layout_revision,
        "pi_session_jsonl_v1"
    );

    let report = Arc::new(RwLock::new(Some(observed.clone())));
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 1);

    let source_key = format!("session-pi:{session_id}");
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                session_id,
                SessionImportAdminAction::QueueImport,
                10,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    run_import_to_completion(&worker, &source_key, 16).await;

    let snap1 = handle.project().await.unwrap();
    let receipts1 = receipts_for_source(&snap1, &source_key);
    assert_eq!(receipts1.len(), 3);
    for receipt in &receipts1 {
        assert_eq!(receipt.source_kind, EvidenceSourceKind::PiSessionJsonl);
        assert_eq!(receipt.identity_domain, "pi-session-jsonl-v1");
        assert_eq!(receipt.adapter_manifest_ref, "pi-session-import-v1");
        assert_eq!(
            receipt.eligible_event_manifest_ref,
            "pi-session-import-events-v1"
        );
    }
    let surfaces1 = surface_texts_for_source(&snap1, &source_key);
    assert_eq!(surfaces1.len(), 2);
    assert!(
        surfaces1
            .iter()
            .any(|text| text.contains("first pi prompt"))
    );
    assert!(surfaces1.iter().any(|text| text.contains("first pi reply")));

    // Append one new turn and verify incremental import adds only the delta.
    let mut file = OpenOptions::new().append(true).open(&transcript).unwrap();
    writeln!(
        file,
        "{}",
        pi_user_line(
            "u2",
            Some("a1"),
            "2026-10-18T12:36:00.000Z",
            "appended turn"
        )
    )
    .unwrap();
    drop(file);

    assert_eq!(catalog.refresh(&observed).await.unwrap(), 1);
    run_import_to_completion(&worker, &source_key, 16).await;

    let snap2 = handle.project().await.unwrap();
    let receipts2 = receipts_for_source(&snap2, &source_key);
    assert_eq!(receipts2.len(), 4);
    assert_eq!(
        receipts2[..3]
            .iter()
            .map(|r| r.source_receipt_id)
            .collect::<Vec<_>>(),
        receipts1
            .iter()
            .map(|r| r.source_receipt_id)
            .collect::<Vec<_>>()
    );
    let surfaces2 = surface_texts_for_source(&snap2, &source_key);
    assert_eq!(surfaces2.len(), 3);
    assert!(surfaces2.iter().any(|text| text.contains("appended turn")));

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_fork_prefix_dedup_and_missing_parent_fallback() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_agent, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let parent_id = "019d0000-0000-7000-8000-000000000201";
    let fork_id = "019d0000-0000-7000-8000-000000000202";
    let orphan_id = "019d0000-0000-7000-8000-000000000203";

    let shared_u1 = pi_user_line("e1", None, "2026-10-18T13:00:01.000Z", "COPIED_USER_PROMPT");
    let shared_a1 = pi_assistant_text_line(
        "e2",
        Some("e1"),
        "2026-10-18T13:00:02.000Z",
        "COPIED_ASSISTANT_REPLY",
    );
    let shared_u2 = pi_user_line(
        "e3",
        Some("e2"),
        "2026-10-18T13:00:03.000Z",
        "COPIED_FOLLOWUP",
    );

    let parent_path = write_pi_session(
        &project_dir,
        "2026-10-18T13-00-00-000Z",
        parent_id,
        &[
            pi_header_line(parent_id, &repo, None),
            shared_u1.clone(),
            shared_a1.clone(),
            shared_u2.clone(),
        ],
    );
    let _fork_path = write_pi_session(
        &project_dir,
        "2026-10-18T13-05-00-000Z",
        fork_id,
        &[
            pi_header_line(fork_id, &repo, Some(&parent_path)),
            shared_u1.clone(),
            shared_a1.clone(),
            shared_u2.clone(),
            pi_user_line(
                "f1",
                Some("e3"),
                "2026-10-18T13:06:00.000Z",
                "FORK_ONLY_USER",
            ),
            pi_assistant_text_line(
                "f2",
                Some("f1"),
                "2026-10-18T13:06:05.000Z",
                "FORK_ONLY_ASSISTANT",
            ),
        ],
    );
    let missing_parent =
        project_dir.join("2026-10-18T12-00-00-000Z_019d0000-0000-7000-8000-000000000299.jsonl");
    let _orphan_path = write_pi_session(
        &project_dir,
        "2026-10-18T13-10-00-000Z",
        orphan_id,
        &[
            pi_header_line(orphan_id, &repo, Some(&missing_parent)),
            shared_u1,
            shared_a1,
            pi_user_line(
                "o1",
                Some("e2"),
                "2026-10-18T13:11:00.000Z",
                "ORPHAN_FORK_USER",
            ),
        ],
    );

    let observed =
        observe_session_catalog_report(parent_path.to_str(), parent_id, "pi-fork-observe", None)
            .unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 3);

    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    for (idx, sid) in [parent_id, fork_id, orphan_id].iter().enumerate() {
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    sid,
                    SessionImportAdminAction::QueueImport,
                    10 + idx as i64,
                )
                .await
                .unwrap(),
            SessionImportAdminOutcome::Queued
        );
    }

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    // Use small max_records=2 on fork to exercise multi-checkpoint resume across prefix boundary.
    run_import_to_completion(&worker, &format!("session-pi:{parent_id}"), 16).await;
    run_import_to_completion(&worker, &format!("session-pi:{fork_id}"), 2).await;
    run_import_to_completion(&worker, &format!("session-pi:{orphan_id}"), 16).await;

    let snapshot = handle.project().await.unwrap();
    let sessions = SessionImportCurrentView::from_snapshot(&snapshot).unwrap();
    for sid in [parent_id, fork_id, orphan_id] {
        let key = format!("session-pi:{sid}");
        assert_eq!(
            sessions.sessions[&key].body_state,
            SessionBodyState::Imported
        );
    }

    // Fork receipts: line 0 header (StateProbe) + 1 skip marker (StateProbe) + f1 + f2 = 4 receipts.
    let fork_key = format!("session-pi:{fork_id}");
    let fork_receipts = receipts_for_source(&snapshot, &fork_key);
    assert_eq!(fork_receipts.len(), 4);
    assert_eq!(
        fork_receipts[0].observation_role,
        ObservationRole::StateProbe
    );
    assert_eq!(
        fork_receipts[1].observation_role,
        ObservationRole::StateProbe
    );
    assert_eq!(fork_receipts[2].observation_role, ObservationRole::Message);
    assert_eq!(fork_receipts[3].observation_role, ObservationRole::Message);
    // Strict byte contiguity across all 4 receipts (header -> skip marker -> f1 -> f2).
    for window in fork_receipts.windows(2) {
        assert_eq!(
            window[0].source_byte_range.as_ref().unwrap().end,
            window[1].source_byte_range.as_ref().unwrap().start
        );
    }
    let fork_surfaces = surface_texts_for_source(&snapshot, &fork_key);
    assert_eq!(fork_surfaces.len(), 2);
    assert!(fork_surfaces.iter().any(|t| t.contains("FORK_ONLY_USER")));
    assert!(
        fork_surfaces
            .iter()
            .any(|t| t.contains("FORK_ONLY_ASSISTANT"))
    );
    assert!(
        fork_surfaces
            .iter()
            .all(|t| !t.contains("COPIED_USER_PROMPT"))
    );
    assert!(
        fork_surfaces
            .iter()
            .all(|t| !t.contains("COPIED_ASSISTANT_REPLY"))
    );

    // Missing parent falls back cleanly to standalone full import of all 3 messages.
    let orphan_surfaces = surface_texts_for_source(&snapshot, &format!("session-pi:{orphan_id}"));
    assert_eq!(orphan_surfaces.len(), 3);
    assert!(
        orphan_surfaces
            .iter()
            .any(|t| t.contains("COPIED_USER_PROMPT"))
    );
    assert!(
        orphan_surfaces
            .iter()
            .any(|t| t.contains("ORPHAN_FORK_USER"))
    );

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_d5_filtering_timestamps_tree_branch_summary_and_episode_segmentation() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_agent, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let session_id = "019d0000-0000-7000-8000-000000000301";
    let unix_ms: i64 = 1_760_790_902_345;
    let header_line = pi_header_line(session_id, &repo, None);
    let body_lines = vec![
        serde_json::json!({
            "type": "model_change",
            "id": "mc1",
            "timestamp": "2026-10-18T12:35:00.000Z",
            "provider": "anthropic",
            "modelId": "claude-sonnet-4"
        })
        .to_string(),
        serde_json::json!({
            "type": "custom",
            "id": "cust1",
            "timestamp": "2026-10-18T12:35:00.100Z",
            "customType": "ext_state",
            "data": {"secret_ui": "CUSTOM_STATE_EXCLUDED"}
        })
        .to_string(),
        pi_user_line(
            "u1",
            Some("mc1"),
            "2026-10-18T12:35:01.000Z",
            "Investigate Pi session import",
        ),
        serde_json::json!({
            "type": "message",
            "id": "th1",
            "parentId": "u1",
            "timestamp": "2026-10-18T12:35:01.500Z",
            "message": {
                "role": "assistant",
                "content": [{"type": "thinking", "thinking": "THINKING_ONLY_EXCLUDED"}]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "mix1",
            "parentId": "th1",
            "message": {
                "role": "assistant",
                "timestamp": unix_ms,
                "content": [
                    {
                        "type": "thinking",
                        "thinking": "MIXED_THINKING_STRIPPED",
                        "thinkingSignature": "MIXED_THINKING_SIG_STRIPPED"
                    },
                    {"type": "text", "text": "Checking files now"},
                    {"type": "toolCall", "id": "tc1", "name": "read", "arguments": {"path": "lib.rs"}}
                ]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "tr1",
            "parentId": "mix1",
            "timestamp": "2026-10-18T12:35:03.000Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "tc1",
                "toolName": "read",
                "isError": false,
                "content": [{"type": "text", "text": "pub fn ok() {}"}]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "bash_in",
            "parentId": "tr1",
            "timestamp": "2026-10-18T12:35:04.000Z",
            "message": {
                "role": "bashExecution",
                "command": "echo included",
                "output": "BANG_INCLUDED_OUTPUT",
                "exitCode": 0,
                "excludeFromContext": false
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "bash_out",
            "parentId": "bash_in",
            "timestamp": "2026-10-18T12:35:05.000Z",
            "message": {
                "role": "bashExecution",
                "command": "echo private",
                "output": "DOUBLE_BANG_EXCLUDED_OUTPUT",
                "exitCode": 0,
                "excludeFromContext": true
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "branch_summary",
            "id": "bs1",
            "parentId": "bash_out",
            "timestamp": "2026-10-18T12:35:06.000Z",
            "fromId": "u1",
            "summary": "BRANCH_ABANDONED_NOTE"
        })
        .to_string(),
        serde_json::json!({
            "type": "custom_message",
            "id": "cm1",
            "parentId": "bs1",
            "timestamp": "2026-10-18T12:35:07.000Z",
            "customType": "third_party",
            "content": [
                {"type": "text", "text": "CUSTOM_MESSAGE_PRESERVED"},
                {
                    "type": "image",
                    "mimeType": "image/png",
                    "data": "CUSTOM_IMAGE_BASE64_STRIPPED"
                }
            ]
        })
        .to_string(),
    ];

    // Write header first, observe live source so prospective_origin captures repo/worktree scope.
    let transcript = write_pi_session(
        &project_dir,
        "2026-10-18T12-34-56-789Z",
        session_id,
        &[header_line],
    );
    let observed =
        observe_session_catalog_report(transcript.to_str(), session_id, "pi-d5-observe", None)
            .unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                session_id,
                transcript.to_str().unwrap(),
                "pi-d5-live",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );

    append_lines(&transcript, &body_lines);
    assert_eq!(catalog.refresh_active(&observed).await.unwrap(), 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let source_key = format!("session-pi:{session_id}");
    run_import_to_completion(&worker, &source_key, 16).await;

    let snapshot = handle.project().await.unwrap();
    let facts = CurrentFacts::try_from(snapshot.clone()).unwrap();
    let receipts = receipts_for_source(&snapshot, &source_key);
    assert!(
        receipts.iter().all(|r| r.archive_mode
            == evertrace_domain::evidence::SourceArchiveMode::ExternalIndexed
            && r.protected_presentation.is_none()),
        "Pi session imports must use ExternalIndexed mode without inline protected_presentation"
    );
    // Contiguous StateProbe/Result lines (session+model_change, toolResult+bashExecution*2) are
    // coalesced into compact indexed_noise_span markers (8 receipts vs 10 raw lines).
    assert_eq!(receipts.len(), 8);

    // Thinking-only record is classified Reasoning with zero EvidenceSurface.
    let thinking_receipt = receipts
        .iter()
        .find(|r| {
            r.unsupported_record_classification == Some(UnsupportedRecordClassification::Reasoning)
        })
        .expect("thinking-only Reasoning receipt");
    assert_eq!(thinking_receipt.observation_role, ObservationRole::Other);
    assert!(
        facts
            .evidence_surface(thinking_receipt.source_observation_id)
            .is_none()
    );

    // Mixed assistant record uses Unix-ms message.timestamp fallback cleanly.
    let mixed_receipt = receipts
        .iter()
        .find(|r| {
            r.observation_role == ObservationRole::Message && r.event_time_us == unix_ms * 1_000
        })
        .expect("mixed assistant Message receipt");
    assert_eq!(
        mixed_receipt.event_time_provenance,
        Some(EventTimeProvenance::SourceTimestamp {
            utc_offset_seconds: 0,
            precision_us: 1_000,
            uncertainty_us: None,
        })
    );

    // Tool outputs (toolResult / bashExecution) are coalesced into indexed_noise_span StateProbe
    // markers with zero EvidenceSurface and zero CAS blobs written.
    assert!(
        receipts
            .iter()
            .all(|r| r.observation_role != ObservationRole::Result),
        "tool Result lines must be coalesced into noise span markers"
    );

    // Check overall surface membership for D5 inclusions and exclusions, including mixed thinking stripping.
    let surfaces = surface_texts_for_source(&snapshot, &source_key);
    assert!(surfaces.iter().any(|t| t.contains("Checking files now")));
    assert!(surfaces.iter().any(|t| t.contains("BRANCH_ABANDONED_NOTE")));
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("CUSTOM_MESSAGE_PRESERVED"))
    );
    for forbidden in [
        "MIXED_THINKING_STRIPPED",
        "MIXED_THINKING_SIG_STRIPPED",
        "CUSTOM_IMAGE_BASE64_STRIPPED",
        "DOUBLE_BANG_EXCLUDED_OUTPUT",
        "THINKING_ONLY_EXCLUDED",
        "CUSTOM_STATE_EXCLUDED",
    ] {
        assert!(
            surfaces.iter().all(|t| !t.contains(forbidden)),
            "forbidden token `{forbidden}` leaked into EvidenceSurface"
        );
    }
    // ExternalIndexed mode writes zero blobs into data/cas/blobs/.
    let cas = CasStore::open_existing(temp.path().join("cas")).unwrap();
    assert!(
        cas.read(&mixed_receipt.cas_ref.parse().unwrap()).is_err(),
        "ExternalIndexed session import must not copy raw records into data/cas/"
    );

    // Run BackgroundScheduler to verify automatic deterministic WorkEpisode segmentation on Pi.
    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(&report),
        runtime(temp.path()),
        SynthesisPlanner::new(LlmConfig {
            enabled: false,
            ..Default::default()
        }),
        DreamingConfig::default(),
    )
    .with_segmentation(SessionSegmentationConfig {
        batch_messages: 2,
        max_buffer_messages: 2,
        ..Default::default()
    });
    run_scheduler_to_idle(&scheduler).await;

    let after_seg = handle.project().await.unwrap();
    let episodes = EpisodeCurrentView::from_snapshot(&after_seg).unwrap();
    assert_eq!(
        episodes.episodes.len(),
        1,
        "expected automatic WorkEpisode for Pi session"
    );

    drop(scheduler);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_and_pi_concurrent_multi_root_coexistence_and_episodes() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);

    // Codex root + config.toml trusting repo.
    let codex_adapter = temp.path().join("codex-home");
    let codex_sessions = codex_adapter.join("sessions");
    let codex_dated = codex_sessions.join("2026/08/30");
    fs::create_dir_all(&codex_dated).unwrap();
    for path in [
        &codex_adapter,
        &codex_sessions,
        &codex_sessions.join("2026"),
        &codex_sessions.join("2026/08"),
        &codex_dated,
    ] {
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if path == &codex_adapter { 0o700 } else { 0o755 }),
        )
        .unwrap();
    }
    let codex_config = codex_adapter.join("config.toml");
    fs::write(
        &codex_config,
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(repo.to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();
    fs::set_permissions(&codex_config, fs::Permissions::from_mode(0o644)).unwrap();

    let codex_sid = "019d0000-0000-7000-8000-000000000401";
    let codex_transcript =
        codex_dated.join(format!("rollout-2026-08-30T00-00-00-{codex_sid}.jsonl"));
    let codex_header = serde_json::json!({
        "ordinal": 0,
        "timestamp": "2026-08-30T00:00:00Z",
        "type": "session_meta",
        "payload": {
            "id": codex_sid,
            "session_id": codex_sid,
            "cwd": repo.to_string_lossy(),
            "originator": "codex_cli_rs",
            "model_provider": "openai",
            "git": null
        }
    });
    let codex_msg_user = serde_json::json!({
        "ordinal": 1,
        "timestamp": "2026-08-30T00:00:01Z",
        "type": "event_msg",
        "payload": {"type": "user_message", "message": "codex concurrent turn"}
    })
    .to_string();
    let codex_msg_agent = serde_json::json!({
        "ordinal": 2,
        "timestamp": "2026-08-30T00:00:02Z",
        "type": "event_msg",
        "payload": {"type": "agent_message", "message": "codex concurrent reply"}
    })
    .to_string();
    fs::write(&codex_transcript, format!("{codex_header}\n")).unwrap();
    fs::set_permissions(&codex_transcript, fs::Permissions::from_mode(0o644)).unwrap();

    // Pi root + trust.json trusting repo.
    let (_pi_agent, pi_project_dir) = setup_pi_agent_dir(temp.path(), &repo);
    let pi_sid = "019d0000-0000-7000-8000-000000000402";
    let pi_header = pi_header_line(pi_sid, &repo, None);
    let pi_header_len = u64::try_from(pi_header.len() + 1).unwrap();
    let pi_transcript = write_pi_session(
        &pi_project_dir,
        "2026-10-18T12-34-56-789Z",
        pi_sid,
        &[pi_header],
    );

    // Observe Codex & Pi independently, then merge roots via merge_session_root.
    let mut combined =
        observe_session_catalog_report(codex_transcript.to_str(), codex_sid, "codex-coexist", None)
            .unwrap();
    let pi_observed =
        observe_session_catalog_report(pi_transcript.to_str(), pi_sid, "pi-coexist", None).unwrap();
    for root in pi_observed.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    assert_eq!(combined.session_catalog_roots().len(), 2);

    let report = Arc::new(RwLock::new(Some(combined.clone())));
    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    // Single refresh scans both Codex and Pi roots simultaneously.
    assert_eq!(catalog.refresh(&combined).await.unwrap(), 2);

    // Promote both sessions to live prospective observation, append turns, and run refresh_active.
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &combined,
                codex_sid,
                codex_transcript.to_str().unwrap(),
                "codex-live",
                deadline,
            )
            .await
            .unwrap()
    );
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &combined,
                pi_sid,
                pi_transcript.to_str().unwrap(),
                "pi-live",
                deadline,
            )
            .await
            .unwrap()
    );
    append_lines(&codex_transcript, &[codex_msg_user, codex_msg_agent]);
    append_lines(
        &pi_transcript,
        &[
            pi_user_line("u1", None, "2026-10-18T12:35:00.000Z", "pi concurrent turn"),
            pi_assistant_text_line(
                "a1",
                Some("u1"),
                "2026-10-18T12:35:01.000Z",
                "pi concurrent reply",
            ),
        ],
    );
    assert_eq!(catalog.refresh_active(&combined).await.unwrap(), 2);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let codex_key = format!("session-rollout:{codex_sid}:{codex_sid}");
    let pi_key = format!("session-pi:{pi_sid}");
    run_import_to_completion(&worker, &codex_key, 16).await;
    run_import_to_completion(&worker, &pi_key, 16).await;

    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(&report),
        runtime(temp.path()),
        SynthesisPlanner::new(LlmConfig {
            enabled: false,
            ..Default::default()
        }),
        DreamingConfig::default(),
    )
    .with_segmentation(SessionSegmentationConfig {
        batch_messages: 2,
        max_buffer_messages: 2,
        ..Default::default()
    });
    run_scheduler_to_idle(&scheduler).await;

    let snapshot = handle.project().await.unwrap();
    let codex_receipts = receipts_for_source(&snapshot, &codex_key);
    let pi_receipts = receipts_for_source(&snapshot, &pi_key);
    assert_eq!(codex_receipts.len(), 2);
    assert_eq!(pi_receipts.len(), 3);
    assert_eq!(pi_receipts[0].observation_role, ObservationRole::StateProbe);
    assert!(pi_receipts[0].unsupported_record_classification.is_none());
    assert_eq!(
        pi_receipts[0].source_byte_range,
        Some(EvidenceByteRange {
            start: 0,
            end: pi_header_len,
        })
    );
    assert_eq!(pi_receipts[1].observation_role, ObservationRole::Message);
    assert_eq!(pi_receipts[2].observation_role, ObservationRole::Message);
    assert!(
        codex_receipts
            .iter()
            .all(|r| r.source_kind == EvidenceSourceKind::CodexSessionJsonl)
    );
    assert!(
        pi_receipts
            .iter()
            .all(|r| r.source_kind == EvidenceSourceKind::PiSessionJsonl)
    );

    let episodes = EpisodeCurrentView::from_snapshot(&snapshot).unwrap();
    assert_eq!(
        episodes.episodes.len(),
        2,
        "expected independent WorkEpisodes for Codex and Pi"
    );
    let goals = episodes
        .episodes
        .values()
        .map(|ep| ep.phase_contract.local_goal.as_str())
        .collect::<Vec<_>>();
    assert!(goals.contains(&"codex concurrent turn"));
    assert!(goals.contains(&"pi concurrent turn"));

    drop(scheduler);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_fork_retains_inherited_history_when_parent_not_imported() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_agent, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let parent_id = "019d0000-0000-7000-8000-000000000501";
    let child_id = "019d0000-0000-7000-8000-000000000502";
    let inherited_u = pi_user_line(
        "p_u1",
        None,
        "2026-10-18T12:35:00.000Z",
        "UNIMPORTED_PARENT_PROMPT",
    );
    let inherited_a = pi_assistant_text_line(
        "p_a1",
        Some("p_u1"),
        "2026-10-18T12:35:01.000Z",
        "UNIMPORTED_PARENT_REPLY",
    );
    let parent_path = write_pi_session(
        &project_dir,
        "2026-10-18T12-34-56-789Z",
        parent_id,
        &[
            pi_header_line(parent_id, &repo, None),
            inherited_u.clone(),
            inherited_a.clone(),
        ],
    );
    let child_path = write_pi_session(
        &project_dir,
        "2026-10-18T12-40-00-000Z",
        child_id,
        &[
            pi_header_line(child_id, &repo, Some(&parent_path)),
            inherited_u,
            inherited_a,
            pi_user_line(
                "c_u1",
                Some("p_a1"),
                "2026-10-18T12:41:00.000Z",
                "FORK_NEW_TURN",
            ),
        ],
    );

    let observed = observe_session_catalog_report(
        child_path.to_str(),
        child_id,
        "pi-fork-unimported-parent",
        None,
    )
    .unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 2);

    // Admit ONLY the forked child — parent remains NotImported (metadata only).
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    let child_key = format!("session-pi:{child_id}");
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_id,
                SessionImportAdminAction::QueueImport,
                10,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    run_import_to_completion(&worker, &child_key, 16).await;

    let snapshot = handle.project().await.unwrap();
    let surfaces = surface_texts_for_source(&snapshot, &child_key);
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("UNIMPORTED_PARENT_PROMPT")),
        "fork must retain inherited user history when parent was never imported"
    );
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("UNIMPORTED_PARENT_REPLY")),
        "fork must retain inherited assistant history when parent was never imported"
    );
    assert!(surfaces.iter().any(|t| t.contains("FORK_NEW_TURN")));

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_oversized_base64_image_record_is_skipped_and_later_turns_remain_searchable() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_agent, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let sid = "019d0000-0000-7000-8000-000000000503";
    let base64_png = "A".repeat(82 * 1024);
    let screenshot_line = serde_json::json!({
        "type": "message",
        "id": "img1",
        "parentId": "u1",
        "timestamp": "2026-10-18T12:35:01.000Z",
        "message": {
            "role": "user",
            "content": [
                {"type": "text", "text": "screenshot attached"},
                {"type": "image", "mimeType": "image/png", "data": base64_png}
            ]
        }
    })
    .to_string();
    assert!(screenshot_line.len() > 80 * 1024);

    let transcript = write_pi_session(
        &project_dir,
        "2026-10-18T12-34-56-789Z",
        sid,
        &[pi_header_line(sid, &repo, None)],
    );

    let observed =
        observe_session_catalog_report(transcript.to_str(), sid, "pi-oversized-img", None).unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                sid,
                transcript.to_str().unwrap(),
                "pi-oversized-live",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );
    append_lines(
        &transcript,
        &[
            pi_user_line(
                "u1",
                None,
                "2026-10-18T12:35:00.000Z",
                "BEFORE_SCREENSHOT_TOKEN",
            ),
            screenshot_line,
            pi_user_line(
                "u2",
                Some("img1"),
                "2026-10-18T12:35:02.000Z",
                "AFTER_SCREENSHOT_TOKEN",
            ),
            pi_assistant_text_line(
                "a2",
                Some("u2"),
                "2026-10-18T12:35:03.000Z",
                "AFTER_SCREENSHOT_REPLY",
            ),
        ],
    );
    assert_eq!(catalog.refresh_active(&observed).await.unwrap(), 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let source_key = format!("session-pi:{sid}");
    // Exercise even the tight 64 KiB budget (= MAX_RECORD_BYTES) across an >80 KiB screenshot line.
    for _ in 0..16 {
        let progress = worker
            .process_checkpoint(
                &source_key,
                SessionImportBudget {
                    max_bytes: 64 * 1024,
                    max_records: 16,
                    max_work_time: Duration::from_millis(500),
                },
            )
            .await
            .unwrap();
        if progress.completed {
            break;
        }
    }

    let snapshot = handle.project().await.unwrap();
    let view = SessionImportCurrentView::from_snapshot(&snapshot).unwrap();
    assert!(
        matches!(
            view.sessions[&source_key].body_state,
            SessionBodyState::Partial | SessionBodyState::Imported
        ),
        "oversized image must not fail session import: {:?}",
        view.sessions[&source_key].body_state
    );

    let receipts = receipts_for_source(&snapshot, &source_key);
    assert!(receipts.iter().any(|r| {
        r.unsupported_record_classification == Some(UnsupportedRecordClassification::Binary)
            && r.capture_completeness == CaptureCompleteness::Partial
            && r.source_byte_range
                .as_ref()
                .is_some_and(|range| range.end - range.start > 80 * 1024)
    }));

    let surfaces = surface_texts_for_source(&snapshot, &source_key);
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("BEFORE_SCREENSHOT_TOKEN"))
    );
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("AFTER_SCREENSHOT_TOKEN"))
    );
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("AFTER_SCREENSHOT_REPLY"))
    );

    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(&report),
        runtime(temp.path()),
        SynthesisPlanner::new(LlmConfig {
            enabled: false,
            ..Default::default()
        }),
        DreamingConfig::default(),
    )
    .with_segmentation(SessionSegmentationConfig {
        batch_messages: 2,
        max_buffer_messages: 2,
        ..Default::default()
    });
    run_scheduler_to_idle(&scheduler).await;
    let after_seg = handle.project().await.unwrap();
    let episodes = EpisodeCurrentView::from_snapshot(&after_seg).unwrap();
    assert!(!episodes.episodes.is_empty());

    drop(scheduler);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_custom_flat_session_dir_imports_and_segments_work_episodes() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    // Standard Pi agent dir trusting repo + separate flat `--session-dir` (like Metis subagents).
    let (_agent, std_project_dir) = setup_pi_agent_dir(temp.path(), &repo);
    let std_sid = "019d0000-0000-7000-8000-000000000504";
    let std_transcript = write_pi_session(
        &std_project_dir,
        "2026-10-18T12-34-56-789Z",
        std_sid,
        &[pi_header_line(std_sid, &repo, None)],
    );

    let flat_dir = temp.path().join("metis-subagent-sessions");
    fs::create_dir_all(&flat_dir).unwrap();
    fs::set_permissions(&flat_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let flat_sid = "019d0000-0000-7000-8000-000000000505";
    let flat_transcript = write_pi_session(
        &flat_dir,
        "2026-10-18T12-35-00-000Z",
        flat_sid,
        &[pi_header_line(flat_sid, &repo, None)],
    );

    let mut combined =
        observe_session_catalog_report(std_transcript.to_str(), std_sid, "pi-std", None).unwrap();
    let flat_obs =
        observe_session_catalog_report(flat_transcript.to_str(), flat_sid, "pi-flat", None)
            .unwrap();
    for root in flat_obs.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    assert_eq!(combined.session_catalog_roots().len(), 2);

    let report = Arc::new(RwLock::new(Some(combined.clone())));
    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert_eq!(catalog.refresh(&combined).await.unwrap(), 2);

    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &combined,
                flat_sid,
                flat_transcript.to_str().unwrap(),
                "pi-flat-live",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );
    append_lines(
        &flat_transcript,
        &[
            pi_user_line(
                "u1",
                None,
                "2026-10-18T12:36:00.000Z",
                "FLAT_SESSION_DIR_TASK",
            ),
            pi_assistant_text_line(
                "a1",
                Some("u1"),
                "2026-10-18T12:36:01.000Z",
                "FLAT_SESSION_DIR_DONE",
            ),
        ],
    );
    assert_eq!(catalog.refresh_active(&combined).await.unwrap(), 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let flat_key = format!("session-pi:{flat_sid}");
    run_import_to_completion(&worker, &flat_key, 16).await;

    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        catalog.clone(),
        worker.clone(),
        Arc::clone(&report),
        runtime(temp.path()),
        SynthesisPlanner::new(LlmConfig {
            enabled: false,
            ..Default::default()
        }),
        DreamingConfig::default(),
    )
    .with_segmentation(SessionSegmentationConfig {
        batch_messages: 2,
        max_buffer_messages: 2,
        ..Default::default()
    });
    run_scheduler_to_idle(&scheduler).await;

    let snapshot = handle.project().await.unwrap();
    let surfaces = surface_texts_for_source(&snapshot, &flat_key);
    assert!(surfaces.iter().any(|t| t.contains("FLAT_SESSION_DIR_TASK")));
    assert!(surfaces.iter().any(|t| t.contains("FLAT_SESSION_DIR_DONE")));
    let episodes = EpisodeCurrentView::from_snapshot(&snapshot).unwrap();
    assert!(episodes.episodes.values().any(|ep| {
        ep.phase_contract
            .local_goal
            .contains("FLAT_SESSION_DIR_TASK")
    }));

    drop(scheduler);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_pi_agent_dirs_coexist_and_both_import_concurrently() {
    let temp = new_private_tempdir();
    let repo_a = temp.path().join("repo-a");
    let repo_b = temp.path().join("repo-b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);

    let dir_a = temp.path().join("profile-a");
    let dir_b = temp.path().join("profile-b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o700)).unwrap();
    let (_agent_a, proj_a) = setup_pi_agent_dir(&dir_a, &repo_a);
    let (_agent_b, proj_b) = setup_pi_agent_dir(&dir_b, &repo_b);

    let sid_a = "019d0000-0000-7000-8000-000000000506";
    let sid_b = "019d0000-0000-7000-8000-000000000507";
    let path_a = write_pi_session(
        &proj_a,
        "2026-10-18T12-34-56-789Z",
        sid_a,
        &[pi_header_line(sid_a, &repo_a, None)],
    );
    let path_b = write_pi_session(
        &proj_b,
        "2026-10-18T12-34-56-789Z",
        sid_b,
        &[pi_header_line(sid_b, &repo_b, None)],
    );

    let mut combined =
        observe_session_catalog_report(path_a.to_str(), sid_a, "pi-root-a", None).unwrap();
    let obs_b = observe_session_catalog_report(path_b.to_str(), sid_b, "pi-root-b", None).unwrap();
    for root in obs_b.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    assert_eq!(combined.session_catalog_roots().len(), 2);

    let report = Arc::new(RwLock::new(Some(combined.clone())));
    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert_eq!(catalog.refresh(&combined).await.unwrap(), 2);

    let deadline = Instant::now() + Duration::from_secs(2);
    for (sid, path, tag) in [(sid_a, &path_a, "live-a"), (sid_b, &path_b, "live-b")] {
        assert!(
            catalog
                .observe_native_session_source(
                    RequestId::new_v7(),
                    &combined,
                    sid,
                    path.to_str().unwrap(),
                    tag,
                    deadline,
                )
                .await
                .unwrap()
        );
    }
    append_lines(
        &path_a,
        &[pi_user_line(
            "ua1",
            None,
            "2026-10-18T12:35:00.000Z",
            "PI_ROOT_A_TURN",
        )],
    );
    append_lines(
        &path_b,
        &[pi_user_line(
            "ub1",
            None,
            "2026-10-18T12:35:00.000Z",
            "PI_ROOT_B_TURN",
        )],
    );
    assert_eq!(catalog.refresh_active(&combined).await.unwrap(), 2);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let key_a = format!("session-pi:{sid_a}");
    let key_b = format!("session-pi:{sid_b}");
    run_import_to_completion(&worker, &key_a, 16).await;
    run_import_to_completion(&worker, &key_b, 16).await;

    let snapshot = handle.project().await.unwrap();
    assert!(
        surface_texts_for_source(&snapshot, &key_a)
            .iter()
            .any(|t| t.contains("PI_ROOT_A_TURN"))
    );
    assert!(
        surface_texts_for_source(&snapshot, &key_b)
            .iter()
            .any(|t| t.contains("PI_ROOT_B_TURN"))
    );

    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_fresh_session_first_turn_imports_live_while_resume_and_fork_keep_historical_boundary() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (agent_dir, project_dir) = setup_pi_agent_dir(temp.path(), &repo);

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let deadline = Instant::now() + Duration::from_secs(2);

    let mut base_report = evertrace_engine::CodexCapabilities::unobserved("pi-fresh-test");
    base_report
        .merge_verified_pi_config_root(&agent_dir)
        .unwrap();

    // 1. Brand-new Pi session: SessionStart fires BEFORE `.jsonl` exists on disk.
    let fresh_id = "019d0000-0000-7000-8000-00000000f101";
    let fresh_path = project_dir.join(format!("2026-10-18T12-34-56-789Z_{fresh_id}.jsonl"));
    assert!(!fresh_path.exists());
    assert!(
        catalog
            .register_pending_fresh_session(
                &base_report,
                fresh_id,
                fresh_path.to_str().unwrap(),
                repo.to_str().unwrap(),
                deadline,
            )
            .await
            .unwrap()
    );

    // Pi flushes header + Turn 1 only once conversation begins, then Stop triggers observation.
    let written = write_pi_session(
        &project_dir,
        "2026-10-18T12-34-56-789Z",
        fresh_id,
        &[
            pi_header_line(fresh_id, &repo, None),
            pi_user_line(
                "u1",
                None,
                "2026-10-18T12:35:00.000Z",
                "FRESH_TURN_1_PROMPT",
            ),
            pi_assistant_text_line(
                "a1",
                Some("u1"),
                "2026-10-18T12:35:01.000Z",
                "FRESH_TURN_1_REPLY",
            ),
        ],
    );
    assert_eq!(written, fresh_path);
    let mut fresh_report =
        observe_session_catalog_report(fresh_path.to_str(), fresh_id, "pi-fresh-stop", None)
            .unwrap();
    fresh_report
        .merge_verified_pi_config_root(&agent_dir)
        .unwrap();

    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &fresh_report,
                fresh_id,
                fresh_path.to_str().unwrap(),
                "pi-fresh-stop-obs",
                deadline,
            )
            .await
            .unwrap()
    );

    // Wakeup calls refresh_active (no further file writes or QueueImport needed!): Turn 1 queues immediately!
    let fresh_key = format!("session-pi:{fresh_id}");
    let fresh_ctx = handle
        .session_import_context(&fresh_key)
        .await
        .unwrap()
        .unwrap();
    let origin = fresh_ctx
        .current
        .metadata
        .prospective_origin
        .expect("fresh prospective origin");
    assert_eq!(origin.observed_end, 0);
    assert_eq!(origin.record_start, Some(0));
    assert_eq!(catalog.refresh_active(&fresh_report).await.unwrap(), 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let report = Arc::new(RwLock::new(Some(fresh_report.clone())));
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    run_import_to_completion(&worker, &fresh_key, 16).await;

    let snapshot = handle.project().await.unwrap();
    let surfaces = surface_texts_for_source(&snapshot, &fresh_key);
    assert!(surfaces.iter().any(|t| t.contains("FRESH_TURN_1_PROMPT")));
    assert!(surfaces.iter().any(|t| t.contains("FRESH_TURN_1_REPLY")));

    // 2. Mid-Turn-1 CatalogScan race: catalog refresh sees the brand-new file BEFORE Stop fires.
    let race_id = "019d0000-0000-7000-8000-00000000f102";
    let race_path = project_dir.join(format!("2026-10-18T12-36-00-000Z_{race_id}.jsonl"));
    assert!(
        catalog
            .register_pending_fresh_session(
                &base_report,
                race_id,
                race_path.to_str().unwrap(),
                repo.to_str().unwrap(),
                deadline,
            )
            .await
            .unwrap()
    );
    write_pi_session(
        &project_dir,
        "2026-10-18T12-36-00-000Z",
        race_id,
        &[
            pi_header_line(race_id, &repo, None),
            pi_user_line(
                "ru1",
                None,
                "2026-10-18T12:36:01.000Z",
                "RACED_TURN_1_PROMPT",
            ),
        ],
    );
    assert_eq!(catalog.refresh(&fresh_report).await.unwrap(), 1);
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &fresh_report,
                race_id,
                race_path.to_str().unwrap(),
                "pi-race-stop-obs",
                deadline,
            )
            .await
            .unwrap()
    );
    let race_key = format!("session-pi:{race_id}");
    assert_eq!(catalog.refresh_active(&fresh_report).await.unwrap(), 1);
    run_import_to_completion(&worker, &race_key, 16).await;
    let race_snap = handle.project().await.unwrap();
    assert!(
        surface_texts_for_source(&race_snap, &race_key)
            .iter()
            .any(|t| t.contains("RACED_TURN_1_PROMPT"))
    );

    // 3. Resumed session (file already exists) & forked session (parentSession set) keep observed_end == EOF.
    let resume_id = "019d0000-0000-7000-8000-00000000f103";
    let resume_path = write_pi_session(
        &project_dir,
        "2026-10-18T12-37-00-000Z",
        resume_id,
        &[
            pi_header_line(resume_id, &repo, None),
            pi_user_line("pu1", None, "2026-10-18T12:37:01.000Z", "HISTORICAL_PREFIX"),
        ],
    );
    assert!(
        !catalog
            .register_pending_fresh_session(
                &base_report,
                resume_id,
                resume_path.to_str().unwrap(),
                repo.to_str().unwrap(),
                deadline,
            )
            .await
            .unwrap()
    );
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &fresh_report,
                resume_id,
                resume_path.to_str().unwrap(),
                "pi-resume-obs",
                deadline,
            )
            .await
            .unwrap()
    );
    let resume_ctx = handle
        .session_import_context(&format!("session-pi:{resume_id}"))
        .await
        .unwrap()
        .unwrap();
    assert!(
        resume_ctx
            .current
            .metadata
            .prospective_origin
            .unwrap()
            .observed_end
            > 0
    );

    let fork_id = "019d0000-0000-7000-8000-00000000f104";
    let fork_path = project_dir.join(format!("2026-10-18T12-38-00-000Z_{fork_id}.jsonl"));
    assert!(
        catalog
            .register_pending_fresh_session(
                &base_report,
                fork_id,
                fork_path.to_str().unwrap(),
                repo.to_str().unwrap(),
                deadline,
            )
            .await
            .unwrap()
    );
    write_pi_session(
        &project_dir,
        "2026-10-18T12-38-00-000Z",
        fork_id,
        &[
            pi_header_line(fork_id, &repo, Some(&fresh_path)),
            pi_user_line("fu1", None, "2026-10-18T12:38:01.000Z", "FORK_INHERITED"),
        ],
    );
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &fresh_report,
                fork_id,
                fork_path.to_str().unwrap(),
                "pi-fork-obs",
                deadline,
            )
            .await
            .unwrap()
    );
    let fork_ctx = handle
        .session_import_context(&format!("session-pi:{fork_id}"))
        .await
        .unwrap()
        .unwrap();
    assert!(
        fork_ctx
            .current
            .metadata
            .prospective_origin
            .unwrap()
            .observed_end
            > 0
    );

    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleted_pi_session_dir_does_not_block_refresh_or_import_of_healthy_root() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (agent_dir, std_project_dir) = setup_pi_agent_dir(temp.path(), &repo);
    let temp_flat_dir = temp.path().join("ephemeral-flat-dir");
    fs::create_dir(&temp_flat_dir).unwrap();
    fs::set_permissions(&temp_flat_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let std_sid = "019d0000-0000-7000-8000-00000000d101";
    let flat_sid = "019d0000-0000-7000-8000-00000000d102";
    let std_path = write_pi_session(
        &std_project_dir,
        "2026-10-18T12-34-56-789Z",
        std_sid,
        &[pi_header_line(std_sid, &repo, None)],
    );
    let flat_path = write_pi_session(
        &temp_flat_dir,
        "2026-10-18T12-35-00-000Z",
        flat_sid,
        &[pi_header_line(flat_sid, &repo, None)],
    );

    let mut combined =
        observe_session_catalog_report(std_path.to_str(), std_sid, "pi-healthy-root", None)
            .unwrap();
    let flat_obs =
        observe_session_catalog_report(flat_path.to_str(), flat_sid, "pi-temp-flat", None).unwrap();
    for root in flat_obs.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    combined.merge_verified_pi_config_root(&agent_dir).unwrap();
    assert_eq!(combined.session_catalog_roots().len(), 2);

    let report = Arc::new(RwLock::new(Some(combined.clone())));
    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let deadline = Instant::now() + Duration::from_secs(2);
    for (sid, path, tag) in [(std_sid, &std_path, "std"), (flat_sid, &flat_path, "flat")] {
        assert!(
            catalog
                .observe_native_session_source(
                    RequestId::new_v7(),
                    &combined,
                    sid,
                    path.to_str().unwrap(),
                    tag,
                    deadline,
                )
                .await
                .unwrap()
        );
    }

    // User deletes the temporary `--session-dir` while the default Pi session continues.
    fs::remove_dir_all(&temp_flat_dir).unwrap();
    append_lines(
        &std_path,
        &[pi_user_line(
            "u1",
            None,
            "2026-10-18T12:36:00.000Z",
            "HEALTHY_ROOT_AFTER_DELETE_REFRESH",
        )],
    );
    // Both `refresh` and `refresh_active` must skip the deleted root and commit healthy updates.
    assert!(catalog.refresh(&combined).await.unwrap() >= 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let std_key = format!("session-pi:{std_sid}");
    run_import_to_completion(&worker, &std_key, 16).await;

    append_lines(
        &std_path,
        &[pi_assistant_text_line(
            "a1",
            Some("u1"),
            "2026-10-18T12:36:05.000Z",
            "HEALTHY_ROOT_AFTER_DELETE_LIVE",
        )],
    );
    assert_eq!(catalog.refresh_active(&combined).await.unwrap(), 1);
    run_import_to_completion(&worker, &std_key, 16).await;

    let snapshot = handle.project().await.unwrap();
    let surfaces = surface_texts_for_source(&snapshot, &std_key);
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("HEALTHY_ROOT_AFTER_DELETE_REFRESH"))
    );
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("HEALTHY_ROOT_AFTER_DELETE_LIVE"))
    );

    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_corrupt_short_line_is_audited_and_subsequent_valid_records_remain_searchable() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_, project_dir) = setup_pi_agent_dir(temp.path(), &repo);
    let sid = "019d0000-0000-7000-8000-00000000c101";

    let header = pi_header_line(sid, &repo, None);
    let header_len = u64::try_from(header.len() + 1).unwrap();
    let transcript = write_pi_session(&project_dir, "2026-10-18T12-34-56-789Z", sid, &[header]);
    let observed =
        observe_session_catalog_report(transcript.to_str(), sid, "pi-corrupt-line", None).unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                sid,
                transcript.to_str().unwrap(),
                "pi-corrupt-obs",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );

    // Valid turn -> interrupted/corrupt short JSON line -> subsequent valid turn (Pi 1.8 recovery).
    append_lines(
        &transcript,
        &[
            pi_user_line(
                "u1",
                None,
                "2026-10-18T12:35:00.000Z",
                "BEFORE_CORRUPT_LINE",
            ),
            "{\"type\":\"message\",\"id\":\"broken\",\"CORRUPT_SECRET_FRAGMENT".to_owned(),
            pi_user_line(
                "u2",
                Some("u1"),
                "2026-10-18T12:35:05.000Z",
                "AFTER_CORRUPT_LINE",
            ),
            pi_assistant_text_line(
                "a2",
                Some("u2"),
                "2026-10-18T12:35:06.000Z",
                "RECOVERED_AFTER_CORRUPT_REPLY",
            ),
        ],
    );
    assert_eq!(catalog.refresh_active(&observed).await.unwrap(), 1);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let source_key = format!("session-pi:{sid}");
    run_import_to_completion(&worker, &source_key, 16).await;

    let ctx = handle
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            ctx.current.body_state,
            SessionBodyState::Partial | SessionBodyState::Imported
        ),
        "corrupt short line must not fail session import: {:?}",
        ctx.current.body_state
    );

    let snapshot = handle.project().await.unwrap();
    let facts = CurrentFacts::try_from(snapshot.clone()).unwrap();
    let receipts = receipts_for_source(&snapshot, &source_key);
    assert_eq!(receipts.len(), 5);
    assert_eq!(receipts[0].observation_role, ObservationRole::StateProbe);
    assert!(receipts[0].unsupported_record_classification.is_none());
    assert_eq!(
        receipts[0].source_byte_range,
        Some(EvidenceByteRange {
            start: 0,
            end: header_len,
        })
    );
    assert!(
        facts
            .evidence_surface(receipts[0].source_observation_id)
            .is_none()
    );
    assert_eq!(receipts[1].observation_role, ObservationRole::Message);
    assert_eq!(
        receipts[2].unsupported_record_classification,
        Some(UnsupportedRecordClassification::UnknownRecordType)
    );
    assert!(receipts[2].source_byte_range.is_some());
    assert!(
        facts
            .evidence_surface(receipts[2].source_observation_id)
            .is_none()
    );
    assert_eq!(receipts[3].observation_role, ObservationRole::Message);
    assert_eq!(receipts[4].observation_role, ObservationRole::Message);

    let surfaces = surface_texts_for_source(&snapshot, &source_key);
    assert!(surfaces.iter().any(|t| t.contains("BEFORE_CORRUPT_LINE")));
    assert!(surfaces.iter().any(|t| t.contains("AFTER_CORRUPT_LINE")));
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("RECOVERED_AFTER_CORRUPT_REPLY"))
    );
    assert!(
        surfaces
            .iter()
            .all(|t| !t.contains("CORRUPT_SECRET_FRAGMENT"))
    );

    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_external_indexed_read_and_degradation() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);
    let (_, project_dir) = setup_pi_agent_dir(temp.path(), &repo);
    let sid = "019d0000-0000-7000-8000-00000000e301";
    let secret = "api_key=sk_live_secret1234567890";
    let lines = vec![
        pi_header_line(sid, &repo, None),
        serde_json::json!({
            "type": "model_change",
            "id": "mc1",
            "timestamp": "2026-10-18T12:35:00.000Z",
            "provider": "openai",
            "modelId": "gpt-5"
        })
        .to_string(),
        pi_user_line(
            "u1",
            Some("mc1"),
            "2026-10-18T12:35:01.000Z",
            &format!("deploy with token {secret} and verify checksum"),
        ),
        serde_json::json!({
            "type": "message",
            "id": "t1",
            "parentId": "u1",
            "timestamp": "2026-10-18T12:35:02.000Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "tc1",
                "toolName": "bash",
                "content": [{"type": "text", "text": "noisy tool output 1"}]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "message",
            "id": "t2",
            "parentId": "t1",
            "timestamp": "2026-10-18T12:35:03.000Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "tc2",
                "toolName": "bash",
                "content": [{"type": "text", "text": "noisy tool output 2"}]
            }
        })
        .to_string(),
        pi_assistant_text_line(
            "a1",
            Some("t2"),
            "2026-10-18T12:35:04.000Z",
            "Deployment succeeded cleanly.",
        ),
    ];
    let transcript = write_pi_session(&project_dir, "2026-10-18T12-34-56-789Z", sid, &lines);
    let observed =
        observe_session_catalog_report(transcript.to_str(), sid, "pi-ext-read", None).unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));

    let writer = open_writer(&temp.path().join("data")).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 1);
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    admin
        .handle(
            RequestId::new_v7(),
            sid,
            SessionImportAdminAction::QueueImport,
            10,
        )
        .await
        .unwrap();
    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let source_key = format!("session-pi:{sid}");
    run_import_to_completion(&worker, &source_key, 16).await;

    // 1. Zero blobs written into data/cas/blobs/.
    let blobs_dir = temp.path().join("cas").join("blobs");
    let blob_count = fs::read_dir(&blobs_dir)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(
        blob_count, 0,
        "ExternalIndexed import must write 0 CAS blobs"
    );

    // 2. Coalescing: 2 StateProbes -> 1 span, u1 (Message), 2 toolResults -> 1 span, a1 (Message) = 4 receipts.
    let snapshot = handle.project().await.unwrap();
    let receipts = receipts_for_source(&snapshot, &source_key);
    assert_eq!(receipts.len(), 4);
    assert!(receipts.iter().all(|r| {
        r.archive_mode == evertrace_domain::evidence::SourceArchiveMode::ExternalIndexed
            && r.protected_presentation.is_none()
    }));

    // 3. On-demand external read live-redacts secret and returns Ready.
    let secret_msg = &receipts[1];
    assert_eq!(secret_msg.observation_role, ObservationRole::Message);
    assert!(!secret_msg.redaction_spans.is_empty());
    let query = evertrace_domain::query::ExactSourceTextQuery {
        reference: evertrace_domain::query::HumanRevisionRef {
            stable_key: secret_msg.source_receipt_id.to_string(),
            revision_ref: secret_msg.source_receipt_id.to_string(),
        },
        field: evertrace_domain::query::SourceTextField::Protected,
        range: Some(evertrace_domain::query::ExactUtf8Range {
            offset: 0,
            length: 4096,
        }),
        expected_data_identity: None,
        expected_source: None,
    };
    let evertrace_domain::query::MetadataReadOutcome::Page(page) =
        evertrace_engine::EngineService::read_exact_source(
            handle.clone(),
            Box::new(query.clone()),
            CONFIG,
            Arc::clone(&report),
            temp.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("expected Page outcome");
    };
    assert_eq!(
        page.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    let text = page.window.expect("source window").text;
    assert!(text.contains("[REDACTED]"), "secret must be live-redacted");
    assert!(!text.contains(secret), "raw secret must never be returned");
    assert!(text.contains("verify checksum"));

    // 4. Deleting the external .jsonl file degrades read_exact_source gracefully to Unavailable.
    fs::remove_file(&transcript).unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(degraded) =
        evertrace_engine::EngineService::read_exact_source(
            handle.clone(),
            Box::new(query),
            CONFIG,
            Arc::clone(&report),
            temp.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("expected degraded Page outcome");
    };
    assert_eq!(
        degraded.content_state,
        evertrace_domain::query::HumanContentState::Unavailable
    );
    assert!(degraded.window.is_none());

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}
