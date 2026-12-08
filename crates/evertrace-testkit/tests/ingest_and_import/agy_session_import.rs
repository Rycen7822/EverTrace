use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{CasStore, DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::{CodexCapabilities, SessionCatalogRootKind};
use evertrace_domain::{
    config::{DreamingConfig, LlmConfig, SessionSegmentationConfig},
    evidence::{
        EventTimeProvenance, EvidenceSourceKind, ObservationRole, SourceArchiveMode, SourceReceipt,
        UnsupportedRecordClassification,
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
    CurrentFacts, EpisodeCurrentView, JournalPayload, MetadataState, ProjectionSnapshot,
    SessionBodyState, SessionImportCurrentView, WorkspaceResolutionKind,
    repository::RepositoryCurrentView,
};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::RwLock;

const CONFIG: [u8; 32] = [0x3b; 32];

fn runtime(root: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot_with_spool(root, CONFIG)
}

fn new_private_tempdir() -> TempDir {
    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    temp
}

fn mkdir_mode(path: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn init_git_repo(path: &Path) {
    mkdir_mode(path, 0o755);
    evertrace_testkit::git::git(path, &["init", "-q"]);
    fs::write(path.join("README.md"), "agy test repo\n").unwrap();
    evertrace_testkit::git::git(path, &["add", "README.md"]);
    evertrace_testkit::git::git(path, &["commit", "-q", "-m", "init"]);
}

fn file_uri(path: &Path) -> String {
    format!("file://{}", path.to_str().unwrap())
}

fn write_agy_transcript(brain_dir: &Path, conv_id: &str, lines: &[String]) -> PathBuf {
    let conv_dir = brain_dir.join(conv_id);
    let sys_dir = conv_dir.join(".system_generated");
    let logs_dir = sys_dir.join("logs");
    mkdir_mode(&conv_dir, 0o755);
    mkdir_mode(&sys_dir, 0o755);
    mkdir_mode(&logs_dir, 0o755);
    let path = logs_dir.join("transcript.jsonl");
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    path
}

fn append_lines(path: &Path, lines: &[String]) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

struct SummaryRow<'a> {
    conv_id: &'a str,
    workspace_uris: &'a [String],
    project_id: &'a str,
    parent_id: &'a str,
    nesting_depth: i64,
    agent_name: &'a str,
    title: &'a str,
}

fn write_wal_summaries_db(app_dir: &Path, rows: &[SummaryRow<'_>]) -> Connection {
    let db_path = app_dir.join("conversation_summaries.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE conversation_summaries (
             conversation_id text PRIMARY KEY,
             workspace_uris text NOT NULL,
             project_id text NOT NULL DEFAULT '',
             parent_conversation_id text NOT NULL DEFAULT '',
             nesting_depth integer NOT NULL DEFAULT 0,
             agent_name text NOT NULL DEFAULT '',
             title text NOT NULL DEFAULT '',
             source text NOT NULL DEFAULT '',
             last_modified_time text NOT NULL DEFAULT ''
         );",
    )
    .unwrap();
    for row in rows {
        let uris_json = serde_json::to_string(row.workspace_uris).unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            (
                row.conv_id,
                uris_json,
                row.project_id,
                row.parent_id,
                row.nesting_depth,
                row.agent_name,
                row.title,
                "CORTEX_TRAJECTORY_SOURCE_CLI",
                "2026-12-08 09:00:00+00:00",
            ),
        )
        .unwrap();
    }
    for suffix in ["", "-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
        if candidate.exists() {
            fs::set_permissions(&candidate, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    conn
}

fn write_project_json(config_dir: &Path, project_id: &str, repo: &Path) {
    let projects = config_dir.join("projects");
    mkdir_mode(&projects, 0o700);
    let path = projects.join(format!("{project_id}.json"));
    let body = serde_json::json!({
        "id": project_id,
        "name": "test-project",
        "projectResources": {
            "resources": [{
                "gitFolder": {
                    "folderUri": file_uri(repo),
                    "defaultBranch": "main"
                }
            }]
        }
    });
    fs::write(&path, serde_json::to_vec(&body).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn agy_user_line(step: u64, ts: &str, content: &str, with_media: bool) -> String {
    let mut obj = serde_json::json!({
        "step_index": step,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": ts,
        "content": content,
    });
    if with_media {
        obj["media"] = serde_json::json!([{"mime": "image/png", "data": "AGY_MEDIA_BLOB_SECRET"}]);
    }
    obj.to_string()
}

fn agy_planner_line(
    step: u64,
    ts: &str,
    content: Option<&str>,
    thinking: Option<&str>,
    tool_calls: Option<serde_json::Value>,
) -> String {
    let mut obj = serde_json::json!({
        "step_index": step,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "created_at": ts,
        "model": "gemini-4",
    });
    if let Some(c) = content {
        obj["content"] = serde_json::Value::String(c.into());
    }
    if let Some(t) = thinking {
        obj["thinking"] = serde_json::Value::String(t.into());
    }
    if let Some(calls) = tool_calls {
        obj["tool_calls"] = calls;
    }
    obj.to_string()
}

fn agy_generic_line(step: u64, ts: &str, content: &str, error: Option<&str>) -> String {
    let mut obj = serde_json::json!({
        "step_index": step,
        "source": "MODEL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": ts,
        "content": content,
    });
    if let Some(err) = error {
        obj["error"] = serde_json::Value::String(err.into());
    }
    obj.to_string()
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

async fn run_scheduler_to_idle(scheduler: &BackgroundScheduler) {
    for _ in 0..8 {
        let progress = scheduler.run_once().await.unwrap();
        if progress.completed == 0 && !progress.retryable {
            break;
        }
    }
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
async fn agy_dual_roots_wal_fallback_child_gating_rewind_sanitization_and_segmentation() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo");
    init_git_repo(&repo);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let app_dir = gemini.join("antigravity");
    let app_brain = app_dir.join("brain");
    let cli_dir = gemini.join("antigravity-cli");
    let cli_brain = cli_dir.join("brain");
    for dir in [&gemini, &config_dir, &app_dir, &cli_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&app_brain, 0o755);
    mkdir_mode(&cli_brain, 0o755);

    // Non-UUID directory under brain/ must be skipped cleanly without aborting discovery.
    let junk_dir = app_brain.join("tempmediaStorage");
    mkdir_mode(&junk_dir, 0o755);
    fs::write(junk_dir.join("preview.png"), b"png-bytes").unwrap();

    // Project JSON grants both AGY trust and ephemeral worktree fallback.
    write_project_json(&config_dir, "proj-agy-1", &repo);

    let root_id = "019d0000-0000-7000-8000-00000000a101";
    let child_id = "019d0000-0000-7000-8000-00000000a102";
    let cli_id = "019d0000-0000-7000-8000-00000000a103";

    let ephemeral_wt = app_dir.join("worktrees").join(root_id).join("wt-gone");
    let _app_db_guard = write_wal_summaries_db(
        &app_dir,
        &[
            SummaryRow {
                conv_id: root_id,
                workspace_uris: &[file_uri(&repo)],
                project_id: "proj-agy-1",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "AGY root session",
            },
            SummaryRow {
                conv_id: child_id,
                workspace_uris: &[file_uri(&ephemeral_wt)],
                project_id: "proj-agy-1",
                parent_id: root_id,
                nesting_depth: 1,
                agent_name: "worker",
                title: "AGY subagent child",
            },
        ],
    );
    let _cli_db_guard = write_wal_summaries_db(
        &cli_dir,
        &[SummaryRow {
            conv_id: cli_id,
            workspace_uris: &[file_uri(&repo)],
            project_id: "proj-agy-1",
            parent_id: "",
            nesting_depth: 0,
            agent_name: "",
            title: "AGY CLI session",
        }],
    );

    let root_transcript = write_agy_transcript(
        &app_brain,
        root_id,
        &[serde_json::json!({
            "step_index": 0,
            "source": "SYSTEM",
            "type": "SYSTEM_MESSAGE",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:00Z",
            "content": "<SYSTEM_MESSAGE>boot</SYSTEM_MESSAGE>"
        })
        .to_string()],
    );
    let child_transcript = write_agy_transcript(
        &app_brain,
        child_id,
        &[agy_user_line(
            0,
            "2026-12-08T09:01:00Z",
            "<USER_REQUEST>\nCHILD_INITIAL_TASK\n</USER_REQUEST>",
            false,
        )],
    );
    let cli_transcript = write_agy_transcript(
        &cli_brain,
        cli_id,
        &[
            agy_user_line(
                0,
                "2026-12-08T09:02:00Z",
                "<USER_REQUEST>\nCLI_DUAL_ROOT_PROMPT\n</USER_REQUEST>",
                false,
            ),
            agy_planner_line(
                1,
                "2026-12-08T09:02:01Z",
                Some("CLI_DUAL_ROOT_REPLY"),
                Some("CLI_THINKING_HIDDEN"),
                None,
            ),
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    // Unobserved AGY fails closed.
    let empty_report = CodexCapabilities::unobserved("agy-unobserved");
    assert_eq!(
        catalog.refresh(&empty_report).await,
        Err(SessionImportServiceError::Unavailable)
    );

    // Observe App brain/ via transcript_full.jsonl (matching real AGY hooks) and CLI brain/.
    let root_full = root_transcript.with_file_name("transcript_full.jsonl");
    let mut combined =
        observe_session_catalog_report(root_full.to_str(), root_id, "agy-obs-app", None).unwrap();
    let cli_obs =
        observe_session_catalog_report(cli_transcript.to_str(), cli_id, "agy-obs-cli", None)
            .unwrap();
    for root in cli_obs.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    combined
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(combined.session_catalog_roots().len(), 2);
    assert!(
        combined
            .session_catalog_roots()
            .iter()
            .all(|root| root.root_kind == SessionCatalogRootKind::AgySessions
                && root.layout_revision == "agy_transcript_jsonl_v1")
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    // Live-observe both root and child conversations, then append turns to both.
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &combined,
                root_id,
                root_full.to_str().unwrap(),
                "agy-live-root",
                deadline,
            )
            .await
            .unwrap()
    );
    let _ = catalog
        .observe_native_session_source(
            RequestId::new_v7(),
            &combined,
            child_id,
            child_transcript.to_str().unwrap(),
            "agy-live-child",
            deadline,
        )
        .await
        .unwrap();

    append_lines(
        &root_transcript,
        &[
            agy_user_line(
                1,
                "2026-12-08T09:00:05Z",
                concat!(
                    "<USER_REQUEST>\nAGY_VISIBLE_USER_PROMPT\n</USER_REQUEST>\n",
                    "<ADDITIONAL_METADATA>\nAGY_SECRET_METADATA_TIME\n</ADDITIONAL_METADATA>"
                ),
                true,
            ),
            agy_planner_line(
                2,
                "2026-12-08T09:00:06Z",
                Some("AGY_VISIBLE_ASSISTANT_REPLY"),
                Some("AGY_PRIVATE_THINKING_MIXED"),
                Some(serde_json::json!([{"name": "read_file", "args": {"Path": "README.md"}}])),
            ),
            agy_planner_line(
                3,
                "2026-12-08T09:00:07Z",
                None,
                Some("AGY_THINKING_ONLY_SECRET"),
                None,
            ),
            agy_planner_line(
                4,
                "2026-12-08T09:00:07Z",
                None,
                None,
                Some(
                    serde_json::json!([{"name": "grep_search", "args": {"Query": "AGY_TOOL_ONLY_MARKER"}}]),
                ),
            ),
            agy_generic_line(
                5,
                "2026-12-08T09:00:08Z",
                "Created At: 2026-12-08T09:00:08Z\nCompleted At: 2026-12-08T09:00:09Z\nREADME ok AGY_GENERIC_MARKER",
                None,
            ),
            serde_json::json!({
                "step_index": 6,
                "source": "SYSTEM",
                "type": "CHECKPOINT",
                "status": "DONE",
                "created_at": "2026-12-08T09:00:10Z",
                "content": "CHECKPOINT_SECRET_SUMMARY"
            })
            .to_string(),
        ],
    );
    append_lines(
        &child_transcript,
        &[agy_planner_line(
            1,
            "2026-12-08T09:01:05Z",
            Some("CHILD_MANUAL_IMPORT_REPLY"),
            Some("CHILD_THINKING_SECRET"),
            None,
        )],
    );

    // Full catalog scan finds all 3 conversations across both App & CLI brains (skipping junk)
    // and auto-queues root_key; refresh_active right after has 0 further pending live appends.
    assert_eq!(catalog.refresh(&combined).await.unwrap(), 3);
    assert_eq!(catalog.refresh_active(&combined).await.unwrap(), 0);

    let after_cat = handle.project().await.unwrap();
    let import_view = SessionImportCurrentView::from_snapshot(&after_cat).unwrap();
    let root_key = format!("session-agy:{root_id}");
    let child_key = format!("session-agy:{child_id}");
    let cli_key = format!("session-agy:{cli_id}");

    for key in [&root_key, &child_key, &cli_key] {
        let entry = import_view.sessions.get(key.as_str()).expect(key);
        assert_eq!(entry.metadata.metadata_state, MetadataState::Indexed);
        assert_eq!(
            entry.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Repository
        );
        assert!(entry.metadata.resolved_repository_instance_id.is_some());
    }

    // Q3: root conversation auto-queues prospectively; child conversation stays NotImported
    // until explicitly queued by admin.
    let root_entry = &import_view.sessions[root_key.as_str()];
    assert!(root_entry.metadata.prospective_origin.is_some());
    assert_eq!(root_entry.body_state, SessionBodyState::Queued);

    let child_entry = &import_view.sessions[child_key.as_str()];
    assert!(child_entry.metadata.prospective_origin.is_none());
    assert_eq!(child_entry.body_state, SessionBodyState::NotImported);

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let report = Arc::new(RwLock::new(Some(combined.clone())));
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    run_import_to_completion(&worker, &root_key, 16).await;

    let snap1 = handle.project().await.unwrap();
    let facts1 = CurrentFacts::try_from(snap1.clone()).unwrap();
    let receipts1 = receipts_for_source(&snap1, &root_key);
    assert!(
        receipts1
            .iter()
            .all(|r| r.source_kind == EvidenceSourceKind::AgySessionJsonl
                && r.identity_domain == evertrace_agy::AGY_IDENTITY_DOMAIN
                && r.adapter_manifest_ref == "agy-session-import-v1"
                && r.eligible_event_manifest_ref == "agy-session-import-events-v1"
                && r.archive_mode == SourceArchiveMode::ExternalIndexed
                && r.protected_presentation.is_none()),
        "AGY imports must use ExternalIndexed mode and AGY identity metadata"
    );
    let reasoning_receipt = receipts1
        .iter()
        .find(|r| {
            r.unsupported_record_classification == Some(UnsupportedRecordClassification::Reasoning)
        })
        .expect("thinking-only AGY record classified as Reasoning");
    assert!(
        facts1
            .evidence_surface(reasoning_receipt.source_observation_id)
            .is_none()
    );
    let msg_receipt = receipts1
        .iter()
        .find(|r| r.observation_role == ObservationRole::Message)
        .expect("AGY Message receipt");
    assert!(matches!(
        msg_receipt.event_time_provenance,
        Some(EventTimeProvenance::SourceTimestamp {
            utc_offset_seconds: 0,
            precision_us: 1_000_000,
            uncertainty_us: None,
        })
    ));

    // Append-only step_index rewind (step_index 2 -> 1) imports cleanly without identity collision.
    append_lines(
        &root_transcript,
        &[
            agy_user_line(
                1,
                "2026-12-08T09:05:00Z",
                "<USER_REQUEST>\nREWIND_BRANCH_PROMPT\n</USER_REQUEST>",
                false,
            ),
            agy_planner_line(
                2,
                "2026-12-08T09:05:01Z",
                Some("REWIND_BRANCH_REPLY"),
                Some("REWIND_THINKING_SECRET"),
                None,
            ),
        ],
    );
    assert_eq!(catalog.refresh(&combined).await.unwrap(), 1);
    run_import_to_completion(&worker, &root_key, 16).await;

    let snap2 = handle.project().await.unwrap();
    let receipts2 = receipts_for_source(&snap2, &root_key);
    assert_eq!(receipts2.len(), receipts1.len() + 2);
    assert_eq!(
        receipts2[..receipts1.len()]
            .iter()
            .map(|r| r.source_receipt_id)
            .collect::<Vec<_>>(),
        receipts1
            .iter()
            .map(|r| r.source_receipt_id)
            .collect::<Vec<_>>()
    );

    let surfaces = surface_texts_for_source(&snap2, &root_key);
    for expected in [
        "AGY_VISIBLE_USER_PROMPT",
        "AGY_VISIBLE_ASSISTANT_REPLY",
        "AGY_TOOL_ONLY_MARKER",
        "AGY_GENERIC_MARKER",
        "REWIND_BRANCH_PROMPT",
        "REWIND_BRANCH_REPLY",
    ] {
        assert!(
            surfaces.iter().any(|text| text.contains(expected)),
            "expected `{expected}` in AGY EvidenceSurface"
        );
    }
    assert!(
        receipts2
            .iter()
            .any(|r| r.observation_role == ObservationRole::Intent)
            && receipts2
                .iter()
                .any(|r| r.observation_role == ObservationRole::Result),
        "surface-eligible AGY tool-only PLANNER_RESPONSE and GENERIC must not be coalesced into noise spans"
    );
    for forbidden in [
        "AGY_PRIVATE_THINKING_MIXED",
        "AGY_THINKING_ONLY_SECRET",
        "AGY_SECRET_METADATA_TIME",
        "AGY_MEDIA_BLOB_SECRET",
        "CHECKPOINT_SECRET_SUMMARY",
        "REWIND_THINKING_SECRET",
    ] {
        assert!(
            surfaces.iter().all(|text| !text.contains(forbidden)),
            "forbidden token `{forbidden}` leaked into AGY EvidenceSurface"
        );
    }
    let cas = CasStore::open_existing(temp.path().join("cas")).unwrap();
    assert!(cas.read(&msg_receipt.cas_ref.parse().unwrap()).is_err());

    // Manual admin queue of child conversation succeeds despite ephemeral worktree fallback.
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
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
    run_import_to_completion(&worker, &child_key, 16).await;
    let snap_child = handle.project().await.unwrap();
    let child_surfaces = surface_texts_for_source(&snap_child, &child_key);
    assert!(
        child_surfaces
            .iter()
            .any(|text| text.contains("CHILD_MANUAL_IMPORT_REPLY"))
    );
    assert!(
        child_surfaces
            .iter()
            .all(|text| !text.contains("CHILD_THINKING_SECRET"))
    );

    // Deterministic WorkEpisode segmentation succeeds for AGY sessions.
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
    assert!(
        !episodes.episodes.is_empty(),
        "expected deterministic WorkEpisode for AGY session"
    );

    drop(scheduler);
    drop(admin);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_trust_from_cli_settings_admits_trusted_repo_and_blocks_untrusted_repo() {
    let temp = new_private_tempdir();
    let trusted_repo = temp.path().join("repo-trusted");
    let untrusted_repo = temp.path().join("repo-untrusted");
    init_git_repo(&trusted_repo);
    init_git_repo(&untrusted_repo);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let cli_dir = gemini.join("antigravity-cli");
    let cli_brain = cli_dir.join("brain");
    for dir in [&gemini, &config_dir, &cli_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&cli_brain, 0o755);

    // Trust ONLY trusted_repo via antigravity-cli/settings.json (no projects/*.json).
    let settings = cli_dir.join("settings.json");
    fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({
            "trustedWorkspaces": [trusted_repo.to_string_lossy()]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

    let trusted_sid = "019d0000-0000-7000-8000-00000000a201";
    let untrusted_sid = "019d0000-0000-7000-8000-00000000a202";
    let _db_guard = write_wal_summaries_db(
        &cli_dir,
        &[
            SummaryRow {
                conv_id: trusted_sid,
                workspace_uris: &[file_uri(&trusted_repo)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Trusted CLI session",
            },
            SummaryRow {
                conv_id: untrusted_sid,
                workspace_uris: &[file_uri(&untrusted_repo)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Untrusted CLI session",
            },
        ],
    );

    let trusted_path = write_agy_transcript(
        &cli_brain,
        trusted_sid,
        &[agy_user_line(
            0,
            "2026-12-08T09:10:00Z",
            "<USER_REQUEST>\nTRUSTED_SETTINGS_PROMPT\n</USER_REQUEST>",
            false,
        )],
    );
    let untrusted_path = write_agy_transcript(
        &cli_brain,
        untrusted_sid,
        &[agy_user_line(
            0,
            "2026-12-08T09:11:00Z",
            "<USER_REQUEST>\nUNTRUSTED_REPO_PROMPT\n</USER_REQUEST>",
            false,
        )],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    let mut observed =
        observe_session_catalog_report(trusted_path.to_str(), trusted_sid, "agy-trust-obs", None)
            .unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 2);

    let deadline = Instant::now() + Duration::from_secs(2);
    let _ = catalog
        .observe_native_session_source(
            RequestId::new_v7(),
            &observed,
            trusted_sid,
            trusted_path.to_str().unwrap(),
            "agy-trust-live-ok",
            deadline,
        )
        .await
        .unwrap();
    let _ = catalog
        .observe_native_session_source(
            RequestId::new_v7(),
            &observed,
            untrusted_sid,
            untrusted_path.to_str().unwrap(),
            "agy-trust-live-blocked",
            deadline,
        )
        .await
        .unwrap();

    let after_obs = handle.project().await.unwrap();
    let view = SessionImportCurrentView::from_snapshot(&after_obs).unwrap();
    let trusted_key = format!("session-agy:{trusted_sid}");
    let untrusted_key = format!("session-agy:{untrusted_sid}");

    assert!(
        view.sessions[trusted_key.as_str()]
            .metadata
            .prospective_origin
            .is_some()
    );
    assert!(
        view.sessions[untrusted_key.as_str()]
            .metadata
            .prospective_origin
            .is_none()
    );

    let report = Arc::new(RwLock::new(Some(observed)));
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                trusted_sid,
                SessionImportAdminAction::QueueImport,
                10,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                untrusted_sid,
                SessionImportAdminAction::QueueImport,
                10,
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    run_import_to_completion(&worker, &trusted_key, 16).await;

    let snap = handle.project().await.unwrap();
    let surfaces = surface_texts_for_source(&snap, &trusted_key);
    assert!(
        surfaces
            .iter()
            .any(|text| text.contains("TRUSTED_SETTINGS_PROMPT"))
    );

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_large_planner_response_segments_cleanly_and_oversized_scan_charges_byte_budget() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo-budget");
    init_git_repo(&repo);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let app_dir = gemini.join("antigravity");
    let brain = app_dir.join("brain");
    for dir in [&gemini, &config_dir, &app_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&brain, 0o755);
    write_project_json(&config_dir, "proj-budget", &repo);

    // 1) Conversation with a 20 KiB PLANNER_RESPONSE (> 16 KiB surface limit, <= 64 KiB record limit).
    let large_id = "4ef42da6-2578-4c43-856c-b2f85c301c23";
    let large_content = format!("LARGE_AGY_HEAD {} LARGE_AGY_TAIL", "x".repeat(20 * 1024));
    let large_transcript = write_agy_transcript(
        &brain,
        large_id,
        &[
            agy_user_line(
                0,
                "2026-12-08T10:00:00Z",
                "<USER_REQUEST>\nSummarize large AGY reply\n</USER_REQUEST>",
                false,
            ),
            agy_planner_line(
                1,
                "2026-12-08T10:00:05Z",
                Some(&large_content),
                Some("LARGE_PRIVATE_THINKING"),
                None,
            ),
        ],
    );

    // 2) Conversation with a normal step-0 header, then a ~600 KiB oversized record followed by a normal record.
    let oversized_id = "5ef42da6-2578-4c43-856c-b2f85c301c23";
    let before_oversized = agy_user_line(
        0,
        "2026-12-08T10:00:55Z",
        "<USER_REQUEST>\nBEFORE_OVERSIZED_PROMPT\n</USER_REQUEST>",
        false,
    );
    let oversized_line = agy_planner_line(
        1,
        "2026-12-08T10:01:00Z",
        Some(&"z".repeat(600 * 1024)),
        None,
        None,
    );
    let after_oversized = agy_user_line(
        2,
        "2026-12-08T10:01:05Z",
        "<USER_REQUEST>\nAFTER_OVERSIZED_PROMPT\n</USER_REQUEST>",
        false,
    );
    let oversized_transcript = write_agy_transcript(
        &brain,
        oversized_id,
        &[before_oversized, oversized_line, after_oversized],
    );
    let oversized_file_len = fs::metadata(&oversized_transcript).unwrap().len() as usize;

    let _db = write_wal_summaries_db(
        &app_dir,
        &[
            SummaryRow {
                conv_id: large_id,
                workspace_uris: &[file_uri(&repo)],
                project_id: "proj-budget",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Large reply",
            },
            SummaryRow {
                conv_id: oversized_id,
                workspace_uris: &[file_uri(&repo)],
                project_id: "proj-budget",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Oversized scan",
            },
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    let mut observed =
        observe_session_catalog_report(large_transcript.to_str(), large_id, "agy-large-obs", None)
            .unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 2);

    let report = Arc::new(RwLock::new(Some(observed)));
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                large_id,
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

    // Verify 20 KiB PLANNER_RESPONSE imports with ExternalIndexed + bounded sanitized surface and segments cleanly.
    let large_key = format!("session-agy:{large_id}");
    run_import_to_completion(&worker, &large_key, 16).await;
    let snap_large = handle.project().await.unwrap();
    let large_receipts = receipts_for_source(&snap_large, &large_key);
    assert_eq!(large_receipts.len(), 2);
    assert!(
        large_receipts
            .iter()
            .all(|r| r.archive_mode == SourceArchiveMode::ExternalIndexed
                && r.protected_presentation.is_none())
    );
    let large_surfaces = surface_texts_for_source(&snap_large, &large_key);
    assert!(
        large_surfaces
            .iter()
            .any(|text| text.contains("LARGE_AGY_HEAD") && text.len() <= 16 * 1024),
        "20 KiB PLANNER_RESPONSE must persist a bounded <=16 KiB sanitized surface"
    );
    assert!(
        large_surfaces
            .iter()
            .all(|text| !text.contains("LARGE_PRIVATE_THINKING"))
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
    let large_episode = episodes
        .episodes
        .values()
        .find(|ep| ep.source_observation_refs.len() == 2)
        .expect(
            "clean-store segmentation must include both user and 20 KiB assistant observations",
        );
    assert_eq!(large_episode.source_observation_refs.len(), 2);

    // Verify oversized ~600 KiB record charges byte budget per 256 KiB checkpoint without rereading prefix.
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                oversized_id,
                SessionImportAdminAction::QueueImport,
                10,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let oversized_key = format!("session-agy:{oversized_id}");
    let checkpoint_budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(1),
    };
    let mut checkpoints = 0_usize;
    let mut total_bytes = 0_usize;
    loop {
        checkpoints += 1;
        assert!(checkpoints <= 8, "oversized AGY import did not converge");
        let progress = worker
            .process_checkpoint(&oversized_key, checkpoint_budget)
            .await
            .unwrap();
        assert!(
            progress.bytes <= checkpoint_budget.max_bytes,
            "checkpoint exceeded max_bytes: {}",
            progress.bytes
        );
        total_bytes += progress.bytes;
        if progress.completed {
            break;
        }
    }
    assert!(
        checkpoints >= 3,
        "600 KiB record under 256 KiB budget must span multiple checkpoints, got {checkpoints}"
    );
    assert_eq!(
        total_bytes, oversized_file_len,
        "resumable oversized scan must read each byte exactly once without rereading prefix"
    );
    let snap_over = handle.project().await.unwrap();
    let over_surfaces = surface_texts_for_source(&snap_over, &oversized_key);
    assert!(
        over_surfaces
            .iter()
            .any(|text| text.contains("AFTER_OVERSIZED_PROMPT"))
    );

    drop(scheduler);
    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_refresh_and_queue_import_enforce_child_closure_scope_expansion_and_oversized_fairness()
{
    let temp = new_private_tempdir();
    let repo_a = temp.path().join("repo-a");
    let repo_b = temp.path().join("repo-b");
    let unregistered = temp.path().join("unregistered-ws");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    mkdir_mode(&unregistered, 0o755);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let app_dir = gemini.join("antigravity");
    let brain = app_dir.join("brain");
    for dir in [&gemini, &config_dir, &app_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&brain, 0o755);
    write_project_json(&config_dir, "proj-a", &repo_a);
    let settings_path = config_dir.join("settings.json");
    fs::write(
        &settings_path,
        serde_json::to_vec(&serde_json::json!({
            "trustedWorkspaces": [repo_a.to_string_lossy()]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600)).unwrap();

    let unacc_sid = "6ef42da6-2578-4c43-856c-b2f85c301c23";
    let child_sid = "7ef42da6-2578-4c43-856c-b2f85c301c23";
    let expand_sid = "8ef42da6-2578-4c43-856c-b2f85c301c23";
    let seed_b_sid = "8ff42da6-2578-4c43-856c-b2f85c301c23";
    let unacc_tx = write_agy_transcript(
        &brain,
        unacc_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:00:00Z",
            "UNACC_PROMPT",
            false,
        )],
    );
    let child_tx = write_agy_transcript(
        &brain,
        child_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:01:00Z",
            "CHILD_INIT",
            false,
        )],
    );
    let expand_tx = write_agy_transcript(
        &brain,
        expand_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:02:00Z",
            "EXPAND_INIT",
            false,
        )],
    );
    let _seed_b_tx = write_agy_transcript(
        &brain,
        seed_b_sid,
        &[agy_user_line(0, "2026-12-08T11:02:30Z", "SEED_B", false)],
    );

    let db = write_wal_summaries_db(
        &app_dir,
        &[
            SummaryRow {
                conv_id: unacc_sid,
                workspace_uris: &[file_uri(&repo_a), file_uri(&unregistered)],
                project_id: "proj-a",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Mixed registered and unregistered",
            },
            SummaryRow {
                conv_id: child_sid,
                workspace_uris: &[file_uri(&repo_a)],
                project_id: "proj-a",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Later confirmed child",
            },
            SummaryRow {
                conv_id: expand_sid,
                workspace_uris: &[file_uri(&repo_a)],
                project_id: "proj-a",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Later expanded scope",
            },
            SummaryRow {
                conv_id: seed_b_sid,
                workspace_uris: &[file_uri(&repo_b)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Untrusted repo B seed",
            },
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);

    // Refresh registers both repo_a (trusted) and repo_b (untrusted) via single-repo sessions.
    let mut observed =
        observe_session_catalog_report(unacc_tx.to_str(), unacc_sid, "agy-d456-obs", None).unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 4);
    // Refresh a second time now that repo_a is registered so unacc_sid retains repo_a's
    // RepositoryId as a read restriction while remaining MetadataState::Partial.
    assert!(catalog.refresh(&observed).await.unwrap() >= 1);
    let after_reg = handle.project().await.unwrap();
    let reg_view = SessionImportCurrentView::from_snapshot(&after_reg).unwrap();
    let unacc_key = format!("session-agy:{unacc_sid}");
    let unacc_entry = &reg_view.sessions[unacc_key.as_str()];
    let repo_view = RepositoryCurrentView::from_snapshot(&after_reg).unwrap();
    let repo_a_canon = fs::canonicalize(&repo_a).unwrap();
    let repo_a_id = repo_view
        .repositories
        .values()
        .find(|repo| {
            let path = Path::new(&repo.current_path);
            path == repo_a_canon || path == repo_a
        })
        .expect("repo_a registered")
        .repository_id;
    assert_eq!(unacc_entry.metadata.metadata_state, MetadataState::Partial);
    assert_eq!(
        unacc_entry.metadata.read_restrictions().collect::<Vec<_>>(),
        vec![repo_a_id],
        "mixed registered+unregistered session must retain repo_a read restriction"
    );

    // Observe child_sid and expand_sid live so both gain prospective_origin in trusted repo_a.
    let deadline = Instant::now() + Duration::from_secs(2);
    for (sid, tx) in [(child_sid, &child_tx), (expand_sid, &expand_tx)] {
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                sid,
                tx.to_str().unwrap(),
                "agy-d456-live",
                deadline,
            )
            .await
            .unwrap();
    }

    // D6: Session mixing trusted repo_a + unregistered workspace must be blocked by QueueImport
    // even after repo_a is registered and retained in repository_read_restrictions.
    let report = Arc::new(RwLock::new(Some(observed.clone())));
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                unacc_sid,
                SessionImportAdminAction::QueueImport,
                20,
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );

    // D4 & D5: Mutate summaries (child_sid gains parent; expand_sid adds untrusted repo_b) and append turns.
    db.execute(
        "UPDATE conversation_summaries SET parent_conversation_id = ?1, nesting_depth = 1 WHERE conversation_id = ?2",
        (unacc_sid, child_sid),
    )
    .unwrap();
    let both_uris = serde_json::to_string(&[file_uri(&repo_a), file_uri(&repo_b)]).unwrap();
    db.execute(
        "UPDATE conversation_summaries SET workspace_uris = ?1 WHERE conversation_id = ?2",
        (&both_uris, expand_sid),
    )
    .unwrap();
    append_lines(
        &child_tx,
        &[agy_user_line(
            1,
            "2026-12-08T11:05:00Z",
            "CHILD_LATER",
            false,
        )],
    );
    append_lines(
        &expand_tx,
        &[agy_user_line(
            1,
            "2026-12-08T11:06:00Z",
            "EXPAND_LATER",
            false,
        )],
    );

    let _ = catalog.refresh_active(&observed).await.unwrap();
    let after_active = handle.project().await.unwrap();
    let view = SessionImportCurrentView::from_snapshot(&after_active).unwrap();
    let child_key = format!("session-agy:{child_sid}");
    let expand_key = format!("session-agy:{expand_sid}");

    assert!(
        view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed),
        "D4: newly confirmed AGY child must close prospective_origin"
    );
    assert_ne!(
        view.sessions[child_key.as_str()].body_state,
        SessionBodyState::Queued
    );
    assert_eq!(
        view.sessions[expand_key.as_str()]
            .metadata
            .workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(
        view.sessions[expand_key.as_str()]
            .metadata
            .read_restrictions()
            .count(),
        2,
        "D5: scope expansion to repo_a + repo_b must retain both repository read restrictions"
    );
    assert_ne!(
        view.sessions[expand_key.as_str()].body_state,
        SessionBodyState::Queued
    );

    // D3: An AGY conversation referencing >16 registered repos is skipped locally without failing healthy refreshes.
    let mut many_uris = vec![file_uri(&repo_a), file_uri(&repo_b)];
    for idx in 0..15_usize {
        let extra = temp.path().join(format!("repo-extra-{idx:02}"));
        init_git_repo(&extra);
        let extra_sid = format!("bef42da6-2578-4c43-856c-b2f85c301c{idx:02}");
        write_agy_transcript(
            &brain,
            &extra_sid,
            &[agy_user_line(
                0,
                "2026-12-08T11:07:00Z",
                "EXTRA_SEED",
                false,
            )],
        );
        let extra_uri = serde_json::to_string(&[file_uri(&extra)]).unwrap();
        db.execute(
            "INSERT INTO conversation_summaries VALUES (?1,?2,'','',0,'','Extra','CLI','2026-12-08 11:07:00+00:00')",
            (&extra_sid, &extra_uri),
        )
        .unwrap();
        many_uris.push(file_uri(&extra));
    }
    assert!(catalog.refresh(&observed).await.unwrap() >= 15);
    let over_cap_sid = "aef42da6-2578-4c43-856c-b2f85c301c23";
    write_agy_transcript(
        &brain,
        over_cap_sid,
        &[agy_user_line(0, "2026-12-08T11:08:00Z", "OVER_CAP", false)],
    );
    let many_uris_json = serde_json::to_string(&many_uris).unwrap();
    db.execute(
        "INSERT INTO conversation_summaries VALUES (?1,?2,'','',0,'','OverCap','CLI','2026-12-08 11:08:00+00:00')",
        (over_cap_sid, &many_uris_json),
    )
    .unwrap();

    // E1: 9 queued AGY sessions (> PER_LANE_LIMIT=8) each with an oversized ~350 KiB line all converge.
    let mut big_ids = Vec::new();
    let big_line = agy_planner_line(
        1,
        "2026-12-08T11:10:00Z",
        Some(&"q".repeat(350 * 1024)),
        None,
        None,
    );
    for idx in 0..9_usize {
        let sid = format!("9ef42da6-2578-4c43-856c-b2f85c301c0{idx}");
        write_agy_transcript(
            &brain,
            &sid,
            &[
                agy_user_line(0, "2026-12-08T11:09:00Z", "START", false),
                big_line.clone(),
                agy_user_line(2, "2026-12-08T11:11:00Z", &format!("TAIL_{idx}"), false),
            ],
        );
        let uri_a = serde_json::to_string(&[file_uri(&repo_a)]).unwrap();
        db.execute(
            "INSERT INTO conversation_summaries VALUES (?1,?2,'proj-a','',0,'','Big','CLI','2026-12-08 11:11:00+00:00')",
            (&sid, &uri_a),
        )
        .unwrap();
        big_ids.push(sid);
    }
    // D3: Refresh commits all 9 healthy sessions while surfacing Unavailable for the skipped >16-repo entry.
    assert_eq!(
        catalog.refresh(&observed).await,
        Err(SessionImportServiceError::Unavailable)
    );
    for sid in &big_ids {
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    sid,
                    SessionImportAdminAction::QueueImport,
                    30,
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
    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(2),
    };
    let mut rounds = 0_usize;
    loop {
        rounds += 1;
        assert!(
            rounds <= 40,
            "9 oversized AGY sessions must converge without scan-map thrash"
        );
        let (_, retryable) = worker.process_queued_once(4, budget).await.unwrap();
        if !retryable {
            break;
        }
    }
    let final_snap = handle.project().await.unwrap();
    let final_view = SessionImportCurrentView::from_snapshot(&final_snap).unwrap();
    assert!(
        !final_view
            .sessions
            .contains_key(&format!("session-agy:{over_cap_sid}")),
        "D3: >16-repo conversation must be skipped locally without breaking healthy refreshes"
    );
    for (idx, sid) in big_ids.iter().enumerate() {
        let key = format!("session-agy:{sid}");
        assert_eq!(
            final_view.sessions[key.as_str()].body_state,
            SessionBodyState::Imported
        );
        let surfaces = surface_texts_for_source(&final_snap, &key);
        assert!(surfaces.iter().any(|t| t.contains(&format!("TAIL_{idx}"))));
    }

    // T21: Late-confirmed child session in trusted repo_a stays closed for auto-import,
    // yet an explicit `--admin session queue` imports its remaining bytes cleanly.
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_sid,
                SessionImportAdminAction::QueueImport,
                40,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    run_import_to_completion(&worker, &child_key, 16).await;
    let after_child_manual = handle.project().await.unwrap();
    let child_manual_view = SessionImportCurrentView::from_snapshot(&after_child_manual).unwrap();
    assert_eq!(
        child_manual_view.sessions[child_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        child_manual_view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed),
        "T21: manual child import must not reopen prospective_origin"
    );
    let child_surfaces = surface_texts_for_source(&after_child_manual, &child_key);
    assert!(child_surfaces.iter().any(|t| t.contains("CHILD_LATER")));

    // T22: An append observed while trust settings are temporarily unreadable is reconsidered
    // and queued once trust returns without requiring another file append.
    let trust_sid = "cef42da6-2578-4c43-856c-b2f85c301c23";
    let trust_key = format!("session-agy:{trust_sid}");
    let trust_tx = write_agy_transcript(
        &brain,
        trust_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:12:00Z",
            "TRUST_INIT",
            false,
        )],
    );
    let uri_a = serde_json::to_string(&[file_uri(&repo_a)]).unwrap();
    db.execute(
        "INSERT INTO conversation_summaries VALUES (?1,?2,'proj-a','',0,'','TrustReturn','CLI','2026-12-08 11:12:00+00:00')",
        (trust_sid, &uri_a),
    )
    .unwrap();
    catalog
        .observe_native_session_source(
            RequestId::new_v7(),
            &observed,
            trust_sid,
            trust_tx.to_str().unwrap(),
            "agy-t22-live",
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    append_lines(
        &trust_tx,
        &[agy_user_line(
            1,
            "2026-12-08T11:12:30Z",
            "TRUST_LIVE_1",
            false,
        )],
    );
    assert!(catalog.refresh_active(&observed).await.unwrap() >= 1);
    run_import_to_completion(&worker, &trust_key, 16).await;

    // Temporarily make project trust settings unreadable while appending a new complete turn.
    let project_trust_path = config_dir.join("projects").join("proj-a.json");
    let orig_project_trust = fs::read(&project_trust_path).unwrap();
    fs::write(&project_trust_path, b"not-valid-json").unwrap();
    append_lines(
        &trust_tx,
        &[agy_user_line(
            2,
            "2026-12-08T11:13:00Z",
            "AFTER_TRUST_RETURN",
            false,
        )],
    );
    let _ = catalog.refresh_active(&observed).await.unwrap();
    let mid_view =
        SessionImportCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        mid_view.sessions[trust_key.as_str()].body_state,
        SessionBodyState::Imported,
        "append during unreadable trust must not queue immediately"
    );
    assert_eq!(
        mid_view.sessions[trust_key.as_str()].metadata.file_size,
        fs::metadata(&trust_tx).unwrap().len(),
        "metadata file_size was recorded while trust was unreadable"
    );

    // Restore trust and refresh without any additional file write -> append must now queue & import.
    fs::write(&project_trust_path, &orig_project_trust).unwrap();
    assert!(catalog.refresh_active(&observed).await.unwrap() >= 1);
    run_import_to_completion(&worker, &trust_key, 16).await;
    let after_trust_snap = handle.project().await.unwrap();
    let trust_surfaces = surface_texts_for_source(&after_trust_snap, &trust_key);
    assert!(
        trust_surfaces
            .iter()
            .any(|t| t.contains("AFTER_TRUST_RETURN")),
        "T22: unqueued append must be imported once repository trust returns"
    );

    drop(db);
    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_closed_prospective_origin_enforces_ambiguous_rejection_and_repository_requeue() {
    let temp = new_private_tempdir();
    let repo_a = temp.path().join("repo-a");
    let repo_b = temp.path().join("repo-b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let cli_dir = gemini.join("antigravity-cli");
    let cli_brain = cli_dir.join("brain");
    for dir in [&gemini, &config_dir, &cli_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&cli_brain, 0o755);
    let settings_path = cli_dir.join("settings.json");
    let settings_bytes = serde_json::to_vec(&serde_json::json!({
        "trustedWorkspaces": [repo_a.to_string_lossy(), repo_b.to_string_lossy()]
    }))
    .unwrap();
    fs::write(&settings_path, &settings_bytes).unwrap();
    fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600)).unwrap();

    let seed_a_sid = "d1f42da6-2578-4c43-856c-b2f85c301c01";
    let seed_b_sid = "d2f42da6-2578-4c43-856c-b2f85c301c02";
    let ambig_fresh_sid = "d3f42da6-2578-4c43-856c-b2f85c301c03";
    let closed_repo_sid = "d4f42da6-2578-4c43-856c-b2f85c301c04";

    let seed_a_tx = write_agy_transcript(
        &cli_brain,
        seed_a_sid,
        &[agy_user_line(0, "2026-12-08T12:00:00Z", "SEED_A", false)],
    );
    write_agy_transcript(
        &cli_brain,
        seed_b_sid,
        &[agy_user_line(0, "2026-12-08T12:00:01Z", "SEED_B", false)],
    );
    let closed_repo_tx = write_agy_transcript(
        &cli_brain,
        closed_repo_sid,
        &[agy_user_line(
            0,
            "2026-12-08T12:00:02Z",
            "CLOSED_REPO_STEP_0",
            false,
        )],
    );
    let db = write_wal_summaries_db(
        &cli_dir,
        &[
            SummaryRow {
                conv_id: seed_a_sid,
                workspace_uris: &[file_uri(&repo_a)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Seed A",
            },
            SummaryRow {
                conv_id: seed_b_sid,
                workspace_uris: &[file_uri(&repo_b)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Seed B",
            },
            SummaryRow {
                conv_id: closed_repo_sid,
                workspace_uris: &[file_uri(&repo_a)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Closed Repo Requeue",
            },
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let mut observed =
        observe_session_catalog_report(seed_a_tx.to_str(), seed_a_sid, "agy-c910-obs", None)
            .unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 3);

    // Item #9: Register fresh session -> record_start == Some(0), then drift to Indexed/Ambiguous.
    let ambig_fresh_tx = cli_brain
        .join(ambig_fresh_sid)
        .join(".system_generated/logs/transcript.jsonl");
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(
        catalog
            .register_pending_fresh_session(
                &observed,
                ambig_fresh_sid,
                ambig_fresh_tx.to_str().unwrap(),
                repo_a.to_str().unwrap(),
                deadline,
            )
            .await
            .unwrap()
    );
    write_agy_transcript(
        &cli_brain,
        ambig_fresh_sid,
        &[agy_user_line(
            0,
            "2026-12-08T12:01:00Z",
            "AMBIG_FRESH_PREFIX",
            false,
        )],
    );
    let uri_a = serde_json::to_string(&[file_uri(&repo_a)]).unwrap();
    db.execute(
        "INSERT INTO conversation_summaries VALUES (?1,?2,'','',0,'','FreshAmbig','CLI','2026-12-08 12:01:00+00:00')",
        (ambig_fresh_sid, &uri_a),
    )
    .unwrap();
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                ambig_fresh_sid,
                ambig_fresh_tx.to_str().unwrap(),
                "agy-c9-live",
                deadline,
            )
            .await
            .unwrap()
    );
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                closed_repo_sid,
                closed_repo_tx.to_str().unwrap(),
                "agy-c10-live",
                deadline,
            )
            .await
            .unwrap()
    );

    let uri_both = serde_json::to_string(&[file_uri(&repo_a), file_uri(&repo_b)]).unwrap();
    db.execute(
        "UPDATE conversation_summaries SET workspace_uris = ?1 WHERE conversation_id = ?2",
        (&uri_both, ambig_fresh_sid),
    )
    .unwrap();
    append_lines(
        &ambig_fresh_tx,
        &[agy_user_line(
            1,
            "2026-12-08T12:01:05Z",
            "AMBIG_FRESH_SUFFIX_FORBIDDEN",
            false,
        )],
    );
    db.execute(
        "UPDATE conversation_summaries SET parent_conversation_id = ?1, nesting_depth = 1 WHERE conversation_id = ?2",
        (seed_a_sid, closed_repo_sid),
    )
    .unwrap();
    append_lines(
        &closed_repo_tx,
        &[agy_user_line(
            1,
            "2026-12-08T12:01:06Z",
            "CLOSED_REPO_STEP_1",
            false,
        )],
    );
    let _ = catalog.refresh_active(&observed).await.unwrap();

    let after_close = handle.project().await.unwrap();
    let close_view = SessionImportCurrentView::from_snapshot(&after_close).unwrap();
    let ambig_key = format!("session-agy:{ambig_fresh_sid}");
    let ambig_entry = &close_view.sessions[ambig_key.as_str()];
    assert_eq!(ambig_entry.metadata.metadata_state, MetadataState::Indexed);
    assert_eq!(
        ambig_entry.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    let ambig_origin = ambig_entry.metadata.prospective_origin.as_ref().unwrap();
    assert!(ambig_origin.closed);
    assert_eq!(ambig_origin.record_start, Some(0));

    let report = Arc::new(RwLock::new(Some(observed.clone())));
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                ambig_fresh_sid,
                SessionImportAdminAction::QueueImport,
                100,
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );
    let after_reject = handle.project().await.unwrap();
    let reject_view = SessionImportCurrentView::from_snapshot(&after_reject).unwrap();
    assert_eq!(
        reject_view.sessions[ambig_key.as_str()].access_decision,
        None
    );
    assert_eq!(
        reject_view.sessions[ambig_key.as_str()].body_state,
        SessionBodyState::NotImported
    );
    assert!(receipts_for_source(&after_reject, &ambig_key).is_empty());

    // Item #10: Closed AGY Repository + Indexed session manual queue & post-Imported requeue.
    let closed_key = format!("session-agy:{closed_repo_sid}");
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                closed_repo_sid,
                SessionImportAdminAction::QueueImport,
                101,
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
    run_import_to_completion(&worker, &closed_key, 16).await;

    let snap_imp1 = handle.project().await.unwrap();
    let view_imp1 = SessionImportCurrentView::from_snapshot(&snap_imp1).unwrap();
    assert_eq!(
        view_imp1.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        view_imp1.sessions[closed_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed)
    );
    let surfaces1 = surface_texts_for_source(&snap_imp1, &closed_key);
    assert!(surfaces1.iter().any(|t| t.contains("CLOSED_REPO_STEP_1")));

    // Drained transcript returns NoDelta even when trust settings are temporarily unreadable.
    fs::write(&settings_path, b"not-valid-json").unwrap();
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                closed_repo_sid,
                SessionImportAdminAction::QueueImport,
                102,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::NoDelta
    );
    fs::write(&settings_path, &settings_bytes).unwrap();

    // Appending a new turn updates file_size on refresh(); manual QueueImport requeues & imports it.
    append_lines(
        &closed_repo_tx,
        &[agy_user_line(
            2,
            "2026-12-08T12:02:00Z",
            "CLOSED_REPO_STEP_2",
            false,
        )],
    );
    assert!(catalog.refresh(&observed).await.unwrap() >= 1);
    let snap_pre_requeue = handle.project().await.unwrap();
    let view_pre_requeue = SessionImportCurrentView::from_snapshot(&snap_pre_requeue).unwrap();
    assert_eq!(
        view_pre_requeue.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                closed_repo_sid,
                SessionImportAdminAction::QueueImport,
                103,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    run_import_to_completion(&worker, &closed_key, 16).await;

    let snap_imp2 = handle.project().await.unwrap();
    let view_imp2 = SessionImportCurrentView::from_snapshot(&snap_imp2).unwrap();
    assert_eq!(
        view_imp2.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        view_imp2.sessions[closed_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed)
    );
    let surfaces2 = surface_texts_for_source(&snap_imp2, &closed_key);
    assert!(surfaces2.iter().any(|t| t.contains("CLOSED_REPO_STEP_2")));

    // Scope drift to Ambiguous after Imported blocks post-closure requeue when file_size > durable_end.
    db.execute(
        "UPDATE conversation_summaries SET workspace_uris = ?1 WHERE conversation_id = ?2",
        (&uri_both, closed_repo_sid),
    )
    .unwrap();
    append_lines(
        &closed_repo_tx,
        &[agy_user_line(
            3,
            "2026-12-08T12:03:00Z",
            "CLOSED_REPO_STEP_3_FORBIDDEN",
            false,
        )],
    );
    assert!(catalog.refresh(&observed).await.unwrap() >= 1);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                closed_repo_sid,
                SessionImportAdminAction::QueueImport,
                104,
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );
    let snap_after_drift = handle.project().await.unwrap();
    let surfaces_after_drift = surface_texts_for_source(&snap_after_drift, &closed_key);
    assert!(
        surfaces_after_drift
            .iter()
            .all(|t| !t.contains("CLOSED_REPO_STEP_3_FORBIDDEN"))
    );

    drop(db);
    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_live_append_over_16_mib_waits_for_newline_then_imports_and_segments() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo-huge");
    init_git_repo(&repo);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let cli_dir = gemini.join("antigravity-cli");
    let cli_brain = cli_dir.join("brain");
    for dir in [&gemini, &config_dir, &cli_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&cli_brain, 0o755);
    let settings = cli_dir.join("settings.json");
    fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({
            "trustedWorkspaces": [repo.to_string_lossy()]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

    let huge_sid = "e1f42da6-2578-4c43-856c-b2f85c301c01";
    let huge_key = format!("session-agy:{huge_sid}");
    let huge_tx = write_agy_transcript(
        &cli_brain,
        huge_sid,
        &[agy_user_line(
            0,
            "2026-12-08T13:00:00Z",
            "<USER_REQUEST>\nHUGE_LIVE_INIT\n</USER_REQUEST>",
            false,
        )],
    );
    let _db = write_wal_summaries_db(
        &cli_dir,
        &[SummaryRow {
            conv_id: huge_sid,
            workspace_uris: &[file_uri(&repo)],
            project_id: "",
            parent_id: "",
            nesting_depth: 0,
            agent_name: "",
            title: "Huge live AGY",
        }],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let mut observed =
        observe_session_catalog_report(huge_tx.to_str(), huge_sid, "agy-huge-obs", None).unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert!(
        catalog
            .observe_native_session_source(
                RequestId::new_v7(),
                &observed,
                huge_sid,
                huge_tx.to_str().unwrap(),
                "agy-huge-live",
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );

    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let report = Arc::new(RwLock::new(Some(observed.clone())));
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let budget = SessionImportBudget {
        max_bytes: 2 * 1024 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(2),
    };

    // Append >16 MiB PLANNER_RESPONSE without '\n': updates metadata without queueing.
    let huge_payload = "h".repeat(16 * 1024 * 1024 + 64 * 1024);
    let huge_line = agy_planner_line(1, "2026-12-08T13:01:00Z", Some(&huge_payload), None, None);
    {
        let mut file = OpenOptions::new().append(true).open(&huge_tx).unwrap();
        file.write_all(huge_line.as_bytes()).unwrap();
        file.flush().unwrap();
    }
    assert_eq!(catalog.refresh_active(&observed).await.unwrap(), 1);
    assert_eq!(catalog.refresh_active(&observed).await.unwrap(), 0);
    let before_nl = handle.project().await.unwrap();
    let before_nl_view = SessionImportCurrentView::from_snapshot(&before_nl).unwrap();
    assert_eq!(
        before_nl_view.sessions[huge_key.as_str()].body_state,
        SessionBodyState::NotImported
    );
    assert_eq!(
        worker.process_queued_once(4, budget).await.unwrap(),
        (0, false)
    );

    // Finish the >16 MiB record with '\n' and append subsequent turns.
    {
        let mut file = OpenOptions::new().append(true).open(&huge_tx).unwrap();
        writeln!(file).unwrap();
        writeln!(
            file,
            "{}",
            agy_user_line(
                2,
                "2026-12-08T13:02:00Z",
                "<USER_REQUEST>\nAFTER_17MIB_USER\n</USER_REQUEST>",
                false
            )
        )
        .unwrap();
        writeln!(
            file,
            "{}",
            agy_planner_line(
                3,
                "2026-12-08T13:02:01Z",
                Some("AFTER_17MIB_REPLY"),
                None,
                None
            )
        )
        .unwrap();
    }
    assert!(catalog.refresh_active(&observed).await.unwrap() >= 1);
    let after_nl = handle.project().await.unwrap();
    let after_nl_view = SessionImportCurrentView::from_snapshot(&after_nl).unwrap();
    assert_eq!(
        after_nl_view.sessions[huge_key.as_str()].body_state,
        SessionBodyState::Queued
    );

    let mut rounds = 0_usize;
    loop {
        rounds += 1;
        assert!(rounds <= 32, ">16 MiB live AGY import did not converge");
        let (_, retryable) = worker.process_queued_once(4, budget).await.unwrap();
        if !retryable {
            break;
        }
    }
    let imported_snap = handle.project().await.unwrap();
    let imported_view = SessionImportCurrentView::from_snapshot(&imported_snap).unwrap();
    assert_eq!(
        imported_view.sessions[huge_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    let surfaces = surface_texts_for_source(&imported_snap, &huge_key);
    assert!(surfaces.iter().any(|t| t.contains("AFTER_17MIB_USER")));
    assert!(surfaces.iter().any(|t| t.contains("AFTER_17MIB_REPLY")));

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
    let facts = CurrentFacts::try_from(after_seg.clone()).unwrap();
    let episodes = EpisodeCurrentView::from_snapshot(&after_seg).unwrap();
    let after_obs_id = receipts_for_source(&after_seg, &huge_key)
        .into_iter()
        .find(|r| {
            facts
                .evidence_surface(r.source_observation_id)
                .is_some_and(|(s, _)| s.protected_text.contains("AFTER_17MIB_USER"))
        })
        .expect("AFTER_17MIB_USER receipt")
        .source_observation_id;
    assert!(
        episodes
            .episodes
            .values()
            .any(|ep| ep.source_observation_refs.contains(&after_obs_id)),
        "expected WorkEpisode covering post-17MiB turn"
    );

    drop(scheduler);
    drop(worker);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_child_without_prospective_origin_skips_auto_queue_and_allows_manual_requeue() {
    let temp = new_private_tempdir();
    let repo = temp.path().join("repo-child-requeue");
    init_git_repo(&repo);

    let gemini = temp.path().join(".gemini");
    let config_dir = gemini.join("config");
    let cli_dir = gemini.join("antigravity-cli");
    let cli_brain = cli_dir.join("brain");
    for dir in [&gemini, &config_dir, &cli_dir] {
        mkdir_mode(dir, 0o700);
    }
    mkdir_mode(&cli_brain, 0o755);
    let settings = cli_dir.join("settings.json");
    fs::write(
        &settings,
        serde_json::to_vec(&serde_json::json!({
            "trustedWorkspaces": [repo.to_string_lossy()]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

    let parent_sid = "f1f42da6-2578-4c43-856c-b2f85c301c01";
    let child_sid = "f2f42da6-2578-4c43-856c-b2f85c301c02";
    let child_key = format!("session-agy:{child_sid}");
    let parent_tx = write_agy_transcript(
        &cli_brain,
        parent_sid,
        &[agy_user_line(
            0,
            "2026-12-08T14:00:00Z",
            "<USER_REQUEST>\nCHILD_REQUEUE_PARENT\n</USER_REQUEST>",
            false,
        )],
    );
    let child_tx = write_agy_transcript(
        &cli_brain,
        child_sid,
        &[agy_user_line(
            0,
            "2026-12-08T14:00:10Z",
            "<USER_REQUEST>\nCHILD_INIT_STEP_0\n</USER_REQUEST>",
            false,
        )],
    );
    let _db = write_wal_summaries_db(
        &cli_dir,
        &[
            SummaryRow {
                conv_id: parent_sid,
                workspace_uris: &[file_uri(&repo)],
                project_id: "",
                parent_id: "",
                nesting_depth: 0,
                agent_name: "",
                title: "Parent AGY",
            },
            SummaryRow {
                conv_id: child_sid,
                workspace_uris: &[file_uri(&repo)],
                project_id: "",
                parent_id: parent_sid,
                nesting_depth: 1,
                agent_name: "worker",
                title: "Child AGY",
            },
        ],
    );

    let data = temp.path().join("data");
    let writer = open_writer(&data).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let catalog = SessionCatalogService::new(handle.clone(), CONFIG);
    let mut observed =
        observe_session_catalog_report(parent_tx.to_str(), parent_sid, "agy-child-obs", None)
            .unwrap();
    observed
        .merge_verified_agy_config_root(&config_dir)
        .unwrap();
    assert_eq!(catalog.refresh(&observed).await.unwrap(), 2);

    let report = Arc::new(RwLock::new(Some(observed.clone())));
    let admin = SessionImportAdminService::new(handle.clone(), Arc::clone(&report), CONFIG);
    DeviceKeyStore::new(temp.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worker =
        SessionImportWorker::new(handle.clone(), runtime(temp.path()), Arc::clone(&report))
            .unwrap();
    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 16,
        max_work_time: Duration::from_millis(500),
    };

    let init_snap = handle.project().await.unwrap();
    let init_view = SessionImportCurrentView::from_snapshot(&init_snap).unwrap();
    let child_init = &init_view.sessions[child_key.as_str()];
    assert!(child_init.metadata.prospective_origin.is_none());
    assert_eq!(child_init.body_state, SessionBodyState::NotImported);

    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_sid,
                SessionImportAdminAction::QueueImport,
                200,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    run_import_to_completion(&worker, &child_key, 16).await;

    let snap_imp1 = handle.project().await.unwrap();
    let view_imp1 = SessionImportCurrentView::from_snapshot(&snap_imp1).unwrap();
    let imported_1 = &view_imp1.sessions[child_key.as_str()];
    assert_eq!(imported_1.body_state, SessionBodyState::Imported);
    assert!(imported_1.metadata.prospective_origin.is_none());
    let durable_size_1 = fs::metadata(&child_tx).unwrap().len();
    assert_eq!(imported_1.metadata.file_size, durable_size_1);
    assert_eq!(receipts_for_source(&snap_imp1, &child_key).len(), 1);
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_sid,
                SessionImportAdminAction::QueueImport,
                201,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::NoDelta
    );

    // Appending a new line updates file_size on refresh without auto-queueing the AGY child.
    append_lines(
        &child_tx,
        &[agy_planner_line(
            1,
            "2026-12-08T14:00:20Z",
            Some("CHILD_APPEND_STEP_1"),
            None,
            None,
        )],
    );
    let delta_bytes = (fs::metadata(&child_tx).unwrap().len() - durable_size_1) as usize;
    assert!(delta_bytes > 0);
    assert!(catalog.refresh(&observed).await.unwrap() >= 1);

    let snap_after_append = handle.project().await.unwrap();
    let view_after_append = SessionImportCurrentView::from_snapshot(&snap_after_append).unwrap();
    let after_append = &view_after_append.sessions[child_key.as_str()];
    assert_eq!(after_append.body_state, SessionBodyState::Imported);
    assert!(after_append.metadata.prospective_origin.is_none());
    assert!(after_append.metadata.file_size > durable_size_1);
    assert_eq!(
        worker.process_queued_once(4, budget).await.unwrap(),
        (0, false)
    );

    // Manual QueueImport requeues and imports only the newly appended bytes.
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_sid,
                SessionImportAdminAction::QueueImport,
                202,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let progress = worker.process_checkpoint(&child_key, budget).await.unwrap();
    assert!(progress.completed);
    assert_eq!(progress.records, 1);
    assert_eq!(progress.bytes, delta_bytes);

    let snap_imp2 = handle.project().await.unwrap();
    let view_imp2 = SessionImportCurrentView::from_snapshot(&snap_imp2).unwrap();
    assert_eq!(
        view_imp2.sessions[child_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert_eq!(receipts_for_source(&snap_imp2, &child_key).len(), 2);
    let surfaces2 = surface_texts_for_source(&snap_imp2, &child_key);
    assert!(surfaces2.iter().any(|t| t.contains("CHILD_INIT_STEP_0")));
    assert!(surfaces2.iter().any(|t| t.contains("CHILD_APPEND_STEP_1")));

    drop(worker);
    drop(admin);
    drop(catalog);
    drop(handle);
    task.await.unwrap().unwrap();
}
