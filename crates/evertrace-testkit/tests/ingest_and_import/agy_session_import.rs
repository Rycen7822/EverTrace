use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evertrace_capture::CasStore;
use evertrace_codex::{CodexCapabilities, SessionCatalogRootKind};
use evertrace_domain::evidence::{
    EventTimeProvenance, EvidenceSourceKind, ObservationRole, SourceArchiveMode,
    UnsupportedRecordClassification,
};
use evertrace_engine::{
    SessionImportBudget,
    repository::observe_session_catalog_report,
    session_import::{SessionImportAdminOutcome, SessionImportServiceError},
};
use evertrace_store::{
    CurrentFacts, MetadataState, SessionBodyState, WorkspaceResolutionKind,
    repository::RepositoryCurrentView,
};
use rusqlite::Connection;
use tempfile::TempDir;

use super::import_harness::{
    SessionImportHarness, append_lines, init_git_repo, mkdir_mode, new_private_tempdir,
    receipts_for_source, surface_texts_for_source,
};

const CONFIG: [u8; 32] = [0x3b; 32];

fn agy_key(sid: &str) -> String {
    format!("session-agy:{sid}")
}

fn file_uri(path: &Path) -> String {
    format!("file://{}", path.to_str().unwrap())
}

struct SummaryRow<'a> {
    conv_id: &'a str,
    workspace_uris: Vec<String>,
    project_id: &'a str,
    parent_id: &'a str,
    nesting_depth: i64,
    agent_name: &'a str,
    title: &'a str,
}

impl<'a> SummaryRow<'a> {
    fn root(conv_id: &'a str, repos: &[&Path], project_id: &'a str, title: &'a str) -> Self {
        Self {
            conv_id,
            workspace_uris: repos.iter().map(|p| file_uri(p)).collect(),
            project_id,
            parent_id: "",
            nesting_depth: 0,
            agent_name: "",
            title,
        }
    }

    fn child(
        conv_id: &'a str,
        repos: &[&Path],
        project_id: &'a str,
        parent_id: &'a str,
        title: &'a str,
    ) -> Self {
        Self {
            conv_id,
            workspace_uris: repos.iter().map(|p| file_uri(p)).collect(),
            project_id,
            parent_id,
            nesting_depth: 1,
            agent_name: "worker",
            title,
        }
    }
}

fn insert_summary_row(conn: &Connection, row: &SummaryRow<'_>) {
    let uris_json = serde_json::to_string(&row.workspace_uris).unwrap();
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

fn update_summary_workspaces(conn: &Connection, conv_id: &str, repos: &[&Path]) {
    let uris: Vec<String> = repos.iter().map(|p| file_uri(p)).collect();
    let uris_json = serde_json::to_string(&uris).unwrap();
    conn.execute(
        "UPDATE conversation_summaries SET workspace_uris = ?1 WHERE conversation_id = ?2",
        (&uris_json, conv_id),
    )
    .unwrap();
}

struct AgyFixture {
    temp: TempDir,
    config_dir: PathBuf,
    app_dir: PathBuf,
    app_brain: PathBuf,
    cli_dir: PathBuf,
    cli_brain: PathBuf,
}

impl AgyFixture {
    fn new() -> Self {
        let temp = new_private_tempdir();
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
        Self {
            temp,
            config_dir,
            app_dir,
            app_brain,
            cli_dir,
            cli_brain,
        }
    }

    fn root(&self) -> &Path {
        self.temp.path()
    }

    fn init_repo(&self, name: &str) -> PathBuf {
        let repo = self.root().join(name);
        init_git_repo(&repo);
        repo
    }

    fn write_project_json(&self, project_id: &str, repo: &Path) -> PathBuf {
        let projects = self.config_dir.join("projects");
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
        path
    }

    fn write_trusted_settings(&self, dir: &Path, repos: &[&Path]) -> PathBuf {
        let path = dir.join("settings.json");
        let workspaces: Vec<String> = repos
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({ "trustedWorkspaces": workspaces })).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn write_transcript(&self, brain: &Path, conv_id: &str, lines: &[String]) -> PathBuf {
        let conv_dir = brain.join(conv_id);
        let sys_dir = conv_dir.join(".system_generated");
        let logs_dir = sys_dir.join("logs");
        for dir in [&conv_dir, &sys_dir, &logs_dir] {
            mkdir_mode(dir, 0o755);
        }
        let path = logs_dir.join("transcript.jsonl");
        let mut body = lines.join("\n");
        body.push('\n');
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        path
    }

    fn open_summaries_db(&self, app_dir: &Path, rows: &[SummaryRow<'_>]) -> Connection {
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
            insert_summary_row(&conn, row);
        }
        for suffix in ["", "-wal", "-shm"] {
            let candidate = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
            if candidate.exists() {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        conn
    }

    fn observe(&self, transcript: &Path, sid: &str, tag: &str) -> CodexCapabilities {
        let mut report =
            observe_session_catalog_report(transcript.to_str(), sid, tag, None).unwrap();
        report
            .merge_verified_agy_config_root(&self.config_dir)
            .unwrap();
        report
    }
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

fn agy_generic_line(step: u64, ts: &str, content: &str) -> String {
    serde_json::json!({
        "step_index": step,
        "source": "MODEL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": ts,
        "content": content,
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_dual_roots_wal_fallback_child_gating_rewind_sanitization_and_segmentation() {
    let fx = AgyFixture::new();
    let repo = fx.init_repo("repo");

    // Non-UUID directory under brain/ must be skipped cleanly without aborting discovery.
    let junk_dir = fx.app_brain.join("tempmediaStorage");
    mkdir_mode(&junk_dir, 0o755);
    fs::write(junk_dir.join("preview.png"), b"png-bytes").unwrap();

    // Project JSON grants both AGY trust and ephemeral worktree fallback.
    fx.write_project_json("proj-agy-1", &repo);

    let root_id = "019d0000-0000-7000-8000-00000000a101";
    let child_id = "019d0000-0000-7000-8000-00000000a102";
    let cli_id = "019d0000-0000-7000-8000-00000000a103";
    let ephemeral_wt = fx.app_dir.join("worktrees").join(root_id).join("wt-gone");

    let _app_db = fx.open_summaries_db(
        &fx.app_dir,
        &[
            SummaryRow::root(root_id, &[&repo], "proj-agy-1", "AGY root session"),
            SummaryRow::child(
                child_id,
                &[&ephemeral_wt],
                "proj-agy-1",
                root_id,
                "AGY subagent child",
            ),
        ],
    );
    let _cli_db = fx.open_summaries_db(
        &fx.cli_dir,
        &[SummaryRow::root(
            cli_id,
            &[&repo],
            "proj-agy-1",
            "AGY CLI session",
        )],
    );

    let root_tx = fx.write_transcript(
        &fx.app_brain,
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
    let child_tx = fx.write_transcript(
        &fx.app_brain,
        child_id,
        &[agy_user_line(
            0,
            "2026-12-08T09:01:00Z",
            "<USER_REQUEST>\nCHILD_INITIAL_TASK\n</USER_REQUEST>",
            false,
        )],
    );
    let cli_tx = fx.write_transcript(
        &fx.cli_brain,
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

    // Observe App brain/ via transcript_full.jsonl (matching real AGY hooks) and CLI brain/.
    let root_full = root_tx.with_file_name("transcript_full.jsonl");
    let mut combined = fx.observe(&root_full, root_id, "agy-obs-app");
    let cli_obs =
        observe_session_catalog_report(cli_tx.to_str(), cli_id, "agy-obs-cli", None).unwrap();
    for root in cli_obs.session_catalog_roots().iter().cloned() {
        combined.merge_session_root(root);
    }
    assert_eq!(combined.session_catalog_roots().len(), 2);
    assert!(combined.session_catalog_roots().iter().all(|root| {
        root.root_kind == SessionCatalogRootKind::AgySessions
            && root.layout_revision == "agy_transcript_jsonl_v1"
    }));

    let h = SessionImportHarness::open(fx.root(), CONFIG, combined.clone()).await;

    let empty_report = CodexCapabilities::unobserved("agy-unobserved");
    assert_eq!(
        h.catalog.refresh(&empty_report).await,
        Err(SessionImportServiceError::Unavailable)
    );

    assert!(
        h.observe_live(&combined, root_id, &root_full, "agy-live-root")
            .await
    );
    let _ = h
        .observe_live(&combined, child_id, &child_tx, "agy-live-child")
        .await;

    append_lines(
        &root_tx,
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
        &child_tx,
        &[agy_planner_line(
            1,
            "2026-12-08T09:01:05Z",
            Some("CHILD_MANUAL_IMPORT_REPLY"),
            Some("CHILD_THINKING_SECRET"),
            None,
        )],
    );

    assert_eq!(h.catalog.refresh(&combined).await.unwrap(), 3);
    assert_eq!(h.catalog.refresh_active(&combined).await.unwrap(), 0);

    let import_view = h.import_view().await;
    let (root_key, child_key, cli_key) = (agy_key(root_id), agy_key(child_id), agy_key(cli_id));
    for key in [&root_key, &child_key, &cli_key] {
        let entry = import_view.sessions.get(key.as_str()).expect(key);
        assert_eq!(entry.metadata.metadata_state, MetadataState::Indexed);
        assert_eq!(
            entry.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Repository
        );
        assert!(entry.metadata.resolved_repository_instance_id.is_some());
    }
    assert!(
        import_view.sessions[root_key.as_str()]
            .metadata
            .prospective_origin
            .is_some()
    );
    assert_eq!(
        import_view.sessions[root_key.as_str()].body_state,
        SessionBodyState::Queued
    );
    assert!(
        import_view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .is_none()
    );
    assert_eq!(
        import_view.sessions[child_key.as_str()].body_state,
        SessionBodyState::NotImported
    );

    h.import_all(&root_key).await;
    let snap1 = h.snapshot().await;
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
        &root_tx,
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
    assert_eq!(h.catalog.refresh(&combined).await.unwrap(), 1);
    h.import_all(&root_key).await;

    let snap2 = h.snapshot().await;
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
    let cas = CasStore::open_existing(fx.root().join("cas")).unwrap();
    assert!(cas.read(&msg_receipt.cas_ref.parse().unwrap()).is_err());

    // Manual admin queue of child conversation succeeds despite ephemeral worktree fallback.
    assert_eq!(
        h.queue_import(child_id, 10).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    h.import_all(&child_key).await;
    let child_surfaces = surface_texts_for_source(&h.snapshot().await, &child_key);
    assert!(
        child_surfaces
            .iter()
            .any(|t| t.contains("CHILD_MANUAL_IMPORT_REPLY"))
    );
    assert!(
        child_surfaces
            .iter()
            .all(|t| !t.contains("CHILD_THINKING_SECRET"))
    );

    let (_, episodes) = h.run_segmentation(2).await;
    assert!(
        !episodes.episodes.is_empty(),
        "expected deterministic WorkEpisode for AGY session"
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_trust_from_cli_settings_admits_trusted_repo_and_blocks_untrusted_repo() {
    let fx = AgyFixture::new();
    let trusted_repo = fx.init_repo("repo-trusted");
    let untrusted_repo = fx.init_repo("repo-untrusted");
    fx.write_trusted_settings(&fx.cli_dir, &[&trusted_repo]);

    let trusted_sid = "019d0000-0000-7000-8000-00000000a201";
    let untrusted_sid = "019d0000-0000-7000-8000-00000000a202";
    let _db = fx.open_summaries_db(
        &fx.cli_dir,
        &[
            SummaryRow::root(trusted_sid, &[&trusted_repo], "", "Trusted CLI session"),
            SummaryRow::root(
                untrusted_sid,
                &[&untrusted_repo],
                "",
                "Untrusted CLI session",
            ),
        ],
    );
    let trusted_tx = fx.write_transcript(
        &fx.cli_brain,
        trusted_sid,
        &[agy_user_line(
            0,
            "2026-12-08T09:10:00Z",
            "<USER_REQUEST>\nTRUSTED_SETTINGS_PROMPT\n</USER_REQUEST>",
            false,
        )],
    );
    let untrusted_tx = fx.write_transcript(
        &fx.cli_brain,
        untrusted_sid,
        &[agy_user_line(
            0,
            "2026-12-08T09:11:00Z",
            "<USER_REQUEST>\nUNTRUSTED_REPO_PROMPT\n</USER_REQUEST>",
            false,
        )],
    );

    let observed = fx.observe(&trusted_tx, trusted_sid, "agy-trust-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    let mut cfg_file = evertrace_domain::config::EffectiveConfig::default()
        .config()
        .clone();
    cfg_file.session_import.exclude_paths = vec![untrusted_repo.to_string_lossy().into_owned()];
    let policy_cfg = evertrace_domain::config::EffectiveConfig::new(cfg_file).unwrap();
    let gated_catalog = h.catalog.for_config(&policy_cfg);
    let gated_admin = h.admin.for_config(&policy_cfg);
    assert_eq!(gated_catalog.refresh(&observed).await.unwrap(), 2);

    assert!(
        gated_catalog
            .observe_native_session_source(
                evertrace_domain::ids::RequestId::new_v7(),
                &observed,
                trusted_sid,
                trusted_tx.to_str().unwrap(),
                "agy-trust-live-ok",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap()
    );
    let _ = gated_catalog
        .observe_native_session_source(
            evertrace_domain::ids::RequestId::new_v7(),
            &observed,
            untrusted_sid,
            untrusted_tx.to_str().unwrap(),
            "agy-trust-live-blocked",
            Instant::now() + Duration::from_secs(5),
        )
        .await;

    let view = h.import_view().await;
    let trusted_key = agy_key(trusted_sid);
    let untrusted_key = agy_key(untrusted_sid);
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

    assert_eq!(
        gated_admin
            .handle(
                evertrace_domain::ids::RequestId::new_v7(),
                trusted_sid,
                evertrace_engine::session_import::SessionImportAdminAction::QueueImport,
                10,
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    assert_eq!(
        gated_admin
            .handle(
                evertrace_domain::ids::RequestId::new_v7(),
                untrusted_sid,
                evertrace_engine::session_import::SessionImportAdminAction::QueueImport,
                10,
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );
    drop(gated_admin);
    drop(gated_catalog);

    h.import_all(&trusted_key).await;
    let surfaces = surface_texts_for_source(&h.snapshot().await, &trusted_key);
    assert!(
        surfaces
            .iter()
            .any(|t| t.contains("TRUSTED_SETTINGS_PROMPT"))
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_large_planner_response_segments_cleanly_and_oversized_scan_charges_byte_budget() {
    let fx = AgyFixture::new();
    let repo = fx.init_repo("repo-budget");
    fx.write_project_json("proj-budget", &repo);

    let large_id = "4ef42da6-2578-4c43-856c-b2f85c301c23";
    let large_content = format!("LARGE_AGY_HEAD {} LARGE_AGY_TAIL", "x".repeat(20 * 1024));
    let large_tx = fx.write_transcript(
        &fx.app_brain,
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

    let oversized_id = "5ef42da6-2578-4c43-856c-b2f85c301c23";
    let oversized_tx = fx.write_transcript(
        &fx.app_brain,
        oversized_id,
        &[
            agy_user_line(
                0,
                "2026-12-08T10:00:55Z",
                "<USER_REQUEST>\nBEFORE_OVERSIZED_PROMPT\n</USER_REQUEST>",
                false,
            ),
            agy_planner_line(
                1,
                "2026-12-08T10:01:00Z",
                Some(&"z".repeat(600 * 1024)),
                None,
                None,
            ),
            agy_user_line(
                2,
                "2026-12-08T10:01:05Z",
                "<USER_REQUEST>\nAFTER_OVERSIZED_PROMPT\n</USER_REQUEST>",
                false,
            ),
        ],
    );
    let oversized_file_len = fs::metadata(&oversized_tx).unwrap().len() as usize;

    let _db = fx.open_summaries_db(
        &fx.app_dir,
        &[
            SummaryRow::root(large_id, &[&repo], "proj-budget", "Large reply"),
            SummaryRow::root(oversized_id, &[&repo], "proj-budget", "Oversized scan"),
        ],
    );

    let observed = fx.observe(&large_tx, large_id, "agy-large-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 2);

    assert_eq!(
        h.queue_import(large_id, 10).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let large_key = agy_key(large_id);
    h.import_all(&large_key).await;

    let snap_large = h.snapshot().await;
    let large_receipts = receipts_for_source(&snap_large, &large_key);
    assert_eq!(large_receipts.len(), 2);
    assert!(large_receipts.iter().all(|r| {
        r.archive_mode == SourceArchiveMode::ExternalIndexed && r.protected_presentation.is_none()
    }));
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
            .all(|t| !t.contains("LARGE_PRIVATE_THINKING"))
    );

    let (_, episodes) = h.run_segmentation(2).await;
    let large_episode = episodes
        .episodes
        .values()
        .find(|ep| ep.source_observation_refs.len() == 2)
        .expect(
            "clean-store segmentation must include both user and 20 KiB assistant observations",
        );
    assert_eq!(large_episode.source_observation_refs.len(), 2);

    assert_eq!(
        h.queue_import(oversized_id, 10).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let oversized_key = agy_key(oversized_id);
    let checkpoint_budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(1),
    };
    let (mut checkpoints, mut total_bytes) = (0_usize, 0_usize);
    loop {
        checkpoints += 1;
        assert!(checkpoints <= 8, "oversized AGY import did not converge");
        let progress = h
            .worker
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
    let over_surfaces = surface_texts_for_source(&h.snapshot().await, &oversized_key);
    assert!(
        over_surfaces
            .iter()
            .any(|t| t.contains("AFTER_OVERSIZED_PROMPT"))
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_refresh_enforces_unaccounted_restriction_child_closure_and_scope_expansion() {
    let fx = AgyFixture::new();
    let repo_a = fx.init_repo("repo-a");
    let repo_b = fx.init_repo("repo-b");
    let unregistered = fx.root().join("unregistered-ws");
    mkdir_mode(&unregistered, 0o755);
    fx.write_project_json("proj-a", &repo_a);
    fx.write_trusted_settings(&fx.config_dir, &[&repo_a]);

    let unacc_sid = "6ef42da6-2578-4c43-856c-b2f85c301c23";
    let child_sid = "7ef42da6-2578-4c43-856c-b2f85c301c23";
    let expand_sid = "8ef42da6-2578-4c43-856c-b2f85c301c23";
    let seed_b_sid = "8ff42da6-2578-4c43-856c-b2f85c301c23";

    let unacc_tx = fx.write_transcript(
        &fx.app_brain,
        unacc_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:00:00Z",
            "UNACC_PROMPT",
            false,
        )],
    );
    let child_tx = fx.write_transcript(
        &fx.app_brain,
        child_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:01:00Z",
            "CHILD_INIT",
            false,
        )],
    );
    let expand_tx = fx.write_transcript(
        &fx.app_brain,
        expand_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:02:00Z",
            "EXPAND_INIT",
            false,
        )],
    );
    fx.write_transcript(
        &fx.app_brain,
        seed_b_sid,
        &[agy_user_line(0, "2026-12-08T11:02:30Z", "SEED_B", false)],
    );

    let db = fx.open_summaries_db(
        &fx.app_dir,
        &[
            SummaryRow::root(
                unacc_sid,
                &[&repo_a, &unregistered],
                "proj-a",
                "Mixed reg+unreg",
            ),
            SummaryRow::root(child_sid, &[&repo_a], "proj-a", "Later confirmed child"),
            SummaryRow::root(expand_sid, &[&repo_a], "proj-a", "Later expanded scope"),
            SummaryRow::root(seed_b_sid, &[&repo_b], "", "Untrusted repo B seed"),
        ],
    );

    let observed = fx.observe(&unacc_tx, unacc_sid, "agy-d456-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;

    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 4);
    assert!(h.catalog.refresh(&observed).await.unwrap() >= 1);

    let after_reg = h.snapshot().await;
    let reg_view = h.import_view().await;
    let unacc_entry = &reg_view.sessions[agy_key(unacc_sid).as_str()];
    let repo_view = RepositoryCurrentView::from_snapshot(&after_reg).unwrap();
    let repo_a_canon = fs::canonicalize(&repo_a).unwrap();
    let repo_a_id = repo_view
        .repositories
        .values()
        .find(|r| {
            let p = Path::new(&r.current_path);
            p == repo_a_canon || p == repo_a
        })
        .expect("repo_a registered")
        .repository_id;
    assert_eq!(unacc_entry.metadata.metadata_state, MetadataState::Partial);
    assert_eq!(
        unacc_entry.metadata.read_restrictions().collect::<Vec<_>>(),
        vec![repo_a_id],
        "mixed registered+unregistered session must retain repo_a read restriction"
    );

    for (sid, tx) in [(child_sid, &child_tx), (expand_sid, &expand_tx)] {
        h.observe_live(&observed, sid, tx, "agy-d456-live").await;
    }
    let expand_old_hint = h.import_view().await.sessions[agy_key(expand_sid).as_str()]
        .metadata
        .workspace_hint
        .clone();
    assert!(expand_old_hint.is_some());

    assert_eq!(
        h.queue_import(unacc_sid, 20).await,
        Err(SessionImportServiceError::Unavailable)
    );

    db.execute(
        "UPDATE conversation_summaries SET parent_conversation_id = ?1, nesting_depth = 1 WHERE conversation_id = ?2",
        (unacc_sid, child_sid),
    )
    .unwrap();
    update_summary_workspaces(&db, expand_sid, &[&repo_a, &repo_b]);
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

    let _ = h.catalog.refresh_active(&observed).await.unwrap();
    let view = h.import_view().await;
    let child_key = agy_key(child_sid);
    let expand_key = agy_key(expand_sid);
    assert!(
        view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|o| o.closed),
        "D4: newly confirmed AGY child must close prospective_origin"
    );
    assert_ne!(
        view.sessions[child_key.as_str()].body_state,
        SessionBodyState::Queued
    );
    let expand_session = &view.sessions[expand_key.as_str()];
    assert_eq!(
        expand_session.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(expand_session.metadata.workspace_hint, expand_old_hint);
    assert_eq!(
        expand_session.metadata.resolved_repository_instance_id,
        None
    );
    assert_eq!(expand_session.metadata.resolved_worktree_instance_id, None);
    assert!(
        expand_session
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed)
    );
    assert_eq!(
        expand_session.metadata.read_restrictions().count(),
        2,
        "D5: scope expansion to repo_a + repo_b must retain both repository read restrictions"
    );
    assert_ne!(expand_session.body_state, SessionBodyState::Queued);

    assert_eq!(
        h.queue_import(child_sid, 40).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    h.import_all(&child_key).await;
    let child_manual_view = h.import_view().await;
    assert_eq!(
        child_manual_view.sessions[child_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        child_manual_view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|o| o.closed),
        "T21: manual child import must not reopen prospective_origin"
    );
    let child_surfaces = surface_texts_for_source(&h.snapshot().await, &child_key);
    assert!(child_surfaces.iter().any(|t| t.contains("CHILD_LATER")));

    drop(db);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_refresh_skips_over_16_repo_session_and_converges_9_oversized_imports() {
    let fx = AgyFixture::new();
    let repo_a = fx.init_repo("repo-a");
    let repo_b = fx.init_repo("repo-b");
    fx.write_project_json("proj-a", &repo_a);

    let seed_a_sid = "7ef42da6-2578-4c43-856c-b2f85c301c01";
    let seed_b_sid = "8ff42da6-2578-4c43-856c-b2f85c301c23";
    let seed_a_tx = fx.write_transcript(
        &fx.app_brain,
        seed_a_sid,
        &[agy_user_line(0, "2026-12-08T11:01:00Z", "SEED_A", false)],
    );
    fx.write_transcript(
        &fx.app_brain,
        seed_b_sid,
        &[agy_user_line(0, "2026-12-08T11:02:30Z", "SEED_B", false)],
    );
    let db = fx.open_summaries_db(
        &fx.app_dir,
        &[
            SummaryRow::root(seed_a_sid, &[&repo_a], "proj-a", "Repo A seed"),
            SummaryRow::root(seed_b_sid, &[&repo_b], "", "Repo B seed"),
        ],
    );

    let observed = fx.observe(&seed_a_tx, seed_a_sid, "agy-d3e1-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 2);

    let mut many_repos = vec![repo_a.clone(), repo_b.clone()];
    for idx in 0..15_usize {
        let extra = fx.init_repo(&format!("repo-extra-{idx:02}"));
        let extra_sid = format!("bef42da6-2578-4c43-856c-b2f85c301c{idx:02}");
        fx.write_transcript(
            &fx.app_brain,
            &extra_sid,
            &[agy_user_line(
                0,
                "2026-12-08T11:07:00Z",
                "EXTRA_SEED",
                false,
            )],
        );
        insert_summary_row(&db, &SummaryRow::root(&extra_sid, &[&extra], "", "Extra"));
        many_repos.push(extra);
    }
    assert!(h.catalog.refresh(&observed).await.unwrap() >= 15);

    let over_cap_sid = "aef42da6-2578-4c43-856c-b2f85c301c23";
    fx.write_transcript(
        &fx.app_brain,
        over_cap_sid,
        &[agy_user_line(0, "2026-12-08T11:08:00Z", "OVER_CAP", false)],
    );
    let many_refs: Vec<&Path> = many_repos.iter().map(PathBuf::as_path).collect();
    insert_summary_row(
        &db,
        &SummaryRow::root(over_cap_sid, &many_refs, "", "OverCap"),
    );

    // E1: 9 queued AGY sessions (> PER_LANE_LIMIT=8) each with an oversized ~350 KiB line all converge.
    let big_line = agy_planner_line(
        1,
        "2026-12-08T11:10:00Z",
        Some(&"q".repeat(350 * 1024)),
        None,
        None,
    );
    let mut big_ids = Vec::with_capacity(9);
    for idx in 0..9_usize {
        let sid = format!("9ef42da6-2578-4c43-856c-b2f85c301c0{idx}");
        fx.write_transcript(
            &fx.app_brain,
            &sid,
            &[
                agy_user_line(0, "2026-12-08T11:09:00Z", "START", false),
                big_line.clone(),
                agy_user_line(2, "2026-12-08T11:11:00Z", &format!("TAIL_{idx}"), false),
            ],
        );
        insert_summary_row(&db, &SummaryRow::root(&sid, &[&repo_a], "proj-a", "Big"));
        big_ids.push(sid);
    }

    // D3: Refresh commits all 9 healthy sessions while surfacing Unavailable for the skipped >16-repo entry.
    assert_eq!(
        h.catalog.refresh(&observed).await,
        Err(SessionImportServiceError::Unavailable)
    );
    for sid in &big_ids {
        assert_eq!(
            h.queue_import(sid, 30).await.unwrap(),
            SessionImportAdminOutcome::Queued
        );
    }

    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(2),
    };
    h.drain_queued(
        40,
        budget,
        "9 oversized AGY sessions must converge without scan-map thrash",
    )
    .await;

    let final_snap = h.snapshot().await;
    let final_view = h.import_view().await;
    assert!(
        !final_view.sessions.contains_key(&agy_key(over_cap_sid)),
        "D3: >16-repo conversation must be skipped locally without breaking healthy refreshes"
    );
    for (idx, sid) in big_ids.iter().enumerate() {
        let key = agy_key(sid);
        assert_eq!(
            final_view.sessions[key.as_str()].body_state,
            SessionBodyState::Imported
        );
        let surfaces = surface_texts_for_source(&final_snap, &key);
        assert!(surfaces.iter().any(|t| t.contains(&format!("TAIL_{idx}"))));
    }

    drop(db);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_live_append_during_unreadable_trust_queues_once_trust_returns() {
    let fx = AgyFixture::new();
    let repo_a = fx.init_repo("repo-a");
    let project_trust_path = fx.write_project_json("proj-a", &repo_a);

    let trust_sid = "cef42da6-2578-4c43-856c-b2f85c301c23";
    let trust_key = agy_key(trust_sid);
    let trust_tx = fx.write_transcript(
        &fx.app_brain,
        trust_sid,
        &[agy_user_line(
            0,
            "2026-12-08T11:12:00Z",
            "TRUST_INIT",
            false,
        )],
    );
    let _db = fx.open_summaries_db(
        &fx.app_dir,
        &[SummaryRow::root(
            trust_sid,
            &[&repo_a],
            "proj-a",
            "TrustReturn",
        )],
    );

    let observed = fx.observe(&trust_tx, trust_sid, "agy-t22-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 1);

    h.observe_live(&observed, trust_sid, &trust_tx, "agy-t22-live")
        .await;
    append_lines(
        &trust_tx,
        &[agy_user_line(
            1,
            "2026-12-08T11:12:30Z",
            "TRUST_LIVE_1",
            false,
        )],
    );
    assert!(h.catalog.refresh_active(&observed).await.unwrap() >= 1);
    h.import_all(&trust_key).await;

    // Temporarily exclude the repository via EverTrace session_import policy while appending.
    let _ = &project_trust_path;
    let mut ex_cfg_file = evertrace_domain::config::EffectiveConfig::default()
        .config()
        .clone();
    ex_cfg_file.session_import.exclude_paths = vec![repo_a.to_string_lossy().into_owned()];
    let ex_cfg = evertrace_domain::config::EffectiveConfig::new(ex_cfg_file).unwrap();
    let excluded_catalog = h.catalog.for_config(&ex_cfg);
    append_lines(
        &trust_tx,
        &[agy_user_line(
            2,
            "2026-12-08T11:13:00Z",
            "AFTER_TRUST_RETURN",
            false,
        )],
    );
    let _ = excluded_catalog.refresh_active(&observed).await.unwrap();
    drop(excluded_catalog);
    let mid_view = h.import_view().await;
    assert_eq!(
        mid_view.sessions[trust_key.as_str()].body_state,
        SessionBodyState::Imported,
        "append during excluded policy must not queue immediately"
    );
    assert_eq!(
        mid_view.sessions[trust_key.as_str()].metadata.file_size,
        fs::metadata(&trust_tx).unwrap().len(),
        "metadata file_size was recorded while path was excluded"
    );

    // Restore policy and refresh without any additional file write -> append must now queue & import.
    assert!(h.catalog.refresh_active(&observed).await.unwrap() >= 1);
    h.import_all(&trust_key).await;
    let surfaces = surface_texts_for_source(&h.snapshot().await, &trust_key);
    assert!(
        surfaces.iter().any(|t| t.contains("AFTER_TRUST_RETURN")),
        "T22: unqueued append must be imported once repository trust returns"
    );

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_closed_prospective_origin_enforces_ambiguous_rejection_and_repository_requeue() {
    let fx = AgyFixture::new();
    let repo_a = fx.init_repo("repo-a");
    let repo_b = fx.init_repo("repo-b");
    let settings_path = fx.write_trusted_settings(&fx.cli_dir, &[&repo_a, &repo_b]);
    let settings_bytes = fs::read(&settings_path).unwrap();

    let seed_a_sid = "d1f42da6-2578-4c43-856c-b2f85c301c01";
    let seed_b_sid = "d2f42da6-2578-4c43-856c-b2f85c301c02";
    let ambig_fresh_sid = "d3f42da6-2578-4c43-856c-b2f85c301c03";
    let closed_repo_sid = "d4f42da6-2578-4c43-856c-b2f85c301c04";

    let seed_a_tx = fx.write_transcript(
        &fx.cli_brain,
        seed_a_sid,
        &[agy_user_line(0, "2026-12-08T12:00:00Z", "SEED_A", false)],
    );
    fx.write_transcript(
        &fx.cli_brain,
        seed_b_sid,
        &[agy_user_line(0, "2026-12-08T12:00:01Z", "SEED_B", false)],
    );
    let closed_repo_tx = fx.write_transcript(
        &fx.cli_brain,
        closed_repo_sid,
        &[agy_user_line(
            0,
            "2026-12-08T12:00:02Z",
            "CLOSED_REPO_STEP_0",
            false,
        )],
    );
    let db = fx.open_summaries_db(
        &fx.cli_dir,
        &[
            SummaryRow::root(seed_a_sid, &[&repo_a], "", "Seed A"),
            SummaryRow::root(seed_b_sid, &[&repo_b], "", "Seed B"),
            SummaryRow::root(closed_repo_sid, &[&repo_a], "", "Closed Repo Requeue"),
        ],
    );

    let observed = fx.observe(&seed_a_tx, seed_a_sid, "agy-c910-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 3);

    // Item #9: Register fresh session -> record_start == Some(0), then drift to Indexed/Ambiguous.
    let ambig_fresh_tx = fx
        .cli_brain
        .join(ambig_fresh_sid)
        .join(".system_generated/logs/transcript.jsonl");
    assert!(
        h.catalog
            .register_pending_fresh_session(
                &observed,
                ambig_fresh_sid,
                ambig_fresh_tx.to_str().unwrap(),
                repo_a.to_str().unwrap(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
    );
    fx.write_transcript(
        &fx.cli_brain,
        ambig_fresh_sid,
        &[agy_user_line(
            0,
            "2026-12-08T12:01:00Z",
            "AMBIG_FRESH_PREFIX",
            false,
        )],
    );
    insert_summary_row(
        &db,
        &SummaryRow::root(ambig_fresh_sid, &[&repo_a], "", "FreshAmbig"),
    );
    assert!(
        h.observe_live(&observed, ambig_fresh_sid, &ambig_fresh_tx, "agy-c9-live")
            .await
    );
    assert!(
        h.observe_live(&observed, closed_repo_sid, &closed_repo_tx, "agy-c10-live")
            .await
    );

    update_summary_workspaces(&db, ambig_fresh_sid, &[&repo_a, &repo_b]);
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
    let _ = h.catalog.refresh_active(&observed).await.unwrap();

    let close_view = h.import_view().await;
    let ambig_key = agy_key(ambig_fresh_sid);
    let ambig_entry = &close_view.sessions[ambig_key.as_str()];
    assert_eq!(ambig_entry.metadata.metadata_state, MetadataState::Indexed);
    assert_eq!(
        ambig_entry.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    let ambig_origin = ambig_entry.metadata.prospective_origin.as_ref().unwrap();
    assert!(ambig_origin.closed);
    assert_eq!(ambig_origin.record_start, Some(0));

    assert_eq!(
        h.queue_import(ambig_fresh_sid, 100).await,
        Err(SessionImportServiceError::Unavailable)
    );
    let after_reject = h.snapshot().await;
    let reject_view = h.import_view().await;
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
    let closed_key = agy_key(closed_repo_sid);
    assert_eq!(
        h.queue_import(closed_repo_sid, 101).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    h.import_all(&closed_key).await;

    let snap_imp1 = h.snapshot().await;
    let view_imp1 = h.import_view().await;
    assert_eq!(
        view_imp1.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        view_imp1.sessions[closed_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|o| o.closed)
    );
    assert!(
        surface_texts_for_source(&snap_imp1, &closed_key)
            .iter()
            .any(|t| t.contains("CLOSED_REPO_STEP_1"))
    );

    // Drained transcript returns NoDelta even when trust settings are temporarily unreadable.
    fs::write(&settings_path, b"not-valid-json").unwrap();
    assert_eq!(
        h.queue_import(closed_repo_sid, 102).await.unwrap(),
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
    assert!(h.catalog.refresh(&observed).await.unwrap() >= 1);
    assert_eq!(
        h.import_view().await.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert_eq!(
        h.queue_import(closed_repo_sid, 103).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    h.import_all(&closed_key).await;

    let snap_imp2 = h.snapshot().await;
    let view_imp2 = h.import_view().await;
    assert_eq!(
        view_imp2.sessions[closed_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert!(
        view_imp2.sessions[closed_key.as_str()]
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|o| o.closed)
    );
    assert!(
        surface_texts_for_source(&snap_imp2, &closed_key)
            .iter()
            .any(|t| t.contains("CLOSED_REPO_STEP_2"))
    );

    // Scope drift to Ambiguous after Imported blocks post-closure requeue when file_size > durable_end.
    update_summary_workspaces(&db, closed_repo_sid, &[&repo_a, &repo_b]);
    append_lines(
        &closed_repo_tx,
        &[agy_user_line(
            3,
            "2026-12-08T12:03:00Z",
            "CLOSED_REPO_STEP_3_FORBIDDEN",
            false,
        )],
    );
    assert!(h.catalog.refresh(&observed).await.unwrap() >= 1);
    assert_eq!(
        h.queue_import(closed_repo_sid, 104).await,
        Err(SessionImportServiceError::Unavailable)
    );
    assert!(
        surface_texts_for_source(&h.snapshot().await, &closed_key)
            .iter()
            .all(|t| !t.contains("CLOSED_REPO_STEP_3_FORBIDDEN"))
    );

    drop(db);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_live_append_over_16_mib_waits_for_newline_then_imports_and_segments() {
    let fx = AgyFixture::new();
    let repo = fx.init_repo("repo-huge");
    fx.write_trusted_settings(&fx.cli_dir, &[&repo]);

    let huge_sid = "e1f42da6-2578-4c43-856c-b2f85c301c01";
    let huge_key = agy_key(huge_sid);
    let huge_tx = fx.write_transcript(
        &fx.cli_brain,
        huge_sid,
        &[agy_user_line(
            0,
            "2026-12-08T13:00:00Z",
            "<USER_REQUEST>\nHUGE_LIVE_INIT\n</USER_REQUEST>",
            false,
        )],
    );
    let _db = fx.open_summaries_db(
        &fx.cli_dir,
        &[SummaryRow::root(huge_sid, &[&repo], "", "Huge live AGY")],
    );

    let observed = fx.observe(&huge_tx, huge_sid, "agy-huge-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert!(
        h.observe_live(&observed, huge_sid, &huge_tx, "agy-huge-live")
            .await
    );

    let budget = SessionImportBudget {
        max_bytes: 2 * 1024 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(2),
    };

    // Import the initial complete step-0 record from byte 0 before testing an unterminated >16 MiB append.
    assert_eq!(h.catalog.refresh_active(&observed).await.unwrap(), 1);
    h.import_all(&huge_key).await;

    // Append >16 MiB PLANNER_RESPONSE without '\n': updates metadata without queueing.
    let huge_payload = "h".repeat(16 * 1024 * 1024 + 64 * 1024);
    let huge_line = agy_planner_line(1, "2026-12-08T13:01:00Z", Some(&huge_payload), None, None);
    {
        let mut file = OpenOptions::new().append(true).open(&huge_tx).unwrap();
        file.write_all(huge_line.as_bytes()).unwrap();
        file.flush().unwrap();
    }
    assert_eq!(h.catalog.refresh_active(&observed).await.unwrap(), 1);
    assert_eq!(h.catalog.refresh_active(&observed).await.unwrap(), 0);
    assert_eq!(
        h.import_view().await.sessions[huge_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert_eq!(
        h.worker.process_queued_once(4, budget).await.unwrap(),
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
    assert!(h.catalog.refresh_active(&observed).await.unwrap() >= 1);
    assert_eq!(
        h.import_view().await.sessions[huge_key.as_str()].body_state,
        SessionBodyState::Queued
    );

    h.drain_queued(32, budget, ">16 MiB live AGY import did not converge")
        .await;
    assert_eq!(
        h.import_view().await.sessions[huge_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    let surfaces = surface_texts_for_source(&h.snapshot().await, &huge_key);
    assert!(surfaces.iter().any(|t| t.contains("AFTER_17MIB_USER")));
    assert!(surfaces.iter().any(|t| t.contains("AFTER_17MIB_REPLY")));

    let (after_seg, episodes) = h.run_segmentation(2).await;
    let facts = CurrentFacts::try_from(after_seg.clone()).unwrap();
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

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_child_without_prospective_origin_skips_auto_queue_and_allows_manual_requeue() {
    let fx = AgyFixture::new();
    let repo = fx.init_repo("repo-child-requeue");
    fx.write_trusted_settings(&fx.cli_dir, &[&repo]);

    let parent_sid = "f1f42da6-2578-4c43-856c-b2f85c301c01";
    let child_sid = "f2f42da6-2578-4c43-856c-b2f85c301c02";
    let child_key = agy_key(child_sid);
    let parent_tx = fx.write_transcript(
        &fx.cli_brain,
        parent_sid,
        &[agy_user_line(
            0,
            "2026-12-08T14:00:00Z",
            "<USER_REQUEST>\nCHILD_REQUEUE_PARENT\n</USER_REQUEST>",
            false,
        )],
    );
    let child_tx = fx.write_transcript(
        &fx.cli_brain,
        child_sid,
        &[agy_user_line(
            0,
            "2026-12-08T14:00:10Z",
            "<USER_REQUEST>\nCHILD_INIT_STEP_0\n</USER_REQUEST>",
            false,
        )],
    );
    let _db = fx.open_summaries_db(
        &fx.cli_dir,
        &[
            SummaryRow::root(parent_sid, &[&repo], "", "Parent AGY"),
            SummaryRow::child(child_sid, &[&repo], "", parent_sid, "Child AGY"),
        ],
    );

    let observed = fx.observe(&parent_tx, parent_sid, "agy-child-obs");
    let h = SessionImportHarness::open(fx.root(), CONFIG, observed.clone()).await;
    assert_eq!(h.catalog.refresh(&observed).await.unwrap(), 2);

    let budget = SessionImportBudget {
        max_bytes: 256 * 1024,
        max_records: 16,
        max_work_time: Duration::from_millis(500),
    };

    let init_view = h.import_view().await;
    assert!(
        init_view.sessions[child_key.as_str()]
            .metadata
            .prospective_origin
            .is_none()
    );
    assert_eq!(
        init_view.sessions[child_key.as_str()].body_state,
        SessionBodyState::NotImported
    );

    assert_eq!(
        h.queue_import(child_sid, 200).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    h.import_all(&child_key).await;

    let snap_imp1 = h.snapshot().await;
    let view_imp1 = h.import_view().await;
    let imported_1 = &view_imp1.sessions[child_key.as_str()];
    assert_eq!(imported_1.body_state, SessionBodyState::Imported);
    assert!(imported_1.metadata.prospective_origin.is_none());
    let durable_size_1 = fs::metadata(&child_tx).unwrap().len();
    assert_eq!(imported_1.metadata.file_size, durable_size_1);
    assert_eq!(receipts_for_source(&snap_imp1, &child_key).len(), 1);
    assert_eq!(
        h.queue_import(child_sid, 201).await.unwrap(),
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
    assert!(h.catalog.refresh(&observed).await.unwrap() >= 1);

    let after_append_view = h.import_view().await;
    let after_append = &after_append_view.sessions[child_key.as_str()];
    assert_eq!(after_append.body_state, SessionBodyState::Imported);
    assert!(after_append.metadata.prospective_origin.is_none());
    assert!(after_append.metadata.file_size > durable_size_1);
    assert_eq!(
        h.worker.process_queued_once(4, budget).await.unwrap(),
        (0, false)
    );

    // Manual QueueImport requeues and imports only the newly appended bytes.
    assert_eq!(
        h.queue_import(child_sid, 202).await.unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let progress = h
        .worker
        .process_checkpoint(&child_key, budget)
        .await
        .unwrap();
    assert!(progress.completed);
    assert_eq!(progress.records, 1);
    assert_eq!(progress.bytes, delta_bytes);

    let snap_imp2 = h.snapshot().await;
    assert_eq!(
        h.import_view().await.sessions[child_key.as_str()].body_state,
        SessionBodyState::Imported
    );
    assert_eq!(receipts_for_source(&snap_imp2, &child_key).len(), 2);
    let surfaces2 = surface_texts_for_source(&snap_imp2, &child_key);
    assert!(surfaces2.iter().any(|t| t.contains("CHILD_INIT_STEP_0")));
    assert!(surfaces2.iter().any(|t| t.contains("CHILD_APPEND_STEP_1")));

    h.shutdown().await;
}
