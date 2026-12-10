use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use evertrace_capture::ConfinedRoot;
use evertrace_codex::{
    CodexCapabilities, SessionCatalogRootKind,
    session_import::{SessionGit, SessionGitObject, SessionMetaPayload, SessionMetaRecord},
    source_time::source_timestamp_us,
};
use evertrace_domain::{
    evidence::{SourceInstanceId, SourceRevision},
    ids::{CommandId, RepositoryId, RequestId, WorktreeId, WorktreeSnapshotId},
    repository::FilesystemIdentity,
};
use evertrace_store::{
    BodyStateReason, JobStatus, JournalPayload, MetadataState, ProspectiveSourceOrigin,
    SessionAccessDecision, SessionBodyState, SessionImportContext, SessionImportCurrent,
    SessionImportCurrentView, SessionImportEvent, SessionImportEventKind, SessionMetadata,
    SourceIngestWatermark, SourceKind, SourceObservationRepositorySelector,
    WorkspaceResolutionKind, repository::RepositoryCurrentView,
};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc};

use crate::{
    WriterHandle,
    repository::{observe_session_catalog_report, observe_session_source_report},
};

use super::{
    AGY_SOURCE_FORMAT, MAX_RECORD_BYTES, PI_SOURCE_FORMAT, SOURCE_FORMAT, SessionCatalogBudget,
    SessionCatalogError, SessionImportAdminAction, SessionImportAdminOutcome,
    SessionImportServiceError,
    access::{
        blocked_source_observations, preflight_import_context_with_fence_scans,
        source_ingest_read_allowed, source_read_allowed, source_rows_read_assessment,
    },
    admin::{
        SessionImportAdminService, append_queued_import_jobs, command, metadata_events,
        metadata_events_internal, revoke_command,
    },
    catalog::{
        CatalogCursor, ObservationCommitSeam, PENDING_FRESH_TTL, RootCatalogCursor,
        SessionCatalogService, catalog_codex_sessions, catalog_codex_sessions_after,
        catalog_sessions_after, reconcile_catalog_page,
    },
    format::{
        AgyRootCheckResult, parse_transcript_path, session_id_from_name, session_source_revision,
        source_ids_from_relative, verify_agy_not_child_session,
    },
    now_us,
    tail_probe::{
        ClosedFenceScanCache, MAX_CLOSED_FENCE_SCANS, MAX_LIVE_TAIL_PROBES, NewlineProbeCache,
        NewlineScan, TAIL_SCAN_CHUNK_BYTES, TailProbeKind, fill_prospective_record_start,
        has_complete_record_after, is_active_prospective_session,
        is_single_step_zero_agy_transcript, prospective_record_start, scan_for_newline,
        should_queue_live_append,
    },
    test_support::{
        AGY_STEP0_LINE, AgySessionFixture, append_bytes, fixture_git, make_repo_instance,
        make_test_runtime, make_worktree_instance, make_worktree_snapshot, mkdir_700,
    },
    workspace::{
        AgyWorkspaceResolution, RepositoryDiscoveryContext, discover_source_repository,
        resolve_agy_workspace, resolve_workspace, resolve_worktree_by_path, workspace_location,
    },
};

fn temp_root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("evertrace-s28-{}-{nonce}", std::process::id()))
}

struct SourceObservationFixture {
    root: PathBuf,
    workspace: PathBuf,
    sessions_root: PathBuf,
    dated: PathBuf,
    head: String,
    writer: WriterHandle,
    task: crate::WriterTask,
}

impl SourceObservationFixture {
    async fn new() -> Self {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = root.join("repository");
        fs::create_dir(&workspace).unwrap();
        fixture_git(&workspace, &["init", "-q", "-b", "main"]);
        fixture_git(&workspace, &["commit", "--allow-empty", "-qm", "initial"]);
        let head = fixture_git(&workspace, &["rev-parse", "HEAD"]);
        let adapter = root.join("adapter");
        let sessions_root = adapter.join("sessions");
        let dated = sessions_root.join("2026/10/18");
        fs::create_dir_all(&dated).unwrap();
        for path in [
            adapter.clone(),
            sessions_root.clone(),
            sessions_root.join("2026"),
            sessions_root.join("2026/10"),
            dated.clone(),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(
            adapter.join("config.toml"),
            format!(
                "[projects.{}]\ntrust_level = \"trusted\"\n",
                serde_json::to_string(workspace.to_str().unwrap()).unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(
            adapter.join("config.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let journal = crate::open_writer(&root.join("data")).await.unwrap();
        let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
        Self {
            root,
            workspace,
            sessions_root,
            dated,
            head,
            writer,
            task,
        }
    }

    fn write_source(&self, session_id: &str) -> PathBuf {
        self.write_source_in(session_id, &self.workspace, &self.head)
    }

    fn write_source_in(&self, session_id: &str, workspace: &Path, head: &str) -> PathBuf {
        let transcript = self.dated.join(format!(
            "rollout-2026-10-18T00-00-00-{session_id}_{session_id}.jsonl"
        ));
        let header = serde_json::json!({
            "timestamp": "2026-10-18T00:00:00Z",
            "type": "session_meta",
            "payload": {
                "id": session_id,
                "session_id": session_id,
                "cwd": workspace,
                "originator": "codex_cli_rs",
                "model_provider": "openai",
                "timestamp": "2026-10-18T00:00:00Z",
                "agent_nickname": null,
                "agent_path": null,
                "context_window": 258400,
                "history_mode": "save-all",
                "multi_agent_version": "1",
                "parent_thread_id": null,
                "thread_source": "cli",
                "git": { "commit_hash": head }
            }
        });
        fs::write(&transcript, format!("{header}\n")).unwrap();
        fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
        transcript
    }

    fn report(&self, transcript: &Path, session_id: &str) -> CodexCapabilities {
        observe_session_catalog_report(
            transcript.to_str(),
            session_id,
            "r491-source-observation",
            None,
        )
        .unwrap()
    }

    async fn commit_unrelated_metadata(&self, report: &CodexCapabilities, session_id: &str) -> u64 {
        let items = catalog_codex_sessions(
            report,
            &self.sessions_root,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 32,
                max_metadata_bytes: 4 * 1024 * 1024,
                deadline: Instant::now() + Duration::from_secs(2),
            },
        )
        .unwrap();
        let item = items
            .into_iter()
            .find(|item| item.session_id == session_id)
            .unwrap();
        let mut payloads = Vec::new();
        let occurred_at_us = now_us().unwrap();
        metadata_events(
            None,
            item.session_id.clone(),
            Some(item.source_instance_id.clone()),
            item.metadata,
            occurred_at_us,
            &mut payloads,
        )
        .unwrap();
        assert_eq!(payloads.len(), 1);
        let request_id = RequestId::new_v7();
        let prepared = command(
            request_id,
            session_id,
            occurred_at_us,
            [0; 32],
            SourceKind::System,
            payloads,
        )
        .unwrap();
        self.writer.commit(prepared, occurred_at_us).await.unwrap();
        self.writer
            .session_catalog_current_context()
            .await
            .unwrap()
            .frontier
    }

    async fn close(self) {
        self.task.shutdown_and_join().await.unwrap();
        drop(self.writer);
        fs::remove_dir_all(self.root).unwrap();
    }
}

#[tokio::test]
async fn native_source_observation_commits_across_unrelated_writer_and_cancelled_waiter() {
    let fixture = SourceObservationFixture::new().await;
    let target_id = "019d0000-0000-7000-8000-0000000000a1";
    let unrelated_id = "019d0000-0000-7000-8000-0000000000a2";
    let cancelled_id = "019d0000-0000-7000-8000-0000000000a3";
    let live_id = "019d0000-0000-7000-8000-0000000000a4";
    let transcript = fixture.write_source(target_id);
    let unrelated_transcript = fixture.write_source(unrelated_id);
    let cancelled_transcript = fixture.write_source(cancelled_id);
    let live_transcript = fixture.write_source(live_id);
    let invocation_started = Instant::now();
    let deadline = invocation_started + Duration::from_secs(2);
    let report = fixture.report(&transcript, target_id);
    let request_id = RequestId::new_v7();
    let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
    let source_reference = format!("native_session_source_observation:{request_id}");
    let initial_frontier = fixture
        .writer
        .session_catalog_current_context()
        .await
        .unwrap()
        .frontier;
    let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    let service = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
        .with_observation_commit_seam(ObservationCommitSeam {
            prepared,
            release: Arc::clone(&release),
        });
    let service_for_first = service.clone();
    let session = target_id.to_owned();
    let transcript_path = transcript.clone();
    let first_report = report.clone();
    let first_reference = source_reference.clone();
    let observation = tokio::spawn(async move {
        service_for_first
            .observe_native_session_source(
                request_id,
                &first_report,
                &session,
                transcript_path.to_str().unwrap(),
                &first_reference,
                deadline,
            )
            .await
    });
    let observed_frontier = prepared_rx.recv().await.unwrap();
    let cancelled_request = RequestId::new_v7();
    let cancelled_deadline = Instant::now() + Duration::from_secs(2);
    let cancelled_report = fixture.report(&cancelled_transcript, cancelled_id);
    let cancelled_session = cancelled_id.to_owned();
    let cancelled_path = cancelled_transcript.clone();
    let cancelled_reference = format!("native_session_source_observation:{cancelled_request}");
    let cancelled_service = service.clone();
    let cancelled = tokio::spawn(async move {
        cancelled_service
            .observe_native_session_source(
                cancelled_request,
                &cancelled_report,
                &cancelled_session,
                cancelled_path.to_str().unwrap(),
                &cancelled_reference,
                cancelled_deadline,
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(
        !cancelled.is_finished(),
        "queued observation should wait for the permit"
    );
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert!(
        fixture
            .writer
            .session_import_context(&format!("session-rollout:{cancelled_id}:{cancelled_id}"))
            .await
            .unwrap()
            .is_none()
    );

    let live_request = RequestId::new_v7();
    let live_started = Instant::now();
    let live_deadline = live_started + Duration::from_secs(2);
    let live_report = fixture.report(&live_transcript, live_id);
    let live_session = live_id.to_owned();
    let live_path = live_transcript.clone();
    let live_reference = format!("native_session_source_observation:{live_request}");
    let expected_live_reference = live_reference.clone();
    let live_service = service.clone();
    let live = tokio::spawn(async move {
        let result = live_service
            .observe_native_session_source(
                live_request,
                &live_report,
                &live_session,
                live_path.to_str().unwrap(),
                &live_reference,
                live_deadline,
            )
            .await;
        (live_started.elapsed(), result)
    });
    let refresh_result = service.refresh(&report).await;
    let active_refresh_result = service.refresh_active(&report).await;
    let unrelated_frontier = fixture
        .commit_unrelated_metadata(
            &fixture.report(&unrelated_transcript, unrelated_id),
            unrelated_id,
        )
        .await;
    let interleaving_is_real =
        observed_frontier == initial_frontier && unrelated_frontier > observed_frontier;
    release.add_permits(1);
    let result = observation.await.unwrap();
    let live_frontier = prepared_rx.recv().await.unwrap();
    assert!(live_frontier >= unrelated_frontier);
    release.add_permits(1);
    let (live_elapsed, live_result) = live.await.unwrap();
    let committed = fixture.writer.committed_command(command_id).await.unwrap();
    let snapshot = fixture.writer.project().await.unwrap();
    let source_key = format!("session-rollout:{target_id}:{target_id}");
    let current = fixture
        .writer
        .session_import_context(&source_key)
        .await
        .unwrap();
    let live_key = format!("session-rollout:{live_id}:{live_id}");
    let live_current = fixture
        .writer
        .session_import_context(&live_key)
        .await
        .unwrap();
    let view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
    let observed_end = fs::metadata(&transcript).unwrap().len();
    fixture.close().await;
    assert!(interleaving_is_real);
    assert_eq!(result, Ok(true));
    assert_eq!(refresh_result, Err(SessionImportServiceError::Unavailable));
    assert_eq!(
        active_refresh_result,
        Err(SessionImportServiceError::Unavailable)
    );
    assert!(live_elapsed < Duration::from_secs(2));
    assert_eq!(live_result, Ok(true));
    let counts = committed
        .unwrap()
        .payloads
        .iter()
        .fold([0; 4], |mut counts, payload| {
            let family = match payload {
                JournalPayload::SessionImportEventRecorded(_) => Some(0),
                JournalPayload::RepositoryInstanceRecorded(_) => Some(1),
                JournalPayload::WorktreeInstanceRecorded(_) => Some(2),
                JournalPayload::WorktreeSnapshotRecorded(_) => Some(3),
                _ => None,
            };
            if let Some(family) = family {
                counts[family] += 1;
            }
            counts
        });
    assert_eq!(counts, [1; 4], "S11 and metadata must commit atomically");
    let current = current.unwrap();
    assert_eq!(current.current.access_decision, None);
    assert_eq!(
        current.current.metadata.resolved_repository_instance_id,
        None
    );
    assert_eq!(current.current.metadata.resolved_worktree_instance_id, None);
    let origin = current.current.metadata.prospective_origin.unwrap();
    let origin_snapshot = origin.snapshot_ref.unwrap();
    let _ = observed_end;
    assert_eq!(origin.observed_end, 0);
    assert!(view.snapshots.contains_key(&origin_snapshot));
    assert_eq!(
        (
            view.repositories.len(),
            view.worktrees.len(),
            view.snapshots.len()
        ),
        (1, 1, 2)
    );
    assert!(
        view.snapshots[&origin_snapshot]
            .evidence_refs
            .contains(&source_reference)
    );
    let live_origin = live_current
        .unwrap()
        .current
        .metadata
        .prospective_origin
        .unwrap();
    let live_snapshot = live_origin.snapshot_ref.unwrap();
    assert_ne!(origin_snapshot, live_snapshot);
    assert!(
        view.snapshots[&live_snapshot]
            .evidence_refs
            .contains(&expected_live_reference)
    );
    assert!(current.job.is_none());
    assert!(invocation_started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn native_source_observation_rejects_raw_revocation_after_preparation() {
    let fixture = SourceObservationFixture::new().await;
    let session_id = "019d0000-0000-7000-8000-0000000000b1";
    let transcript = fixture.write_source(session_id);
    let request_id = RequestId::new_v7();
    let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
    let source_reference = format!("native_session_source_observation:{request_id}");
    let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32]);
    let initial_catalog_report = fixture.report(&transcript, session_id);
    catalog.refresh(&initial_catalog_report).await.unwrap();
    let repository_before = fixture
        .writer
        .session_catalog_current_context()
        .await
        .unwrap()
        .repositories;
    let deadline = Instant::now() + Duration::from_secs(2);
    let report = observe_session_source_report(
        transcript.to_str().unwrap(),
        session_id,
        None,
        &source_reference,
        deadline,
    )
    .unwrap();
    let source_key = format!("session-rollout:{session_id}:{session_id}");
    let before = fixture
        .writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert!(before.current.metadata.prospective_origin.is_none());
    assert_eq!(before.current.access_decision, None);
    let initial_frontier = before.frontier;

    let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    let catalog = catalog.with_observation_commit_seam(ObservationCommitSeam {
        prepared,
        release: Arc::clone(&release),
    });
    let transcript_path = transcript.clone();
    let session_id_owned = session_id.to_owned();
    let source_reference_owned = source_reference.clone();
    let observation = tokio::spawn(async move {
        catalog
            .observe_native_session_source(
                request_id,
                &report,
                &session_id_owned,
                transcript_path.to_str().unwrap(),
                &source_reference_owned,
                deadline,
            )
            .await
    });
    let prepared_frontier = prepared_rx.recv().await.unwrap();
    let occurred_at_us = now_us().unwrap();
    let revoke = revoke_command(
        RequestId::new_v7(),
        &before.current,
        None,
        occurred_at_us,
        [0; 32],
    )
    .unwrap();
    fixture
        .writer
        .commit_if_frontier(revoke, occurred_at_us, before.frontier)
        .await
        .unwrap();
    let revoked_frontier = fixture
        .writer
        .session_catalog_current_context()
        .await
        .unwrap()
        .frontier;
    release.add_permits(1);
    let result = observation.await.unwrap();
    let current = fixture
        .writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    let snapshot = fixture.writer.project().await.unwrap();
    let repository_view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
    assert_eq!(prepared_frontier, initial_frontier);
    assert!(revoked_frontier > prepared_frontier);
    assert_eq!(result, Err(SessionImportServiceError::StaleFrontier));
    assert_eq!(
        current.current.access_decision,
        Some(SessionAccessDecision::Revoked)
    );
    assert!(current.current.metadata.prospective_origin.is_none());
    assert_eq!(current.current.body_state, SessionBodyState::NotImported);
    assert!(current.job.is_none());
    assert!(current.watermark.is_none());
    assert!(current.recorded_prefix_end.is_none());
    assert_eq!(
        repository_view,
        RepositoryCurrentView {
            frontier: snapshot.frontier,
            ..repository_before
        }
    );
    assert!(
        fixture
            .writer
            .committed_command(command_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(prepared_rx.try_recv().is_err());
    fixture.close().await;
}

#[tokio::test]
async fn native_source_observation_detects_purge_hidden_repository_aba() {
    let fixture = SourceObservationFixture::new().await;
    let session_id = "019d0000-0000-7000-8000-0000000000c2";
    let transcript = fixture.write_source(session_id);
    let report = fixture.report(&transcript, session_id);
    let request_id = RequestId::new_v7();
    let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
    let source_reference = format!("native_session_source_observation:{request_id}");
    let invocation_started = Instant::now();
    let deadline = invocation_started + Duration::from_secs(2);
    let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
        .with_observation_commit_seam(ObservationCommitSeam {
            prepared,
            release: Arc::clone(&release),
        });
    let transcript_path = transcript.clone();
    let session = session_id.to_owned();
    let source_ref = source_reference.clone();
    let observation = tokio::spawn(async move {
        catalog
            .observe_native_session_source(
                request_id,
                &report,
                &session,
                transcript_path.to_str().unwrap(),
                &source_ref,
                deadline,
            )
            .await
    });
    let prepared_frontier = prepared_rx.recv().await.unwrap();

    let items = catalog_codex_sessions(
        &fixture.report(&transcript, session_id),
        &fixture.sessions_root,
        &RepositoryCurrentView::default(),
        SessionCatalogBudget {
            max_entries: 8,
            max_metadata_bytes: 4 * 1024 * 1024,
            deadline,
        },
    )
    .unwrap();
    let item = items
        .into_iter()
        .find(|item| item.session_id == session_id)
        .unwrap();
    let location = workspace_location(&item.metadata, deadline)
        .unwrap()
        .unwrap();
    let mut repositories = RepositoryCurrentView::default();
    let mut payloads = Vec::new();
    let create_at_us = now_us().unwrap();
    discover_source_repository(
        &item.metadata,
        &item.source_instance_id,
        RepositoryDiscoveryContext {
            current: &mut repositories,
            incomplete_history: &[],
            occurred_at_us: create_at_us,
            deadline,
            payloads: &mut payloads,
            location: Some(&location),
            source_reference: None,
            source_observation: None,
        },
    )
    .unwrap();
    assert!(
        !payloads.is_empty(),
        "legal S11 create must produce product facts"
    );
    let create = command(
        RequestId::new_v7(),
        session_id,
        create_at_us,
        [0; 32],
        SourceKind::System,
        payloads,
    )
    .unwrap();
    fixture.writer.commit(create, create_at_us).await.unwrap();
    let created = fixture.writer.project().await.unwrap();
    let created_view = RepositoryCurrentView::from_snapshot(&created).unwrap();
    assert_eq!(created_view.repositories.len(), 1);
    let (repository_id, repository) = created_view.repositories.iter().next().unwrap();
    let identity = repository.common_dir_filesystem.unwrap();
    let preview = evertrace_store::projections::repository_scope_purge_preview(
        &created,
        *repository_id,
        repository.repository_revision,
    )
    .unwrap();
    assert!(
        preview.blockers.is_empty(),
        "purge blockers: {:?}",
        preview.blockers
    );
    let purge_at_us = now_us().unwrap();
    let purge_command = crate::purge::pending_repository_purge_command(
        RequestId::new_v7(),
        &preview,
        preview.deletion_generation,
        purge_at_us,
        created.frontier,
        [0; 32],
    )
    .unwrap();
    fixture
        .writer
        .commit_if_frontier(purge_command, purge_at_us, created.frontier)
        .await
        .unwrap();
    let purge_frontier = fixture
        .writer
        .session_catalog_current_context()
        .await
        .unwrap()
        .frontier;
    let source_instance =
        evertrace_domain::evidence::SourceInstanceId::parse(item.source_instance_id).unwrap();
    let mut workspace_hints = BTreeSet::new();
    workspace_hints.insert(item.metadata.workspace_hint.unwrap());
    let raw_repositories = fixture
        .writer
        .source_observation_authority_context(SourceObservationRepositorySelector {
            identity,
            root_path: location.worktree_path.to_string_lossy().into_owned(),
            workspace_hints,
            retained_repository_ids: BTreeSet::new(),
        })
        .await
        .unwrap();
    assert!(
        !fixture
            .writer
            .source_observation_revision_has_facts(source_instance, item.metadata.source_revision,)
            .await
            .unwrap()
    );
    assert_eq!(raw_repositories.repositories.len(), 1);
    assert!(raw_repositories.repositories.contains_key(repository_id));
    assert!(raw_repositories.purged.contains(repository_id));
    assert!(purge_frontier > prepared_frontier);
    release.add_permits(1);
    let result = observation.await.unwrap();
    assert_eq!(result, Err(SessionImportServiceError::StaleFrontier));

    let source_key = format!("session-rollout:{session_id}:{session_id}");
    assert!(
        fixture
            .writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .is_none()
    );
    let after = fixture.writer.project().await.unwrap();
    let after_view = RepositoryCurrentView::from_snapshot(&after).unwrap();
    assert!(
        after_view.repositories.is_empty()
            && after_view.worktrees.is_empty()
            && after_view.snapshots.is_empty(),
        "purge must keep product rows hidden"
    );
    assert_eq!(
        after.frontier, purge_frontier,
        "rejection must not write a replacement identity"
    );
    assert!(
        fixture
            .writer
            .committed_command(command_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(invocation_started.elapsed() < Duration::from_secs(2));
    fixture.close().await;
}

#[tokio::test]
async fn native_source_observation_orders_five_same_and_cross_directory_sources() {
    let fixture = SourceObservationFixture::new().await;
    let second_workspace = fixture.root.join("repository-two");
    fs::create_dir(&second_workspace).unwrap();
    fixture_git(&second_workspace, &["init", "-q", "-b", "main"]);
    fixture_git(
        &second_workspace,
        &["commit", "--allow-empty", "-qm", "initial"],
    );
    let second_head = fixture_git(&second_workspace, &["rev-parse", "HEAD"]);
    let config_path = fixture.root.join("adapter/config.toml");
    let mut config = fs::read_to_string(&config_path).unwrap();
    config.push_str(&format!(
        "\n[projects.{}]\ntrust_level = \"trusted\"\n",
        serde_json::to_string(second_workspace.to_str().unwrap()).unwrap()
    ));
    fs::write(&config_path, config).unwrap();

    let session_ids = [
        "019d0000-0000-7000-8000-0000000000d1",
        "019d0000-0000-7000-8000-0000000000d2",
        "019d0000-0000-7000-8000-0000000000d3",
        "019d0000-0000-7000-8000-0000000000d4",
        "019d0000-0000-7000-8000-0000000000d5",
    ];
    let transcripts = session_ids
        .iter()
        .enumerate()
        .map(|(index, session)| {
            if index < 3 {
                fixture.write_source(session)
            } else {
                fixture.write_source_in(session, &second_workspace, &second_head)
            }
        })
        .collect::<Vec<_>>();
    let unrelated_id = "019d0000-0000-7000-8000-0000000000d6";
    let unrelated_transcript = fixture.write_source(unrelated_id);
    let unrelated_report = fixture.report(&unrelated_transcript, unrelated_id);
    let requests = session_ids
        .iter()
        .map(|_| RequestId::new_v7())
        .collect::<Vec<_>>();
    let source_references = requests
        .iter()
        .map(|request| format!("native_session_source_observation:{request}"))
        .collect::<Vec<_>>();
    let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
        .with_observation_commit_seam(ObservationCommitSeam {
            prepared,
            release: Arc::clone(&release),
        });
    let mut observations = Vec::new();
    for (((session_id, transcript), request_id), source_reference) in session_ids
        .into_iter()
        .zip(transcripts.iter().cloned())
        .zip(requests.iter().copied())
        .zip(source_references.iter().cloned())
    {
        let service = catalog.clone();
        let report = fixture.report(&transcript, session_id);
        let session = session_id.to_owned();
        observations.push(tokio::spawn(async move {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(2);
            let result = service
                .observe_native_session_source(
                    request_id,
                    &report,
                    &session,
                    transcript.to_str().unwrap(),
                    &source_reference,
                    deadline,
                )
                .await;
            (
                started.elapsed(),
                session,
                request_id,
                source_reference,
                result,
            )
        }));
    }
    let first_prepared_frontier = prepared_rx.recv().await.unwrap();
    let unrelated_frontier = fixture
        .commit_unrelated_metadata(&unrelated_report, unrelated_id)
        .await;
    assert!(unrelated_frontier > first_prepared_frontier);
    let mut prepared_frontiers = vec![first_prepared_frontier];
    release.add_permits(1);
    for _ in 1..session_ids.len() {
        prepared_frontiers.push(prepared_rx.recv().await.unwrap());
        release.add_permits(1);
    }
    let mut results = Vec::with_capacity(observations.len());
    for observation in observations {
        results.push(observation.await.unwrap());
    }
    let snapshot = fixture.writer.project().await.unwrap();
    let repository_view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
    assert_eq!(prepared_frontiers.len(), 5);
    assert!(prepared_frontiers.windows(2).all(|pair| pair[1] >= pair[0]));
    assert!(repository_view.repositories.len() == 2);
    assert!(repository_view.worktrees.len() == 2);
    assert!(repository_view.snapshots.len() == 5);
    let mut boundary_counts = BTreeMap::new();
    let mut worktree_counts = BTreeMap::new();
    for (elapsed, session_id, request_id, source_reference, result) in results {
        eprintln!(
            "native_source_observation_five_source_elapsed session={session_id} elapsed_us={}",
            elapsed.as_micros()
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline includes permit wait"
        );
        assert_eq!(result, Ok(true));
        let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
        let committed = fixture
            .writer
            .committed_command(command_id)
            .await
            .unwrap()
            .unwrap();
        let source_key = format!("session-rollout:{session_id}:{session_id}");
        let current = fixture
            .writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        let origin = current.current.metadata.prospective_origin.unwrap();
        let boundary = repository_view
            .snapshots
            .get(&origin.snapshot_ref.unwrap())
            .unwrap();
        assert!(boundary.evidence_refs.contains(&source_reference));
        *boundary_counts
            .entry(boundary.worktree_instance_id)
            .or_insert(0usize) += 1;
        assert_eq!(current.current.access_decision, None);
        assert!(current.job.is_none());
        assert!(committed.payloads.iter().any(|payload| matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if event.session_id == session_id
                    && event.source_instance_id.as_deref()
                        == Some(format!("session-rollout:{session_id}:{session_id}").as_str())
        )));
        let worktree = repository_view
            .worktrees
            .get(&boundary.worktree_instance_id)
            .unwrap();
        *worktree_counts
            .entry(worktree.repository_instance_id)
            .or_insert(0usize) += 1;
    }
    let mut boundary_group_sizes = boundary_counts.values().copied().collect::<Vec<_>>();
    boundary_group_sizes.sort_unstable();
    assert_eq!(boundary_group_sizes, [2, 3]);
    let mut worktree_group_sizes = worktree_counts.values().copied().collect::<Vec<_>>();
    worktree_group_sizes.sort_unstable();
    assert_eq!(worktree_group_sizes, [2, 3]);
    for (repository_id, repository) in &repository_view.repositories {
        let worktree = repository_view
            .worktrees
            .values()
            .find(|worktree| worktree.repository_instance_id == *repository_id)
            .unwrap();
        let source_count = *worktree_counts.get(repository_id).unwrap();
        assert_eq!(
            u32::try_from(source_count).unwrap(),
            worktree.worktree_revision
        );
        assert_eq!(
            worktree.predecessor_revision,
            (source_count > 1).then_some(u32::try_from(source_count - 1).unwrap())
        );
        assert!(repository.common_dir_filesystem.is_some());
    }
    assert!(prepared_rx.try_recv().is_err());
    fixture.close().await;
}

#[tokio::test]
async fn empty_typed_source_permission_set_is_a_noop() {
    let root = temp_root();
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let journal = crate::open_writer(&root).await.unwrap();
    let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
    let current = writer.project_current(true).await.unwrap();
    let typed = blocked_source_observations(&writer, None, &current, &[], [0; 32])
        .await
        .unwrap();
    let snapshot = writer.project().await.unwrap();
    let (rows, _) = source_rows_read_assessment(
        &writer,
        &crate::repository::RepositoryReadAuthority::observed(None),
        &snapshot.rows,
        &[],
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(typed, rows);
    assert!(typed.is_empty());
    task.shutdown_and_join().await.unwrap();
    drop(writer);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn prospective_appends_require_open_origin_and_complete_new_records() {
    let source =
        "session-rollout:019d0000-0000-7000-8000-000000000001:019d0000-0000-7000-8000-000000000001";
    let origin = ProspectiveSourceOrigin {
        snapshot_ref: Some(evertrace_domain::ids::WorktreeSnapshotId::new_v7()),
        observed_end: 100,
        record_start: Some(100),
        closed: true,
    };
    let metadata = SessionMetadata {
        source_path: "2026/10/06/rollout-2026-10-06T00-00-00-session.jsonl".into(),
        source_format: SOURCE_FORMAT.into(),
        started_at_us: None,
        ended_at_us: None,
        host: None,
        model_profile: None,
        title: None,
        is_subagent: false,
        source_missing: false,
        workspace_hint: None,
        repository_hint: None,
        worktree_hint: None,
        workspace_resolution_kind: WorkspaceResolutionKind::Ambiguous,
        resolved_repository_instance_id: None,
        resolved_worktree_instance_id: None,
        repository_read_restrictions: Some(Vec::new()),
        prospective_origin: Some(origin),
        file_size: 100,
        file_mtime_us: 1,
        source_fingerprint: "11".repeat(32),
        source_revision: SourceRevision::parse("same-logical-revision").unwrap(),
        parser_version: 1,
        metadata_state: MetadataState::Indexed,
    };
    let mut old = SessionImportCurrent {
        session_id: "019d0000-0000-7000-8000-000000000001".into(),
        source_instance_id: Some(source.into()),
        revision: 1,
        metadata: metadata.clone(),
        access_decision: Some(SessionAccessDecision::Approved),
        body_state: SessionBodyState::Imported,
        source_event_seq: 1,
    };
    let mut appended = metadata;
    appended.file_size = 200;
    appended.file_mtime_us = 2;
    appended.source_fingerprint = "22".repeat(32);
    let mut payloads = Vec::new();
    metadata_events_internal(
        Some(&old),
        old.session_id.clone(),
        old.source_instance_id.clone(),
        appended.clone(),
        2,
        true,
        &mut payloads,
    )
    .unwrap();
    assert!(!payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::SessionImportEventRecorded(event)
            if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                ..
            })
    )));
    append_queued_import_jobs(
        &mut payloads,
        &SessionImportCurrentView {
            frontier: 0,
            sessions: BTreeMap::new(),
        },
        0,
        [0; 32],
    )
    .unwrap();
    assert!(
        !payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::JobState(_)))
    );
    assert!(payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::SessionImportEventRecorded(event)
            if matches!(&event.event, SessionImportEventKind::MetadataObserved { metadata }
                if metadata.prospective_origin.as_ref().is_some_and(|origin|
                    origin.closed && origin.record_start == Some(100)))
    )));

    old.body_state = SessionBodyState::Failed;
    old.access_decision = None;
    old.metadata.prospective_origin.as_mut().unwrap().closed = false;
    appended.prospective_origin = old.metadata.prospective_origin.clone();
    payloads.clear();
    metadata_events_internal(
        Some(&old),
        old.session_id.clone(),
        old.source_instance_id.clone(),
        appended.clone(),
        3,
        true,
        &mut payloads,
    )
    .unwrap();
    assert!(payloads.iter().any(|payload| matches!(
        payload, JournalPayload::SessionImportEventRecorded(event)
            if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued, ..
            })
    )));
    assert!(!payloads.iter().any(|payload| matches!(
        payload, JournalPayload::SessionImportEventRecorded(event)
            if matches!(event.event, SessionImportEventKind::AccessDecision { .. })
    )));
    payloads.clear();
    metadata_events_internal(
        Some(&old),
        old.session_id.clone(),
        old.source_instance_id.clone(),
        appended,
        4,
        false,
        &mut payloads,
    )
    .unwrap();
    assert!(!payloads.iter().any(|payload| matches!(
        payload, JournalPayload::SessionImportEventRecorded(event)
            if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued, ..
            })
    )));

    for body_state in [SessionBodyState::Queued, SessionBodyState::Importing] {
        old.body_state = body_state;
        let mut closed = old.metadata.clone();
        closed.prospective_origin.as_mut().unwrap().closed = true;
        payloads.clear();
        metadata_events(
            Some(&old),
            old.session_id.clone(),
            old.source_instance_id.clone(),
            closed,
            5,
            &mut payloads,
        )
        .unwrap();
        let mut current = old.clone();
        for (index, payload) in payloads.iter().enumerate() {
            let JournalPayload::SessionImportEventRecorded(event) = payload else {
                panic!("expected only session state transitions");
            };
            current = evertrace_store::session_import::apply_session_event(
                Some(&current),
                event,
                2 + index as u64,
            )
            .unwrap();
        }
        assert_eq!(current.body_state, SessionBodyState::BlockedScopeUnresolved);
        assert!(current.metadata.prospective_origin.unwrap().closed);
        assert!(current.access_decision.is_none());
    }
}

#[test]
fn metadata_catalog_reads_only_closed_header_from_qualified_root() {
    let adapter = temp_root();
    let sessions = adapter.join("sessions");
    let dated = sessions.join("2026/08/30");
    fs::create_dir_all(&dated).unwrap();
    for path in [
        &adapter,
        &sessions,
        &sessions.join("2026"),
        &sessions.join("2026/08"),
        &dated,
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let session_id = "019d0000-0000-7000-8000-000000000001";
    let transcript = dated.join(format!("rollout-2026-08-30T00-00-00-{session_id}.jsonl"));
    let header = serde_json::json!({
        "timestamp": "2026-08-30T00:00:00Z",
        "type": "session_meta",
        "payload": {
            "id": session_id,
            "session_id": session_id,
            "cwd": "/not-a-current-repository",
            "originator": "codex_cli_rs",
            "model_provider": "openai",
            "timestamp": "2026-08-30T00:00:00Z",
            "agent_nickname": null,
            "agent_path": null,
            "context_window": 258400,
            "history_mode": "save-all",
            "multi_agent_version": "1",
            "parent_thread_id": null,
            "thread_source": "cli",
            "git": null
        }
    });
    fs::write(
        &transcript,
        format!("{header}\nBODY_CANARY_MUST_NOT_BE_METADATA\n"),
    )
    .unwrap();
    fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
    let report =
        observe_session_catalog_report(transcript.to_str(), session_id, "tool-use-s28", None)
            .unwrap();
    let catalog = catalog_codex_sessions(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        SessionCatalogBudget {
            max_entries: 8,
            max_metadata_bytes: 4096,
            deadline: Instant::now() + Duration::from_secs(1),
        },
    )
    .unwrap();
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0].session_id, session_id);
    assert_eq!(
        catalog[0].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    let encoded = serde_json::to_string(&catalog[0].metadata).unwrap();
    assert!(!encoded.contains("BODY_CANARY"));
    let rollout = "019d0000-0000-7000-8000-000000000002";
    let second = dated.join(format!(
        "rollout-2026-08-30T00-00-01-{session_id}_{rollout}.jsonl"
    ));
    fs::write(&second, format!("{header}\n")).unwrap();
    fs::set_permissions(&second, fs::Permissions::from_mode(0o600)).unwrap();
    let budget = || SessionCatalogBudget {
        max_entries: 16,
        max_metadata_bytes: 4096,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let first = catalog_codex_sessions_after(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(),
        None,
        1,
    )
    .unwrap();
    let next = catalog_codex_sessions_after(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(),
        first.last_scanned.as_deref(),
        1,
    )
    .unwrap();
    assert_eq!(first.sessions[0].session_id, next.sessions[0].session_id);
    assert_ne!(
        first.sessions[0].source_instance_id,
        next.sessions[0].source_instance_id
    );
    let duplicate = dated.join(format!("rollout-2026-08-30T00-00-02-{session_id}.jsonl"));
    fs::write(&duplicate, format!("{header}\n")).unwrap();
    fs::set_permissions(&duplicate, fs::Permissions::from_mode(0o600)).unwrap();
    let conflict = catalog_codex_sessions_after(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(),
        None,
        1,
    )
    .unwrap();
    assert_eq!(
        conflict.sessions[0].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    let next = catalog_codex_sessions_after(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(),
        conflict.last_scanned.as_deref(),
        1,
    )
    .unwrap();
    assert_eq!(
        next.sessions[0].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    fs::remove_dir_all(adapter).unwrap();
}

#[test]
fn native_header_binds_child_and_current_rollout_with_bounded_metadata() {
    let adapter = temp_root();
    let sessions = adapter.join("sessions");
    let dated = sessions.join("2026/09/09");
    fs::create_dir_all(&dated).unwrap();
    for path in [
        &adapter,
        &sessions,
        &sessions.join("2026"),
        &sessions.join("2026/09"),
        &dated,
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let session = "019d0000-0000-7000-8000-000000000001";
    let thread = "019d0000-0000-7000-8000-000000000002";
    let rollout = "019d0000-0000-7000-8000-000000000003";
    let transcript = dated.join(format!(
        "rollout-2026-09-09T12-00-00-{thread}_{rollout}.jsonl"
    ));
    let mut header = serde_json::json!({"ordinal":0, "timestamp":"2026-09-09T12:00:00Z", "type":"session_meta",
        "payload":{"id":thread, "session_id":session, "source":{"subagent":{"thread_spawn":{"parent_thread_id":session}}},
            "base_instructions":{"text":"PRIVATE_INSTRUCTIONS".repeat(1200)},
            "history_base":{"thread_id":session,"ordinal":4}, "agent_role":"worker"}});
    let encoded = format!("{header}\nBODY_NOT_METADATA\n");
    assert!(encoded.len() > 16 * 1024 && encoded.len() < MAX_RECORD_BYTES);
    fs::write(&transcript, &encoded).unwrap();
    fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
    let report =
        observe_session_catalog_report(transcript.to_str(), session, "child", Some(thread))
            .unwrap();
    assert!(observe_session_catalog_report(transcript.to_str(), session, "child", None).is_ok());
    assert!(
        observe_session_catalog_report(transcript.to_str(), thread, "wrong-session", Some(thread))
            .is_err()
    );
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "wrong-agent", Some(session))
            .is_err()
    );
    let budget = |bytes| SessionCatalogBudget {
        max_entries: 32,
        max_metadata_bytes: bytes,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let catalog = catalog_codex_sessions(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(MAX_RECORD_BYTES),
    )
    .unwrap();
    assert_eq!(catalog[0].session_id, thread);
    assert!(
        !serde_json::to_string(&catalog[0].metadata)
            .unwrap()
            .contains("PRIVATE_INSTRUCTIONS")
    );
    assert!(matches!(
        catalog_codex_sessions(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(16 * 1024)
        ),
        Err(SessionCatalogError::Budget)
    ));
    let original = dated.join(format!("rollout-2026-09-09T12-00-00-{thread}.jsonl"));
    fs::write(&original, &encoded).unwrap();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
    let both = catalog_codex_sessions(
        &report,
        &sessions,
        &RepositoryCurrentView::default(),
        budget(2 * MAX_RECORD_BYTES),
    )
    .unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].session_id, both[1].session_id);
    assert_ne!(both[0].source_instance_id, both[1].source_instance_id);
    fs::remove_file(&original).unwrap();
    header["payload"]["id"] = session.into();
    fs::write(&transcript, format!("{header}\n")).unwrap();
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "wrong-thread", None).is_err()
    );
    header["payload"]["id"] = thread.into();
    let mut boundary = header.to_string().into_bytes();
    boundary.resize(MAX_RECORD_BYTES, b' ');
    boundary.push(b'\n');
    fs::write(&transcript, &boundary).unwrap();
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "record-boundary", None)
            .is_ok()
    );
    boundary.insert(MAX_RECORD_BYTES, b' ');
    fs::write(&transcript, &boundary).unwrap();
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "record-over-boundary", None)
            .is_err()
    );
    fs::write(&transcript, header.to_string()).unwrap();
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "truncated", None).is_err()
    );
    header["payload"]["base_instructions"] =
        serde_json::json!({"text":"x".repeat(MAX_RECORD_BYTES)});
    fs::write(&transcript, format!("{header}\n")).unwrap();
    assert!(
        observe_session_catalog_report(transcript.to_str(), session, "oversized", None).is_err()
    );
    fs::remove_file(&transcript).unwrap();
    std::os::unix::fs::symlink("/dev/null", &transcript).unwrap();
    assert!(observe_session_catalog_report(transcript.to_str(), session, "symlink", None).is_err());
    assert!(session_id_from_name(&format!("rollout-2026-02-30T12-00-00-{thread}.jsonl")).is_err());
    fs::remove_dir_all(adapter).unwrap();
}

#[test]
fn repository_candidate_does_not_fall_back_to_non_repository() {
    let payload = SessionMetaPayload {
        id: "session".into(),
        session_id: None,
        cwd: Some("/unmatched".into()),
        originator: None,
        model_provider: None,
        git: SessionGit::Object(SessionGitObject {
            commit_hash: Some("abc".into()),
            branch: Some("main".into()),
            repository_url: None,
        }),
        source: None,
        thread_source: None,
        parent_thread_id: None,
        agent_nickname: None,
        agent_role: None,
    };
    assert_eq!(
        resolve_workspace(
            payload.cwd.as_deref(),
            &payload.git,
            None,
            &RepositoryCurrentView::default()
        )
        .unwrap()
        .0,
        WorkspaceResolutionKind::Ambiguous
    );
    let unknown = serde_json::from_value::<SessionMetaRecord>(serde_json::json!({
        "timestamp": "2026-08-30T00:00:00Z",
        "type": "session_meta",
        "payload": { "id": "session", "git": null, "future": true }
    }));
    assert!(unknown.is_ok());
    for git in [SessionGit::Missing, SessionGit::Null] {
        assert_eq!(
            resolve_workspace(
                Some("/missing"),
                &git,
                None,
                &RepositoryCurrentView::default()
            )
            .unwrap(),
            (WorkspaceResolutionKind::Ambiguous, None, None)
        );
    }
    assert_eq!(
        source_timestamp_us("1970-01-01T00:00:01.001Z"),
        Some(1_001_000)
    );
    assert_eq!(source_timestamp_us("2026-02-29T00:00:00Z"), None);
    let root = temp_root();
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=Probe",
            "-c",
            "user.email=probe@invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "seed",
        ],
    ] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success()
        );
    }
    let source = "session-rollout:session:019d0000-0000-7000-8000-000000000029";
    let at = source_timestamp_us("2026-08-30T00:00:00Z").unwrap();
    let evidence = crate::repository::probe_repository_identity(
        &root,
        &[source.into()],
        at,
        Instant::now() + Duration::from_secs(1),
        &[],
    )
    .unwrap();
    assert!(evidence.unavailable_reason.is_none());
    assert!(evidence.tracked_diff_digest.is_none() && evidence.index_digest.is_none());
    let resolution =
        crate::repository::resolve_repository(&crate::repository::RepositoryResolveInput {
            view: &RepositoryCurrentView::default(),
            evidence: &evidence,
            derived_from_hint: None,
        })
        .unwrap();
    let mut view = RepositoryCurrentView::default();
    for repository in resolution.repositories {
        view.repositories
            .insert(repository.repository_id, repository);
    }
    for worktree in resolution.worktrees {
        view.worktrees
            .insert(worktree.worktree_instance_id, worktree);
    }
    for snapshot in resolution.snapshots {
        view.snapshots
            .insert(snapshot.worktree_snapshot_id, snapshot);
    }
    let repository = *view.repositories.keys().next().unwrap();
    let incomplete = std::collections::BTreeSet::from([repository]);
    let resolve_bounded = |view: &RepositoryCurrentView,
                           evidence: &crate::repository::GitProbeEvidence,
                           incomplete: &std::collections::BTreeSet<_>| {
        crate::repository::RepositoryResolveInput {
            view,
            evidence,
            derived_from_hint: None,
        }
        .resolve_with_incomplete_history(incomplete)
        .unwrap()
    };
    assert_eq!(
        resolve_bounded(&view, &evidence, &incomplete).kind,
        Some(crate::repository::ResolutionKind::NoDelta)
    );
    let mut negative = evidence.clone();
    let foreign = crate::repository::GitOid::parse(&"f".repeat(40)).unwrap();
    negative.head_oid = Some(foreign.clone());
    negative.head_ancestors.clear();
    negative.ref_tips = vec![("refs/heads/foreign".into(), foreign)];
    let refused = resolve_bounded(&view, &negative, &incomplete);
    assert_eq!(
        refused.kind,
        Some(crate::repository::ResolutionKind::Ambiguous)
    );
    assert!(refused.payloads().is_empty());
    let mut competing = view.clone();
    let mut other = competing.repositories[&repository].clone();
    other.repository_id = evertrace_domain::ids::RepositoryId::new_v7();
    let other_id = other.repository_id;
    competing.repositories.insert(other_id, other);
    let refused = resolve_bounded(
        &competing,
        &evidence,
        &std::collections::BTreeSet::from([other_id]),
    );
    assert_eq!(
        refused.kind,
        Some(crate::repository::ResolutionKind::Ambiguous)
    );
    assert!(refused.payloads().is_empty());
    let mut historical = view.clone();
    let snapshot = historical.snapshots.values_mut().next().unwrap();
    let mut old = snapshot.clone();
    old.worktree_snapshot_id = evertrace_domain::ids::WorktreeSnapshotId::new_v7();
    snapshot.head_oid = negative
        .head_oid
        .as_ref()
        .map(|head| head.as_str().to_owned());
    historical.snapshots.insert(old.worktree_snapshot_id, old);
    let selected = resolve_bounded(&historical, &evidence, &incomplete);
    assert!(selected.repositories.is_empty());
    assert_ne!(
        selected.kind,
        Some(crate::repository::ResolutionKind::Ambiguous)
    );
    let git = SessionGit::Object(SessionGitObject {
        commit_hash: evidence.head_oid.map(|head| head.as_str().to_owned()),
        branch: None,
        repository_url: None,
    });
    assert_eq!(
        resolve_workspace(root.to_str(), &git, None, &view)
            .unwrap()
            .0,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(
        resolve_workspace(root.to_str(), &git, Some(("different-source", at)), &view)
            .unwrap()
            .0,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(
        resolve_workspace(root.to_str(), &git, Some((source, at + 1)), &view)
            .unwrap()
            .0,
        WorkspaceResolutionKind::Ambiguous
    );
    let resolved = resolve_workspace(root.to_str(), &git, Some((source, at)), &view).unwrap();
    assert_eq!(resolved.0, WorkspaceResolutionKind::Repository);
    assert!(resolved.1.is_some() && resolved.2.is_some());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn catalog_conflicts_across_dates_require_a_complete_valid_recovery_round() {
    let adapter = temp_root();
    let sessions = adapter.join("sessions");
    let thread = "019d0000-0000-7000-8000-000000000001";
    let rollout_b = "019d0000-0000-7000-8000-000000000002";
    let source = format!("session-rollout:{thread}:{thread}");
    let source_b = format!("session-rollout:{thread}:{rollout_b}");
    let a = sessions.join(format!(
        "2026/08/28/rollout-2026-08-28T00-00-00-{thread}.jsonl"
    ));
    let b = sessions.join(format!(
        "2026/08/29/rollout-2026-08-29T00-00-00-{thread}_{rollout_b}.jsonl"
    ));
    let duplicate = sessions.join(format!(
        "2026/08/30/rollout-2026-08-30T00-00-00-{thread}.jsonl"
    ));
    let header = format!(
        "{}\n",
        serde_json::json!({
            "timestamp": "2026-08-30T00:00:00Z", "type": "session_meta",
            "payload": { "id": thread, "session_id": thread, "cwd": "/nonrepo", "git": null }
        })
    );
    fs::create_dir_all(&adapter).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    for path in [&a, &b, &duplicate] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, &header).unwrap();
    }
    let report = observe_session_catalog_report(a.to_str(), thread, "cross-page", None).unwrap();
    let mut cursor = RootCatalogCursor::default();
    let mut current = SessionImportCurrentView {
        frontier: 0,
        sessions: BTreeMap::new(),
    };
    let scan = |cursor: &mut RootCatalogCursor, current: &mut SessionImportCurrentView, bytes| {
        let page = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 32,
                max_metadata_bytes: bytes,
                deadline: Instant::now() + Duration::from_secs(1),
            },
            cursor.after.as_deref(),
            1,
        );
        let mut page = match page {
            Ok(page) => page,
            Err(error) => {
                cursor.invalidate();
                return Err(error);
            }
        };
        let updates = reconcile_catalog_page(
            &mut page,
            &RepositoryCurrentView::default(),
            current,
            cursor,
        )?;
        let mut changed = 0;
        for (key, item) in updates {
            match current.sessions.get_mut(&key) {
                Some(old) if old.metadata != item.metadata => {
                    old.metadata = item.metadata;
                    old.revision += 1;
                    changed += 1;
                }
                Some(_) => {}
                None => {
                    current.sessions.insert(
                        key,
                        SessionImportCurrent {
                            session_id: item.session_id,
                            source_instance_id: Some(item.source_instance_id),
                            revision: 1,
                            metadata: item.metadata,
                            access_decision: None,
                            body_state: SessionBodyState::NotImported,
                            source_event_seq: 0,
                        },
                    );
                    changed += 1;
                }
            }
        }
        if page.unavailable {
            Err(SessionCatalogError::Unavailable)
        } else {
            Ok(changed)
        }
    };
    for _ in 0..4 {
        scan(&mut cursor, &mut current, 8192).unwrap();
    }
    let incumbent = current.sessions[&source].clone();
    assert_eq!(
        incumbent.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Unavailable
    );
    assert_eq!(
        incumbent.metadata.source_path,
        a.strip_prefix(&sessions).unwrap().to_str().unwrap()
    );
    assert_eq!(
        current.sessions[&source_b]
            .metadata
            .workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    for _ in 0..4 {
        assert_eq!(scan(&mut cursor, &mut current, 8192).unwrap(), 0);
    }
    assert_eq!(current.sessions[&source], incumbent);

    fs::remove_file(&duplicate).unwrap();
    cursor = RootCatalogCursor::default();
    assert_eq!(scan(&mut cursor, &mut current, 8192).unwrap(), 0);
    assert_eq!(current.sessions[&source], incumbent);
    assert_eq!(
        scan(&mut cursor, &mut current, 1),
        Err(SessionCatalogError::Budget)
    );
    scan(&mut cursor, &mut current, 8192).unwrap();
    scan(&mut cursor, &mut current, 8192).unwrap();
    assert_eq!(current.sessions[&source], incumbent);
    for _ in 0..3 {
        scan(&mut cursor, &mut current, 8192).unwrap();
    }
    assert_eq!(
        current.sessions[&source].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(current.sessions[&source].access_decision, None);

    fs::write(&duplicate, &header).unwrap();
    for _ in 0..4 {
        scan(&mut cursor, &mut current, 8192).unwrap();
    }
    assert_eq!(
        current.sessions[&source].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Unavailable
    );
    cursor = RootCatalogCursor::default();
    scan(&mut cursor, &mut current, 8192).unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
    scan(&mut cursor, &mut current, 8192).unwrap();
    assert_eq!(
        scan(&mut cursor, &mut current, 8192),
        Err(SessionCatalogError::Unavailable)
    );
    assert_eq!(
        current.sessions[&source].metadata.source_path,
        incumbent.metadata.source_path
    );
    fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
    scan(&mut cursor, &mut current, 8192).unwrap();
    fs::remove_file(&a).unwrap();
    cursor = RootCatalogCursor::default();
    scan(&mut cursor, &mut current, 8192).unwrap();
    scan(&mut cursor, &mut current, 8192).unwrap();
    assert_eq!(
        current.sessions[&source].metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Unavailable
    );
    fs::write(&duplicate, format!("{header}\n")).unwrap();
    assert_eq!(
        scan(&mut cursor, &mut current, 8192),
        Err(SessionCatalogError::Unavailable)
    );
    for _ in 0..3 {
        scan(&mut cursor, &mut current, 8192).unwrap();
    }
    let relocated = &current.sessions[&source];
    assert_eq!(
        relocated.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(
        relocated.metadata.source_path,
        duplicate.strip_prefix(&sessions).unwrap().to_str().unwrap()
    );
    assert_eq!(
        relocated.metadata.source_revision,
        incumbent.metadata.source_revision
    );
    assert_eq!(relocated.access_decision, None);
    assert_eq!(current.sessions[&source_b].revision, 1);
    fs::remove_dir_all(adapter).unwrap();
}

#[test]
fn catalog_cursor_eventually_visits_more_than_256_sessions() {
    let adapter = temp_root();
    let sessions = adapter.join("sessions");
    let dated = sessions.join("2026/08/30");
    fs::create_dir_all(&dated).unwrap();
    for path in [
        &adapter,
        &sessions,
        &sessions.join("2026"),
        &sessions.join("2026/08"),
        &dated,
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut transcript = None;
    for index in 0..300_u32 {
        let session_id = format!("019d0000-0000-7000-8000-{index:012}");
        let path = dated.join(format!("rollout-2026-08-30T00-00-00-{session_id}.jsonl"));
        let header = serde_json::json!({
            "timestamp": "2026-08-30T00:00:00Z",
            "type": "session_meta",
            "payload": { "id": session_id, "session_id": session_id, "cwd": "/nonrepo", "git": null }
        });
        fs::write(&path, format!("{header}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        transcript.get_or_insert(path);
    }
    let first_id = "019d0000-0000-7000-8000-000000000000";
    let report = observe_session_catalog_report(
        transcript.as_ref().unwrap().to_str(),
        first_id,
        "tool-use-page",
        None,
    )
    .unwrap();
    let mut cursor = None;
    let mut visited = Vec::new();
    loop {
        let page = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 1024,
                max_metadata_bytes: 1024 * 1024,
                deadline: Instant::now() + Duration::from_secs(10),
            },
            cursor.as_deref(),
            64,
        )
        .unwrap();
        visited.extend(page.sessions.into_iter().map(|item| item.session_id));
        if !page.has_more {
            break;
        }
        cursor = page.last_scanned;
    }
    assert_eq!(visited.len(), 300);
    assert!(visited.windows(2).all(|pair| pair[0] < pair[1]));
    fs::remove_dir_all(adapter).unwrap();
}

#[test]
fn catalog_cursor_pages_headers_with_complete_bounded_identity_enumeration() {
    let adapter = temp_root();
    let sessions = adapter.join("sessions");
    let mut transcript = None;
    for (day, suffix) in [("28", 1_u64), ("29", 2), ("30", 3)] {
        let dated = sessions.join(format!("2026/08/{day}"));
        fs::create_dir_all(&dated).unwrap();
        let session_id = format!("019d0000-0000-7000-8000-{suffix:012}");
        let path = dated.join(format!("rollout-2026-08-{day}T00-00-00-{session_id}.jsonl"));
        let header = serde_json::json!({
            "timestamp": "2026-08-30T00:00:00Z",
            "type": "session_meta",
            "payload": { "id": session_id, "session_id": session_id, "cwd": "/nonrepo", "git": null }
        });
        fs::write(&path, format!("{header}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        transcript.get_or_insert((path, session_id));
    }
    for path in [
        &adapter,
        &sessions,
        &sessions.join("2026"),
        &sessions.join("2026/08"),
        &sessions.join("2026/08/28"),
        &sessions.join("2026/08/29"),
        &sessions.join("2026/08/30"),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (transcript, session_id) = transcript.unwrap();
    let report = observe_session_catalog_report(
        transcript.to_str(),
        &session_id,
        "tool-use-cross-day",
        None,
    )
    .unwrap();
    let mut cursor = None;
    let mut visited = 0;
    let mut page_index = 0;
    loop {
        let page = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 6,
                max_metadata_bytes: 4096,
                deadline: Instant::now() + Duration::from_secs(1),
            },
            cursor.as_deref(),
            1,
        )
        .unwrap_or_else(|error| panic!("page {page_index} failed: {error:?}"));
        page_index += 1;
        visited += page.sessions.len();
        if !page.has_more {
            break;
        }
        cursor = page.last_scanned;
    }
    assert_eq!(visited, 3);
    fs::remove_dir_all(adapter).unwrap();
}

#[test]
fn pending_fresh_pi_ttl_expires_unless_renewed_before_turn_start() {
    let mut cursor = CatalogCursor::default();
    let sid = "019d0000-0000-7000-8000-00000000f801";
    let path = "/tmp/pi/sessions/--repo--/2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f801.jsonl";
    let kind = SessionCatalogRootKind::PiSessions;
    cursor.register_fresh(kind, sid, path, "/repo", false);

    let key = (kind, sid.to_owned(), path.to_owned());
    cursor.pending_fresh.get_mut(&key).unwrap().registered_at =
        Instant::now() - PENDING_FRESH_TTL - Duration::from_secs(5);
    assert!(!cursor.has_matching_fresh(kind, sid, path, "/repo", false));

    cursor.register_fresh(kind, sid, path, "/repo", false);
    assert!(cursor.has_matching_fresh(kind, sid, path, "/repo", false));
    assert!(!cursor.has_matching_fresh(kind, sid, path, "/repo", true));
    assert!(!cursor.has_matching_fresh(kind, sid, path, "/other", false));
    assert!(!cursor.has_matching_fresh(
        SessionCatalogRootKind::AgySessions,
        sid,
        path,
        "/repo",
        false
    ));
}

#[test]
fn agy_parse_transcript_path_canonicalizes_and_pending_fresh_tracks_root_kind() {
    let conv_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    let full = format!(
        "/home/u/.gemini/antigravity/brain/{conv_id}/.system_generated/logs/transcript_full.jsonl"
    );
    let (kind, root, rel) = parse_transcript_path(&full).unwrap();
    assert_eq!(kind, SessionCatalogRootKind::AgySessions);
    assert_eq!(root, Path::new("/home/u/.gemini/antigravity/brain"));
    assert_eq!(
        rel,
        PathBuf::from(format!("{conv_id}/.system_generated/logs/transcript.jsonl"))
    );
    assert_eq!(
        source_ids_from_relative(kind, &rel).unwrap(),
        (conv_id.to_owned(), format!("session-agy:{conv_id}"))
    );

    let canonical = root.join(&rel).to_string_lossy().into_owned();
    let mut cursor = CatalogCursor::default();
    cursor.register_fresh(kind, conv_id, &canonical, "/workspace/repo/sub", false);
    assert!(cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo/sub", false));
    assert!(cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", false));
    assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo2", false));
    assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", true));
    assert!(!cursor.has_matching_fresh(
        SessionCatalogRootKind::PiSessions,
        conv_id,
        &canonical,
        "/workspace/repo",
        false
    ));
    let child_id = "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e";
    let child_canonical = format!(
        "/home/u/.gemini/antigravity/brain/{child_id}/.system_generated/logs/transcript.jsonl"
    );
    cursor.register_fresh(
        kind,
        child_id,
        &child_canonical,
        "/workspace/repo/sub",
        true,
    );
    assert!(cursor.is_pending_fresh_child(kind, child_id, &child_canonical));
    assert_eq!(
        cursor
            .agy_fresh_cwds()
            .get(&child_canonical)
            .map(String::as_str),
        Some("/workspace/repo/sub")
    );
    assert!(!cursor.has_matching_fresh(kind, child_id, &child_canonical, "/workspace/repo", false));
    cursor.register_fresh(
        kind,
        child_id,
        &child_canonical,
        "/workspace/repo/sub",
        false,
    );
    assert!(cursor.is_pending_fresh_child(kind, child_id, &child_canonical));
    let pi_path = "/tmp/pi/sessions/--repo--/2026-10-18T12-34-56-789Z_pi-sub.jsonl";
    cursor.register_fresh(
        SessionCatalogRootKind::PiSessions,
        "pi-sub",
        pi_path,
        "/workspace/repo/sub",
        false,
    );
    assert!(!cursor.has_matching_fresh(
        SessionCatalogRootKind::PiSessions,
        "pi-sub",
        pi_path,
        "/workspace/repo",
        false
    ));
    cursor.remove_fresh(kind, conv_id, &canonical);
    assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", false));
}

#[test]
fn pi_historical_workspace_resolves_cwd_against_repository_view_and_stays_ambiguous_on_tie() {
    let repo_a = RepositoryId::new_v7();
    let wt_a = WorktreeId::new_v7();
    let repo_b = RepositoryId::new_v7();
    let wt_b = WorktreeId::new_v7();
    let fs_id = FilesystemIdentity {
        device: 1,
        inode: 1,
    };
    let mut view = RepositoryCurrentView::default();
    view.repositories.insert(
        repo_a,
        make_repo_instance(repo_a, "/work/repo-a", "/work/repo-a/.git", fs_id),
    );
    view.worktrees.insert(
        wt_a,
        make_worktree_instance(
            repo_a,
            wt_a,
            "/work/repo-a",
            "/work/repo-a/.git",
            &["/work/repo-a-old"],
            None,
        ),
    );
    view.repositories.insert(
        repo_b,
        make_repo_instance(repo_b, "/work/repo-a/sub", "/work/repo-a/sub/.git", fs_id),
    );
    view.worktrees.insert(
        wt_b,
        make_worktree_instance(
            repo_b,
            wt_b,
            "/work/repo-a/sub",
            "/work/repo-a/sub/.git",
            &[],
            None,
        ),
    );

    assert_eq!(
        resolve_worktree_by_path(Some("/work/repo-a"), &view),
        (
            WorkspaceResolutionKind::Repository,
            Some(repo_a),
            Some(wt_a)
        )
    );
    assert_eq!(
        resolve_worktree_by_path(Some("/work/repo-a-old"), &view),
        (
            WorkspaceResolutionKind::Repository,
            Some(repo_a),
            Some(wt_a)
        )
    );
    assert_eq!(
        resolve_worktree_by_path(Some("/work/repo-a/sub/src/lib"), &view),
        (
            WorkspaceResolutionKind::Repository,
            Some(repo_b),
            Some(wt_b)
        )
    );
    assert_eq!(
        resolve_worktree_by_path(Some("/work/unrelated"), &view),
        (WorkspaceResolutionKind::Ambiguous, None, None)
    );
    let wt_dup = WorktreeId::new_v7();
    view.worktrees.insert(
        wt_dup,
        make_worktree_instance(
            repo_b,
            wt_dup,
            "/work/repo-a",
            "/work/repo-a/.git",
            &[],
            None,
        ),
    );
    assert_eq!(
        resolve_worktree_by_path(Some("/work/repo-a"), &view),
        (WorkspaceResolutionKind::Ambiguous, None, None)
    );
}

#[test]
fn resolve_agy_workspace_enforces_single_repo_multi_uri_and_unavailable_empty() {
    let repo_a = RepositoryId::new_v7();
    let repo_b = RepositoryId::new_v7();
    let wt_a1 = WorktreeId::new_v7();
    let wt_a2 = WorktreeId::new_v7();
    let wt_b = WorktreeId::new_v7();
    let fs_id = FilesystemIdentity {
        device: 1,
        inode: 1,
    };
    let mut view = RepositoryCurrentView::default();
    view.repositories.insert(
        repo_a,
        make_repo_instance(repo_a, "/work/repo-a", "/work/repo-a/.git", fs_id),
    );
    view.worktrees.insert(
        wt_a1,
        make_worktree_instance(
            repo_a,
            wt_a1,
            "/work/repo-a",
            "/work/repo-a/.git",
            &[],
            None,
        ),
    );
    view.worktrees.insert(
        wt_a2,
        make_worktree_instance(
            repo_a,
            wt_a2,
            "/work/repo-a-wt2",
            "/work/repo-a-wt2/.git",
            &[],
            None,
        ),
    );
    view.repositories.insert(
        repo_b,
        make_repo_instance(repo_b, "/work/repo-b", "/work/repo-b/.git", fs_id),
    );
    view.worktrees.insert(
        wt_b,
        make_worktree_instance(repo_b, wt_b, "/work/repo-b", "/work/repo-b/.git", &[], None),
    );

    assert_eq!(
        resolve_agy_workspace(&[], &view),
        AgyWorkspaceResolution {
            workspace_hint: None,
            resolution: WorkspaceResolutionKind::Unavailable,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids: Vec::new(),
            metadata_state: MetadataState::Partial,
        }
    );
    assert_eq!(
        resolve_agy_workspace(
            &[
                PathBuf::from("/work/repo-a/crates/a"),
                PathBuf::from("/work/repo-a/crates/b"),
            ],
            &view
        ),
        AgyWorkspaceResolution {
            workspace_hint: Some("/work/repo-a/crates/a".into()),
            resolution: WorkspaceResolutionKind::Repository,
            repository_id: Some(repo_a),
            worktree_id: Some(wt_a1),
            candidate_repository_ids: vec![repo_a],
            metadata_state: MetadataState::Indexed,
        }
    );
    assert_eq!(
        resolve_agy_workspace(
            &[
                PathBuf::from("/work/repo-a"),
                PathBuf::from("/work/repo-a-wt2"),
            ],
            &view
        ),
        AgyWorkspaceResolution {
            workspace_hint: None,
            resolution: WorkspaceResolutionKind::Ambiguous,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids: vec![repo_a],
            metadata_state: MetadataState::Indexed,
        }
    );
    let mut expected_both = vec![repo_a, repo_b];
    expected_both.sort();
    assert_eq!(
        resolve_agy_workspace(
            &[PathBuf::from("/work/repo-a"), PathBuf::from("/work/repo-b")],
            &view
        ),
        AgyWorkspaceResolution {
            workspace_hint: None,
            resolution: WorkspaceResolutionKind::Ambiguous,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids: expected_both,
            metadata_state: MetadataState::Indexed,
        }
    );
    assert_eq!(
        resolve_agy_workspace(
            &[
                PathBuf::from("/work/repo-a"),
                PathBuf::from("/work/unrelated"),
            ],
            &view
        ),
        AgyWorkspaceResolution {
            workspace_hint: None,
            resolution: WorkspaceResolutionKind::Ambiguous,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids: vec![repo_a],
            metadata_state: MetadataState::Partial,
        }
    );
}

#[test]
fn walk_agy_skips_non_uuid_dirs_and_handles_pending_fresh_orphan_and_unsafe_db() {
    let fixture = AgySessionFixture::new("evertrace-walk-agy");
    let junk = fixture.brain.join("tempmediaStorage");
    mkdir_700(&junk);
    fs::write(junk.join("img.png"), b"png").unwrap();

    let fresh_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
    let orphan_id = "55596d41-aaed-438c-ae68-69543d44cdca";
    let (fresh_rel, fresh_transcript) = fixture.write_transcript(fresh_id, AGY_STEP0_LINE);
    let _ = fixture.write_transcript(orphan_id, AGY_STEP0_LINE);

    let report =
        observe_session_catalog_report(fresh_transcript.to_str(), fresh_id, "agy-walk-obs", None)
            .unwrap();
    let mut fresh_cwds = BTreeMap::new();
    fresh_cwds.insert(
        fresh_transcript.to_string_lossy().into_owned(),
        "/work/repo-fresh".to_owned(),
    );
    let budget = SessionCatalogBudget {
        max_entries: 64,
        max_metadata_bytes: 1024 * 1024,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let page = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &fresh_cwds,
        budget,
        None,
        64,
    )
    .unwrap();
    assert!(!page.unavailable);
    assert_eq!(page.sessions.len(), 2);
    let fresh_item = page
        .sessions
        .iter()
        .find(|s| s.session_id == fresh_id)
        .unwrap();
    assert_eq!(
        fresh_item.metadata.workspace_hint.as_deref(),
        Some("/work/repo-fresh")
    );
    assert_eq!(
        fresh_item.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(fresh_item.metadata.metadata_state, MetadataState::Indexed);

    let orphan_item = page
        .sessions
        .iter()
        .find(|s| s.session_id == orphan_id)
        .unwrap();
    assert_eq!(orphan_item.metadata.workspace_hint, None);
    assert_eq!(
        orphan_item.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Unavailable
    );
    assert_eq!(orphan_item.metadata.metadata_state, MetadataState::Partial);

    let fresh_id_meta = page
        .root
        .probe_regular_file(Path::new(&fresh_rel), budget.deadline)
        .unwrap()
        .unwrap();
    assert!(is_single_step_zero_agy_transcript(
        &page.root,
        &fresh_rel,
        fresh_id_meta,
        budget.deadline
    ));
    fs::write(
        &fresh_transcript,
        format!("{AGY_STEP0_LINE}{AGY_STEP0_LINE}"),
    )
    .unwrap();
    let multi_meta = page
        .root
        .probe_regular_file(Path::new(&fresh_rel), budget.deadline)
        .unwrap()
        .unwrap();
    assert!(!is_single_step_zero_agy_transcript(
        &page.root,
        &fresh_rel,
        multi_meta,
        budget.deadline
    ));

    let bad_db = fixture.app_dir.join("conversation_summaries.db");
    fs::write(&bad_db, b"not-a-db").unwrap();
    fs::set_permissions(&bad_db, fs::Permissions::from_mode(0o666)).unwrap();
    let bad_page = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &fresh_cwds,
        budget,
        None,
        64,
    );
    assert!(matches!(bad_page, Err(SessionCatalogError::Unavailable)));
}

#[test]
fn walk_agy_skips_symlinks_pauses_on_budget_and_classifies_child_read_errors() {
    let fixture = AgySessionFixture::new("evertrace-walk-agy-edge");
    let symlink_id = "00000001-2578-4c43-856c-b2f85c301c23";
    let first_id = "11111111-2578-4c43-856c-b2f85c301c23";
    let second_id = "22222222-2578-4c43-856c-b2f85c301c23";

    let decoy = fixture.root.join("decoy-dir");
    fs::create_dir_all(&decoy).unwrap();
    symlink(&decoy, fixture.brain.join(symlink_id)).unwrap();

    let (first_rel, first_tx) = fixture.write_transcript(first_id, AGY_STEP0_LINE);
    let _ = fixture.write_transcript(second_id, AGY_STEP0_LINE);

    let report =
        observe_session_catalog_report(first_tx.to_str(), first_id, "agy-edge-obs", None).unwrap();
    let full_budget = SessionCatalogBudget {
        max_entries: 64,
        max_metadata_bytes: 1024 * 1024,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let page = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &BTreeMap::new(),
        full_budget,
        None,
        64,
    )
    .unwrap();
    assert!(page.unavailable, "symlink UUID dir must set unavailable");
    let ids: Vec<&str> = page
        .sessions
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert_eq!(ids, vec![first_id, second_id]);

    let tight_budget = SessionCatalogBudget {
        max_entries: 64,
        max_metadata_bytes: AGY_STEP0_LINE.len() + 4,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let p1 = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &BTreeMap::new(),
        tight_budget,
        None,
        64,
    )
    .unwrap();
    assert!(p1.has_more);
    assert_eq!(p1.sessions.len(), 1);
    assert_eq!(p1.sessions[0].session_id, first_id);
    let p2 = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &BTreeMap::new(),
        tight_budget,
        p1.last_scanned.as_deref(),
        64,
    )
    .unwrap();
    assert_eq!(p2.sessions.len(), 1);
    assert_eq!(p2.sessions[0].session_id, second_id);

    let bad_id_1 = "00000002-2578-4c43-856c-b2f85c301c23";
    let bad_id_2 = "00000003-2578-4c43-856c-b2f85c301c23";
    for bad_id in [bad_id_1, bad_id_2] {
        fixture.write_transcript(bad_id, format!("not-json-{}\n", "x".repeat(400)));
    }
    let rej_budget = SessionCatalogBudget {
        max_entries: 64,
        max_metadata_bytes: 500,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    let p_rej = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &BTreeMap::new(),
        rej_budget,
        None,
        64,
    )
    .unwrap();
    assert!(p_rej.sessions.is_empty());
    assert!(p_rej.has_more);
    assert!(p_rej.unavailable);
    assert_eq!(
        p_rej.last_scanned.as_deref(),
        Some("00000002-2578-4c43-856c-b2f85c301c23/.system_generated/logs/transcript.jsonl")
    );
    let p_next = catalog_sessions_after(
        &report,
        SessionCatalogRootKind::AgySessions,
        &fixture.brain,
        &RepositoryCurrentView::default(),
        &BTreeMap::new(),
        full_budget,
        p_rej.last_scanned.as_deref(),
        64,
    )
    .unwrap();
    assert_eq!(
        p_next
            .sessions
            .iter()
            .map(|s| s.session_id.as_str())
            .collect::<Vec<_>>(),
        vec![first_id, second_id]
    );

    assert_eq!(
        verify_agy_not_child_session(&fixture.brain, first_id),
        AgyRootCheckResult::Root
    );
    let db_path = fixture.app_dir.join("conversation_summaries.db");
    fs::write(&db_path, b"not-a-db").unwrap();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        verify_agy_not_child_session(&fixture.brain, first_id),
        AgyRootCheckResult::ReadError
    );

    let (_, location) = fixture.create_repo("repo-trust");
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    fixture.write_trusted_workspaces(&[&ws_str]);
    let mut trust_report = report.clone();
    trust_report
        .merge_verified_agy_config_root(&fixture.config_dir)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let first_identity = ConfinedRoot::open_external_source(&fixture.brain)
        .unwrap()
        .probe_regular_file(Path::new(&first_rel), deadline)
        .unwrap()
        .unwrap();
    let repo_id = RepositoryId::new_v7();
    let wt_id = WorktreeId::new_v7();
    let repo_inst = make_repo_instance(
        repo_id,
        &ws_str,
        &location.common_dir.to_string_lossy(),
        location.common_dir_filesystem,
    );
    let wt_inst = make_worktree_instance(
        repo_id,
        wt_id,
        &ws_str,
        &location.git_dir.to_string_lossy(),
        &[],
        None,
    );
    let make_agy_ctx =
        |metadata_state: MetadataState, restrictions: Option<Vec<_>>| SessionImportContext {
            frontier: 1,
            current: SessionImportCurrent {
                source_instance_id: Some(format!("session-agy:{first_id}")),
                session_id: first_id.into(),
                revision: 1,
                body_state: SessionBodyState::Queued,
                access_decision: Some(SessionAccessDecision::Approved),
                source_event_seq: 1,
                metadata: AgySessionFixture::agy_metadata(
                    first_rel.clone(),
                    first_identity,
                    Some(ws_str.clone()),
                    WorkspaceResolutionKind::Ambiguous,
                    None,
                    None,
                    restrictions,
                    None,
                    metadata_state,
                ),
            },
            watermark: None,
            previous_revision: None,
            recorded_prefix_end: None,
            repository: None,
            worktree: None,
            job: None,
            read_repositories: vec![repo_inst.clone()],
            read_worktrees: vec![wt_inst.clone()],
            read_snapshots: Vec::new(),
            incomplete_repository_history: Vec::new(),
            repository_purged: false,
        };
    assert!(source_ingest_read_allowed(
        &trust_report,
        &make_agy_ctx(MetadataState::Indexed, Some(vec![repo_id])),
        deadline,
    ));
    assert!(!source_ingest_read_allowed(
        &trust_report,
        &make_agy_ctx(MetadataState::Partial, Some(vec![repo_id])),
        deadline,
    ));
    let mut empty_restrictions_ctx = make_agy_ctx(MetadataState::Indexed, Some(Vec::new()));
    empty_restrictions_ctx.current.metadata.workspace_hint = None;
    assert!(source_read_allowed(
        &trust_report,
        &empty_restrictions_ctx,
        deadline,
    ));
    assert!(!source_ingest_read_allowed(
        &trust_report,
        &empty_restrictions_ctx,
        deadline,
    ));
}

#[test]
fn live_tail_probes_resume_over_16_mib_and_respect_invalidation_and_cap() {
    let fixture = AgySessionFixture::new("evertrace-live-tail-probes");
    let sid = "33333333-2578-4c43-856c-b2f85c301c23";
    let (rel, tx) = fixture.write_transcript(sid, AGY_STEP0_LINE);
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let init_id = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let rev = session_source_revision(init_id).unwrap();

    let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
    f.set_len(init_id.size + 16 * 1024 * 1024 + 4096).unwrap();
    let no_nl_id = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let mut meta = AgySessionFixture::agy_metadata(
        rel.clone(),
        no_nl_id,
        None,
        WorkspaceResolutionKind::Repository,
        None,
        None,
        Some(Vec::new()),
        Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
            observed_end: init_id.size,
            record_start: Some(init_id.size),
            closed: false,
        }),
        MetadataState::Indexed,
    );
    let source_key = format!("session-agy:{sid}");
    let live_key = (source_key.clone(), TailProbeKind::LiveAppend);
    let start_key = (source_key.clone(), TailProbeKind::ProspectiveStart);
    let mut cursor = CatalogCursor::default();
    assert!(!has_complete_record_after(
        &confined,
        &source_key,
        &meta,
        no_nl_id,
        init_id.size,
        &mut cursor.live_tail_probes,
        deadline,
    ));
    assert_eq!(
        cursor
            .live_tail_probes
            .valid_scanned_to(&live_key, None, &rev, no_nl_id, init_id.size),
        Some(no_nl_id.size)
    );
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    meta.file_mtime_us += 999;
    assert_eq!(
        cursor
            .live_tail_probes
            .valid_scanned_to(&live_key, None, &rev, no_nl_id, init_id.size),
        Some(no_nl_id.size)
    );
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    assert_eq!(
        cursor
            .live_tail_probes
            .valid_scanned_to(&live_key, None, &rev, no_nl_id, init_id.size + 1),
        None
    );
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    assert_eq!(
        cursor.live_tail_probes.valid_scanned_to(
            &live_key,
            None,
            &SourceRevision::parse("other-rev").unwrap(),
            no_nl_id,
            init_id.size,
        ),
        None
    );
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    let mut smaller_id = no_nl_id;
    smaller_id.size = no_nl_id.size - 1;
    assert_eq!(
        cursor
            .live_tail_probes
            .valid_scanned_to(&live_key, None, &rev, smaller_id, init_id.size),
        None
    );
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    cursor.invalidate_all();
    assert!(cursor.live_tail_probes.entries.is_empty());

    f.write_all(b"\n").unwrap();
    f.flush().unwrap();
    let with_nl_id = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    meta.file_size = with_nl_id.size;
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        no_nl_id,
        init_id.size,
        no_nl_id.size,
    );
    assert!(has_complete_record_after(
        &confined,
        &source_key,
        &meta,
        with_nl_id,
        init_id.size,
        &mut cursor.live_tail_probes,
        deadline,
    ));
    assert!(cursor.live_tail_probes.entries.is_empty());
    assert_eq!(
        prospective_record_start(
            &confined,
            &rel,
            AGY_SOURCE_FORMAT,
            with_nl_id,
            init_id.size + 1,
            deadline,
        ),
        Ok(Some(with_nl_id.size))
    );
    assert_eq!(
        prospective_record_start(
            &confined,
            &rel,
            SOURCE_FORMAT,
            with_nl_id,
            init_id.size + 1,
            deadline,
        ),
        Ok(None)
    );
    for idx in 0..80_u64 {
        cursor.live_tail_probes.save(
            (format!("k-{idx}"), TailProbeKind::LiveAppend),
            None,
            &rev,
            with_nl_id,
            0,
            idx,
        );
    }
    assert_eq!(cursor.live_tail_probes.entries.len(), MAX_LIVE_TAIL_PROBES);

    cursor.invalidate_all();
    cursor.live_tail_probes.save(
        live_key.clone(),
        None,
        &rev,
        with_nl_id,
        init_id.size,
        with_nl_id.size,
    );
    cursor.live_tail_probes.save(
        start_key,
        None,
        &rev,
        with_nl_id,
        init_id.size + 5,
        with_nl_id.size,
    );
    let replaced_mid = "{\"step_index\":1,\"content\":\"replaced\"}\n";
    let expected_fence = init_id.size + replaced_mid.len() as u64;
    let replacement_tmp = tx.with_file_name("transcript.jsonl.tmp");
    {
        let mut tmp = fs::File::create(&replacement_tmp).unwrap();
        tmp.write_all(AGY_STEP0_LINE.as_bytes()).unwrap();
        tmp.write_all(replaced_mid.as_bytes()).unwrap();
        tmp.flush().unwrap();
        tmp.set_len(expected_fence + 16 * 1024 * 1024 + 8192)
            .unwrap();
    }
    fs::set_permissions(&replacement_tmp, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&replacement_tmp, &tx).unwrap();
    let replaced_id = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    assert_ne!(replaced_id.inode, with_nl_id.inode);
    assert!(replaced_id.size > with_nl_id.size);
    meta.file_size = replaced_id.size;
    assert_eq!(
        cursor
            .live_tail_probes
            .valid_scanned_to(&live_key, None, &rev, replaced_id, init_id.size),
        None
    );
    assert!(has_complete_record_after(
        &confined,
        &source_key,
        &meta,
        replaced_id,
        init_id.size,
        &mut cursor.live_tail_probes,
        deadline,
    ));
    let mut prospective_meta = meta.clone();
    prospective_meta.prospective_origin = Some(ProspectiveSourceOrigin {
        snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
        observed_end: init_id.size + 5,
        record_start: None,
        closed: false,
    });
    fill_prospective_record_start(
        &confined,
        &source_key,
        &mut prospective_meta,
        &mut cursor.live_tail_probes,
        deadline,
    )
    .unwrap();
    assert_eq!(
        prospective_meta.prospective_origin.unwrap().record_start,
        Some(expected_fence)
    );
}

#[test]
fn scan_for_newline_preserves_progress_on_deadline_and_rejects_changed_identity() {
    let fixture = AgySessionFixture::new("evertrace-scan-newline-deadline");
    let sid = "44444444-2578-4c43-856c-b2f85c301c23";
    let (rel, tx) = fixture.write_transcript(sid, b"");
    let file_size = 32 * 1024 * 1024_u64;
    fs::OpenOptions::new()
        .write(true)
        .open(&tx)
        .unwrap()
        .set_len(file_size)
        .unwrap();
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let generous = Instant::now() + Duration::from_secs(2);
    let identity = confined
        .probe_regular_file(Path::new(&rel), generous)
        .unwrap()
        .unwrap();

    let expired = Instant::now() - Duration::from_millis(1);
    assert!(matches!(
        scan_for_newline(&confined, &rel, identity, 0, None, expired),
        Ok(NewlineScan::Pending { scanned_to: 0 })
    ));

    let warm_start = Instant::now();
    let _ = confined
        .read_range(
            Path::new(&rel),
            identity,
            0,
            TAIL_SCAN_CHUNK_BYTES,
            generous,
        )
        .unwrap();
    let one_chunk = warm_start.elapsed().max(Duration::from_micros(50));
    let mut saw_mid_progress = false;
    for multiplier in [2_u32, 4, 8, 16] {
        let tight = Instant::now() + one_chunk * multiplier;
        let res = scan_for_newline(&confined, &rel, identity, 0, None, tight);
        let Ok(NewlineScan::Pending { scanned_to }) = res else {
            panic!("deadline during scan_for_newline must return Pending, got {res:?}");
        };
        if scanned_to > 0 && scanned_to < file_size {
            saw_mid_progress = true;
            break;
        }
    }
    assert!(
        saw_mid_progress,
        "expected partial progress before EOF across tight deadline attempts"
    );

    let mut stale_id = identity;
    stale_id.size += 1;
    assert_eq!(
        scan_for_newline(&confined, &rel, stale_id, 0, None, generous),
        Err(SessionImportServiceError::Unavailable)
    );
}

#[tokio::test]
async fn preflight_import_context_with_fence_scans_caches_and_invalidates_closed_fence_scans() {
    let fixture = AgySessionFixture::new("evertrace-fence-cache");
    let (_, location) = fixture.create_repo("repo");
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    fixture.write_trusted_workspaces(&[&ws_str]);

    let sid = "55555555-2578-4c43-856c-b2f85c301c23";
    let line0 = format!("{AGY_STEP0_LINE}{{\"step_index\":1,\"content\":\"");
    let (rel, tx) = fixture.write_transcript(sid, &line0);
    let report = fixture.observe_report(&tx, sid, "fence-cache-test");

    let deadline = Instant::now() + Duration::from_secs(2);
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let id0 = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let observed_end = id0.size;
    let source_key = format!("session-agy:{sid}");

    let journal = crate::open_writer(&fixture.root.join("data"))
        .await
        .unwrap();
    let (writer, task) = crate::spawn_writer(journal, 8).unwrap();

    let repo_id = RepositoryId::new_v7();
    let wt_id = WorktreeId::new_v7();
    let snap_id = WorktreeSnapshotId::new_v7();
    let repo_inst = make_repo_instance(
        repo_id,
        &ws_str,
        &location.common_dir.to_string_lossy(),
        location.common_dir_filesystem,
    );
    let wt_inst = make_worktree_instance(
        repo_id,
        wt_id,
        &ws_str,
        &location.git_dir.to_string_lossy(),
        &[],
        Some(snap_id),
    );
    let snapshot = make_worktree_snapshot(snap_id, wt_id);
    let make_meta = |id, origin| {
        AgySessionFixture::agy_metadata(
            rel.clone(),
            id,
            Some(ws_str.clone()),
            WorkspaceResolutionKind::Repository,
            Some(repo_id),
            Some(wt_id),
            Some(vec![repo_id]),
            Some(origin),
            MetadataState::Indexed,
        )
    };
    let closed_origin = ProspectiveSourceOrigin {
        snapshot_ref: Some(snap_id),
        observed_end,
        record_start: None,
        closed: true,
    };
    let mut init_payloads = vec![
        JournalPayload::RepositoryInstanceRecorded(Box::new(repo_inst)),
        JournalPayload::WorktreeInstanceRecorded(Box::new(wt_inst)),
        JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)),
    ];
    metadata_events(
        None,
        sid.into(),
        Some(source_key.clone()),
        make_meta(id0, closed_origin.clone()),
        1,
        &mut init_payloads,
    )
    .unwrap();
    writer
        .commit(
            command(
                RequestId::new_v7(),
                "init-fence-test",
                1,
                [0; 32],
                SourceKind::System,
                init_payloads,
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();

    let cache = Mutex::new(ClosedFenceScanCache::default());

    let ctx = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !preflight_import_context_with_fence_scans(&writer, &report, &ctx, [0; 32], Some(&cache))
            .await
            .unwrap()
    );
    assert_eq!(
        cache
            .lock()
            .await
            .inner
            .entries
            .get(&source_key)
            .map(|s| s.scanned_to),
        Some(id0.size)
    );

    append_bytes(&tx, vec![b'x'; 128 * 1024]);
    let id1 = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let mut p1 = Vec::new();
    metadata_events(
        Some(&ctx.current),
        sid.into(),
        Some(source_key.clone()),
        make_meta(id1, closed_origin.clone()),
        2,
        &mut p1,
    )
    .unwrap();
    writer
        .commit(
            command(
                RequestId::new_v7(),
                "append-partial",
                2,
                [0; 32],
                SourceKind::System,
                p1,
            )
            .unwrap(),
            2,
        )
        .await
        .unwrap();
    let ctx = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !preflight_import_context_with_fence_scans(&writer, &report, &ctx, [0; 32], Some(&cache))
            .await
            .unwrap()
    );
    assert_eq!(
        cache
            .lock()
            .await
            .inner
            .entries
            .get(&source_key)
            .map(|s| s.scanned_to),
        Some(id1.size)
    );

    let sid_ref = ctx.current.source_instance_id.as_deref();
    let rev = &ctx.current.metadata.source_revision;
    {
        let mut guard = cache.lock().await;
        assert_eq!(
            guard
                .inner
                .valid_scanned_to(&source_key, sid_ref, rev, id1, observed_end + 1),
            None
        );
        guard.inner.save(
            source_key.clone(),
            sid_ref,
            rev,
            id1,
            observed_end,
            id1.size,
        );
        let other_rev = SourceRevision::parse("other-rev").unwrap();
        assert_eq!(
            guard
                .inner
                .valid_scanned_to(&source_key, sid_ref, &other_rev, id1, observed_end),
            None
        );
        guard.inner.save(
            source_key.clone(),
            sid_ref,
            rev,
            id1,
            observed_end,
            id1.size,
        );
    }
    let mut revoked_ctx = ctx.clone();
    revoked_ctx.current.access_decision = Some(SessionAccessDecision::Revoked);
    assert!(
        !preflight_import_context_with_fence_scans(
            &writer,
            &report,
            &revoked_ctx,
            [0; 32],
            Some(&cache)
        )
        .await
        .unwrap()
    );
    assert!(!cache.lock().await.inner.entries.contains_key(&source_key));

    cache.lock().await.inner.save(
        source_key.clone(),
        sid_ref,
        rev,
        id1,
        observed_end,
        id1.size,
    );
    let mut open_ctx = ctx.clone();
    open_ctx
        .current
        .metadata
        .prospective_origin
        .as_mut()
        .unwrap()
        .closed = false;
    assert!(
        !preflight_import_context_with_fence_scans(
            &writer,
            &report,
            &open_ctx,
            [0; 32],
            Some(&cache)
        )
        .await
        .unwrap()
    );
    assert!(!cache.lock().await.inner.entries.contains_key(&source_key));

    let early_nl_offset = id1.size + 10;
    append_bytes(&tx, b"012345678\ntail-after-early-nl\"}\n");
    let id2 = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let mut p2 = Vec::new();
    metadata_events(
        Some(&ctx.current),
        sid.into(),
        Some(source_key.clone()),
        make_meta(id2, closed_origin.clone()),
        3,
        &mut p2,
    )
    .unwrap();
    writer
        .commit(
            command(
                RequestId::new_v7(),
                "append-nl",
                3,
                [0; 32],
                SourceKind::System,
                p2,
            )
            .unwrap(),
            3,
        )
        .await
        .unwrap();
    let ctx = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    cache.lock().await.inner.save(
        source_key.clone(),
        ctx.current.source_instance_id.as_deref(),
        &ctx.current.metadata.source_revision,
        id2,
        observed_end,
        early_nl_offset + 4,
    );
    assert!(
        preflight_import_context_with_fence_scans(&writer, &report, &ctx, [0; 32], Some(&cache))
            .await
            .unwrap()
    );
    assert!(!cache.lock().await.inner.entries.contains_key(&source_key));
    let updated = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    let resolved_origin = updated
        .current
        .metadata
        .prospective_origin
        .as_ref()
        .unwrap();
    assert!(resolved_origin.closed);
    assert_eq!(resolved_origin.record_start, Some(id2.size));

    let sid2 = "55555556-2578-4c43-856c-b2f85c301c23";
    let replacement_mid = "replaced\"\n";
    let expected_replaced_fence = observed_end + replacement_mid.len() as u64;
    let (rel2, tx2) = fixture.write_transcript(sid2, format!("{line0}{replacement_mid}"));
    append_bytes(&tx2, vec![b'z'; 256 * 1024]);
    let id3 = confined
        .probe_regular_file(Path::new(&rel2), deadline)
        .unwrap()
        .unwrap();
    assert_ne!(id3.inode, id2.inode);
    let source_key_2 = format!("session-agy:{sid2}");
    let mut meta3 = make_meta(id3, closed_origin);
    meta3.source_path = rel2;
    meta3.source_revision = ctx.current.metadata.source_revision.clone();
    let mut p3 = Vec::new();
    metadata_events(
        None,
        sid2.into(),
        Some(source_key_2.clone()),
        meta3,
        4,
        &mut p3,
    )
    .unwrap();
    writer
        .commit(
            command(
                RequestId::new_v7(),
                "replace-inode",
                4,
                [0; 32],
                SourceKind::System,
                p3,
            )
            .unwrap(),
            4,
        )
        .await
        .unwrap();
    let ctx3 = writer
        .session_import_context(&source_key_2)
        .await
        .unwrap()
        .unwrap();
    cache.lock().await.inner.save(
        source_key_2.clone(),
        ctx3.current.source_instance_id.as_deref(),
        &ctx3.current.metadata.source_revision,
        id2,
        observed_end,
        id2.size,
    );
    assert!(
        preflight_import_context_with_fence_scans(&writer, &report, &ctx3, [0; 32], Some(&cache))
            .await
            .unwrap()
    );
    let after_replace = writer
        .session_import_context(&source_key_2)
        .await
        .unwrap()
        .unwrap();
    let replaced_origin = after_replace.current.metadata.prospective_origin.unwrap();
    assert!(replaced_origin.closed);
    assert_eq!(replaced_origin.record_start, Some(expected_replaced_fence));

    {
        let mut guard = cache.lock().await;
        for idx in 0..80_u64 {
            guard.inner.save(
                format!("k-{idx}"),
                ctx3.current.source_instance_id.as_deref(),
                &ctx3.current.metadata.source_revision,
                id3,
                observed_end,
                observed_end + idx,
            );
        }
        assert_eq!(guard.inner.entries.len(), MAX_CLOSED_FENCE_SCANS);
    }

    task.shutdown_and_join().await.unwrap();
}

#[tokio::test]
async fn agy_child_imported_append_does_not_auto_queue_while_manual_requeue_and_codex_pi_work() {
    for (format, source, path) in [
        (
            SOURCE_FORMAT,
            "session-rollout:s1:s1",
            "2026/10/06/rollout-2026-10-06T00-00-00-s1.jsonl",
        ),
        (PI_SOURCE_FORMAT, "session-pi:s2", "2026-10-06/s2.jsonl"),
    ] {
        let meta = SessionMetadata {
            source_path: path.into(),
            source_format: format.into(),
            started_at_us: None,
            ended_at_us: None,
            host: None,
            model_profile: None,
            title: None,
            is_subagent: false,
            source_missing: false,
            workspace_hint: None,
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Repository,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: Some(Vec::new()),
            prospective_origin: None,
            file_size: 100,
            file_mtime_us: 1,
            source_fingerprint: "11".repeat(32),
            source_revision: SourceRevision::parse("same-rev").unwrap(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        let old = SessionImportCurrent {
            session_id: "019d0000-0000-7000-8000-000000000099".into(),
            source_instance_id: Some(source.into()),
            revision: 1,
            metadata: meta.clone(),
            access_decision: Some(SessionAccessDecision::Approved),
            body_state: SessionBodyState::Imported,
            source_event_seq: 1,
        };
        let mut grown = meta;
        grown.file_size = 200;
        grown.file_mtime_us = 2;
        grown.source_fingerprint = "22".repeat(32);
        let mut payloads = Vec::new();
        metadata_events_internal(
            Some(&old),
            old.session_id.clone(),
            old.source_instance_id.clone(),
            grown,
            2,
            false,
            &mut payloads,
        )
        .unwrap();
        assert!(payloads.iter().any(|p| matches!(
            p,
            JournalPayload::SessionImportEventRecorded(ev)
                if matches!(ev.event, SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued, ..
                })
        )));
    }

    let fixture = AgySessionFixture::new("evertrace-agy-child");
    let (_, location) = fixture.create_repo("repo");
    let (_, location_2) = fixture.create_repo("repo-2");
    let ws_str = location.worktree_path.to_string_lossy().into_owned();
    let ws_str_2 = location_2.worktree_path.to_string_lossy().into_owned();
    fixture.write_trusted_workspaces(&[&ws_str, &ws_str_2]);

    let child_id = "66666666-2578-4c43-856c-b2f85c301c23";
    let closed_id = "77777777-2578-4c43-856c-b2f85c301c23";
    let (child_rel, child_tx) = fixture.write_transcript(child_id, AGY_STEP0_LINE);
    let (closed_rel, closed_tx) = fixture.write_transcript(closed_id, AGY_STEP0_LINE);
    let report = fixture.observe_report(&child_tx, child_id, "agy-child-test");

    let deadline = Instant::now() + Duration::from_secs(2);
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let child_id_meta = confined
        .probe_regular_file(Path::new(&child_rel), deadline)
        .unwrap()
        .unwrap();
    let closed_id_meta = confined
        .probe_regular_file(Path::new(&closed_rel), deadline)
        .unwrap()
        .unwrap();
    let child_source = format!("session-agy:{child_id}");
    let closed_source = format!("session-agy:{closed_id}");

    let journal = crate::open_writer(&fixture.root.join("data"))
        .await
        .unwrap();
    let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
    let repo_id = RepositoryId::new_v7();
    let wt_id = WorktreeId::new_v7();
    let repo_id_2 = RepositoryId::new_v7();
    let snap_id = WorktreeSnapshotId::new_v7();
    let mut child_restrictions = vec![repo_id, repo_id_2];
    child_restrictions.sort();

    let child_meta = AgySessionFixture::agy_metadata(
        child_rel,
        child_id_meta,
        Some(ws_str.clone()),
        WorkspaceResolutionKind::Ambiguous,
        None,
        None,
        Some(child_restrictions),
        None,
        MetadataState::Indexed,
    );
    let closed_meta = AgySessionFixture::agy_metadata(
        closed_rel,
        closed_id_meta,
        Some(ws_str.clone()),
        WorkspaceResolutionKind::Ambiguous,
        None,
        None,
        Some(vec![repo_id]),
        Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(snap_id),
            observed_end: closed_id_meta.size,
            record_start: Some(closed_id_meta.size),
            closed: true,
        }),
        MetadataState::Indexed,
    );
    let seed = vec![
        JournalPayload::RepositoryInstanceRecorded(Box::new(make_repo_instance(
            repo_id,
            &ws_str,
            &location.common_dir.to_string_lossy(),
            location.common_dir_filesystem,
        ))),
        JournalPayload::RepositoryInstanceRecorded(Box::new(make_repo_instance(
            repo_id_2,
            &ws_str_2,
            &location_2.common_dir.to_string_lossy(),
            location_2.common_dir_filesystem,
        ))),
        JournalPayload::WorktreeInstanceRecorded(Box::new(make_worktree_instance(
            repo_id,
            wt_id,
            &ws_str,
            &location.git_dir.to_string_lossy(),
            &[],
            Some(snap_id),
        ))),
        JournalPayload::WorktreeSnapshotRecorded(Box::new(make_worktree_snapshot(snap_id, wt_id))),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: child_id.into(),
            source_instance_id: Some(child_source.clone()),
            revision: 1,
            predecessor_revision: None,
            occurred_at_us: 1,
            event: SessionImportEventKind::MetadataObserved {
                metadata: Box::new(child_meta),
            },
        })),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: closed_id.into(),
            source_instance_id: Some(closed_source.clone()),
            revision: 1,
            predecessor_revision: None,
            occurred_at_us: 1,
            event: SessionImportEventKind::MetadataObserved {
                metadata: Box::new(closed_meta),
            },
        })),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: closed_id.into(),
            source_instance_id: Some(closed_source.clone()),
            revision: 2,
            predecessor_revision: Some(1),
            occurred_at_us: 1,
            event: SessionImportEventKind::AccessDecision {
                decision: SessionAccessDecision::Approved,
                local_request_ref: RequestId::new_v7(),
                provenance_refs: vec!["agy:test".into()],
            },
        })),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: closed_id.into(),
            source_instance_id: Some(closed_source.clone()),
            revision: 3,
            predecessor_revision: Some(2),
            occurred_at_us: 1,
            event: SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                reason: BodyStateReason::Requested,
            },
        })),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: closed_id.into(),
            source_instance_id: Some(closed_source.clone()),
            revision: 4,
            predecessor_revision: Some(3),
            occurred_at_us: 1,
            event: SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Importing,
                reason: BodyStateReason::Started,
            },
        })),
        JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
            session_id: closed_id.into(),
            source_instance_id: Some(closed_source.clone()),
            revision: 5,
            predecessor_revision: Some(4),
            occurred_at_us: 1,
            event: SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Imported,
                reason: BodyStateReason::Completed,
            },
        })),
    ];
    writer
        .commit(
            command(
                RequestId::new_v7(),
                "seed-agy-child",
                1,
                [28; 32],
                SourceKind::System,
                seed,
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();

    let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
    let shared_report = Arc::new(RwLock::new(Some(report.clone())));
    let admin =
        SessionImportAdminService::new(writer.clone(), Arc::clone(&shared_report), [28; 32]);
    let runtime = make_test_runtime(&fixture.root, [28; 32]);
    let worker =
        crate::SessionImportWorker::new(writer.clone(), runtime, Arc::clone(&shared_report))
            .unwrap();
    let import_budget = crate::SessionImportBudget {
        max_bytes: 64 * 1024,
        max_records: 8,
        max_work_time: Duration::from_secs(2),
    };

    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_id,
                SessionImportAdminAction::QueueImport,
                2
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let first_import = worker
        .process_checkpoint(&child_source, import_budget)
        .await
        .unwrap();
    assert_eq!(first_import.records, 1);
    assert!(first_import.completed);

    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_id,
                SessionImportAdminAction::QueueImport,
                3
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::NoDelta
    );

    let line1 = concat!(
        "{\"step_index\":1,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
        "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:01:00Z\",\"content\":\"next\"}\n"
    );
    append_bytes(&child_tx, line1);
    append_bytes(&closed_tx, line1);
    catalog.refresh(&report).await.unwrap();

    let after_refresh = writer
        .session_import_context(&child_source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_refresh.current.metadata.file_size,
        child_id_meta.size + line1.len() as u64
    );
    assert_eq!(after_refresh.current.body_state, SessionBodyState::Imported);
    assert!(after_refresh.job.is_none());

    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                child_id,
                SessionImportAdminAction::QueueImport,
                4
            )
            .await
            .unwrap(),
        SessionImportAdminOutcome::Queued
    );
    let after_queue = writer
        .session_import_context(&child_source)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_queue.current.body_state, SessionBodyState::Queued);
    assert_eq!(
        after_queue.current.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::Ambiguous
    );
    assert_eq!(
        after_queue.job.as_ref().map(|j| j.state),
        Some(JobStatus::Queued)
    );
    let delta_import = worker
        .process_checkpoint(&child_source, import_budget)
        .await
        .unwrap();
    assert_eq!(delta_import.records, 1);
    assert_eq!(delta_import.bytes, line1.len());
    assert!(delta_import.completed);

    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                closed_id,
                SessionImportAdminAction::QueueImport,
                5
            )
            .await,
        Err(SessionImportServiceError::Unavailable)
    );

    task.shutdown_and_join().await.unwrap();
}

#[test]
fn blocked_untrusted_prospective_session_queues_live_append_during_full_refresh_while_excluded_from_fast_poll()
 {
    let fixture = AgySessionFixture::new("evertrace-blocked-untrusted-refresh");
    let sid = "88888888-2578-4c43-856c-b2f85c301c23";
    let line0 = format!(
        "{}\n",
        serde_json::json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:00Z",
            "content": "initial"
        })
    );
    let line1 = format!(
        "{}\n",
        serde_json::json!({
            "step_index": 1,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:01:00Z",
            "content": "appended-while-untrusted"
        })
    );
    let (rel, _) = fixture.write_transcript(sid, format!("{line0}{line1}"));
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let id = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let durable_end = line0.len() as u64;
    let metadata = AgySessionFixture::agy_metadata(
        rel,
        id,
        Some("/work/repo".into()),
        WorkspaceResolutionKind::Repository,
        Some(RepositoryId::new_v7()),
        Some(WorktreeId::new_v7()),
        None,
        Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
            observed_end: 0,
            record_start: Some(0),
            closed: false,
        }),
        MetadataState::Indexed,
    );
    let old = SessionImportCurrent {
        source_instance_id: Some(format!("agy-session:{sid}")),
        session_id: sid.into(),
        revision: 3,
        body_state: SessionBodyState::BlockedUntrusted,
        access_decision: None,
        source_event_seq: 3,
        metadata: metadata.clone(),
    };
    assert!(!is_active_prospective_session(
        &old,
        &[SessionCatalogRootKind::AgySessions]
    ));
    let existing_ctx = SessionImportContext {
        frontier: 3,
        current: old.clone(),
        job: None,
        watermark: Some(SourceIngestWatermark {
            source_instance_id: SourceInstanceId::parse(format!("agy-session:{sid}")).unwrap(),
            source_revision: metadata.source_revision.clone(),
            source_sequence: durable_end,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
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
    let mut probes = NewlineProbeCache::new(MAX_LIVE_TAIL_PROBES);
    let complete_live_append = should_queue_live_append(
        &confined,
        &old,
        &metadata,
        Some(&existing_ctx),
        &mut probes,
        deadline,
    );
    assert!(complete_live_append);
    let mut payloads = Vec::new();
    metadata_events_internal(
        Some(&old),
        sid.into(),
        old.source_instance_id.clone(),
        metadata,
        1_733_648_461_000_000,
        complete_live_append,
        &mut payloads,
    )
    .unwrap();
    assert!(payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::SessionImportEventRecorded(event)
            if matches!(
                event.event,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    ..
                }
            )
    )));
}

#[tokio::test]
async fn non_repository_auto_tracks_from_byte_zero_exclude_short_circuits_and_half_fence_backfills()
{
    let fixture = AgySessionFixture::new("evertrace-non-repo-auto-track");
    let non_git = fixture.root.join("plain-workspace");
    fs::create_dir_all(&non_git).unwrap();
    let non_git_str = non_git.to_string_lossy().into_owned();
    let sid = "44444444-2578-4c43-856c-b2f85c301c23";
    let (rel, tx) = fixture.write_transcript(
        sid,
        &format!(
            "{AGY_STEP0_LINE}\n{}",
            serde_json::json!({
                "step_index": 1,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-12-08T09:00:01Z",
                "content": "hello non-git"
            })
        ),
    );
    let report = fixture.observe_report(&tx, sid, "non-git-obs");
    let (writer, actor) = crate::spawn_writer(
        crate::open_writer(&fixture.root.join("data"))
            .await
            .unwrap(),
        16,
    )
    .unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [41; 32]);
    let deadline = Instant::now() + Duration::from_secs(5);

    let permit = catalog
        .acquire_source_observation_permit(deadline)
        .await
        .unwrap();
    assert!(
        catalog
            .observe_native_session_source_with_permit(
                RequestId::new_v7(),
                &report,
                sid,
                tx.to_str().unwrap(),
                "native_non_git_1",
                Some(&non_git_str),
                false,
                permit,
            )
            .await
            .unwrap()
    );
    let source_key = format!("session-agy:{sid}");
    let ctx = writer
        .session_import_context(&source_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ctx.current.metadata.workspace_resolution_kind,
        WorkspaceResolutionKind::NonRepository
    );
    let origin = ctx.current.metadata.prospective_origin.as_ref().unwrap();
    assert_eq!(origin.snapshot_ref, None);
    assert_eq!(origin.observed_end, 0);
    assert_eq!(origin.record_start, Some(0));
    assert!(!origin.closed);

    // Excluded path skips prospective origin and short-circuits subsequent hook observations.
    let sid_ex = "55555555-2578-4c43-856c-b2f85c301c23";
    let (_, tx_ex) = fixture.write_transcript(sid_ex, AGY_STEP0_LINE);
    let mut toml_cfg = evertrace_domain::config::EffectiveConfig::default()
        .config()
        .clone();
    toml_cfg.session_import.exclude_paths = vec![non_git_str.clone()];
    let cfg = evertrace_domain::config::EffectiveConfig::new(toml_cfg).unwrap();
    let gated_catalog = catalog.for_config(&cfg);
    let permit_ex = gated_catalog
        .acquire_source_observation_permit(deadline)
        .await
        .unwrap();
    assert!(
        gated_catalog
            .observe_native_session_source_with_permit(
                RequestId::new_v7(),
                &report,
                sid_ex,
                tx_ex.to_str().unwrap(),
                "native_excluded_1",
                Some(&non_git_str),
                false,
                permit_ex,
            )
            .await
            .unwrap()
    );
    let ex_ctx = writer
        .session_import_context(&format!("session-agy:{sid_ex}"))
        .await
        .unwrap()
        .unwrap();
    assert!(ex_ctx.current.metadata.prospective_origin.is_none());
    assert!(
        gated_catalog
            .native_session_source_observed(
                sid_ex,
                tx_ex.to_str().unwrap(),
                Some(&report),
                deadline
            )
            .await
            .unwrap()
    );

    // Half-fenced active session queues prefix backfill even when no new suffix bytes arrived.
    let confined = ConfinedRoot::open_external_source(&fixture.brain).unwrap();
    let identity = confined
        .probe_regular_file(Path::new(&rel), deadline)
        .unwrap()
        .unwrap();
    let fence = AGY_STEP0_LINE.len() as u64 + 1;
    let mut half_fenced = ctx.current.clone();
    half_fenced.body_state = SessionBodyState::Imported;
    half_fenced.metadata.prospective_origin = Some(ProspectiveSourceOrigin {
        snapshot_ref: None,
        observed_end: fence,
        record_start: Some(fence),
        closed: false,
    });
    let mut half_ctx = ctx.clone();
    half_ctx.current = half_fenced.clone();
    half_ctx.watermark = Some(evertrace_store::SourceIngestWatermark {
        source_instance_id: evertrace_domain::evidence::SourceInstanceId::parse(&source_key)
            .unwrap(),
        source_revision: half_fenced.metadata.source_revision.clone(),
        source_sequence: identity.size,
        confirmed_prefix_digest: Some("d".repeat(64)),
        earlier_prefix: Some(evertrace_store::SourceImportEarlierPrefix {
            fence_byte: fence,
            through_byte: 0,
            digest: None,
        }),
    });
    let mut probes = NewlineProbeCache::new(4);
    assert!(super::tail_probe::should_queue_live_append_with_identity(
        &confined,
        &half_fenced,
        &half_fenced.metadata,
        Some(identity),
        Some(&half_ctx),
        &mut probes,
        deadline,
    ));

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}

#[test]
fn pi_cross_dir_parent_session_is_subagent_while_same_dir_fork_stays_main() {
    use super::catalog::pi_parent_session_is_subagent as is_sub;

    let parent = "/home/tester/.pi/agent/sessions/--home-tester-proj--/2026-12-10T00-00-00-000Z_parent.jsonl";
    assert!(is_sub(
        Path::new("/home/tester/.pi/agent/subagent/agents/pi_1/sessions"),
        Path::new("2026-12-10T01-00-00-000Z_child.jsonl"),
        Some(parent),
    ));
    assert!(!is_sub(
        Path::new("/home/tester/.pi/agent/sessions"),
        Path::new("--home-tester-proj--/2026-12-10T01-00-00-000Z_fork.jsonl"),
        Some(parent),
    ));
    assert!(!is_sub(
        Path::new("/home/tester/.pi/agent/subagent/agents/pi_1/sessions"),
        Path::new("2026-12-10T01-00-00-000Z_standalone.jsonl"),
        None,
    ));
}

#[tokio::test]
async fn deleted_source_is_marked_missing_hidden_from_catalog_and_restores_on_reappearance() {
    let fixture = AgySessionFixture::new("evertrace-deleted-source");
    let sid_keep = "66666666-2578-4c43-856c-b2f85c301c23";
    let sid_del = "77777777-2578-4c43-856c-b2f85c301c23";
    let (_, keep_tx) = fixture.write_transcript(sid_keep, AGY_STEP0_LINE);
    let (_, del_tx) = fixture.write_transcript(sid_del, AGY_STEP0_LINE);
    let report = fixture.observe_report(&keep_tx, sid_keep, "deleted-source-obs");
    let (writer, actor) = crate::spawn_writer(
        crate::open_writer(&fixture.root.join("data"))
            .await
            .unwrap(),
        16,
    )
    .unwrap();
    let catalog = SessionCatalogService::new(writer.clone(), [7; 32]);

    assert_eq!(catalog.refresh(&report).await.unwrap(), 2);
    let del_key = format!("session-agy:{sid_del}");
    let before = writer
        .session_import_context(&del_key)
        .await
        .unwrap()
        .unwrap();
    assert!(!before.current.metadata.source_missing);

    // Deleting the transcript marks source_missing=true on the next refresh.
    let saved_bytes = fs::read(&del_tx).unwrap();
    fs::remove_file(&del_tx).unwrap();
    assert_eq!(catalog.refresh(&report).await.unwrap(), 1);
    let missing = writer
        .session_import_context(&del_key)
        .await
        .unwrap()
        .unwrap();
    assert!(missing.current.metadata.source_missing);
    assert!(!is_active_prospective_session(
        &missing.current,
        &[SessionCatalogRootKind::AgySessions]
    ));
    let keep = writer
        .session_import_context(&format!("session-agy:{sid_keep}"))
        .await
        .unwrap()
        .unwrap();
    assert!(!keep.current.metadata.source_missing);

    // Restoring the exact file clears source_missing=false on the next refresh.
    fs::write(&del_tx, &saved_bytes).unwrap();
    assert_eq!(catalog.refresh(&report).await.unwrap(), 1);
    let restored = writer
        .session_import_context(&del_key)
        .await
        .unwrap()
        .unwrap();
    assert!(!restored.current.metadata.source_missing);

    writer.shutdown().await.unwrap();
    actor.await.unwrap().unwrap();
}
