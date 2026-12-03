use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use evertrace_domain::{
    config::LlmConfig,
    evidence::{
        EvidenceSourceKind, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRecordIdentity, SourceRevision, source_observation_id, source_receipt_id,
    },
    ids::{
        JobId, RepositoryId, RequestId, SemanticDerivationRunId, SemanticDigestId,
        SourceObservationId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeId,
    },
    query::{
        HumanContentState, MetadataBatchQuery, MetadataReadOutcome, MetadataReadPage,
        MetadataReadQuery, ObjectReadBatch,
    },
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        DerivationQuotaUsage, DerivationRunStatus, SemanticCompleteness, SemanticDerivationRun,
        SemanticDigest, SemanticDigestApplication, SemanticDigestStatus, SemanticDigestTrigger,
        SemanticJobTarget, SemanticSourceTarget, SemanticStructuredDelta,
    },
    work::{
        BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats,
        PendingSemanticInterval, PhaseContract, PhaseKind, Task, TaskIdentityConfidence,
        TaskLifecycle, TaskScopeMembership, WorkEpisode, Workstream, WorkstreamStatus,
    },
};
use evertrace_engine::{EngineService, HumanGovernanceService, open_writer, spawn_writer};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, DurableJob, JobBudget, JobLease, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalPayload, SourceIngestWatermark,
};
use evertrace_testkit::builders::{runtime_command, source_pair};
use tempfile::TempDir;
use tokio::sync::RwLock;

const CONFIG: [u8; 32] = [0x2d; 32];
const ALGO: &str = "session-episodes-read-test-v1";

fn capture_payloads(receipt: SourceReceipt, observation: SourceObservation) -> Vec<JournalPayload> {
    let target = observation.source_observation_id.to_string();
    let wm = receipt.source_sequence;
    vec![
        JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(observation)),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: receipt.source_instance_id,
            source_revision: receipt.source_revision,
            source_sequence: wm,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::EvidenceSurface,
            target_id: target.clone(),
            algorithm_revision: ALGO.into(),
            source_watermark: wm,
        }),
        JournalPayload::DirtyTarget(DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: target,
            algorithm_revision: ALGO.into(),
            source_watermark: wm,
        }),
    ]
}

fn make_source_pair(
    session_id: &str,
    source_instance: &str,
    seq: u64,
    repo_id: RepositoryId,
    wt_id: WorktreeId,
    at: i64,
) -> (SourceReceipt, SourceObservation) {
    let (mut receipt, mut observation) = source_pair(
        "sess-ep",
        &format!("{session_id}-{seq}"),
        "msg",
        at,
        Some(repo_id),
    );
    let instance = SourceInstanceId::parse(source_instance).unwrap();
    let revision = SourceRevision::parse("revision-1").unwrap();
    let record = SourceRecordIdentity::parse(format!("rec-{seq}")).unwrap();
    let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    receipt.source_receipt_id = receipt_id;
    receipt.source_observation_id = obs_id;
    receipt.source_instance_id = instance.clone();
    receipt.source_kind = EvidenceSourceKind::CodexSessionJsonl;
    receipt.source_ref = format!("source-{source_instance}");
    receipt.source_session_ref = session_id.to_owned();
    receipt.source_revision = revision.clone();
    receipt.source_record_identity = record.clone();
    receipt.source_sequence = seq;
    receipt.close_watermark = None;
    receipt.worktree_instance_id = Some(wt_id);
    observation.source_observation_id = obs_id;
    observation.source_instance_id = instance;
    observation.source_revision = revision;
    observation.source_record_identity = record;
    observation.source_receipt_ref = receipt_id;
    receipt.validate().unwrap();
    observation.validate().unwrap();
    (receipt, observation)
}

fn trusted_report(
    root: &Path,
    repo_path: &str,
    session_id: &str,
) -> Arc<RwLock<Option<evertrace_codex::CodexCapabilities>>> {
    let adapter = root.join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session_id}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal": 0, "timestamp": "2026-09-09T00:00:00Z", "type": "session_meta",
                "payload": {
                    "id": session_id, "session_id": session_id, "cwd": repo_path,
                    "originator": "codex_cli_rs", "model_provider": "test", "git": null
                }
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(repo_path).unwrap()
        ),
    )
    .unwrap();
    Arc::new(RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session_id,
            "tool",
            None,
        )
        .unwrap(),
    )))
}

fn repo_and_worktree(
    repo_path: &str,
    repo_id: RepositoryId,
    wt_id: WorktreeId,
) -> (RepositoryInstance, WorktreeInstance) {
    let obs = PathObservation {
        path: repo_path.to_owned(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["path:ep-read".into()],
    };
    let repo = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: repo_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: repo_path.to_owned(),
        path_history: vec![obs.clone()],
        git_common_dir_path: Some(format!("{repo_path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 77,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo:ep-read".into()],
        recorded_at_us: 1,
    };
    let wt = WorktreeInstance {
        worktree_instance_id: wt_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repo_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(repo_path.to_owned()),
        path_history: vec![obs.clone()],
        git_admin_path_history: vec![PathObservation {
            path: format!("{repo_path}/.git"),
            ..obs
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "wt:ep-read".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };
    (repo, wt)
}

fn phase(kind: PhaseKind, label: &str, goal: &str) -> PhaseContract {
    PhaseContract {
        local_goal: goal.to_owned(),
        phase_kind: kind,
        phase_label: label.to_owned(),
        primary_targets: vec!["session".into()],
        entry_conditions: vec!["session_active".into()],
        acceptance_boundary: "episode_closed".into(),
        expected_state_transition: "next_episode".into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn episode_with_digest(
    task_id: TaskId,
    workstream_id: WorkstreamId,
    repo_id: RepositoryId,
    wt_id: WorktreeId,
    session_id: &str,
    phase_contract: PhaseContract,
    source_watermark: u64,
    obs_refs: Vec<SourceObservationId>,
) -> (
    WorkEpisode,
    SemanticDerivationRun,
    SemanticDigest,
    WorkEpisode,
) {
    let episode_id = WorkEpisodeId::new_v7();
    let revision_id = RevisionId::new_v7();
    let digest_id = SemanticDigestId::new_v7();
    let from_watermark = source_watermark.saturating_sub(1);
    let obs_strings = obs_refs.iter().map(ToString::to_string).collect::<Vec<_>>();
    let episode = WorkEpisode {
        episode_id,
        revision_id,
        predecessor_revision_id: None,
        revision_generation: 1,
        task_id,
        workstream_id,
        repository_instance_id: Some(repo_id),
        worktree_instance_id: Some(wt_id),
        phase_contract,
        lifecycle_status: EpisodeLifecycle::Closed,
        boundary_status: BoundaryStatus::Confirmed,
        source_watermark,
        semantic_watermark: from_watermark,
        confirmation_watermark: source_watermark,
        capture_watermark: 0,
        entry_worktree_snapshot_id: None,
        exit_worktree_snapshot_id: None,
        session_ids: vec![session_id.to_owned()],
        execution_lane_ids: Vec::new(),
        attempt_ids: Vec::new(),
        competing_attempt_group_ids: Vec::new(),
        operation_burst_refs: Vec::new(),
        worktree_transition_refs: Vec::new(),
        failed_attempt_ids: Vec::new(),
        interrupted_attempt_ids: Vec::new(),
        returned_but_unselected_attempt_ids: Vec::new(),
        selected_attempt_ids: Vec::new(),
        failure_refs: Vec::new(),
        interruption_refs: Vec::new(),
        completed_outcome_refs: Vec::new(),
        selected_outcome_refs: Vec::new(),
        verification_refs: Vec::new(),
        open_loops: Vec::new(),
        checkpoint_refs: Vec::new(),
        capture_receipt_revision_ids: Vec::new(),
        capture_gap_refs: Vec::new(),
        capture_outage_refs: Vec::new(),
        pending_delta_stats: PendingDeltaStats::default(),
        pending_semantic_delta: Some(PendingSemanticInterval {
            after_watermark: from_watermark,
            through_watermark: source_watermark,
        }),
        boundary_candidate: None,
        capture_summary: CaptureSummary::default(),
        segmentation_correction_refs: Vec::new(),
        work_artifact_refs: Vec::new(),
        semantic_digest_refs: Vec::new(),
        source_observation_refs: obs_refs,
    };
    let mut digest = SemanticDigest {
        semantic_digest_id: digest_id,
        episode_id: Some(episode_id),
        episode_revision_id: Some(revision_id),
        task_id: Some(task_id),
        repository_id: Some(repo_id),
        worktree_id: Some(wt_id),
        from_watermark,
        to_watermark: source_watermark,
        episode_source_watermark: Some(source_watermark),
        episode_confirmation_watermark: Some(source_watermark),
        trigger: SemanticDigestTrigger::EpisodeFinalization,
        selected_direct_refs: obs_strings.clone(),
        application: SemanticDigestApplication {
            progress_delta: vec![SemanticStructuredDelta {
                label: "step".into(),
                value: format!("progress at wm {source_watermark}"),
                direct_refs: obs_strings.clone(),
            }],
            decision_delta: vec![SemanticStructuredDelta {
                label: "choice".into(),
                value: format!("decision at wm {source_watermark}"),
                direct_refs: obs_strings.clone(),
            }],
            failed_routes: vec![SemanticStructuredDelta {
                label: "dead end".into(),
                value: format!("failed route at wm {source_watermark}"),
                direct_refs: obs_strings.clone(),
            }],
            resolved_items: Vec::new(),
            open_loops: vec![SemanticStructuredDelta {
                label: "follow-up".into(),
                value: format!("loop at wm {source_watermark}"),
                direct_refs: obs_strings.clone(),
            }],
            outcome_delta: vec![SemanticStructuredDelta {
                label: "result".into(),
                value: format!("outcome at wm {source_watermark}"),
                direct_refs: obs_strings.clone(),
            }],
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: SemanticCompleteness::Complete,
        },
        model_id: "test-model".into(),
        prompt_hash: [1; 32],
        schema_version: 1,
        algorithm_revision: ALGO.into(),
        effective_config_hash: CONFIG,
        job_fingerprint: [0; 32],
        status: SemanticDigestStatus::LlmEnriched,
        created_at_us: i64::try_from(source_watermark).unwrap() * 1_000,
        source_target: None,
    };
    digest.job_fingerprint = digest.recompute_job_fingerprint().unwrap();
    let run = SemanticDerivationRun {
        derivation_run_id: SemanticDerivationRunId::new_v7(),
        episode_id: Some(episode_id),
        episode_revision_id: Some(revision_id),
        from_watermark,
        to_watermark: source_watermark,
        selected_direct_refs: obs_strings,
        job_fingerprint: digest.job_fingerprint,
        status: DerivationRunStatus::Succeeded,
        quota_usage: DerivationQuotaUsage {
            input_tokens: 10,
            output_tokens: 5,
            calls: 1,
            wall_time_us: 100,
        },
        model_id: "test-model".into(),
        prompt_hash: [1; 32],
        schema_version: 1,
        algorithm_revision: ALGO.into(),
        effective_config_hash: CONFIG,
        created_at_us: digest.created_at_us,
        source_target: None,
    };
    let mut successor = episode.clone();
    successor.revision_id = RevisionId::new_v7();
    successor.predecessor_revision_id = Some(episode.revision_id);
    successor.revision_generation = 2;
    successor.semantic_watermark = source_watermark;
    successor.pending_semantic_delta = None;
    successor.semantic_digest_refs.push(digest_id.to_string());
    episode.validate().unwrap();
    successor.validate().unwrap();
    digest.validate().unwrap();
    run.validate().unwrap();
    (episode, run, digest, successor)
}

#[allow(clippy::too_many_arguments)]
async fn read_session_episodes(
    handle: &evertrace_engine::WriterHandle,
    report: &Arc<RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    session_id: &str,
    source_instance_id: Option<&str>,
    after: Option<String>,
    limit: u16,
    expected_frontier: Option<u64>,
    expected_data_identity: Option<evertrace_domain::query::ReadDataIdentity>,
) -> Result<MetadataReadOutcome<ObjectReadBatch>, evertrace_engine::WriterActorError> {
    EngineService::read_metadata_batch(
        handle.clone(),
        Box::new(MetadataBatchQuery {
            expected_frontier,
            expected_data_identity,
            items: vec![MetadataReadQuery::SessionEpisodes {
                session_id: session_id.to_owned(),
                source_instance_id: source_instance_id.map(str::to_owned),
                after,
                limit,
            }],
        }),
        CONFIG,
        &LlmConfig::default(),
        report.clone(),
    )
    .await
}

#[tokio::test]
async fn session_episodes_timeline_pagination_access_and_purge() {
    let temp = TempDir::new().unwrap();
    let repo_path = temp.path().join("repo");
    std::fs::create_dir(&repo_path).unwrap();
    let repo_path_str = repo_path.display().to_string();
    let data_dir = temp.path().join("data");
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let session_id = "019d0000-0000-7000-8000-0000000002d1";
    let source_instance = "live-2d1";
    let report = trusted_report(temp.path(), &repo_path_str, session_id);
    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, task) = spawn_writer(writer, 16).unwrap();

    let repo_id = RepositoryId::new_v7();
    let wt_id = WorktreeId::new_v7();
    let (repo, wt) = repo_and_worktree(&repo_path_str, repo_id, wt_id);

    let (r1, o1) = make_source_pair(session_id, source_instance, 1, repo_id, wt_id, 10);
    let (r2, o2) = make_source_pair(session_id, source_instance, 2, repo_id, wt_id, 20);
    let (r3, o3) = make_source_pair(session_id, source_instance, 3, repo_id, wt_id, 30);
    let (r_uncut, o_uncut) = make_source_pair(session_id, source_instance, 4, repo_id, wt_id, 40);

    let task_id = TaskId::new_v7();
    let workstream_id = WorkstreamId::new_v7();
    let work_task = Task {
        task_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec![format!("session:{session_id}")],
        canonical_goal: "debug trainer OOM".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(repo_id),
            worktree_instance_ids: vec![wt_id],
        }],
        identity_confidence: TaskIdentityConfidence::Provisional,
        lifecycle: TaskLifecycle::Active,
        continuation_of_task_id: None,
        split_from_task_id: None,
        split_into_task_ids: Vec::new(),
        merged_from_task_ids: Vec::new(),
        merged_into_task_id: None,
        created_at_us: 10,
        closed_at_us: None,
        source_watermark: 10,
    };
    let workstream = Workstream {
        workstream_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        task_id,
        repository_instance_id: Some(repo_id),
        worktree_instance_ids: vec![wt_id],
        active_worktree_instance_id: Some(wt_id),
        worktree_lineage_refs: Vec::new(),
        parent_workstream_id: None,
        dependency_workstream_ids: Vec::new(),
        status: WorkstreamStatus::Active,
        root_goal: "debug trainer OOM".into(),
        workstream_goal: "debug trainer OOM".into(),
        target_family: "code".into(),
        hypothesis_or_failure_family: "oom".into(),
        acceptance_boundary: "stable_run".into(),
        phase_contract: phase(PhaseKind::Analyze, "reproduce", "reproduce OOM"),
        active_episode_id: None,
        execution_lane_ids: Vec::new(),
        source_watermark: 10,
    };

    let (ep1, run1, dg1, ep1_v2) = episode_with_digest(
        task_id,
        workstream_id,
        repo_id,
        wt_id,
        session_id,
        phase(PhaseKind::Analyze, "reproduce", "reproduce OOM"),
        10,
        vec![o1.source_observation_id],
    );
    let (ep2, run2, dg2, ep2_v2) = episode_with_digest(
        task_id,
        workstream_id,
        repo_id,
        wt_id,
        session_id,
        phase(PhaseKind::Implement, "tune lr", "lower learning rate"),
        20,
        vec![o2.source_observation_id],
    );
    let (ep3, run3, dg3, ep3_v2) = episode_with_digest(
        task_id,
        workstream_id,
        repo_id,
        wt_id,
        session_id,
        phase(PhaseKind::Verify, "check eval", "verify val_bpb"),
        30,
        vec![o3.source_observation_id],
    );

    handle
        .commit(
            runtime_command(
                100,
                CONFIG,
                ALGO,
                vec![
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repo)),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(wt)),
                ],
            ),
            100,
        )
        .await
        .unwrap();
    for (at, receipt, obs) in [
        (101, r1, o1),
        (102, r2, o2),
        (103, r3, o3),
        (104, r_uncut, o_uncut),
    ] {
        handle
            .commit(
                runtime_command(at, CONFIG, ALGO, capture_payloads(receipt, obs)),
                at,
            )
            .await
            .unwrap();
    }
    handle
        .commit(
            runtime_command(
                105,
                CONFIG,
                ALGO,
                vec![
                    JournalPayload::TaskRecorded(Box::new(work_task)),
                    JournalPayload::WorkstreamRecorded(Box::new(workstream)),
                    JournalPayload::WorkEpisodeRecorded(Box::new(ep3.clone())),
                    JournalPayload::WorkEpisodeRecorded(Box::new(ep1.clone())),
                    JournalPayload::WorkEpisodeRecorded(Box::new(ep2.clone())),
                ],
            ),
            105,
        )
        .await
        .unwrap();

    for (at, run, digest, successor) in [
        (110, run1, dg1, ep1_v2),
        (120, run2, dg2, ep2_v2),
        (130, run3, dg3.clone(), ep3_v2),
    ] {
        handle
            .commit(
                runtime_command(
                    at,
                    CONFIG,
                    ALGO,
                    vec![
                        JournalPayload::SemanticDerivationRunRecorded(Box::new(run)),
                        JournalPayload::SemanticDigestRecorded(Box::new(digest)),
                        JournalPayload::WorkEpisodeRecorded(Box::new(successor)),
                    ],
                ),
                at,
            )
            .await
            .unwrap();
    }

    // Page 1: ascending (source_watermark, episode_id) order, limit = 2, 1 uncut pending.
    let MetadataReadOutcome::Page(batch1) = read_session_episodes(
        &handle,
        &report,
        session_id,
        Some(source_instance),
        None,
        2,
        None,
        None,
    )
    .await
    .unwrap() else {
        panic!("expected page 1");
    };
    let MetadataReadPage::SessionEpisodes { page: page1 } = &batch1.items[0] else {
        panic!("expected session_episodes page");
    };
    assert_eq!(page1.state, HumanContentState::Ready);
    assert_eq!(page1.matching_count, Some(3));
    assert_eq!(page1.pending_uncut_count, 1);
    assert!(page1.legacy_digests.is_empty());
    assert_eq!(page1.episodes.len(), 2);
    assert_eq!(page1.episodes[0].episode_id, ep1.episode_id);
    assert_eq!(page1.episodes[0].observation_count, 1);
    assert_eq!(page1.episodes[0].digests.len(), 1);
    assert_eq!(
        page1.episodes[0].digests[0].decision_delta[0].value,
        "decision at wm 10"
    );
    assert_eq!(
        page1.episodes[0].digests[0].failed_routes[0].value,
        "failed route at wm 10"
    );
    assert_eq!(page1.episodes[1].episode_id, ep2.episode_id);
    let next_cursor = page1.next.clone().expect("expected next cursor");
    assert!(next_cursor.starts_with("ep:20:"));

    // Cursor without expected_frontier/expected_data_identity fails validation.
    assert!(
        read_session_episodes(
            &handle,
            &report,
            session_id,
            Some(source_instance),
            Some(next_cursor.clone()),
            2,
            None,
            None,
        )
        .await
        .is_err()
    );

    // Page 2 with pinned frontier + data_identity returns 3rd episode and ends pagination.
    let MetadataReadOutcome::Page(batch2) = read_session_episodes(
        &handle,
        &report,
        session_id,
        Some(source_instance),
        Some(next_cursor),
        2,
        Some(batch1.state.frontier),
        Some(batch1.state.data_identity),
    )
    .await
    .unwrap() else {
        panic!("expected page 2");
    };
    let MetadataReadPage::SessionEpisodes { page: page2 } = &batch2.items[0] else {
        panic!("expected session_episodes page 2");
    };
    assert_eq!(page2.state, HumanContentState::Ready);
    assert_eq!(page2.episodes.len(), 1);
    assert_eq!(page2.episodes[0].episode_id, ep3.episode_id);
    assert_eq!(
        page2.episodes[0].digests[0].semantic_digest_id,
        dg3.semantic_digest_id
    );
    assert!(page2.next.is_none());

    // Fail-closed: unavailable / untrusted host authority returns AccessDenied with empty body.
    let untrusted = Arc::new(RwLock::new(None));
    let MetadataReadOutcome::Page(denied_batch) = read_session_episodes(
        &handle,
        &untrusted,
        session_id,
        Some(source_instance),
        None,
        8,
        None,
        None,
    )
    .await
    .unwrap() else {
        panic!("expected denied page");
    };
    let MetadataReadPage::SessionEpisodes { page: denied } = &denied_batch.items[0] else {
        panic!("expected denied session_episodes");
    };
    assert_eq!(denied.state, HumanContentState::AccessDenied);
    assert!(denied.episodes.is_empty());
    assert!(denied.legacy_digests.is_empty());
    assert_eq!(denied.pending_uncut_count, 0);
    assert_eq!(denied.matching_count, None);
    assert_eq!(denied.next, None);

    // Repository ScopePurge removes the session completely (Missing).
    let gov = HumanGovernanceService::new(handle.clone(), CONFIG);
    let preview = gov.repository_purge_preview(repo_id, 1).await.unwrap();
    let inner = preview.preview.unwrap();
    gov.purge_repository(
        RequestId::new_v7(),
        preview.frontier,
        repo_id,
        &repo_id.to_string(),
        inner.repository_revision,
        inner.deletion_generation,
    )
    .await
    .unwrap();

    let MetadataReadOutcome::Page(purged_batch) = read_session_episodes(
        &handle,
        &report,
        session_id,
        Some(source_instance),
        None,
        8,
        None,
        None,
    )
    .await
    .unwrap() else {
        panic!("expected purged page");
    };
    let MetadataReadPage::SessionEpisodes { page: purged } = &purged_batch.items[0] else {
        panic!("expected purged session_episodes");
    };
    assert_eq!(purged.state, HumanContentState::Missing);
    assert!(purged.episodes.is_empty());
    assert!(purged.legacy_digests.is_empty());
    assert_eq!(purged.pending_uncut_count, 0);

    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn session_episodes_falls_back_to_legacy_source_messages_digests() {
    let temp = TempDir::new().unwrap();
    let repo_path = temp.path().join("repo");
    std::fs::create_dir(&repo_path).unwrap();
    let repo_path_str = repo_path.display().to_string();
    let data_dir = temp.path().join("data");
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let session_id = "019d0000-0000-7000-8000-0000000002d2";
    let source_instance = "live-2d2";
    let report = trusted_report(temp.path(), &repo_path_str, session_id);
    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, task) = spawn_writer(writer, 16).unwrap();

    let repo_id = RepositoryId::new_v7();
    let wt_id = WorktreeId::new_v7();
    let (repo, wt) = repo_and_worktree(&repo_path_str, repo_id, wt_id);
    let (r1, o1) = make_source_pair(session_id, source_instance, 1, repo_id, wt_id, 10);
    let (r2, o2) = make_source_pair(session_id, source_instance, 2, repo_id, wt_id, 20);

    let legacy_pair = |obs: SourceObservationId, from: u64, to: u64| {
        let source_target = SemanticSourceTarget {
            source_instance_id: SourceInstanceId::parse(source_instance).unwrap(),
            source_revision: SourceRevision::parse("revision-1").unwrap(),
            repository_id: repo_id,
            worktree_id: wt_id,
        };
        let mut digest = SemanticDigest {
            semantic_digest_id: SemanticDigestId::new_v7(),
            episode_id: None,
            episode_revision_id: None,
            task_id: None,
            repository_id: Some(repo_id),
            worktree_id: Some(wt_id),
            from_watermark: from,
            to_watermark: to,
            episode_source_watermark: None,
            episode_confirmation_watermark: None,
            trigger: SemanticDigestTrigger::SourceMessages,
            selected_direct_refs: vec![obs.to_string()],
            application: SemanticDigestApplication {
                progress_delta: vec![SemanticStructuredDelta {
                    label: "legacy".into(),
                    value: format!("legacy digest {from}..{to}"),
                    direct_refs: vec![obs.to_string()],
                }],
                decision_delta: Vec::new(),
                failed_routes: Vec::new(),
                resolved_items: Vec::new(),
                open_loops: Vec::new(),
                outcome_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
            },
            model_id: "test-model".into(),
            prompt_hash: [2; 32],
            schema_version: 1,
            algorithm_revision: ALGO.into(),
            effective_config_hash: CONFIG,
            job_fingerprint: [0; 32],
            status: SemanticDigestStatus::LlmEnriched,
            created_at_us: i64::try_from(to).unwrap() * 1_000,
            source_target: Some(source_target.clone()),
        };
        digest.job_fingerprint = digest.recompute_job_fingerprint().unwrap();
        let run = SemanticDerivationRun {
            derivation_run_id: SemanticDerivationRunId::new_v7(),
            episode_id: None,
            episode_revision_id: None,
            from_watermark: from,
            to_watermark: to,
            selected_direct_refs: vec![obs.to_string()],
            job_fingerprint: digest.job_fingerprint,
            status: DerivationRunStatus::Succeeded,
            quota_usage: DerivationQuotaUsage {
                input_tokens: 8,
                output_tokens: 4,
                calls: 1,
                wall_time_us: 80,
            },
            model_id: "test-model".into(),
            prompt_hash: [2; 32],
            schema_version: 1,
            algorithm_revision: ALGO.into(),
            effective_config_hash: CONFIG,
            created_at_us: digest.created_at_us,
            source_target: Some(source_target),
        };
        let target_revision = SemanticJobTarget::Source {
            first_observation_id: obs,
            last_observation_id: obs,
        }
        .encode()
        .unwrap();
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("semantic_synthesis:{target_revision}"),
            target_revision,
            target_watermark: to,
            target_generation: 1,
            kind: "semantic_synthesis_v1".into(),
            algorithm_revision: ALGO.into(),
            model_id: Some("test-model".into()),
            priority: 10,
            state: JobStatus::Succeeded,
            attempt: 1,
            backoff_until_us: None,
            config_hash: CONFIG,
            budget: JobBudget {
                max_items: 8,
                max_bytes: Some(16_384),
                max_input_tokens: Some(1024),
                max_output_tokens: Some(512),
                max_calls: Some(1),
                max_wall_time_ms: 5_000,
            },
            terminal: None,
            lease_until_us: None,
        };
        (job, run, digest)
    };
    let (job1, run1, d1) = legacy_pair(o1.source_observation_id, 0, 1);
    let (job2, run2, d2) = legacy_pair(o2.source_observation_id, 1, 2);

    handle
        .commit(
            runtime_command(
                100,
                CONFIG,
                ALGO,
                vec![
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repo)),
                    JournalPayload::WorktreeInstanceRecorded(Box::new(wt)),
                ],
            ),
            100,
        )
        .await
        .unwrap();
    for (at, receipt, obs) in [(101, r1, o1), (102, r2, o2)] {
        handle
            .commit(
                runtime_command(at, CONFIG, ALGO, capture_payloads(receipt, obs)),
                at,
            )
            .await
            .unwrap();
    }

    for (at, mut job, run, digest) in [(110, job1, run1, d1.clone()), (120, job2, run2, d2.clone())]
    {
        job.state = JobStatus::Queued;
        handle
            .commit(
                runtime_command(
                    at,
                    CONFIG,
                    ALGO,
                    vec![JournalPayload::JobState(job.clone())],
                ),
                at,
            )
            .await
            .unwrap();
        let leased_attempt = job.attempt + 1;
        handle
            .commit(
                runtime_command(
                    at + 1,
                    CONFIG,
                    ALGO,
                    vec![JournalPayload::JobLease(JobLease {
                        job_id: job.job_id,
                        target_generation: job.target_generation,
                        attempt: leased_attempt,
                        lease_until_us: at + 1_000,
                    })],
                ),
                at + 1,
            )
            .await
            .unwrap();
        job.state = JobStatus::Succeeded;
        job.attempt = leased_attempt;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(digest.semantic_digest_id.to_string()),
        }));
        handle
            .commit(
                runtime_command(
                    at + 2,
                    CONFIG,
                    ALGO,
                    vec![
                        JournalPayload::JobState(job),
                        JournalPayload::SemanticDerivationRunRecorded(Box::new(run)),
                        JournalPayload::SemanticDigestRecorded(Box::new(digest)),
                    ],
                ),
                at + 2,
            )
            .await
            .unwrap();
    }

    let MetadataReadOutcome::Page(batch1) =
        read_session_episodes(&handle, &report, session_id, None, None, 1, None, None)
            .await
            .unwrap()
    else {
        panic!("expected legacy page 1");
    };
    let MetadataReadPage::SessionEpisodes { page: page1 } = &batch1.items[0] else {
        panic!("expected session_episodes page");
    };
    assert_eq!(page1.state, HumanContentState::Ready);
    assert!(page1.episodes.is_empty());
    assert_eq!(page1.matching_count, Some(2));
    assert_eq!(page1.pending_uncut_count, 2);
    assert_eq!(page1.legacy_digests.len(), 1);
    assert_eq!(
        page1.legacy_digests[0].semantic_digest_id,
        d1.semantic_digest_id
    );
    let cursor = page1.next.clone().expect("expected legacy cursor");
    assert!(cursor.starts_with("dg:0:"));

    let MetadataReadOutcome::Page(batch2) = read_session_episodes(
        &handle,
        &report,
        session_id,
        None,
        Some(cursor),
        1,
        Some(batch1.state.frontier),
        Some(batch1.state.data_identity),
    )
    .await
    .unwrap() else {
        panic!("expected legacy page 2");
    };
    let MetadataReadPage::SessionEpisodes { page: page2 } = &batch2.items[0] else {
        panic!("expected session_episodes page 2");
    };
    assert_eq!(page2.legacy_digests.len(), 1);
    assert_eq!(
        page2.legacy_digests[0].semantic_digest_id,
        d2.semantic_digest_id
    );
    assert!(page2.next.is_none());

    // Fail-closed: legacy digests also clear on untrusted authority.
    let untrusted = Arc::new(RwLock::new(None));
    let MetadataReadOutcome::Page(denied_batch) =
        read_session_episodes(&handle, &untrusted, session_id, None, None, 8, None, None)
            .await
            .unwrap()
    else {
        panic!("expected denied legacy page");
    };
    let MetadataReadPage::SessionEpisodes { page: denied } = &denied_batch.items[0] else {
        panic!("expected denied session_episodes");
    };
    assert_eq!(denied.state, HumanContentState::AccessDenied);
    assert!(denied.legacy_digests.is_empty());
    assert_eq!(denied.pending_uncut_count, 0);
    assert_eq!(denied.matching_count, None);

    // Unknown session returns Missing cleanly.
    let MetadataReadOutcome::Page(missing_batch) = read_session_episodes(
        &handle,
        &report,
        "unknown-session-id",
        None,
        None,
        8,
        None,
        None,
    )
    .await
    .unwrap() else {
        panic!("expected missing page");
    };
    let MetadataReadPage::SessionEpisodes { page: missing } = &missing_batch.items[0] else {
        panic!("expected missing session_episodes");
    };
    assert_eq!(missing.state, HumanContentState::Missing);
    assert!(missing.episodes.is_empty());
    assert!(missing.legacy_digests.is_empty());

    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}
