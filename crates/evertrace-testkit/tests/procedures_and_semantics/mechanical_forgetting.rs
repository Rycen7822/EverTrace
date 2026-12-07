use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt as _,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use evertrace_domain::{
    config::{DreamingConfig, GlobalPromotionConfig, LlmConfig},
    evidence::payload_fingerprint,
    ids::{AtomId, CommandId, RepositoryId, RequestId, RevisionProposalId, SourceObservationId},
    purge::ObjectDeletionTarget,
    query::{
        FacetParseStatus, LifecycleBoundary, MemoryBrowseOrder, MemoryBrowseQuery,
        MemoryReadingKind, MemoryScopeSelection, MemoryVitalityState, MetadataBatchQuery,
        MetadataReadOutcome, MetadataReadPage, MetadataReadQuery, Polarity, QuantityConstraint,
        QueryAnchor, QueryFacetSet, RetrievalBudget, SearchContext, SearchIntent, StatementRole,
        SuppressionSnapshot, TemporalMode,
    },
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, Atom, AtomAuthority, AtomDraft, AtomKind, AtomLifecycleStatus,
        AtomProposalPayload, AtomProvenance, AtomScope, AtomValue, EpistemicStatus,
        MECHANICAL_FORGETTING_EXPIRED_REASON, ProposalCreatedBy, ProposalEligibility,
        ProposalOperation, ProposalPayload, ProposalStatus, ProposalTargetKind, RevisionProposal,
        UserAuthorizationMode, UserAuthorizationProvenance, ValidityInterval,
    },
};
use evertrace_engine::{
    BackgroundScheduler, EngineService, HumanActionOutcome, HumanGovernanceService,
    SessionImportWorker, SynthesisPlanner, open_writer,
    search::{ProductionSearch, VitalitySearchMode, VitalitySearchOverlay},
    session_import::SessionCatalogService,
    spawn_writer,
};
use evertrace_store::{
    DormantReason, JournalCommand, JournalEventDraft, JournalPayload, SearchIndex,
    SemanticCurrentView, VitalityObjectKind, VitalityStore, store_file_identity,
};
use evertrace_testkit::{
    builders::{runtime_command, source_pair, source_payloads},
    harness::runtime_snapshot_with_spool,
};
use tempfile::TempDir;
use tokio::sync::RwLock;

const CONFIG_HASH: [u8; 32] = [77; 32];
const DAY_US: i64 = 86_400 * 1_000_000;

fn now_us() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap()
}

fn system_event(at_us: i64, payload: JournalPayload) -> JournalEventDraft {
    JournalEventDraft::runtime(at_us, CONFIG_HASH, "mechanical-forgetting-e2e-v1", payload)
}

fn build_atom(
    repo: RepositoryId,
    authority: AtomAuthority,
    subject: &str,
    text: &str,
    obs: SourceObservationId,
    created_at_us: i64,
) -> Atom {
    let scope = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let user_auth =
        (authority == AtomAuthority::UserExplicit).then(|| UserAuthorizationProvenance {
            mode: UserAuthorizationMode::UserStatement,
            user_source_observation_ref: obs,
            source_message_hash: payload_fingerprint(1, text.as_bytes(), None).unwrap(),
            exact_value_hash: [0; 32],
            authorized_scope_ceiling: scope.clone(),
            acceptance_event_ref: None,
        });
    let mut atom = Atom {
        atom_id: AtomId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        kind: AtomKind::Claim,
        epistemic_status: EpistemicStatus::Unverified,
        lifecycle_status: AtomLifecycleStatus::Active,
        authority,
        value: AtomValue {
            subject: subject.into(),
            predicate: "notes".into(),
            object: None,
            text: text.into(),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope,
        condition_ir_version: 1,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: created_at_us,
            valid_until_us: None,
        },
        provenance: if authority == AtomAuthority::UserExplicit {
            vec![AtomProvenance::UserAsserted]
        } else {
            vec![AtomProvenance::AgentClaimed]
        },
        user_authorization_provenance: user_auth,
        policy_authority_provenance: None,
        source_observation_refs: vec![obs],
        evidence_refs: vec![obs.to_string()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
        accepted_proposal_id: None,
        accepted_proposal_revision_id: None,
        created_at_us,
    };
    if let Some(auth) = atom.user_authorization_provenance.as_mut() {
        auth.exact_value_hash = atom.value.exact_hash().unwrap();
    }
    atom.validate().unwrap();
    atom
}

fn build_proposal(
    repo: RepositoryId,
    created_by: ProposalCreatedBy,
    subject: &str,
    obs: SourceObservationId,
    created_at_us: i64,
) -> RevisionProposal {
    let obs_ref = obs.to_string();
    let draft = AtomDraft {
        kind: AtomKind::Claim,
        epistemic_status: EpistemicStatus::Unverified,
        value: AtomValue {
            subject: subject.into(),
            predicate: "suggests".into(),
            object: None,
            text: format!("proposal text for {subject}"),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope: AtomScope::Repository {
            repository_instance_id: repo,
        },
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: created_at_us,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        source_observation_refs: vec![obs],
        evidence_refs: vec![obs_ref.clone()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    };
    let mut prop = RevisionProposal {
        proposal_id: RevisionProposalId::new_v7(),
        proposal_revision_id: RevisionId::new_v7(),
        parent_proposal_revision_id: None,
        target_kind: ProposalTargetKind::Atom,
        target_id: None,
        base_revision_id: None,
        operation: ProposalOperation::Create,
        payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create { draft })),
        evidence_refs: vec![obs_ref.clone()],
        source_cohort_refs: vec![obs_ref],
        source_cohort_hash: [0; 32],
        fingerprint: [0; 32],
        status: ProposalStatus::Pending,
        eligibility: ProposalEligibility::ManualRequired,
        created_by,
        waiting_on: Vec::new(),
        acceptance: None,
        review_reason: None,
        created_at_us,
        reviewed_at_us: None,
    };
    prop.source_cohort_hash = prop.recompute_source_cohort_hash().unwrap();
    prop.fingerprint = prop.recompute_fingerprint().unwrap();
    prop.validate().unwrap();
    prop
}

fn search_context(repo: RepositoryId, query: &str, frontier: u64) -> SearchContext {
    SearchContext {
        query_anchor: QueryAnchor::unavailable(),
        execution: None,
        intent: SearchIntent::StageAssistance,
        raw_query: query.into(),
        protected_query: query.into(),
        protected_facets: BTreeSet::new(),
        query_facets: QueryFacetSet {
            object_kind: None,
            record_states: None,
            capture_completeness: None,
            statement_role: StatementRole::Unknown,
            parse_status: FacetParseStatus::Complete,
            target_anchors: Vec::new(),
            exact_identifiers: Vec::new(),
            condition_literals: Vec::new(),
            relation_requirements: Vec::new(),
            polarity: Polarity::Positive,
            explicit_exclusions: Vec::new(),
            temporal_mode: TemporalMode::Current,
            temporal_qualifiers: Vec::new(),
            quantity_constraints: vec![QuantityConstraint::ResultLimit { limit: 8 }],
            scope_boundary: None,
            source_boundary: None,
            answer_shape: None,
            lifecycle_boundary: LifecycleBoundary::Active,
        },
        task_id: None,
        repository_id: Some(repo),
        worktree_id: None,
        suppression: SuppressionSnapshot::Current {
            generation: frontier,
            ref_hashes: BTreeSet::new(),
        },
        budget: RetrievalBudget {
            candidates_remaining: 8,
            tokens_remaining: 2_000,
            latency_us_remaining: 2_000_000,
            hops_remaining: 1,
            follow_ups_remaining: 0,
        },
    }
}

#[tokio::test]
async fn scheduler_llm_off_expires_proposals_dormants_atoms_supports_fallback_wake_and_forget_precedence()
 {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().join("data");
    let repo_dir = temp.path().join("repo");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let writer = open_writer(&data_dir).await.unwrap();
    let (handle, task) = spawn_writer(writer, 32).unwrap();
    let runtime = runtime_snapshot_with_spool(&data_dir, CONFIG_HASH);
    let report = Arc::new(RwLock::new(None));

    let repo_id = RepositoryId::new_v7();
    let wt_id = evertrace_domain::ids::WorktreeId::new_v7();
    let repo_str = repo_dir.to_string_lossy().into_owned();
    let now = now_us();
    let old_ts = now - 45 * DAY_US;

    let observed = PathObservation {
        path: repo_str.clone(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["path:e2e".into()],
    };
    let repo = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: repo_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: repo_str.clone(),
        path_history: vec![observed.clone()],
        git_common_dir_path: Some(format!("{repo_str}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 7,
            inode: 7,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo:e2e".into()],
        recorded_at_us: 1,
    };
    let wt = WorktreeInstance {
        worktree_instance_id: wt_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repo_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(repo_str.clone()),
        path_history: vec![observed.clone()],
        git_admin_path_history: vec![PathObservation {
            path: format!("{repo_str}/.git"),
            ..observed
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "wt:e2e".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };

    let user_text = "user explicit rule must never go dormant";
    let (receipt, obs) = source_pair("mf-e2e", "seed", user_text, old_ts, Some(repo_id));
    let obs_id = obs.source_observation_id;

    let old_agent_atom = build_atom(
        repo_id,
        AtomAuthority::AgentInferred,
        "legacy cache fallback quirk",
        "legacy cache fallback quirk needs cold storage verification",
        obs_id,
        old_ts,
    );
    let old_user_atom = build_atom(
        repo_id,
        AtomAuthority::UserExplicit,
        "user policy anchor",
        user_text,
        obs_id,
        old_ts,
    );
    let forgotten_atom = build_atom(
        repo_id,
        AtomAuthority::AgentInferred,
        "deleted secret cache note",
        "ephemeral note that will be manually forgotten",
        obs_id,
        old_ts,
    );
    let old_agent_prop = build_proposal(
        repo_id,
        ProposalCreatedBy::Agent,
        "stale agent prop",
        obs_id,
        old_ts,
    );
    let old_user_prop = build_proposal(
        repo_id,
        ProposalCreatedBy::User,
        "user prop",
        obs_id,
        old_ts,
    );

    let commit_one = |payload: JournalPayload, at: i64| {
        JournalCommand::new(CommandId::new_v7(), vec![system_event(at, payload)]).unwrap()
    };
    handle
        .commit(
            commit_one(
                JournalPayload::RepositoryInstanceRecorded(Box::new(repo)),
                1,
            ),
            1,
        )
        .await
        .expect("commit repo");
    handle
        .commit(
            commit_one(JournalPayload::WorktreeInstanceRecorded(Box::new(wt)), 2),
            2,
        )
        .await
        .expect("commit worktree");
    handle
        .commit(
            runtime_command(
                old_ts,
                CONFIG_HASH,
                "mechanical-forgetting-e2e-v1",
                source_payloads(receipt, obs, "mechanical-forgetting-e2e-v1"),
            ),
            old_ts,
        )
        .await
        .expect("commit source observation");
    handle
        .commit(
            commit_one(
                JournalPayload::AtomRecorded(Box::new(old_agent_atom.clone())),
                old_ts,
            ),
            old_ts,
        )
        .await
        .expect("commit old_agent_atom");
    handle
        .commit(
            commit_one(
                JournalPayload::AtomRecorded(Box::new(old_user_atom.clone())),
                old_ts,
            ),
            old_ts,
        )
        .await
        .expect("commit old_user_atom");
    handle
        .commit(
            commit_one(
                JournalPayload::AtomRecorded(Box::new(forgotten_atom.clone())),
                old_ts,
            ),
            old_ts,
        )
        .await
        .expect("commit forgotten_atom");
    handle
        .commit(
            commit_one(
                JournalPayload::RevisionProposalRecorded(Box::new(old_agent_prop.clone())),
                old_ts,
            ),
            old_ts,
        )
        .await
        .expect("commit old_agent_prop");
    handle
        .commit(
            commit_one(
                JournalPayload::RevisionProposalRecorded(Box::new(old_user_prop.clone())),
                old_ts,
            ),
            old_ts,
        )
        .await
        .expect("commit old_user_prop");

    let frontier = handle.sync_frontier().await.unwrap();
    let vitality = Arc::new(
        VitalityStore::open(&data_dir, store_file_identity(&data_dir).unwrap(), frontier).unwrap(),
    );

    // Run scheduler with LLM completely DISABLED -> deterministic mechanical forgetting still executes!
    let llm_off = LlmConfig {
        enabled: false,
        ..LlmConfig::default()
    };
    let planner = SynthesisPlanner::new(llm_off.clone());
    let scheduler = BackgroundScheduler::new(
        handle.clone(),
        SessionCatalogService::new(handle.clone(), CONFIG_HASH),
        SessionImportWorker::new(handle.clone(), runtime.clone(), Arc::clone(&report)).unwrap(),
        Arc::clone(&report),
        runtime.clone(),
        planner,
        DreamingConfig::default(),
    )
    .with_vitality(Arc::clone(&vitality));
    scheduler.run_once().await.unwrap();

    // 1. Journal proposal state: Agent proposal closed as Rejected; User proposal still Pending.
    let current = handle.project().await.unwrap();
    let semantic = SemanticCurrentView::from_rows(current.frontier, &current.rows).unwrap();
    let agent_prop_after = &semantic.proposals[&old_agent_prop.proposal_id];
    assert_eq!(agent_prop_after.status, ProposalStatus::Rejected);
    assert_eq!(
        agent_prop_after.review_reason.as_deref(),
        Some(MECHANICAL_FORGETTING_EXPIRED_REASON)
    );
    assert_eq!(
        semantic.proposals[&old_user_prop.proposal_id].status,
        ProposalStatus::Pending
    );

    // 2. Sidecar vitality state: descriptive Agent atoms dormant; UserExplicit atom exempt.
    let dormant_entry = vitality
        .entry(
            VitalityObjectKind::Atom,
            &old_agent_atom.atom_id.to_string(),
        )
        .unwrap();
    assert_eq!(dormant_entry.state, MemoryVitalityState::Dormant);
    assert_eq!(
        dormant_entry.dormant_reason,
        Some(DormantReason::IdleExpired)
    );
    assert!(
        vitality
            .entry(VitalityObjectKind::Atom, &old_user_atom.atom_id.to_string())
            .is_none()
    );

    // 3. ProductionSearch excludes dormant in ExcludeDormant mode and returns it in OnlyDormant fallback!
    let search_index = SearchIndex::open_with_read_handle(&data_dir, handle.read_handle())
        .await
        .unwrap();
    let overlay = vitality.overlay();
    let ctx = search_context(repo_id, "legacy cache fallback quirk", current.frontier);
    let active_res = ProductionSearch::new(search_index.clone())
        .with_vitality_overlay(VitalitySearchOverlay {
            mode: VitalitySearchMode::ExcludeDormant,
            overlay: overlay.clone(),
        })
        .search(ctx.clone())
        .await
        .unwrap();
    assert!(
        !active_res
            .candidates
            .iter()
            .any(|c| c.candidate_id == old_agent_atom.revision_id.to_string()),
        "dormant atom must be excluded from active search"
    );
    let fallback_res = ProductionSearch::new(search_index)
        .with_vitality_overlay(VitalitySearchOverlay {
            mode: VitalitySearchMode::OnlyDormant,
            overlay,
        })
        .search(ctx)
        .await
        .unwrap();
    assert!(
        fallback_res
            .candidates
            .iter()
            .any(|c| c.candidate_id == old_agent_atom.revision_id.to_string()),
        "zero-hit dormant fallback must recover dormant atom"
    );

    // 4. WebUI metadata batch vitality overlay & Dormant filter.
    let batch = EngineService::read_metadata_batch_with_vitality(
        handle.clone(),
        Box::new(MetadataBatchQuery {
            expected_frontier: None,
            expected_data_identity: None,
            items: vec![MetadataReadQuery::Memories {
                query: Box::new(MemoryBrowseQuery {
                    selection: MemoryScopeSelection::Repository {
                        repository_id: repo_id,
                    },
                    include_global: false,
                    kind: MemoryReadingKind::FactsAndConstraints,
                    order: MemoryBrowseOrder::RecordedNewest,
                    epistemic_status: None,
                    authority: None,
                    atom_lifecycle: None,
                    vitality: Some(MemoryVitalityState::Dormant),
                    time_range: None,
                }),
                after: None,
                limit: 32,
            }],
        }),
        CONFIG_HASH,
        &llm_off,
        Arc::clone(&report),
        Some(&vitality),
    )
    .await
    .unwrap();
    let MetadataReadOutcome::Page(page) = batch else {
        panic!("expected metadata page");
    };
    let MetadataReadPage::Memories { page: memories } = &page.items[0] else {
        panic!("expected memories page");
    };
    let dormant_object_ids: BTreeSet<&str> = memories
        .records
        .iter()
        .filter_map(|r| r.get("object_id").and_then(|v| v.as_str()))
        .collect();
    assert!(dormant_object_ids.contains(old_agent_atom.atom_id.to_string().as_str()));
    assert!(!dormant_object_ids.contains(old_user_atom.atom_id.to_string().as_str()));

    // 5. WebWakeMemory wakes dormant atom; manual forget beats mechanical wake fail-closed!
    let gov = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG_HASH,
        runtime.clone(),
        GlobalPromotionConfig::default(),
    );
    let wake_ok = gov
        .submit_web_wake_memory(
            &vitality,
            VitalityObjectKind::Atom,
            old_agent_atom.atom_id.to_string(),
        )
        .await
        .unwrap();
    assert!(matches!(wake_ok, HumanActionOutcome::Applied { .. }));
    assert_eq!(
        vitality
            .entry(
                VitalityObjectKind::Atom,
                &old_agent_atom.atom_id.to_string()
            )
            .unwrap()
            .state,
        MemoryVitalityState::Active
    );

    let forget_target = ObjectDeletionTarget::Atom {
        atom_id: forgotten_atom.atom_id,
    };
    let preview = gov.forget_preview(forget_target).await.unwrap();
    let preview_body = preview.preview.unwrap();
    let forget_outcome = gov
        .forget_object(
            RequestId::new_v7(),
            preview.frontier,
            forget_target,
            preview_body.exact_revision_ids,
            preview_body.deletion_generation,
        )
        .await
        .unwrap();
    assert!(matches!(forget_outcome, HumanActionOutcome::Applied { .. }));

    let wake_forgotten = gov
        .submit_web_wake_memory(
            &vitality,
            VitalityObjectKind::Atom,
            forgotten_atom.atom_id.to_string(),
        )
        .await
        .unwrap();
    assert_eq!(
        wake_forgotten,
        HumanActionOutcome::Unavailable {
            reason: "memory_forgotten"
        }
    );

    vitality.shutdown();
    let reopened = VitalityStore::open(
        &data_dir,
        store_file_identity(&data_dir).unwrap(),
        handle.sync_frontier().await.unwrap(),
    )
    .unwrap();
    assert_eq!(
        reopened
            .entry(
                VitalityObjectKind::Atom,
                &old_agent_atom.atom_id.to_string()
            )
            .unwrap()
            .state,
        MemoryVitalityState::Active,
        "woken vitality state must persist across sidecar restart"
    );
    reopened.shutdown();
    drop(handle);
    task.shutdown_and_join().await.unwrap();
}
