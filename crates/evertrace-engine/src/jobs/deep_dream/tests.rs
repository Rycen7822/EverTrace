use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use evertrace_domain::{
    config::{DreamingConfig, DurationValue, GlobalPromotionConfig, LlmConfig},
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, EvidenceSurface, HostCorrelationEvidence, IdentityStrength,
        ObservationRole, SourceArchiveMode, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole, evidence_span_hash,
        hex, source_observation_id, source_receipt_id,
    },
    ids::{
        AtomId, CommandId, JobId, ProcedureId, RepositoryId, RevisionProposalId, SemanticDigestId,
        TaskId, WorkEpisodeId, WorktreeId,
    },
    procedure::{
        ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedurePublicationState,
        ProcedureRevision, ProcedureScope, ProcedureStateEvent, ProcedureStateReason,
        ProcedureWhen,
    },
    purge::{ObjectDeletionLedgerEvent, ObjectDeletionPhase, ObjectDeletionTarget},
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, AtomAuthority, AtomDraft, AtomKind, AtomProposalPayload, AtomProvenance,
        AtomScope, AtomValue, ConstraintExpr, ConstraintField, EpistemicStatus,
        ProcedureProposalPayload, ProposalAcceptanceAuthority, ProposalCreatedBy,
        ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus, ProposalTargetId,
        ProposalTargetKind, ProposalWaitingOn, RevisionProposal, SemanticCompleteness,
        SemanticDigest, SemanticDigestApplication, SemanticDigestStatus, SemanticDigestTrigger,
        ValidityInterval, WebAcceptanceIntent,
    },
};
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalPayload, ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot,
    RuntimeSchedulerView, SemanticCurrentView, projections::CurrentFacts,
};

use super::{
    ActiveRepoProcedure, KIND, MANUAL_KEY_PREFIX, active, cleanup, cluster, is_manual_job, plan,
    procedure_content_from_draft,
};
use crate::{
    jobs::SynthesisPlanner,
    procedure::{
        ProcedureAcceptanceContext, ProcedureAcceptanceResolution, accept_procedure,
        accept_procedure_merge,
    },
    provider::{
        DeepDreamActiveAction, DeepDreamActiveInspectOutput, DeepDreamActiveOp,
        DeepDreamCleanupAction, DeepDreamCleanupDecision, DeepDreamCleanupOutput,
        DeepDreamDeferReason, DeepDreamRefinedAtom, ProviderAtomValue,
    },
    semantic::{AtomAcceptanceContext, ProposalCommandContext},
};

fn sample_atom_draft(kind: AtomKind, scope: AtomScope, subject: &str, text: &str) -> AtomDraft {
    AtomDraft {
        kind,
        epistemic_status: if kind.is_normative() {
            EpistemicStatus::NotApplicable
        } else {
            EpistemicStatus::Unverified
        },
        value: AtomValue {
            text: text.into(),
            subject: subject.into(),
            predicate: "requires".into(),
            object: Some("verification".into()),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: 1_000,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        source_observation_refs: Vec::new(),
        evidence_refs: vec!["obs:001".into()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    }
}

fn sample_procedure_draft(scope: ProcedureScope, title: &str) -> ProcedureDraft {
    ProcedureDraft {
        scope,
        title: title.into(),
        summary: "Verify workspace before commit".into(),
        kind: ProcedureKind::Workflow,
        when: ProcedureWhen {
            goals: vec!["verify".into()],
            targets: vec!["workspace".into()],
            signals: vec!["edit".into()],
            stage: "verify".into(),
            requires: vec!["cargo".into()],
            excludes: Vec::new(),
        },
        condition_ir_version: 1,
        applicability_expr: ConstraintExpr::Exists {
            field: ConstraintField::Toolchain,
        },
        avoid_expr: ConstraintExpr::Exists {
            field: ConstraintField::FailureSignature,
        },
        completion_expr: ConstraintExpr::Exists {
            field: ConstraintField::VerifierState,
        },
        stage_alignment: None,
        actions: ProcedureActions {
            stages: vec!["run cargo test".into()],
            branches: Vec::new(),
            avoid: Vec::new(),
        },
        done: ProcedureDone {
            success: vec!["all tests pass".into()],
            abort: vec!["compile error".into()],
            verify: vec!["cargo test".into()],
        },
        pitfalls: vec!["skipping fmt".into()],
        evidence_refs: vec!["obs:001".into()],
        support_revision_refs: Vec::new(),
    }
}

fn build_proposal(
    target: Option<(ProposalTargetId, RevisionId)>,
    payload: ProposalPayload,
    evidence_refs: Vec<String>,
    source_cohort_refs: Vec<String>,
    created_by: ProposalCreatedBy,
    created_at_us: i64,
) -> RevisionProposal {
    let (target_kind, operation) = match &payload {
        ProposalPayload::Atom(pl) => (ProposalTargetKind::Atom, pl.operation()),
        ProposalPayload::Procedure(pl) => (ProposalTargetKind::Procedure, pl.operation()),
        ProposalPayload::CoreMembership(pl) => (ProposalTargetKind::CoreMembership, pl.operation()),
        ProposalPayload::ReservedTarget { .. } => unreachable!(),
    };
    let (target_id, base_revision_id) = match target {
        Some((id, rev)) => (Some(id), Some(rev)),
        None => (None, None),
    };
    let mut ev = evidence_refs;
    ev.sort();
    ev.dedup();
    let mut cohort = source_cohort_refs;
    cohort.sort();
    cohort.dedup();
    let mut prop = RevisionProposal {
        proposal_id: RevisionProposalId::new_v7(),
        proposal_revision_id: RevisionId::new_v7(),
        parent_proposal_revision_id: None,
        target_kind,
        target_id,
        base_revision_id,
        operation,
        payload,
        evidence_refs: ev,
        source_cohort_refs: cohort,
        source_cohort_hash: [0; 32],
        fingerprint: [0; 32],
        eligibility: ProposalEligibility::ManualRequired,
        status: ProposalStatus::Pending,
        waiting_on: Vec::new(),
        review_reason: None,
        created_by,
        acceptance: None,
        created_at_us,
        reviewed_at_us: None,
    };
    prop.source_cohort_hash = prop.recompute_source_cohort_hash().unwrap();
    prop.fingerprint = prop.recompute_fingerprint().unwrap();
    prop.validate().unwrap();
    prop
}

fn proposal_row(prop: &RevisionProposal, repo: Option<RepositoryId>, seq: u64) -> ObjectRow {
    ObjectRow {
        row_id: format!(
            "object:semantic:revision_proposal_revision:{}",
            prop.proposal_id
        ),
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::RevisionProposal),
        object_kind: Some("revision_proposal_revision".into()),
        object_id: Some(prop.proposal_id.to_string()),
        current_revision_id: Some(prop.proposal_revision_id.to_string()),
        lifecycle: Some("pending".into()),
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: repo.map(|id| id.to_string()),
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::RevisionProposalRecorded(Box::new(prop.clone()))
                .canonical_json()
                .unwrap()
                .into(),
        ),
        source_event_seq: seq,
        projection_generation: 1,
    }
}

fn digest_row(digest: &SemanticDigest, seq: u64) -> ObjectRow {
    ObjectRow {
        row_id: format!(
            "object:semantic:semantic_digest:{}",
            digest.semantic_digest_id
        ),
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::RevisionProposal),
        object_kind: Some("semantic_digest".into()),
        object_id: Some(digest.semantic_digest_id.to_string()),
        current_revision_id: Some(digest.semantic_digest_id.to_string()),
        lifecycle: Some("llm_enriched".into()),
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: digest.repository_id.map(|id| id.to_string()),
        worktree_id: digest.worktree_id.map(|id| id.to_string()),
        task_id: digest.task_id.map(|id| id.to_string()),
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::SemanticDigestRecorded(Box::new(digest.clone()))
                .canonical_json()
                .unwrap()
                .into(),
        ),
        source_event_seq: seq,
        projection_generation: 1,
    }
}

fn job_row(job: &DurableJob, seq: u64) -> ObjectRow {
    ObjectRow {
        row_id: format!("runtime:job:{}", job.job_id),
        row_class: Some(ObjectRowClass::Runtime),
        object_family: None,
        object_kind: None,
        object_id: None,
        current_revision_id: None,
        lifecycle: None,
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::JobState(job.clone())
                .canonical_json()
                .unwrap()
                .into(),
        ),
        source_event_seq: seq,
        projection_generation: 1,
    }
}

fn make_digest(repo: RepositoryId, direct_refs: Vec<String>, created_at_us: i64) -> SemanticDigest {
    SemanticDigest {
        semantic_digest_id: SemanticDigestId::new_v7(),
        episode_id: Some(WorkEpisodeId::new_v7()),
        episode_revision_id: Some(RevisionId::new_v7()),
        task_id: Some(TaskId::new_v7()),
        repository_id: Some(repo),
        worktree_id: None,
        from_watermark: 0,
        to_watermark: 1,
        episode_source_watermark: Some(1),
        episode_confirmation_watermark: Some(1),
        trigger: SemanticDigestTrigger::EpisodeFinalization,
        status: SemanticDigestStatus::LlmEnriched,
        selected_direct_refs: direct_refs,
        application: SemanticDigestApplication {
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            outcome_delta: Vec::new(),
            open_loops: Vec::new(),
            resolved_items: Vec::new(),
            progress_delta: Vec::new(),
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: SemanticCompleteness::Complete,
            approach: Some("Verified staging workflow".into()),
            key_insight: Some("Lock ordering prevents deadlock".into()),
            outcome_score: Some(90),
            has_exploration: Some(true),
            has_user_correction: Some(false),
        },
        model_id: "test-model".into(),
        prompt_hash: [1; 32],
        schema_version: 1,
        algorithm_revision: evertrace_store::SEMANTIC_SYNTHESIS_JOB_KIND.into(),
        effective_config_hash: [2; 32],
        job_fingerprint: [3; 32],
        created_at_us,
        source_target: None,
    }
}

fn make_l0_source_rows(
    repo: RepositoryId,
    session_name: &str,
    seq: u64,
    text: &str,
) -> (evertrace_domain::ids::SourceObservationId, Vec<ObjectRow>) {
    let instance = SourceInstanceId::parse(format!("dd-test:{session_name}")).unwrap();
    let revision = SourceRevision::parse("rev-1").unwrap();
    let record = SourceRecordIdentity::parse(format!("msg-{seq}")).unwrap();
    let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    let receipt = SourceReceipt {
        protected_presentation: None,
        source_receipt_id: receipt_id,
        source_observation_id: obs_id,
        source_instance_id: instance.clone(),
        source_kind: EvidenceSourceKind::CodexSessionJsonl,
        identity_domain: "codex-session-v1".into(),
        source_ref: format!("source:{session_name}:{seq}"),
        source_session_ref: session_name.into(),
        source_revision: revision.clone(),
        source_record_identity: record.clone(),
        identity_strength: IdentityStrength::StableNative,
        source_sequence: seq,
        source_sequence_origin: None,
        task_id: None,
        repository_instance_id: Some(repo),
        worktree_instance_id: None,
        source_byte_range: None,
        spool_byte_range: EvidenceByteRange {
            start: seq,
            end: seq + 1,
        },
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: Some(seq),
        observation_role: ObservationRole::Message,
        unsupported_record_classification: None,
        capture_completeness: CaptureCompleteness::Complete,
        archive_mode: SourceArchiveMode::Exact,
        cas_ref: "ab".repeat(32),
        protected_length: text.len() as u64,
        original_length: text.len() as u64,
        protected_secret_digest: None,
        redaction_spans: Vec::new(),
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-test".into(),
        eligible_event_manifest_ref: "eligible-test".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
        protection_key_generation: 1,
        event_time_us: (seq as i64) * 1_000,
        event_time_provenance: None,
        recorded_at_us: (seq as i64) * 1_000,
        lifecycle: None,
    };
    receipt.validate().unwrap();
    let obs = SourceObservation {
        source_local_evidence: None,
        source_observation_id: obs_id,
        source_instance_id: instance,
        source_revision: revision,
        source_record_identity: record,
        observation_role: ObservationRole::Message,
        identity_strength: IdentityStrength::StableNative,
        payload_fingerprint: "cd".repeat(32),
        source_receipt_ref: receipt_id,
        source_role: SourceRole::Assistant,
        content_trust: ContentTrust::Observed,
        capture_completeness: CaptureCompleteness::Complete,
        adapter_revision: 1,
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: ObservationRole::Message,
            field_provenance: Vec::new(),
            adapter_manifest_ref: "adapter-test".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
    };
    obs.validate().unwrap();
    let span_hash = evidence_span_hash(obs_id, 1, text).unwrap();
    let surface = EvidenceSurface {
        source_observation_revision_ref: obs_id,
        source_role: SourceRole::Assistant,
        content_trust: ContentTrust::Observed,
        instruction_authority: evertrace_domain::evidence::InstructionAuthority::None,
        task_id: None,
        repository_instance_id: Some(repo),
        worktree_instance_id: None,
        event_time_us: (seq as i64) * 1_000,
        recorded_at_us: (seq as i64) * 1_000,
        source_sequence: seq,
        capture_completeness: CaptureCompleteness::Complete,
        canonicalization_version: 1,
        span_hash: hex(&span_hash),
        projection_generation: 1,
        protected_text: text.into(),
    };
    surface.validate().unwrap();

    let mk_row =
        |kind: &str, id: String, repo_col: Option<String>, payload: JournalPayload| ObjectRow {
            row_id: format!("object:evidence:{kind}:{id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Evidence),
            object_kind: Some(kind.into()),
            object_id: Some(id.clone()),
            current_revision_id: Some(id),
            lifecycle: Some("immutable".into()),
            epistemic: Some("observed".into()),
            authority: Some("none".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: repo_col,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: match &payload {
                JournalPayload::SourceReceiptRecorded(r) => Some(r.source_session_ref.clone()),
                _ => None,
            },
            payload_json: Some(payload.canonical_json().unwrap().into()),
            source_event_seq: seq,
            projection_generation: 1,
        };
    let rows = vec![
        mk_row(
            "source_receipt",
            receipt_id.to_string(),
            Some(repo.to_string()),
            JournalPayload::SourceReceiptRecorded(Box::new(receipt)),
        ),
        mk_row(
            "source_observation",
            obs_id.to_string(),
            None,
            JournalPayload::SourceObservationRecorded(Box::new(obs)),
        ),
        ObjectRow {
            row_id: format!("projection:evidence_surface:{obs_id}"),
            row_class: Some(ObjectRowClass::Projection),
            object_family: None,
            object_kind: Some("evidence_surface".into()),
            object_id: None,
            current_revision_id: Some(obs_id.to_string()),
            lifecycle: None,
            epistemic: Some("evidence".into()),
            authority: Some("none".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: Some(repo.to_string()),
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some(
                JournalPayload::EvidenceSurfaceRecorded(Box::new(surface))
                    .canonical_json()
                    .unwrap()
                    .into(),
            ),
            source_event_seq: seq,
            projection_generation: 1,
        },
    ];
    (obs_id, rows)
}

fn leased_deep_dream_job(repo: RepositoryId, lease_until_us: i64) -> DurableJob {
    DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key: format!("{KIND}:{repo}:10"),
        target_revision: repo.to_string(),
        target_watermark: 10,
        target_generation: 1,
        kind: KIND.into(),
        algorithm_revision: KIND.into(),
        model_id: Some("test-model".into()),
        priority: 4,
        state: JobStatus::Leased,
        attempt: 2,
        backoff_until_us: None,
        config_hash: [7; 32],
        budget: JobBudget {
            max_items: 6,
            max_bytes: Some(256 * 1024),
            max_input_tokens: Some(16_384),
            max_output_tokens: Some(4_096),
            max_calls: Some(1),
            max_wall_time_ms: 60_000,
        },
        terminal: None,
        lease_until_us: Some(lease_until_us),
    }
}

#[test]
fn clustering_groups_overlapping_agent_proposals_excludes_user_and_global_and_anti_thrashes() {
    let repo = RepositoryId::new_v7();
    let repo_scope = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let p1 = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope.clone(),
                "lock ordering",
                "Acquire lock_a before lock_b to avoid deadlock",
            ),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        1_000,
    );
    let p2 = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope.clone(),
                "lock ordering rule",
                "Always acquire lock_a before lock_b to prevent deadlock",
            ),
        })),
        vec!["obs:002".into()],
        vec!["obs:002".into()],
        ProposalCreatedBy::Agent,
        2_000,
    );
    let user_p = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope.clone(),
                "lock ordering",
                "User authored lock ordering claim",
            ),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::User,
        2_500,
    );
    let global_p = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                AtomScope::Global,
                "global rule",
                "Global rule should never be touched",
            ),
        })),
        vec!["obs:003".into()],
        vec!["obs:003".into()],
        ProposalCreatedBy::Agent,
        3_000,
    );
    let task_p = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                AtomScope::Task {
                    task_id: TaskId::new_v7(),
                },
                "task note",
                "Task scoped note excluded",
            ),
        })),
        vec!["obs:004".into()],
        vec!["obs:004".into()],
        ProposalCreatedBy::Agent,
        3_500,
    );

    let rows = vec![
        proposal_row(&p1, Some(repo), 10),
        proposal_row(&p2, Some(repo), 11),
        proposal_row(&user_p, Some(repo), 12),
        proposal_row(&global_p, None, 13),
        proposal_row(&task_p, None, 14),
    ];
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 20, rows }).unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();

    // First run (last_run_seq = 0): p1 + p2 clustered together; user/global/task excluded.
    let empty_digests = BTreeMap::new();
    let clusters = cluster::build_pending_clusters(
        &facts,
        &view,
        &BTreeMap::new(),
        &empty_digests,
        repo,
        0,
        6,
        None,
    );
    assert_eq!(clusters.len(), 1);
    let ids: BTreeSet<_> = clusters[0]
        .members
        .iter()
        .map(|m| m.proposal.proposal_id)
        .collect();
    assert_eq!(ids, BTreeSet::from([p1.proposal_id, p2.proposal_id]));

    // Anti-thrashing: after watermark >= 11 with no new evidence or neighbor, cluster is skipped.
    let skipped = cluster::build_pending_clusters(
        &facts,
        &view,
        &BTreeMap::new(),
        &empty_digests,
        repo,
        11,
        6,
        None,
    );
    assert!(skipped.is_empty());

    // New neighbor joining at seq 15 re-activates the cluster.
    let p3 = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope,
                "lock ordering",
                "Lock ordering lock_a before lock_b",
            ),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        4_000,
    );
    let mut rows2 = facts.other_rows().to_vec();
    rows2.push(proposal_row(&p3, Some(repo), 15));
    let facts2 = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 21,
        rows: rows2,
    })
    .unwrap();
    let view2 = SemanticCurrentView::from_rows(facts2.frontier(), facts2.other_rows()).unwrap();
    let reactivated = cluster::build_pending_clusters(
        &facts2,
        &view2,
        &BTreeMap::new(),
        &empty_digests,
        repo,
        11,
        6,
        None,
    );
    assert_eq!(reactivated.len(), 1);
    assert_eq!(reactivated[0].members.len(), 3);
}

#[test]
fn cleanup_enforces_merge_refine_reject_defer_and_normative_downgrade_guard() {
    let repo = RepositoryId::new_v7();
    let repo_scope = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let keeper = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Constraint,
                repo_scope.clone(),
                "atomic deploy",
                "Build in staging dir before replacing",
            ),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        1_000,
    );
    let loser = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Constraint,
                repo_scope.clone(),
                "atomic deploy dup",
                "Build in staging directory before atomic replace",
            ),
        })),
        vec!["obs:002".into()],
        vec!["obs:002".into()],
        ProposalCreatedBy::Agent,
        1_500,
    );
    let reject_me = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope.clone(),
                "atomic deploy noise",
                "Staging dir temporary note",
            ),
        })),
        vec!["obs:003".into()],
        vec!["obs:003".into()],
        ProposalCreatedBy::Agent,
        1_600,
    );
    let defer_me = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                repo_scope,
                "atomic deploy pending",
                "Staging verification maybe needed",
            ),
        })),
        vec!["obs:004".into()],
        vec!["obs:004".into()],
        ProposalCreatedBy::Agent,
        1_700,
    );

    let rows = vec![
        proposal_row(&keeper, Some(repo), 1),
        proposal_row(&loser, Some(repo), 2),
        proposal_row(&reject_me, Some(repo), 3),
        proposal_row(&defer_me, Some(repo), 4),
    ];
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 40, rows }).unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();
    let empty_digests = BTreeMap::new();
    let clusters = cluster::build_pending_clusters(
        &facts,
        &view,
        &BTreeMap::new(),
        &empty_digests,
        repo,
        0,
        6,
        None,
    );
    assert_eq!(clusters.len(), 1);
    let job = leased_deep_dream_job(repo, 999_999);
    let dreaming = DreamingConfig::default();
    let deletions = evertrace_store::ObjectDeletionCurrentView::default();
    let scope = EventScope::default();
    let ctx = cleanup::CleanupApplyCtx {
        snapshot: &facts,
        view: &view,
        deletions: &deletions,
        digests: &BTreeMap::new(),
        job: &job,
        dreaming: &dreaming,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 5_000,
    };

    // Attempted normative -> descriptive downgrade on MERGE must be rejected.
    let bad_merge = DeepDreamCleanupOutput {
        decisions: vec![DeepDreamCleanupDecision {
            action: DeepDreamCleanupAction::Merge,
            proposal_id: keeper.proposal_id.to_string(),
            merged_proposal_ids: vec![loser.proposal_id.to_string()],
            refined_atom: Some(Box::new(DeepDreamRefinedAtom {
                atom_kind: AtomKind::Claim,
                value: ProviderAtomValue {
                    text: "Downgraded claim".into(),
                    subject: "atomic deploy".into(),
                    predicate: "requires".into(),
                    object: None,
                    qualifiers: Vec::new(),
                },
                applicability_expr: None,
            })),
            refined_procedure: None,
            defer_waiting_on: None,
            auto_accept_recommended: true,
            reason: None,
        }],
    };
    let mut run = cleanup::CleanupRunState::default();
    let (bad_events, bad_count) =
        cleanup::apply_cleanup_decisions(&ctx, &clusters[0], bad_merge, &mut run).unwrap();
    assert_eq!(bad_count, 0);
    assert!(bad_events.is_empty());

    // Valid MERGE + REJECT + DEFER.
    let good = DeepDreamCleanupOutput {
        decisions: vec![
            DeepDreamCleanupDecision {
                action: DeepDreamCleanupAction::Merge,
                proposal_id: keeper.proposal_id.to_string(),
                merged_proposal_ids: vec![loser.proposal_id.to_string()],
                refined_atom: Some(Box::new(DeepDreamRefinedAtom {
                    atom_kind: AtomKind::Constraint,
                    value: ProviderAtomValue {
                        text: "Always build in staging dir and verify before atomic replace".into(),
                        subject: "atomic deploy".into(),
                        predicate: "requires".into(),
                        object: Some("staging verification".into()),
                        qualifiers: Vec::new(),
                    },
                    applicability_expr: None,
                })),
                refined_procedure: None,
                defer_waiting_on: None,
                auto_accept_recommended: true, // Normative: must NOT auto-accept!
                reason: None,
            },
            DeepDreamCleanupDecision {
                action: DeepDreamCleanupAction::Reject,
                proposal_id: reject_me.proposal_id.to_string(),
                merged_proposal_ids: Vec::new(),
                refined_atom: None,
                refined_procedure: None,
                defer_waiting_on: None,
                auto_accept_recommended: false,
                reason: Some("one-off noise".into()),
            },
            DeepDreamCleanupDecision {
                action: DeepDreamCleanupAction::Defer,
                proposal_id: defer_me.proposal_id.to_string(),
                merged_proposal_ids: Vec::new(),
                refined_atom: None,
                refined_procedure: None,
                defer_waiting_on: Some(DeepDreamDeferReason::ConflictResolution),
                auto_accept_recommended: false,
                reason: Some("awaiting confirmation".into()),
            },
        ],
    };
    let (events, count) =
        cleanup::apply_cleanup_decisions(&ctx, &clusters[0], good, &mut run).unwrap();
    assert_eq!(count, 3);
    assert!(
        run.accepted_atoms.is_empty(),
        "normative constraint must never auto-accept"
    );
    assert_eq!(events.len(), 4);

    let recorded: Vec<&RevisionProposal> = events
        .iter()
        .filter_map(|e| match &e.payload {
            JournalPayload::RevisionProposalRecorded(p) => Some(p.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(recorded[0].proposal_id, keeper.proposal_id);
    assert_eq!(recorded[0].status, ProposalStatus::Pending);
    assert_eq!(recorded[0].review_reason.as_deref(), Some(KIND));
    assert!(recorded[0].evidence_refs.contains(&"obs:002".to_owned()));
    assert_eq!(recorded[1].proposal_id, loser.proposal_id);
    assert_eq!(recorded[1].status, ProposalStatus::Superseded);
    assert_eq!(
        recorded[1].review_reason.as_deref(),
        Some("deep_dream_merged")
    );
    assert_eq!(recorded[2].proposal_id, reject_me.proposal_id);
    assert_eq!(recorded[2].status, ProposalStatus::Rejected);
    assert_eq!(
        recorded[2].review_reason.as_deref(),
        Some("deep_dream_v1:one-off noise")
    );
    assert_eq!(recorded[3].proposal_id, defer_me.proposal_id);
    assert_eq!(recorded[3].status, ProposalStatus::Deferred);
    assert_eq!(
        recorded[3].waiting_on,
        vec![ProposalWaitingOn::ConflictResolution]
    );
}

#[test]
fn auto_accept_descriptive_gate_enforces_corroboration_conflict_deletion_and_order() {
    let repo = RepositoryId::new_v7();
    let wt = WorktreeId::new_v7();
    let (obs1, mut rows) = make_l0_source_rows(repo, "session-a", 1, "first session evidence");
    let (obs2, rows_s2) = make_l0_source_rows(repo, "session-b", 2, "second session evidence");
    rows.extend(rows_s2);
    let d1 = make_digest(repo, vec![obs1.to_string()], 2_000);
    let d2 = make_digest(repo, vec![obs2.to_string()], 3_000);
    rows.push(digest_row(&d1, 3));
    rows.push(digest_row(&d2, 4));

    let wt_scope = AtomScope::Worktree {
        repository_instance_id: repo,
        worktree_instance_id: wt,
    };
    let mut good_digests_draft = sample_atom_draft(
        AtomKind::Claim,
        wt_scope.clone(),
        "cargo cache",
        "Cargo check builds faster with incremental target",
    );
    good_digests_draft.evidence_refs = vec![
        d1.semantic_digest_id.to_string(),
        d2.semantic_digest_id.to_string(),
    ];
    let good_digests = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: good_digests_draft,
        })),
        vec![
            d1.semantic_digest_id.to_string(),
            d2.semantic_digest_id.to_string(),
        ],
        vec![obs1.to_string(), obs2.to_string()],
        ProposalCreatedBy::Agent,
        4_000,
    );
    let mut good_sessions_draft = sample_atom_draft(
        AtomKind::Claim,
        AtomScope::Repository {
            repository_instance_id: repo,
        },
        "test harness",
        "Test fixtures live under tests/ directory",
    );
    good_sessions_draft.evidence_refs = vec![obs1.to_string(), obs2.to_string()];
    let good_sessions = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: good_sessions_draft,
        })),
        vec![obs1.to_string(), obs2.to_string()],
        vec![obs1.to_string(), obs2.to_string()],
        ProposalCreatedBy::Agent,
        4_100,
    );
    let dangling_ref = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                AtomScope::Repository {
                    repository_instance_id: repo,
                },
                "dangling ref",
                "Draft cites non-existent obs:001 so auto-accept must skip fail-closed",
            ),
        })),
        vec![obs1.to_string(), obs2.to_string()],
        vec![obs1.to_string(), obs2.to_string()],
        ProposalCreatedBy::Agent,
        4_150,
    );
    let single_digest_only = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                wt_scope.clone(),
                "single evidence",
                "Only backed by one digest",
            ),
        })),
        vec![d1.semantic_digest_id.to_string()],
        vec![obs1.to_string()],
        ProposalCreatedBy::Agent,
        4_200,
    );
    let normative = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Constraint,
                wt_scope,
                "normative constraint",
                "Never auto-accept normative constraints",
            ),
        })),
        vec![
            d1.semantic_digest_id.to_string(),
            d2.semantic_digest_id.to_string(),
        ],
        vec![obs1.to_string(), obs2.to_string()],
        ProposalCreatedBy::Agent,
        4_300,
    );

    rows.push(proposal_row(&good_digests, Some(repo), 5));
    rows.push(proposal_row(&good_sessions, Some(repo), 6));
    rows.push(proposal_row(&single_digest_only, Some(repo), 7));
    rows.push(proposal_row(&normative, Some(repo), 8));

    let base_rows = rows.clone();
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 20, rows }).unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();
    let digests = super::collect_repo_valid_digests(&facts, repo);
    let deletions = evertrace_store::ObjectDeletionCurrentView::default();
    let job = leased_deep_dream_job(repo, 999_999);
    let dreaming = DreamingConfig::default();
    let scope = EventScope::default();
    let ctx = cleanup::CleanupApplyCtx {
        snapshot: &facts,
        view: &view,
        deletions: &deletions,
        digests: &digests,
        job: &job,
        dreaming: &dreaming,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 10_000,
    };

    let mut accepted_atoms = Vec::new();
    // Positive 1: >= 2 valid SemanticDigests in Worktree scope.
    let ev1 = cleanup::try_auto_accept_descriptive(&ctx, &good_digests, &mut accepted_atoms)
        .unwrap()
        .expect("should auto-accept descriptive claim with 2 digests");
    assert_eq!(ev1.len(), 2);
    // Verify store ordering: RevisionProposalRecorded(Accepted) BEFORE AtomRecorded!
    let JournalPayload::RevisionProposalRecorded(acc_prop) = &ev1[0].payload else {
        panic!("first event must be RevisionProposalRecorded");
    };
    let JournalPayload::AtomRecorded(acc_atom) = &ev1[1].payload else {
        panic!("second event must be AtomRecorded");
    };
    assert_eq!(acc_prop.status, ProposalStatus::Accepted);
    assert_eq!(acc_prop.eligibility, ProposalEligibility::AutoEligible);
    assert_eq!(acc_atom.authority, AtomAuthority::AgentInferred);
    assert_eq!(acc_atom.epistemic_status, EpistemicStatus::Unverified);
    assert_eq!(acc_atom.created_at_us, 10_000);
    let audit = acc_prop.acceptance.as_ref().unwrap();
    assert_eq!(audit.accepted_at_us, 10_000);
    assert_eq!(
        audit.reviewer_identity,
        format!("deep_dream_v1:{}", job.job_id)
    );
    assert_eq!(audit.acceptance_event_ref, job.job_id.to_string());
    assert!(matches!(
        &audit.authority_basis,
        ProposalAcceptanceAuthority::DeepDreamDescriptive { job_id, corroborating_refs }
            if *job_id == job.job_id && corroborating_refs.len() == 2
    ));

    // Positive 2: >= 2 distinct sessions' L0 observations.
    let ev2 = cleanup::try_auto_accept_descriptive(&ctx, &good_sessions, &mut accepted_atoms)
        .unwrap()
        .expect("should auto-accept with 2 distinct sessions");
    assert_eq!(ev2.len(), 2);

    // Negative 1: duplicate/conflict against already accepted atom in same run.
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx, &good_digests, &mut accepted_atoms)
            .unwrap()
            .is_none()
    );
    // Negative 2: single digest / single session.
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx, &single_digest_only, &mut accepted_atoms)
            .unwrap()
            .is_none()
    );
    // Negative 3: normative Constraint.
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx, &normative, &mut accepted_atoms)
            .unwrap()
            .is_none()
    );
    // Negative 3b: dangling draft evidence_ref must fail-closed instead of breaking batch commit.
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx, &dangling_ref, &mut accepted_atoms)
            .unwrap()
            .is_none()
    );
    // Negative 4: disabled config flag.
    let mut disabled = dreaming.clone();
    disabled.deep_auto_accept_descriptive = false;
    let ctx_disabled = cleanup::CleanupApplyCtx {
        dreaming: &disabled,
        ..ctx
    };
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx_disabled, &good_sessions, &mut Vec::new())
            .unwrap()
            .is_none()
    );
    // Negative 5: expired lease.
    let expired_job = leased_deep_dream_job(repo, 9_000);
    let ctx_expired = cleanup::CleanupApplyCtx {
        job: &expired_job,
        ..ctx
    };
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx_expired, &good_sessions, &mut Vec::new())
            .unwrap()
            .is_none()
    );
    // Negative 6: tombstone deleting exact revision ref referenced by digest.
    let mut tombstoned_deletions = evertrace_store::ObjectDeletionCurrentView::default();
    let rev_to_delete = RevisionId::new_v7();
    let d3 = make_digest(repo, vec![rev_to_delete.to_string()], 3_500);
    let mut digests_with_d3 = digests.clone();
    digests_with_d3.insert(d3.semantic_digest_id, (d3.clone(), 9));
    tombstoned_deletions.events.insert(
        ObjectDeletionTarget::Atom {
            atom_id: AtomId::new_v7(),
        },
        ObjectDeletionLedgerEvent {
            schema_version: 1,
            target: ObjectDeletionTarget::Atom {
                atom_id: AtomId::new_v7(),
            },
            phase: ObjectDeletionPhase::Purged,
            exact_revision_ids: vec![rev_to_delete],
            semantic_kind_hash: "00".repeat(32),
            canonical_payload_hash: "00".repeat(32),
            scope_identity_hash: "00".repeat(32),
            source_derivation_guard_hash: "00".repeat(32),
            default_retrieval_suppression_ref_hashes: Vec::new(),
            deletion_generation: 1,
            recorded_at_us: 4_000,
            purge_job_id: JobId::new_v7(),
            purge_job_audit_ref: None,
        },
    );
    let prop_with_tombstoned_digest = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Claim,
                AtomScope::Repository {
                    repository_instance_id: repo,
                },
                "tombstoned test",
                "Uses a digest citing a deleted revision",
            ),
        })),
        vec![
            d1.semantic_digest_id.to_string(),
            d3.semantic_digest_id.to_string(),
        ],
        vec![obs1.to_string()],
        ProposalCreatedBy::Agent,
        4_500,
    );
    let ctx_tomb = cleanup::CleanupApplyCtx {
        deletions: &tombstoned_deletions,
        digests: &digests_with_d3,
        ..ctx
    };
    assert!(
        cleanup::try_auto_accept_descriptive(
            &ctx_tomb,
            &prop_with_tombstoned_digest,
            &mut Vec::new()
        )
        .unwrap()
        .is_none()
    );

    // Negative 7: suppressed SourceReceiptId (`src:`) past index 4 in digest.selected_direct_refs
    // must block both prompt grounding and DeepDreamDescriptive auto-accept.
    let (obs3, rows_s3) = make_l0_source_rows(repo, "session-c", 10, "third session evidence");
    let (obs4, rows_s4) = make_l0_source_rows(repo, "session-d", 11, "fourth session evidence");
    let (obs_sup, rows_sup) = make_l0_source_rows(repo, "session-sup", 12, "suppressed secret");
    let sup_receipt = rows_sup
        .iter()
        .find_map(
            |r| match serde_json::from_str::<JournalPayload>(r.payload_json.as_deref()?) {
                Ok(JournalPayload::SourceReceiptRecorded(rec)) => Some(*rec),
                _ => None,
            },
        )
        .unwrap();
    let sup_surface = rows_sup
        .iter()
        .find_map(
            |r| match serde_json::from_str::<JournalPayload>(r.payload_json.as_deref()?) {
                Ok(JournalPayload::EvidenceSurfaceRecorded(surf)) => Some(*surf),
                _ => None,
            },
        )
        .unwrap();
    let sup_hash = evertrace_store::default_retrieval_suppression_ref_hash(
        &sup_surface,
        &sup_receipt,
        evertrace_store::DefaultRetrievalSuppressionGeneration::ContentSpanV2,
    )
    .unwrap();
    let sup_target = ObjectDeletionTarget::Atom {
        atom_id: AtomId::new_v7(),
    };
    let sup_job_id = JobId::new_v7();
    let sup_event = ObjectDeletionLedgerEvent {
        schema_version: 1,
        target: sup_target,
        phase: ObjectDeletionPhase::Purged,
        exact_revision_ids: vec![RevisionId::new_v7()],
        semantic_kind_hash: "00".repeat(32),
        canonical_payload_hash: "00".repeat(32),
        scope_identity_hash: "00".repeat(32),
        source_derivation_guard_hash: "00".repeat(32),
        default_retrieval_suppression_ref_hashes: vec![sup_hash],
        deletion_generation: 1,
        recorded_at_us: 4_000,
        purge_job_id: sup_job_id,
        purge_job_audit_ref: Some(sup_job_id.to_string()),
    };
    assert!(sup_event.validate());
    let mut d_sup_refs = vec![
        obs1.to_string(),
        obs2.to_string(),
        obs3.to_string(),
        obs4.to_string(),
        sup_receipt.source_receipt_id.to_string(),
    ];
    d_sup_refs.sort();
    assert_eq!(d_sup_refs[4], sup_receipt.source_receipt_id.to_string());
    let d_sup_receipt = make_digest(repo, d_sup_refs, 3_600);
    let mut rows_with_sup = base_rows;
    rows_with_sup.extend(rows_s3);
    rows_with_sup.extend(rows_s4);
    rows_with_sup.extend(rows_sup);
    rows_with_sup.push(digest_row(&d_sup_receipt, 13));
    rows_with_sup.push(ObjectRow {
        row_id: format!("projection:object_deletion:{}", sup_target.object_ref()),
        row_class: Some(ObjectRowClass::Projection),
        object_family: None,
        object_kind: Some("object_deletion_ledger".into()),
        object_id: None,
        current_revision_id: Some("deletion-generation-1".into()),
        lifecycle: Some("purged".into()),
        epistemic: None,
        authority: Some("human".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::ObjectDeletionLedgerRecorded(Box::new(sup_event.clone()))
                .canonical_json()
                .unwrap()
                .into(),
        ),
        source_event_seq: 14,
        projection_generation: 1,
    });
    let facts_sup = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 30,
        rows: rows_with_sup,
    })
    .unwrap();
    let view_sup =
        SemanticCurrentView::from_rows(facts_sup.frontier(), facts_sup.other_rows()).unwrap();
    let digests_sup = super::collect_repo_valid_digests(&facts_sup, repo);
    let deletions_sup =
        evertrace_store::ObjectDeletionCurrentView::from_rows(0, facts_sup.other_rows().iter())
            .unwrap();
    let cited_sup = BTreeSet::from([d_sup_receipt.semantic_digest_id.to_string()]);
    let (grounded_digests, _, grounded_obs) = super::collect_grounded_digests_and_snippets(
        &facts_sup,
        &digests_sup,
        &cited_sup,
        &BTreeSet::new(),
        repo,
    );
    assert!(
        !grounded_digests
            .iter()
            .any(|d| d.digest_id == d_sup_receipt.semantic_digest_id.to_string()),
        "digest citing suppressed SourceReceiptId past index 4 must not leak into prompt"
    );
    assert!(!grounded_obs.contains(&obs_sup.to_string()));
    let mut prop_sup_draft = sample_atom_draft(
        AtomKind::Claim,
        AtomScope::Repository {
            repository_instance_id: repo,
        },
        "suppressed receipt test",
        "Backed by digest with suppressed SourceReceiptId",
    );
    prop_sup_draft.evidence_refs = vec![
        d1.semantic_digest_id.to_string(),
        d_sup_receipt.semantic_digest_id.to_string(),
    ];
    let prop_sup = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: prop_sup_draft,
        })),
        vec![
            d1.semantic_digest_id.to_string(),
            d_sup_receipt.semantic_digest_id.to_string(),
        ],
        vec![obs1.to_string()],
        ProposalCreatedBy::Agent,
        4_600,
    );
    let ctx_sup = cleanup::CleanupApplyCtx {
        snapshot: &facts_sup,
        view: &view_sup,
        deletions: &deletions_sup,
        digests: &digests_sup,
        ..ctx
    };
    assert!(
        cleanup::try_auto_accept_descriptive(&ctx_sup, &prop_sup, &mut Vec::new())
            .unwrap()
            .is_none(),
        "DeepDreamDescriptive must block digest citing suppressed SourceReceiptId"
    );
}

#[test]
fn active_inspection_emits_procedure_merge_deprecate_and_respects_time_monotonicity() {
    let repo = RepositoryId::new_v7();
    let proc_scope = ProcedureScope::Repository {
        repository_id: repo,
    };
    let (obs1, mut rows) = make_l0_source_rows(repo, "sess-1", 1, "run cargo test");
    let (obs_new, rows_new) = make_l0_source_rows(repo, "sess-2", 30, "updated workflow");
    rows.extend(rows_new);
    let d_old = make_digest(repo, vec![obs1.to_string()], 500);
    let d_new = make_digest(repo, vec![obs_new.to_string()], 50_000);
    rows.push(digest_row(&d_old, 2));
    rows.push(digest_row(&d_new, 3));

    let proc1 = ProcedureRevision {
        procedure_id: ProcedureId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        revision_generation: 1,
        draft: sample_procedure_draft(proc_scope, "Verify workspace tests"),
        source_watermark: 1,
        created_at_us: 20_000,
    };
    let proc2 = ProcedureRevision {
        procedure_id: ProcedureId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        revision_generation: 1,
        draft: sample_procedure_draft(proc_scope, "Verify workspace before commit"),
        source_watermark: 2,
        created_at_us: 20_000,
    };
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 40, rows }).unwrap();
    let view = SemanticCurrentView::default();
    let active_procs: BTreeMap<_, _> = [
        (
            proc1.procedure_id,
            ActiveRepoProcedure {
                revision: proc1.clone(),
                seq: 4,
                usage: None,
            },
        ),
        (
            proc2.procedure_id,
            ActiveRepoProcedure {
                revision: proc2.clone(),
                seq: 5,
                usage: None,
            },
        ),
    ]
    .into_iter()
    .collect();
    let digests = super::collect_repo_valid_digests(&facts, repo);
    let job = leased_deep_dream_job(repo, 999_999);
    let scope = EventScope::default();
    let ctx = active::ActiveApplyCtx {
        snapshot: &facts,
        view: &view,
        active_procs: &active_procs,
        digests: &digests,
        job: &job,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 60_000,
    };
    let cluster = active::ActiveCluster::Procedures(vec![proc1.clone(), proc2.clone()]);

    // Older digest (event_time_us = 1_000 < proc1.created_at_us = 20_000) blocks Deprecate!
    let old_dep = DeepDreamActiveInspectOutput {
        ops: vec![DeepDreamActiveOp {
            action: DeepDreamActiveAction::Deprecate,
            target_id: proc1.procedure_id.to_string(),
            merge_target_ids: Vec::new(),
            refined_atom: None,
            refined_procedure: None,
            supporting_digests: vec![d_old.semantic_digest_id.to_string()],
            supporting_refs: vec![obs1.to_string()],
            reason: Some("obsolete".into()),
        }],
    };
    let mut active_run = active::ActiveRunState::default();
    let (blocked_ev, blocked_cnt) =
        active::apply_active_ops(&ctx, &cluster, old_dep, &mut active_run).unwrap();
    assert_eq!(blocked_cnt, 0);
    assert!(blocked_ev.is_empty());

    // Uncited Deprecate (empty supporting_digests & supporting_refs) must NOT borrow uncited d_new!
    let uncited_dep = DeepDreamActiveInspectOutput {
        ops: vec![DeepDreamActiveOp {
            action: DeepDreamActiveAction::Deprecate,
            target_id: proc1.procedure_id.to_string(),
            merge_target_ids: Vec::new(),
            refined_atom: None,
            refined_procedure: None,
            supporting_digests: Vec::new(),
            supporting_refs: Vec::new(),
            reason: Some("uncited".into()),
        }],
    };
    let (uncited_ev, uncited_cnt) =
        active::apply_active_ops(&ctx, &cluster, uncited_dep, &mut active_run).unwrap();
    assert_eq!(uncited_cnt, 0);
    assert!(uncited_ev.is_empty());

    // Unresolvable supporting_digests must drop op fail-closed!
    let bogus_dep = DeepDreamActiveInspectOutput {
        ops: vec![DeepDreamActiveOp {
            action: DeepDreamActiveAction::Deprecate,
            target_id: proc1.procedure_id.to_string(),
            merge_target_ids: Vec::new(),
            refined_atom: None,
            refined_procedure: None,
            supporting_digests: vec![SemanticDigestId::new_v7().to_string()],
            supporting_refs: vec![obs_new.to_string()],
            reason: Some("bogus digest".into()),
        }],
    };
    let (bogus_ev, bogus_cnt) =
        active::apply_active_ops(&ctx, &cluster, bogus_dep, &mut active_run).unwrap();
    assert_eq!(bogus_cnt, 0);
    assert!(bogus_ev.is_empty());

    // Valid Procedure Merge emits ManualRequired Pending Merge proposal with both revision refs.
    let mut merged_content = procedure_content_from_draft(&proc1.draft);
    merged_content.title = "Consolidated workspace verification".into();
    let merge_out = DeepDreamActiveInspectOutput {
        ops: vec![DeepDreamActiveOp {
            action: DeepDreamActiveAction::Merge,
            target_id: proc1.procedure_id.to_string(),
            merge_target_ids: vec![proc2.procedure_id.to_string()],
            refined_atom: None,
            refined_procedure: Some(Box::new(merged_content)),
            supporting_digests: vec![d_new.semantic_digest_id.to_string()],
            supporting_refs: vec![obs1.to_string()],
            reason: Some("overlapping verification workflows".into()),
        }],
    };
    let (ev, cnt) = active::apply_active_ops(&ctx, &cluster, merge_out, &mut active_run).unwrap();
    assert_eq!(cnt, 1);
    let JournalPayload::RevisionProposalRecorded(merge_prop) = &ev[0].payload else {
        panic!("expected RevisionProposalRecorded");
    };
    assert_eq!(merge_prop.operation, ProposalOperation::Merge);
    assert_eq!(merge_prop.eligibility, ProposalEligibility::ManualRequired);
    let merged_refs = merge_prop.procedure_merge_inputs().unwrap();
    assert!(merged_refs.contains(&proc1.revision_id));
    assert!(merged_refs.contains(&proc2.revision_id));
}

#[test]
fn plan_jobs_honors_cooldown_delta_and_runtime_job_seq_watermark() {
    let repo = RepositoryId::new_v7();
    let repo_scope = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let cfg_hash = [9; 32];
    let llm = LlmConfig {
        enabled: true,
        model: "test-model".into(),
        api_key_env: "PATH".into(),
        ..LlmConfig::default()
    };
    let planner = SynthesisPlanner::new(llm);
    let mut dreaming = DreamingConfig {
        deep_enabled: true,
        deep_interval: DurationValue::from_seconds(3600).unwrap(),
        deep_min_delta: 2,
        ..DreamingConfig::default()
    };

    let p1 = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(AtomKind::Claim, repo_scope.clone(), "s1", "t1"),
        })),
        vec!["obs:1".into()],
        vec!["obs:1".into()],
        ProposalCreatedBy::Agent,
        1_000,
    );
    let p2 = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(AtomKind::Claim, repo_scope, "s2", "t2"),
        })),
        vec!["obs:2".into()],
        vec!["obs:2".into()],
        ProposalCreatedBy::Agent,
        2_000,
    );
    let mut rows = vec![
        proposal_row(&p1, Some(repo), 10),
        proposal_row(&p2, Some(repo), 11),
    ];
    let facts = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 12,
        rows: rows.clone(),
    })
    .unwrap();
    let view = RuntimeSchedulerView::from_rows(facts.frontier(), facts.other_rows()).unwrap();

    // deep_enabled = false -> 0 jobs.
    dreaming.deep_enabled = false;
    assert!(
        plan::plan_jobs(
            &facts,
            &view,
            &planner,
            &dreaming,
            cfg_hash,
            Duration::from_secs(60),
            10_000,
            4
        )
        .unwrap()
        .is_empty()
    );
    dreaming.deep_enabled = true;

    // deep_min_delta = 3 (> 2) -> 0 jobs.
    dreaming.deep_min_delta = 3;
    assert!(
        plan::plan_jobs(
            &facts,
            &view,
            &planner,
            &dreaming,
            cfg_hash,
            Duration::from_secs(60),
            10_000,
            4
        )
        .unwrap()
        .is_empty()
    );
    dreaming.deep_min_delta = 2;

    // Initial run with delta == 2 -> plans 1 job!
    let planned = plan::plan_jobs(
        &facts,
        &view,
        &planner,
        &dreaming,
        cfg_hash,
        Duration::from_secs(60),
        10_000,
        4,
    )
    .unwrap();
    assert_eq!(planned.len(), 1);
    assert!(!is_manual_job(&planned[0]));

    // After that job succeeds at seq 15 and ts 10_000: proposals written at seq <= 15 don't re-trigger,
    // AND cooldown prevents re-triggering before 10_000 + 3600s even with new items.
    let mut done = planned[0].clone();
    done.state = JobStatus::Succeeded;
    done.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(format!("{repo}:10000:1")),
    }));
    rows.push(job_row(&done, 15));
    let facts_done = CurrentFacts::try_from(ProjectionSnapshot { frontier: 16, rows }).unwrap();
    let view_done =
        RuntimeSchedulerView::from_rows(facts_done.frontier(), facts_done.other_rows()).unwrap();
    assert!(
        plan::plan_jobs(
            &facts_done,
            &view_done,
            &planner,
            &dreaming,
            cfg_hash,
            Duration::from_secs(60),
            10_000 + 3_600_000_000,
            4,
        )
        .unwrap()
        .is_empty(),
        "no delta after last succeeded job row_seq must plan 0 jobs"
    );

    let mut manual = done;
    manual.idempotency_key = format!("{MANUAL_KEY_PREFIX}{repo}:req-1");
    assert!(is_manual_job(&manual));
}

#[test]
fn procedure_merge_and_deprecate_acceptance_emit_expected_state_events_and_supersede_competitors() {
    let repo = RepositoryId::new_v7();
    let proc_scope = ProcedureScope::Repository {
        repository_id: repo,
    };
    let proc1 = ProcedureRevision {
        procedure_id: ProcedureId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        revision_generation: 1,
        draft: sample_procedure_draft(proc_scope, "Proc 1"),
        source_watermark: 1,
        created_at_us: 1_000,
    };
    let proc2 = ProcedureRevision {
        procedure_id: ProcedureId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        revision_generation: 1,
        draft: sample_procedure_draft(proc_scope, "Proc 2"),
        source_watermark: 2,
        created_at_us: 1_000,
    };
    let mut merged_refs = vec![proc1.revision_id, proc2.revision_id];
    merged_refs.sort();
    let merge_prop = build_proposal(
        Some((
            ProposalTargetId::Procedure(proc1.procedure_id),
            proc1.revision_id,
        )),
        ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Merge {
            draft: sample_procedure_draft(proc_scope, "Merged Proc"),
            merged_revision_refs: merged_refs.clone(),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        2_000,
    );
    let competing_on_proc2 = build_proposal(
        Some((
            ProposalTargetId::Procedure(proc2.procedure_id),
            proc2.revision_id,
        )),
        ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
            draft: sample_procedure_draft(proc_scope, "Competing update on proc 2"),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        2_100,
    );
    let dep_prop = build_proposal(
        Some((
            ProposalTargetId::Procedure(proc1.procedure_id),
            proc1.revision_id,
        )),
        ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Deprecate {
            reason: "Superseded by newer workflow".into(),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        2_200,
    );

    let mut view = SemanticCurrentView::default();
    view.proposals
        .insert(merge_prop.proposal_id, merge_prop.clone());
    view.proposals
        .insert(competing_on_proc2.proposal_id, competing_on_proc2.clone());
    view.proposals
        .insert(dep_prop.proposal_id, dep_prop.clone());

    let make_web_authority = |proposal: &RevisionProposal, intent: WebAcceptanceIntent| {
        let instance =
            SourceInstanceId::parse(format!("web-acceptance:{}", proposal.proposal_id)).unwrap();
        let revision = SourceRevision::parse(proposal.proposal_revision_id.to_string()).unwrap();
        let record = SourceRecordIdentity::parse(intent.record_identity(proposal)).unwrap();
        let canonical = intent.canonical(proposal).unwrap();
        let digest =
            hex(
                &evertrace_domain::evidence::payload_fingerprint(1, canonical.as_bytes(), None)
                    .unwrap(),
            );
        let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
        let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
        let receipt = SourceReceipt {
            protected_presentation: None,
            source_receipt_id: receipt_id,
            source_observation_id: obs_id,
            source_instance_id: instance.clone(),
            source_kind: EvidenceSourceKind::Other,
            identity_domain: evertrace_domain::semantic::WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
            source_ref: proposal.proposal_id.to_string(),
            source_session_ref: "human-governance".into(),
            source_revision: revision.clone(),
            source_record_identity: record.clone(),
            identity_strength: IdentityStrength::StableNative,
            source_sequence: 1,
            source_sequence_origin: Some(1),
            task_id: None,
            repository_instance_id: Some(repo),
            worktree_instance_id: None,
            source_byte_range: None,
            spool_byte_range: EvidenceByteRange { start: 0, end: 1 },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::Message,
            unsupported_record_classification: None,
            capture_completeness: CaptureCompleteness::Complete,
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: digest.clone(),
            protected_length: canonical.len() as u64,
            original_length: canonical.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            adapter_revision: 1,
            adapter_manifest_ref: evertrace_domain::semantic::WEB_ACCEPTANCE_EVENT_MANIFEST_REF
                .into(),
            eligible_event_manifest_ref:
                evertrace_domain::semantic::WEB_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: 5_000,
            event_time_provenance: None,
            recorded_at_us: 5_000,
            lifecycle: None,
        };
        let obs = SourceObservation {
            source_local_evidence: None,
            source_observation_id: obs_id,
            source_instance_id: instance,
            source_revision: revision,
            source_record_identity: record,
            observation_role: ObservationRole::Message,
            identity_strength: IdentityStrength::StableNative,
            payload_fingerprint: digest,
            source_receipt_ref: receipt_id,
            source_role: SourceRole::User,
            content_trust: ContentTrust::UserStatement,
            capture_completeness: CaptureCompleteness::Complete,
            adapter_revision: 1,
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Message,
                field_provenance: Vec::new(),
                adapter_manifest_ref: evertrace_domain::semantic::WEB_ACCEPTANCE_EVENT_MANIFEST_REF
                    .into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: Vec::new(),
        };
        AtomAcceptanceContext::Web {
            observation: Box::new(obs),
            receipt: Box::new(receipt),
            authorized_scope_ceiling: proc_scope.into(),
            intent,
        }
    };
    let coverage = evertrace_domain::inventory::CapabilityCoverageSummary {
        inventory_refs: vec![JobId::new_v7()],
        present_assets: 0,
        unobserved_sources: 0,
        unknown_contracts: 0,
        omissions: Vec::new(),
        equivalent_assets: Vec::new(),
        incremental_base_revision: None,
        likely_redundant: false,
    };
    let merge_intent = WebAcceptanceIntent::for_review(&merge_prop, 1, Some(&coverage)).unwrap();
    let merge_authority = make_web_authority(&merge_prop, merge_intent);
    let ctx = ProposalCommandContext {
        command_id: CommandId::new_v7(),
        occurred_at_us: 5_000,
        effective_config_hash: [1; 32],
        algorithm_revision: "test".into(),
    };
    let merge_res = accept_procedure_merge(
        &view,
        ctx.clone(),
        merge_prop.proposal_id,
        ProcedureAcceptanceContext::Manual(merge_authority),
        Some(&proc1),
        Some(ProcedurePublicationState::ActiveStable),
        &[
            (proc1.clone(), ProcedurePublicationState::ActiveStable),
            (proc2.clone(), ProcedurePublicationState::ActiveProbationary),
        ],
        &GlobalPromotionConfig::default(),
    )
    .unwrap();
    let ProcedureAcceptanceResolution::Command {
        procedure: new_proc,
        command: merge_cmd,
        ..
    } = merge_res
    else {
        panic!("expected Command for procedure merge");
    };
    let state_events: Vec<&ProcedureStateEvent> = merge_cmd
        .events()
        .iter()
        .filter_map(|e| match &e.payload {
            JournalPayload::ProcedureStateRecorded(s) => Some(s.as_ref()),
            _ => None,
        })
        .collect();
    assert_eq!(state_events.len(), 3);
    assert!(state_events.iter().any(|s| {
        s.procedure_revision_id == new_proc.revision_id
            && s.to_state == ProcedurePublicationState::ActiveProbationary
            && s.reason == ProcedureStateReason::Accepted
    }));
    for absorbed in [proc1.revision_id, proc2.revision_id] {
        assert!(state_events.iter().any(|s| {
            s.procedure_revision_id == absorbed
                && s.to_state == ProcedurePublicationState::Superseded
                && s.reason == ProcedureStateReason::Replaced
        }));
    }

    // acceptance_command must supersede competing open proposals targeting absorbed proc2!
    let full_merge_cmd = crate::semantic::acceptance_command(
        &view,
        CommandId::new_v7(),
        merge_cmd.events().to_vec(),
    )
    .unwrap();
    assert!(full_merge_cmd.events().iter().any(|e| matches!(
        &e.payload,
        JournalPayload::RevisionProposalRecorded(p)
            if p.proposal_id == competing_on_proc2.proposal_id
                && p.status == ProposalStatus::Superseded
                && p.review_reason.as_deref() == Some("base_revision_changed")
    )));

    // Procedure Deprecate: 0 ProcedureRevisionRecorded + 1 Superseded/Manual!
    let dep_intent =
        WebAcceptanceIntent::for_procedure_deprecation(&dep_prop, 1, proc_scope).unwrap();
    let dep_authority = make_web_authority(&dep_prop, dep_intent);
    let dep_res = accept_procedure(
        &view,
        ctx,
        dep_prop.proposal_id,
        ProcedureAcceptanceContext::Manual(dep_authority),
        Some(&proc1),
        Some(ProcedurePublicationState::ActiveStable),
        &GlobalPromotionConfig::default(),
    )
    .unwrap();
    let ProcedureAcceptanceResolution::AcceptedExisting {
        command: dep_cmd, ..
    } = dep_res
    else {
        panic!("expected AcceptedExisting for procedure deprecate");
    };
    assert!(
        !dep_cmd
            .events()
            .iter()
            .any(|e| matches!(e.payload, JournalPayload::ProcedureRevisionRecorded(_)))
    );
    assert!(dep_cmd.events().iter().any(|e| matches!(
        &e.payload,
        JournalPayload::ProcedureStateRecorded(s)
            if s.procedure_revision_id == proc1.revision_id
                && s.to_state == ProcedurePublicationState::Superseded
                && s.reason == ProcedureStateReason::Manual
    )));
}

#[test]
fn active_inspection_surfaces_unhealthy_procedure_with_usage_telemetry() {
    let repo = RepositoryId::new_v7();
    let proc_scope = ProcedureScope::Repository {
        repository_id: repo,
    };
    let proc1 = ProcedureRevision {
        procedure_id: ProcedureId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        revision_generation: 1,
        draft: sample_procedure_draft(proc_scope, "Restart local daemon cleanly"),
        source_watermark: 1,
        created_at_us: 10_000,
    };
    let facts = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 30,
        rows: Vec::new(),
    })
    .unwrap();
    let view = SemanticCurrentView::default();
    let usage = crate::procedure::ProcedureUsageFeedbackSummary {
        publication_state: Some("active_probationary"),
        routed_count: 4,
        executed_count: 3,
        positive_count: 0,
        negative_pending_count: 1,
        negative_upheld_count: 1,
        ineffective_count: 1,
        harmful_count: 1,
        quarantined_contexts: 1,
        latest_negative_seq: 25,
    };
    let active_procs: BTreeMap<_, _> = [(
        proc1.procedure_id,
        ActiveRepoProcedure {
            revision: proc1.clone(),
            seq: 5,
            usage: Some(usage),
        },
    )]
    .into_iter()
    .collect();

    // Even with zero digests and a single isolated procedure, new negative feedback surfaces it.
    let calls = active::prepare_active_calls(
        &facts,
        &view,
        &active_procs,
        &BTreeMap::new(),
        repo,
        10,
        4,
        None,
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].input.items.len(), 1);
    let item_usage = calls[0].input.items[0]
        .usage
        .as_ref()
        .expect("usage telemetry populated");
    assert_eq!(item_usage.publication_state, Some("active_probationary"));
    assert_eq!(item_usage.routed_count, 4);
    assert_eq!(item_usage.harmful_count, 1);
    assert_eq!(item_usage.quarantined_contexts, 1);

    // Once last_run_seq catches up past latest_negative_seq, it is not surfaced again on idle.
    let after = active::prepare_active_calls(
        &facts,
        &view,
        &active_procs,
        &BTreeMap::new(),
        repo,
        25,
        4,
        None,
    );
    assert!(after.is_empty());
}

#[test]
fn cleanup_merge_rejects_lossy_specifics_and_accepts_faithful_union() {
    let repo = RepositoryId::new_v7();
    let scope_atom = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let keeper = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Fact,
                scope_atom.clone(),
                "provider retry policy",
                "In crates/evertrace-engine/src/provider.rs trip cooldown on HTTP 429.",
            ),
        })),
        vec!["obs:010".into()],
        vec!["obs:010".into()],
        ProposalCreatedBy::Agent,
        1_000,
    );
    let loser = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Fact,
                scope_atom,
                "provider retry policy 402",
                "Trip provider_cooldown immediately on HTTP 402 with cap 1800 seconds.",
            ),
        })),
        vec!["obs:011".into()],
        vec!["obs:011".into()],
        ProposalCreatedBy::Agent,
        1_200,
    );
    let rows = vec![
        proposal_row(&keeper, Some(repo), 1),
        proposal_row(&loser, Some(repo), 2),
    ];
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 10, rows }).unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();
    let empty_digests = BTreeMap::new();
    let clusters = cluster::build_pending_clusters(
        &facts,
        &view,
        &BTreeMap::new(),
        &empty_digests,
        repo,
        0,
        6,
        None,
    );
    assert_eq!(clusters.len(), 1);
    let job = leased_deep_dream_job(repo, 999_999);
    let dreaming = DreamingConfig::default();
    let deletions = evertrace_store::ObjectDeletionCurrentView::default();
    let scope = EventScope::default();
    let ctx = cleanup::CleanupApplyCtx {
        snapshot: &facts,
        view: &view,
        deletions: &deletions,
        digests: &BTreeMap::new(),
        job: &job,
        dreaming: &dreaming,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 5_000,
    };

    let make_merge = |text: &str| DeepDreamCleanupOutput {
        decisions: vec![DeepDreamCleanupDecision {
            action: DeepDreamCleanupAction::Merge,
            proposal_id: keeper.proposal_id.to_string(),
            merged_proposal_ids: vec![loser.proposal_id.to_string()],
            refined_atom: Some(Box::new(DeepDreamRefinedAtom {
                atom_kind: AtomKind::Fact,
                value: ProviderAtomValue {
                    text: text.into(),
                    subject: "provider retry policy".into(),
                    predicate: "requires".into(),
                    object: None,
                    qualifiers: Vec::new(),
                },
                applicability_expr: None,
            })),
            refined_procedure: None,
            defer_waiting_on: None,
            auto_accept_recommended: false,
            reason: None,
        }],
    };

    // Dropping 402 / 1800 / provider_cooldown / path must reject the merge and NOT cache a negative pair.
    let mut run = cleanup::CleanupRunState::default();
    let (lossy_ev, lossy_cnt) = cleanup::apply_cleanup_decisions(
        &ctx,
        &clusters[0],
        make_merge("Trip cooldown on rate limit errors in provider."),
        &mut run,
    )
    .unwrap();
    assert_eq!(lossy_cnt, 0);
    assert!(lossy_ev.is_empty());
    assert!(run.negative_pairs.is_empty());

    // Preserving all specifics from both proposals passes cleanly.
    let (ok_ev, ok_cnt) = cleanup::apply_cleanup_decisions(
        &ctx,
        &clusters[0],
        make_merge(
            "In crates/evertrace-engine/src/provider.rs trip provider_cooldown on HTTP 429 and 402 up to 1800 seconds.",
        ),
        &mut run,
    )
    .unwrap();
    assert_eq!(ok_cnt, 1);
    assert_eq!(ok_ev.len(), 2);
}

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "evertrace-deep-dream-test-{}",
            RevisionId::new_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deferred_proposal_revives_on_matching_new_digest_with_recurrence_count() {
    let repo = RepositoryId::new_v7();
    let scope_atom = AtomScope::Repository {
        repository_instance_id: repo,
    };
    let initial = build_proposal(
        None,
        ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
            draft: sample_atom_draft(
                AtomKind::Fact,
                scope_atom,
                "zvec index lock retry",
                "Retry zvec_writer lock acquisition with jittered backoff when busy.",
            ),
        })),
        vec!["obs:001".into()],
        vec!["obs:001".into()],
        ProposalCreatedBy::Agent,
        1_000,
    );
    let mut deferred = initial.clone();
    deferred.proposal_revision_id = RevisionId::new_v7();
    deferred.parent_proposal_revision_id = Some(initial.proposal_revision_id);
    deferred.status = ProposalStatus::Deferred;
    deferred.waiting_on = vec![ProposalWaitingOn::NewEvidence];
    deferred.created_at_us = 2_000;
    deferred.reviewed_at_us = Some(2_000);
    deferred.review_reason = Some(KIND.into());

    let mut new_digest = make_digest(repo, vec!["obs:002".into()], 8_000);
    new_digest.application.key_insight =
        Some("zvec_writer lock acquisition needs jittered backoff retry when busy".into());
    let mut digests = BTreeMap::new();
    digests.insert(new_digest.semantic_digest_id, (new_digest.clone(), 20));

    let mut init_row = proposal_row(&initial, Some(repo), 3);
    init_row.row_id = format!("object:semantic:rev:{}", initial.proposal_revision_id);
    let mut def_row = proposal_row(&deferred, Some(repo), 5);
    def_row.row_id = format!("object:semantic:rev:{}", deferred.proposal_revision_id);
    let rows = vec![init_row, def_row, digest_row(&new_digest, 20)];
    let facts = CurrentFacts::try_from(ProjectionSnapshot { frontier: 25, rows }).unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();

    let dir = TempDirGuard::new();
    let vitality = evertrace_store::VitalityStore::open(&dir.0, (1, 1), 25).unwrap();
    vitality
        .record_proposal_recurrence(
            deferred.proposal_id.to_string(),
            deferred.proposal_revision_id.to_string(),
            3_000,
        )
        .unwrap();

    // Even with last_run_seq = 10 > proposal seq (5), matching new digest at seq 20 revives it.
    let clusters = cluster::build_pending_clusters(
        &facts,
        &view,
        &BTreeMap::new(),
        &digests,
        repo,
        10,
        4,
        Some(&vitality),
    );
    assert_eq!(clusters.len(), 1);
    assert_eq!(
        clusters[0].members[0].recurred_digest_refs,
        vec![new_digest.semantic_digest_id.to_string()]
    );

    let call = cleanup::prepare_cleanup_call(
        &facts,
        &view,
        &BTreeMap::new(),
        &digests,
        &clusters[0],
        repo,
        false,
        Some(&vitality),
    );
    assert_eq!(call.input.proposals[0].recurrence_count, 2);

    let job = leased_deep_dream_job(repo, 999_999);
    let dreaming = DreamingConfig::default();
    let deletions = evertrace_store::ObjectDeletionCurrentView::default();
    let scope = EventScope::default();
    let ctx = cleanup::CleanupApplyCtx {
        snapshot: &facts,
        view: &view,
        deletions: &deletions,
        digests: &digests,
        job: &job,
        dreaming: &dreaming,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 9_000,
    };
    let keep = DeepDreamCleanupOutput {
        decisions: vec![DeepDreamCleanupDecision {
            action: DeepDreamCleanupAction::Keep,
            proposal_id: deferred.proposal_id.to_string(),
            merged_proposal_ids: Vec::new(),
            refined_atom: None,
            refined_procedure: None,
            defer_waiting_on: None,
            auto_accept_recommended: false,
            reason: None,
        }],
    };
    let mut run = cleanup::CleanupRunState::default();
    let (events, applied) =
        cleanup::apply_cleanup_decisions(&ctx, &clusters[0], keep, &mut run).unwrap();
    assert_eq!(applied, 1);
    assert!(run.ignored_proposals.is_empty());
    assert_eq!(run.revived_proposals.len(), 1);
    let JournalPayload::RevisionProposalRecorded(revived) = &events[0].payload else {
        panic!("expected revived RevisionProposalRecorded");
    };
    assert_eq!(revived.status, ProposalStatus::Pending);
    assert!(revived.waiting_on.is_empty());
    assert!(revived.reviewed_at_us.is_none());
    assert!(
        revived
            .evidence_refs
            .contains(&new_digest.semantic_digest_id.to_string())
    );
}

#[test]
fn negative_pair_cache_suppresses_reclustering_and_invalidates_on_revision_change() {
    let repo = RepositoryId::new_v7();
    let make_atom = |subject: &str, text: &str| evertrace_domain::semantic::Atom {
        atom_id: AtomId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        accepted_proposal_id: None,
        accepted_proposal_revision_id: None,
        kind: AtomKind::Fact,
        lifecycle_status: evertrace_domain::semantic::AtomLifecycleStatus::Active,
        epistemic_status: EpistemicStatus::Unverified,
        authority: AtomAuthority::AgentInferred,
        value: AtomValue {
            text: text.into(),
            subject: subject.into(),
            predicate: "requires".into(),
            object: None,
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        },
        scope: AtomScope::Repository {
            repository_instance_id: repo,
        },
        condition_ir_version: 1,
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: 1_000,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        user_authorization_provenance: None,
        policy_authority_provenance: None,
        source_observation_refs: Vec::new(),
        evidence_refs: vec!["obs:001".into()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
        created_at_us: 1_000,
    };
    let atom_row = |atom: &evertrace_domain::semantic::Atom, seq: u64| ObjectRow {
        row_id: format!("object:atom:{}", atom.revision_id),
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Atom),
        object_kind: Some("atom_revision".into()),
        object_id: Some(atom.atom_id.to_string()),
        current_revision_id: Some(atom.revision_id.to_string()),
        repository_id: Some(repo.to_string()),
        source_event_seq: seq,
        projection_generation: 1,
        payload_json: Some(
            JournalPayload::AtomRecorded(Box::new(atom.clone()))
                .canonical_json()
                .unwrap()
                .into(),
        ),
        ..ObjectRow::default()
    };

    let a1 = make_atom(
        "sqlite journal wal checkpoint",
        "Run sqlite wal checkpoint in crates/evertrace-store/src/sqlite.rs on idle.",
    );
    let a2 = make_atom(
        "sqlite journal wal busy timeout",
        "Set sqlite wal busy timeout in crates/evertrace-store/src/sqlite.rs to 2000ms.",
    );
    let mut unrelated_digest = make_digest(repo, vec!["obs:099".into()], 9_000);
    unrelated_digest.application.key_insight = Some("unrelated ui layout fix".into());
    let mut digests = BTreeMap::new();
    digests.insert(
        unrelated_digest.semantic_digest_id,
        (unrelated_digest.clone(), 20),
    );

    let facts = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 25,
        rows: vec![
            atom_row(&a1, 1),
            atom_row(&a2, 2),
            digest_row(&unrelated_digest, 20),
        ],
    })
    .unwrap();
    let view = SemanticCurrentView::from_rows(facts.frontier(), facts.other_rows()).unwrap();

    let dir = TempDirGuard::new();
    let vitality = evertrace_store::VitalityStore::open(&dir.0, (1, 1), 25).unwrap();

    let calls = active::prepare_active_calls(
        &facts,
        &view,
        &BTreeMap::new(),
        &digests,
        repo,
        10,
        4,
        Some(&vitality),
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].input.items.len(), 2);

    // LLM evaluates the overlapping pair and leaves both untouched -> records negative pair.
    let job = leased_deep_dream_job(repo, 999_999);
    let scope = EventScope::default();
    let ctx = active::ActiveApplyCtx {
        snapshot: &facts,
        view: &view,
        active_procs: &BTreeMap::new(),
        digests: &digests,
        job: &job,
        repo_id: repo,
        scope: &scope,
        occurred_at_us: 10_000,
    };
    let mut active_run = active::ActiveRunState::default();
    let (ev, cnt) = active::apply_active_ops(
        &ctx,
        &calls[0].cluster,
        DeepDreamActiveInspectOutput { ops: Vec::new() },
        &mut active_run,
    )
    .unwrap();
    assert_eq!(cnt, 0);
    assert!(ev.is_empty());
    assert_eq!(active_run.negative_pairs.len(), 1);
    vitality
        .record_negative_pairs(active_run.negative_pairs, 10_000)
        .unwrap();

    // Subsequent run with the same revisions skips re-auditing the cached negative pair.
    let cached_calls = active::prepare_active_calls(
        &facts,
        &view,
        &BTreeMap::new(),
        &digests,
        repo,
        10,
        4,
        Some(&vitality),
    );
    assert!(cached_calls.is_empty());

    // Updating one atom's revision automatically invalidates the negative pair.
    let mut a1_v2 = a1.clone();
    a1_v2.parent_revision_id = Some(a1.revision_id);
    a1_v2.revision_id = RevisionId::new_v7();
    a1_v2.created_at_us = 2_000;
    a1_v2.value.text =
        "Run sqlite wal checkpoint in crates/evertrace-store/src/sqlite.rs on idle and shutdown."
            .into();
    a1_v2.accepted_proposal_id = Some(RevisionProposalId::new_v7());
    a1_v2.accepted_proposal_revision_id = Some(RevisionId::new_v7());
    a1.validate_successor(&a1_v2).unwrap();
    let facts2 = CurrentFacts::try_from(ProjectionSnapshot {
        frontier: 30,
        rows: vec![
            atom_row(&a1, 1),
            atom_row(&a2, 2),
            digest_row(&unrelated_digest, 20),
            atom_row(&a1_v2, 28),
        ],
    })
    .unwrap();
    let view2 = SemanticCurrentView::from_rows(facts2.frontier(), facts2.other_rows()).unwrap();
    let invalidated_calls = active::prepare_active_calls(
        &facts2,
        &view2,
        &BTreeMap::new(),
        &digests,
        repo,
        10,
        4,
        Some(&vitality),
    );
    assert_eq!(invalidated_calls.len(), 1);
    assert_eq!(invalidated_calls[0].input.items.len(), 2);
}
