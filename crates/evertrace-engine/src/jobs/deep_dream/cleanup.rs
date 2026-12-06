use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    config::DreamingConfig,
    evidence::{ContentTrust, SourceRole},
    ids::{
        AtomId, ProcedureId, RepositoryId, ResultEvidenceId, RevisionProposalId, SemanticDigestId,
        SourceObservationId, SourceReceiptId, WorkArtifactId,
    },
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, Atom, AtomAuthority, AtomLifecycleStatus, AtomProposalPayload,
        AtomScope, EpistemicStatus, EvidenceCompleteness, ProcedureProposalPayload,
        ProposalAcceptance, ProposalAcceptanceAuthority, ProposalCreatedBy, ProposalEligibility,
        ProposalOperation, ProposalPayload, ProposalStatus, ProposalTargetKind, ProposalWaitingOn,
        RevisionProposal, SemanticDigest, SemanticDigestStatus, VerifierStatus,
    },
    work::ArtifactPayloadStatus,
};
use evertrace_store::{
    DurableJob, EventScope, JournalEventDraft, JournalPayload, ObjectDeletionCandidateAdmission,
    ObjectDeletionCurrentView, SemanticCurrentView, projections::CurrentFacts,
};

use super::super::asset_extraction::{
    reconcile::{
        MAX_DOMAIN_REFS, atom_scope_repo, atom_search_text, build_pending_reconcile_successor,
        feature_set, lexical_similarity, merge_bounded_refs,
    },
    system_event,
};
use super::cluster::{PendingCluster, PendingMember};
use super::{
    ActiveRepoProcedure, KIND, MAX_ACTIVE_CONTEXT_ITEMS, build_refined_atom_draft,
    build_refined_procedure_draft, collect_digest_direct_obs_refs,
    collect_grounded_digests_and_snippets, collect_suppressed_obs_refs, deep_dream_atom_conflicts,
    deletion_admission_for_refs, digest_has_suppressed_direct_ref, format_review_reason,
    procedure_content_from_draft, procedure_search_text,
};
use crate::{
    provider::{
        DeepDreamActiveContextItem, DeepDreamCleanupAction, DeepDreamCleanupInput,
        DeepDreamCleanupOutput, DeepDreamDeferReason, DeepDreamPendingProposalItem,
    },
    semantic::SemanticServiceError,
};

pub(super) struct PreparedCleanupCall {
    pub input: DeepDreamCleanupInput,
    pub obs_refs: Vec<String>,
}

pub(super) struct CleanupApplyCtx<'a> {
    pub snapshot: &'a CurrentFacts,
    pub view: &'a SemanticCurrentView,
    pub deletions: &'a ObjectDeletionCurrentView,
    pub digests: &'a BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    pub job: &'a DurableJob,
    pub dreaming: &'a DreamingConfig,
    pub repo_id: RepositoryId,
    pub scope: &'a EventScope,
    pub occurred_at_us: i64,
}

fn pending_member_to_prompt(member: &PendingMember) -> DeepDreamPendingProposalItem {
    let p = &member.proposal;
    let operation = format!("{:?}", p.operation).to_ascii_lowercase();
    match &p.payload {
        ProposalPayload::Atom(pl) => {
            let (title, predicate, text) = match pl.as_ref() {
                AtomProposalPayload::Create { draft }
                | AtomProposalPayload::Replace { draft }
                | AtomProposalPayload::Merge { draft, .. }
                | AtomProposalPayload::Reclassify { draft } => (
                    draft.value.subject.clone(),
                    Some(draft.value.predicate.clone()),
                    draft.value.text.clone(),
                ),
                AtomProposalPayload::Deprecate { reason } => {
                    ("deprecate".to_owned(), None, reason.clone())
                }
                AtomProposalPayload::Split { .. } => ("split".to_owned(), None, String::new()),
            };
            DeepDreamPendingProposalItem {
                proposal_id: p.proposal_id.to_string(),
                target_kind: "atom",
                operation,
                scope: member.scope.label(),
                kind: member.kind_label.clone(),
                title,
                predicate,
                text,
                procedure: None,
                evidence_refs: p.evidence_refs.clone(),
                source_cohort_refs: p.source_cohort_refs.clone(),
                created_at_us: p.created_at_us,
                previously_audited: member.audited_unchanged,
            }
        }
        ProposalPayload::Procedure(pl) => {
            let (title, text, procedure) = if let Some(draft) = pl.draft() {
                (
                    draft.title.clone(),
                    draft.summary.clone(),
                    Some(procedure_content_from_draft(draft)),
                )
            } else {
                let reason = match pl.as_ref() {
                    ProcedureProposalPayload::Deprecate { reason } => reason.clone(),
                    _ => String::new(),
                };
                ("deprecate".to_owned(), reason, None)
            };
            DeepDreamPendingProposalItem {
                proposal_id: p.proposal_id.to_string(),
                target_kind: "procedure",
                operation,
                scope: member.scope.label(),
                kind: member.kind_label.clone(),
                title,
                predicate: None,
                text,
                procedure,
                evidence_refs: p.evidence_refs.clone(),
                source_cohort_refs: p.source_cohort_refs.clone(),
                created_at_us: p.created_at_us,
                previously_audited: member.audited_unchanged,
            }
        }
        _ => unreachable!(),
    }
}

pub(super) fn prepare_cleanup_call(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    active_procs: &BTreeMap<ProcedureId, ActiveRepoProcedure>,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    cluster: &PendingCluster,
    repo_id: RepositoryId,
    auto_accept_allowed: bool,
) -> PreparedCleanupCall {
    let mut cluster_features = BTreeSet::new();
    let mut cited_refs = BTreeSet::new();
    for member in &cluster.members {
        cluster_features.extend(member.features.iter().cloned());
        cited_refs.extend(member.refs.iter().cloned());
    }

    let (digest_summaries, snippets, obs_refs) = collect_grounded_digests_and_snippets(
        snapshot,
        digests,
        &cited_refs,
        &cluster_features,
        repo_id,
    );

    let target_kind_str = match cluster.target_kind {
        ProposalTargetKind::Atom => "atom",
        ProposalTargetKind::Procedure => "procedure",
        _ => "atom",
    };

    let mut related_scored: Vec<(f64, i64, DeepDreamActiveContextItem)> = Vec::new();
    match cluster.target_kind {
        ProposalTargetKind::Atom => {
            for atom in view.atoms.values() {
                if atom.lifecycle_status != AtomLifecycleStatus::Active
                    || atom_scope_repo(&atom.scope) != Some(repo_id)
                {
                    continue;
                }
                let sim = lexical_similarity(
                    &cluster_features,
                    &feature_set(&atom_search_text(&atom.value)),
                );
                if sim >= 0.12 || atom.kind.is_normative() {
                    related_scored.push((
                        sim,
                        atom.created_at_us,
                        DeepDreamActiveContextItem {
                            id: atom.atom_id.to_string(),
                            target_kind: "atom",
                            kind: format!("{:?}", atom.kind).to_ascii_lowercase(),
                            title: atom.value.subject.clone(),
                            predicate: Some(atom.value.predicate.clone()),
                            text: atom.value.text.clone(),
                            created_at_us: atom.created_at_us,
                        },
                    ));
                }
            }
        }
        ProposalTargetKind::Procedure => {
            for active in active_procs.values() {
                let draft = &active.revision.draft;
                let sim = lexical_similarity(
                    &cluster_features,
                    &feature_set(&procedure_search_text(draft)),
                );
                if sim >= 0.10 {
                    related_scored.push((
                        sim,
                        active.revision.created_at_us,
                        DeepDreamActiveContextItem {
                            id: active.revision.procedure_id.to_string(),
                            target_kind: "procedure",
                            kind: format!("{:?}", draft.kind).to_ascii_lowercase(),
                            title: draft.title.clone(),
                            predicate: None,
                            text: draft.summary.clone(),
                            created_at_us: active.revision.created_at_us,
                        },
                    ));
                }
            }
        }
        _ => {}
    }
    related_scored.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    related_scored.truncate(MAX_ACTIVE_CONTEXT_ITEMS);

    let has_descriptive_atom = cluster.target_kind == ProposalTargetKind::Atom
        && cluster.members.iter().any(|m| {
            m.proposal.operation == ProposalOperation::Create
                && matches!(
                    &m.proposal.payload,
                    ProposalPayload::Atom(pl)
                        if matches!(
                            pl.as_ref(),
                            AtomProposalPayload::Create { draft } if draft.kind.is_descriptive()
                        )
                )
        });

    PreparedCleanupCall {
        input: DeepDreamCleanupInput {
            target_kind: target_kind_str,
            proposals: cluster
                .members
                .iter()
                .map(pending_member_to_prompt)
                .collect(),
            related_active: related_scored
                .into_iter()
                .map(|(_, _, item)| item)
                .collect(),
            digests: digest_summaries,
            evidence_snippets: snippets,
            auto_accept_allowed: auto_accept_allowed && has_descriptive_atom,
        },
        obs_refs,
    }
}

fn build_status_transition(
    existing: &RevisionProposal,
    status: ProposalStatus,
    waiting_on: Vec<ProposalWaitingOn>,
    reason: String,
    occurred_at_us: i64,
) -> Option<RevisionProposal> {
    if !existing.status.is_open()
        || existing.created_by != ProposalCreatedBy::Agent
        || occurred_at_us < existing.created_at_us
    {
        return None;
    }
    let mut next = existing.clone();
    next.proposal_revision_id = RevisionId::new_v7();
    next.parent_proposal_revision_id = Some(existing.proposal_revision_id);
    next.status = status;
    next.waiting_on = waiting_on;
    next.review_reason = Some(reason);
    next.acceptance = None;
    next.created_at_us = occurred_at_us;
    next.reviewed_at_us = Some(occurred_at_us);
    existing.validate_successor(&next).ok()?;
    Some(next)
}

fn build_refined_payload(
    existing: &RevisionProposal,
    decision: &crate::provider::DeepDreamCleanupDecision,
    extra_draft_refs: &[String],
) -> Option<ProposalPayload> {
    match &existing.payload {
        ProposalPayload::Atom(pl) => {
            let base = match pl.as_ref() {
                AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft } => {
                    draft
                }
                _ => return None,
            };
            let merged_refs =
                merge_bounded_refs(&base.evidence_refs, extra_draft_refs, MAX_DOMAIN_REFS);
            let next_draft = if let Some(refined) = decision.refined_atom.as_deref() {
                build_refined_atom_draft(base, refined, merged_refs)?
            } else {
                let mut draft = base.clone();
                draft.evidence_refs = merged_refs;
                draft.validate_unprivileged().ok()?;
                draft
            };
            let payload = match pl.as_ref() {
                AtomProposalPayload::Create { .. } => {
                    AtomProposalPayload::Create { draft: next_draft }
                }
                AtomProposalPayload::Replace { .. } => {
                    AtomProposalPayload::Replace { draft: next_draft }
                }
                _ => return None,
            };
            Some(ProposalPayload::Atom(Box::new(payload)))
        }
        ProposalPayload::Procedure(pl) => {
            let base = match pl.as_ref() {
                ProcedureProposalPayload::Create { draft }
                | ProcedureProposalPayload::Replace { draft } => draft,
                _ => return None,
            };
            let merged_refs =
                merge_bounded_refs(&base.evidence_refs, extra_draft_refs, MAX_DOMAIN_REFS);
            let next_draft = if let Some(refined) = decision.refined_procedure.as_deref() {
                build_refined_procedure_draft(base, refined, merged_refs)?
            } else {
                let mut draft = base.clone();
                draft.evidence_refs = merged_refs;
                draft.validate().ok()?;
                draft
            };
            let payload = match pl.as_ref() {
                ProcedureProposalPayload::Create { .. } => {
                    ProcedureProposalPayload::Create { draft: next_draft }
                }
                ProcedureProposalPayload::Replace { .. } => {
                    ProcedureProposalPayload::Replace { draft: next_draft }
                }
                _ => return None,
            };
            Some(ProposalPayload::Procedure(Box::new(payload)))
        }
        _ => None,
    }
}

fn payload_is_normative_atom(payload: &ProposalPayload) -> bool {
    matches!(
        payload,
        ProposalPayload::Atom(pl)
            if matches!(
                pl.as_ref(),
                AtomProposalPayload::Create { draft }
                    | AtomProposalPayload::Replace { draft }
                    | AtomProposalPayload::Merge { draft, .. }
                    | AtomProposalPayload::Reclassify { draft }
                    if draft.kind.is_normative()
            )
    )
}

pub(super) fn collect_corroborating_refs(
    ctx: &CleanupApplyCtx<'_>,
    proposal: &RevisionProposal,
    atom_evidence_refs: &[String],
    atom_obs_refs: &[SourceObservationId],
) -> Option<Vec<String>> {
    let mut candidate_refs: BTreeSet<String> = proposal
        .evidence_refs
        .iter()
        .chain(&proposal.source_cohort_refs)
        .chain(atom_evidence_refs)
        .cloned()
        .collect();
    for obs_id in atom_obs_refs {
        candidate_refs.insert(obs_id.to_string());
    }

    let deleted_exact: BTreeSet<RevisionId> = ctx
        .deletions
        .events
        .values()
        .flat_map(|ev| ev.exact_revision_ids.iter().copied())
        .collect();
    let has_deletions = !ctx.deletions.events.is_empty();

    let mut obs_to_check: BTreeSet<String> = candidate_refs
        .iter()
        .filter(|r| SourceObservationId::from_str(r).is_ok())
        .cloned()
        .collect();
    for r in &candidate_refs {
        if let Ok(digest_id) = SemanticDigestId::from_str(r)
            && let Some((digest, _)) = ctx.digests.get(&digest_id)
        {
            collect_digest_direct_obs_refs(ctx.snapshot, digest, &mut obs_to_check);
        }
    }
    let obs_check_vec: Vec<String> = obs_to_check.into_iter().collect();
    let suppressed_obs = collect_suppressed_obs_refs(ctx.snapshot, &obs_check_vec);

    let mut valid_digests: BTreeSet<String> = BTreeSet::new();
    let mut sessions_to_obs: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for reference in &candidate_refs {
        if let Ok(digest_id) = SemanticDigestId::from_str(reference) {
            let Some((digest, _)) = ctx.digests.get(&digest_id) else {
                continue;
            };
            if digest.status == SemanticDigestStatus::RejectedInvalid
                || digest.repository_id != Some(ctx.repo_id)
            {
                continue;
            }
            if !digest_has_suppressed_direct_ref(
                ctx.snapshot,
                digest,
                &suppressed_obs,
                &deleted_exact,
                has_deletions,
            ) {
                valid_digests.insert(reference.clone());
            }
        } else if let Ok(obs_id) = SourceObservationId::from_str(reference) {
            if suppressed_obs.contains(reference.as_str()) {
                continue;
            }
            let Some((obs, _)) = ctx.snapshot.source_observation(obs_id) else {
                continue;
            };
            let Some((receipt, _)) = ctx.snapshot.source_receipt(obs.source_receipt_ref) else {
                continue;
            };
            if receipt.repository_instance_id != Some(ctx.repo_id) {
                continue;
            }
            let session_key = if receipt.source_session_ref.is_empty() {
                receipt.source_instance_id.as_str().to_owned()
            } else {
                receipt.source_session_ref.clone()
            };
            sessions_to_obs
                .entry(session_key)
                .or_default()
                .push(reference.clone());
        }
    }

    if valid_digests.len() >= 2 {
        let mut refs: Vec<String> = valid_digests.into_iter().collect();
        refs.truncate(MAX_DOMAIN_REFS);
        return Some(refs);
    }
    if sessions_to_obs.len() >= 2 {
        let mut refs: Vec<String> = sessions_to_obs
            .into_values()
            .filter_map(|mut obs| {
                obs.sort();
                obs.into_iter().next()
            })
            .collect();
        refs.sort();
        refs.dedup();
        refs.truncate(MAX_DOMAIN_REFS);
        if refs.len() >= 2 {
            return Some(refs);
        }
    }
    None
}

fn evidence_exists_in_snapshot(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    reference: &str,
) -> bool {
    SourceReceiptId::from_str(reference).is_ok_and(|id| snapshot.source_receipt(id).is_some())
        || SourceObservationId::from_str(reference)
            .is_ok_and(|id| snapshot.source_observation(id).is_some())
        || SemanticDigestId::from_str(reference).is_ok_and(|id| digests.contains_key(&id))
        || RevisionId::from_str(reference).is_ok_and(|id| view.atom_revisions.contains_key(&id))
        || ResultEvidenceId::from_str(reference).is_ok_and(|_| {
            snapshot.other_rows().iter().any(|row| {
                row.object_kind.as_deref() == Some("result_evidence")
                    && row.object_id.as_deref() == Some(reference)
            })
        })
        || WorkArtifactId::from_str(reference).is_ok_and(|_| {
            snapshot.other_rows().iter().any(|row| {
                row.object_kind.as_deref() == Some("work_artifact")
                    && row.object_id.as_deref() == Some(reference)
            })
        })
}

fn objective_evidence_exists_in_snapshot(snapshot: &CurrentFacts, reference: &str) -> bool {
    let obs_is_objective = |obs_id: SourceObservationId| -> bool {
        snapshot.source_observation(obs_id).is_some_and(|(obs, _)| {
            matches!(obs.source_role, SourceRole::Tool | SourceRole::Host)
                && obs.content_trust == ContentTrust::Observed
        })
    };
    SourceReceiptId::from_str(reference).is_ok_and(|id| {
        snapshot
            .source_receipt(id)
            .is_some_and(|(receipt, _)| obs_is_objective(receipt.source_observation_id))
    }) || SourceObservationId::from_str(reference).is_ok_and(obs_is_objective)
        || ResultEvidenceId::from_str(reference).is_ok_and(|_| {
            snapshot.other_rows().iter().any(|row| {
                row.object_kind.as_deref() == Some("result_evidence")
                    && row.object_id.as_deref() == Some(reference)
                    && row
                        .payload_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
                        .is_some_and(|payload| {
                            matches!(
                                payload,
                                JournalPayload::ResultEvidenceRecorded(result)
                                    if result.completeness == EvidenceCompleteness::Complete
                                        && result.verifier_receipt.as_ref().is_some_and(
                                            |r| r.status == VerifierStatus::Passed
                                        )
                            )
                        })
            })
        })
        || WorkArtifactId::from_str(reference).is_ok_and(|_| {
            snapshot.other_rows().iter().any(|row| {
                row.object_kind.as_deref() == Some("work_artifact")
                    && row.object_id.as_deref() == Some(reference)
                    && row
                        .payload_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok())
                        .is_some_and(|payload| {
                            matches!(
                                payload,
                                JournalPayload::WorkArtifactRecorded(artifact)
                                    if artifact.revision.payload_status
                                        == ArtifactPayloadStatus::Available
                            )
                        })
            })
        })
}

pub(super) fn try_auto_accept_descriptive(
    ctx: &CleanupApplyCtx<'_>,
    proposal: &RevisionProposal,
    accepted_atoms_in_run: &mut Vec<Atom>,
) -> Result<Option<Vec<JournalEventDraft>>, SemanticServiceError> {
    if !ctx.dreaming.deep_auto_accept_descriptive {
        return Ok(None);
    }
    if ctx
        .job
        .lease_until_us
        .is_none_or(|end| ctx.occurred_at_us >= end)
        || ctx.occurred_at_us < proposal.created_at_us
    {
        return Ok(None);
    }
    if !proposal.status.is_open()
        || proposal.target_kind != ProposalTargetKind::Atom
        || proposal.operation != ProposalOperation::Create
        || proposal.target_id.is_some()
        || proposal.base_revision_id.is_some()
        || proposal.created_by != ProposalCreatedBy::Agent
    {
        return Ok(None);
    }
    let ProposalPayload::Atom(payload) = &proposal.payload else {
        return Ok(None);
    };
    let AtomProposalPayload::Create { draft } = payload.as_ref() else {
        return Ok(None);
    };
    if !draft
        .kind
        .is_valid_agent_inferred_descriptive_epistemic(draft.epistemic_status)
    {
        return Ok(None);
    }
    let scope_matches_repo = matches!(
        draft.scope,
        AtomScope::Repository {
            repository_instance_id,
        }
        | AtomScope::Worktree {
            repository_instance_id,
            ..
        } if repository_instance_id == ctx.repo_id
    );
    if !scope_matches_repo {
        return Ok(None);
    }
    // Mirror store validate_atom_relations pre-flight checks so we never abort the batch commit.
    if draft.source_observation_refs.iter().any(|obs_id| {
        ctx.snapshot
            .source_observation(*obs_id)
            .is_none_or(|(obs, _)| {
                ctx.snapshot
                    .source_receipt(obs.source_receipt_ref)
                    .is_none()
            })
    }) {
        return Ok(None);
    }
    if draft
        .evidence_refs
        .iter()
        .any(|r| !evidence_exists_in_snapshot(ctx.snapshot, ctx.view, ctx.digests, r))
    {
        return Ok(None);
    }
    if draft
        .supports_revision_refs
        .iter()
        .chain(&draft.supersedes_revision_refs)
        .chain(&draft.contradicts_revision_refs)
        .any(|rev| !ctx.view.atom_revisions.contains_key(rev))
    {
        return Ok(None);
    }
    let valid_proposal_refs: Vec<String> = proposal
        .evidence_refs
        .iter()
        .filter(|r| evidence_exists_in_snapshot(ctx.snapshot, ctx.view, ctx.digests, r))
        .cloned()
        .collect();
    let atom_evidence_refs =
        merge_bounded_refs(&draft.evidence_refs, &valid_proposal_refs, MAX_DOMAIN_REFS);
    if draft.source_observation_refs.is_empty() && atom_evidence_refs.is_empty() {
        return Ok(None);
    }
    if draft.epistemic_status == EpistemicStatus::Supported
        && !atom_evidence_refs
            .iter()
            .any(|r| objective_evidence_exists_in_snapshot(ctx.snapshot, r))
    {
        return Ok(None);
    }

    let mut all_refs: Vec<String> = proposal
        .evidence_refs
        .iter()
        .chain(&proposal.source_cohort_refs)
        .chain(&atom_evidence_refs)
        .cloned()
        .collect();
    for obs_id in &draft.source_observation_refs {
        all_refs.push(obs_id.to_string());
    }
    let admission = deletion_admission_for_refs(ctx.snapshot, &all_refs)?;
    if !matches!(
        admission.classify_proposal(proposal, None)?,
        ObjectDeletionCandidateAdmission::Clear
    ) {
        return Ok(None);
    }

    let Some(corroborating_refs) = collect_corroborating_refs(
        ctx,
        proposal,
        &atom_evidence_refs,
        &draft.source_observation_refs,
    ) else {
        return Ok(None);
    };

    if ctx
        .view
        .atoms
        .values()
        .chain(accepted_atoms_in_run.iter())
        .any(|existing| deep_dream_atom_conflicts(draft, existing))
    {
        return Ok(None);
    }

    let accepted_proposal_revision_id = RevisionId::new_v7();
    let atom = Atom {
        atom_id: AtomId::new_v7(),
        revision_id: RevisionId::new_v7(),
        parent_revision_id: None,
        accepted_proposal_id: Some(proposal.proposal_id),
        accepted_proposal_revision_id: Some(accepted_proposal_revision_id),
        kind: draft.kind,
        lifecycle_status: AtomLifecycleStatus::Active,
        epistemic_status: draft.epistemic_status,
        authority: AtomAuthority::AgentInferred,
        value: draft.value.clone(),
        scope: draft.scope.clone(),
        condition_ir_version: 1,
        applicability_expr: draft.applicability_expr.clone(),
        future_cue_lifecycle_exprs: draft.future_cue_lifecycle_exprs.clone(),
        validity_interval: draft.validity_interval.clone(),
        provenance: draft.provenance.clone(),
        user_authorization_provenance: None,
        policy_authority_provenance: None,
        source_observation_refs: draft.source_observation_refs.clone(),
        evidence_refs: atom_evidence_refs,
        supersedes_revision_refs: draft.supersedes_revision_refs.clone(),
        supports_revision_refs: draft.supports_revision_refs.clone(),
        contradicts_revision_refs: draft.contradicts_revision_refs.clone(),
        created_at_us: ctx.occurred_at_us,
    };
    if atom.validate().is_err() {
        return Ok(None);
    }
    let Ok(structure_hash) = atom.semantic_structure_hash() else {
        return Ok(None);
    };

    let mut accepted = proposal.clone();
    accepted.proposal_revision_id = accepted_proposal_revision_id;
    accepted.parent_proposal_revision_id = Some(proposal.proposal_revision_id);
    accepted.status = ProposalStatus::Accepted;
    accepted.eligibility = ProposalEligibility::AutoEligible;
    accepted.waiting_on.clear();
    accepted.review_reason = Some("automatic_acceptance".into());
    accepted.reviewed_at_us = Some(ctx.occurred_at_us);
    accepted.acceptance = Some(ProposalAcceptance {
        reviewer_identity: format!("deep_dream_v1:{}", ctx.job.job_id),
        acceptance_event_ref: ctx.job.job_id.to_string(),
        reviewed_proposal_revision_id: proposal.proposal_revision_id,
        reviewed_fingerprint: proposal.fingerprint,
        accepted_target: AcceptedProposalTarget::Atom {
            atom_id: atom.atom_id,
            atom_revision_id: atom.revision_id,
            structure_hash,
        },
        authority_basis: ProposalAcceptanceAuthority::DeepDreamDescriptive {
            job_id: ctx.job.job_id,
            corroborating_refs,
        },
        accepted_at_us: ctx.occurred_at_us,
    });
    if proposal.validate_successor(&accepted).is_err() {
        return Ok(None);
    }

    accepted_atoms_in_run.push(atom.clone());
    // Store requires RevisionProposalRecorded(Accepted) BEFORE AtomRecorded in the command.
    Ok(Some(vec![
        system_event(
            ctx.occurred_at_us,
            ctx.scope,
            ctx.job.config_hash,
            KIND,
            JournalPayload::RevisionProposalRecorded(Box::new(accepted)),
        ),
        system_event(
            ctx.occurred_at_us,
            ctx.scope,
            ctx.job.config_hash,
            KIND,
            JournalPayload::AtomRecorded(Box::new(atom)),
        ),
    ]))
}

pub(super) fn apply_cleanup_decisions(
    ctx: &CleanupApplyCtx<'_>,
    cluster: &PendingCluster,
    output: DeepDreamCleanupOutput,
    accepted_atoms_in_run: &mut Vec<Atom>,
) -> Result<(Vec<JournalEventDraft>, usize), SemanticServiceError> {
    let member_by_id: BTreeMap<RevisionProposalId, &PendingMember> = cluster
        .members
        .iter()
        .map(|m| (m.proposal.proposal_id, m))
        .collect();
    let mut handled: BTreeSet<RevisionProposalId> = BTreeSet::new();
    let mut events = Vec::new();
    let mut applied = 0_usize;

    let current_unchanged = |member: &PendingMember| -> Option<&RevisionProposal> {
        let live = ctx.view.proposals.get(&member.proposal.proposal_id)?;
        (live.proposal_revision_id == member.proposal.proposal_revision_id
            && live.status.is_open()
            && live.created_by == ProposalCreatedBy::Agent)
            .then_some(live)
    };

    for decision in output.decisions {
        let Ok(proposal_id) = RevisionProposalId::from_str(&decision.proposal_id) else {
            continue;
        };
        if handled.contains(&proposal_id) {
            continue;
        }
        let Some(member) = member_by_id.get(&proposal_id).copied() else {
            continue;
        };
        let Some(live) = current_unchanged(member) else {
            continue;
        };

        match decision.action {
            DeepDreamCleanupAction::Keep => {
                handled.insert(proposal_id);
                if decision.auto_accept_recommended
                    && let Some(mut accept_events) =
                        try_auto_accept_descriptive(ctx, live, accepted_atoms_in_run)?
                {
                    events.append(&mut accept_events);
                    applied = applied.saturating_add(1);
                }
            }
            DeepDreamCleanupAction::Refine => {
                let Some(updated_payload) = build_refined_payload(live, &decision, &[]) else {
                    continue;
                };
                let Some(mut next) = build_pending_reconcile_successor(
                    live,
                    Some(updated_payload),
                    &[],
                    &[],
                    ctx.occurred_at_us,
                    KIND,
                ) else {
                    continue;
                };
                let all_refs = merge_bounded_refs(
                    &next.evidence_refs,
                    &next.source_cohort_refs,
                    MAX_DOMAIN_REFS,
                );
                let admission = deletion_admission_for_refs(ctx.snapshot, &all_refs)?;
                let base_atom = next
                    .base_revision_id
                    .and_then(|id| ctx.view.atom_revisions.get(&id));
                match admission.classify_proposal(&next, base_atom)? {
                    ObjectDeletionCandidateAdmission::Clear => {}
                    ObjectDeletionCandidateAdmission::FixedSuppression => continue,
                    ObjectDeletionCandidateAdmission::HistoricalConflict { .. } => {
                        next.eligibility = ProposalEligibility::ManualRequired;
                    }
                }
                handled.insert(proposal_id);
                events.push(system_event(
                    ctx.occurred_at_us,
                    ctx.scope,
                    ctx.job.config_hash,
                    KIND,
                    JournalPayload::RevisionProposalRecorded(Box::new(next.clone())),
                ));
                applied = applied.saturating_add(1);
                if decision.auto_accept_recommended
                    && let Some(mut accept_events) =
                        try_auto_accept_descriptive(ctx, &next, accepted_atoms_in_run)?
                {
                    events.append(&mut accept_events);
                }
            }
            DeepDreamCleanupAction::Merge => {
                if cluster.members.len() < 2 {
                    continue;
                }
                let mut losers: Vec<(&PendingMember, &RevisionProposal)> = Vec::new();
                let mut seen_losers = BTreeSet::new();
                for raw_id in &decision.merged_proposal_ids {
                    let Ok(loser_id) = RevisionProposalId::from_str(raw_id) else {
                        continue;
                    };
                    if loser_id == proposal_id
                        || handled.contains(&loser_id)
                        || !seen_losers.insert(loser_id)
                    {
                        continue;
                    }
                    let Some(loser_member) = member_by_id.get(&loser_id).copied() else {
                        continue;
                    };
                    if loser_member.proposal.target_kind != live.target_kind
                        || !member.scope.contains(loser_member.scope)
                    {
                        continue;
                    }
                    if let Some(loser_live) = current_unchanged(loser_member) {
                        losers.push((loser_member, loser_live));
                    }
                }
                if losers.is_empty() {
                    continue;
                }
                let mut extra_evidence = Vec::new();
                let mut extra_cohort = Vec::new();
                let mut extra_draft_refs = Vec::new();
                let mut has_normative_loser = false;
                for (_, loser) in &losers {
                    if payload_is_normative_atom(&loser.payload) {
                        has_normative_loser = true;
                    }
                    extra_evidence.extend(loser.evidence_refs.iter().cloned());
                    extra_cohort.extend(loser.source_cohort_refs.iter().cloned());
                    match &loser.payload {
                        ProposalPayload::Atom(pl) => match pl.as_ref() {
                            AtomProposalPayload::Create { draft }
                            | AtomProposalPayload::Replace { draft }
                            | AtomProposalPayload::Merge { draft, .. }
                            | AtomProposalPayload::Reclassify { draft } => {
                                extra_draft_refs.extend(draft.evidence_refs.iter().cloned());
                            }
                            _ => {}
                        },
                        ProposalPayload::Procedure(pl) => {
                            if let Some(draft) = pl.draft() {
                                extra_draft_refs.extend(draft.evidence_refs.iter().cloned());
                            }
                        }
                        _ => {}
                    }
                }
                let Some(updated_payload) =
                    build_refined_payload(live, &decision, &extra_draft_refs)
                else {
                    continue;
                };
                if has_normative_loser && !payload_is_normative_atom(&updated_payload) {
                    continue;
                }
                let Some(mut next_keeper) = build_pending_reconcile_successor(
                    live,
                    Some(updated_payload),
                    &extra_evidence,
                    &extra_cohort,
                    ctx.occurred_at_us,
                    KIND,
                ) else {
                    continue;
                };
                let all_refs = merge_bounded_refs(
                    &next_keeper.evidence_refs,
                    &next_keeper.source_cohort_refs,
                    MAX_DOMAIN_REFS,
                );
                let admission = deletion_admission_for_refs(ctx.snapshot, &all_refs)?;
                let base_atom = next_keeper
                    .base_revision_id
                    .and_then(|id| ctx.view.atom_revisions.get(&id));
                match admission.classify_proposal(&next_keeper, base_atom)? {
                    ObjectDeletionCandidateAdmission::Clear => {}
                    ObjectDeletionCandidateAdmission::FixedSuppression => continue,
                    ObjectDeletionCandidateAdmission::HistoricalConflict { .. } => {
                        next_keeper.eligibility = ProposalEligibility::ManualRequired;
                    }
                }
                let mut superseded_losers = Vec::with_capacity(losers.len());
                for (_, loser_live) in &losers {
                    if let Some(sup) = build_status_transition(
                        loser_live,
                        ProposalStatus::Superseded,
                        Vec::new(),
                        "deep_dream_merged".to_owned(),
                        ctx.occurred_at_us,
                    ) {
                        superseded_losers.push(sup);
                    }
                }
                if superseded_losers.is_empty() {
                    continue;
                }
                handled.insert(proposal_id);
                for sup in &superseded_losers {
                    handled.insert(sup.proposal_id);
                }
                events.push(system_event(
                    ctx.occurred_at_us,
                    ctx.scope,
                    ctx.job.config_hash,
                    KIND,
                    JournalPayload::RevisionProposalRecorded(Box::new(next_keeper.clone())),
                ));
                for sup in superseded_losers {
                    events.push(system_event(
                        ctx.occurred_at_us,
                        ctx.scope,
                        ctx.job.config_hash,
                        KIND,
                        JournalPayload::RevisionProposalRecorded(Box::new(sup)),
                    ));
                }
                applied = applied.saturating_add(1);
                if decision.auto_accept_recommended
                    && let Some(mut accept_events) =
                        try_auto_accept_descriptive(ctx, &next_keeper, accepted_atoms_in_run)?
                {
                    events.append(&mut accept_events);
                }
            }
            DeepDreamCleanupAction::Reject => {
                let reason = format_review_reason(decision.reason.as_deref());
                let Some(next) = build_status_transition(
                    live,
                    ProposalStatus::Rejected,
                    Vec::new(),
                    reason,
                    ctx.occurred_at_us,
                ) else {
                    continue;
                };
                handled.insert(proposal_id);
                events.push(system_event(
                    ctx.occurred_at_us,
                    ctx.scope,
                    ctx.job.config_hash,
                    KIND,
                    JournalPayload::RevisionProposalRecorded(Box::new(next)),
                ));
                applied = applied.saturating_add(1);
            }
            DeepDreamCleanupAction::Defer => {
                let waiting_on = vec![match decision.defer_waiting_on {
                    Some(DeepDreamDeferReason::ConflictResolution) => {
                        ProposalWaitingOn::ConflictResolution
                    }
                    _ => ProposalWaitingOn::NewEvidence,
                }];
                let reason = format_review_reason(decision.reason.as_deref());
                let Some(next) = build_status_transition(
                    live,
                    ProposalStatus::Deferred,
                    waiting_on,
                    reason,
                    ctx.occurred_at_us,
                ) else {
                    continue;
                };
                handled.insert(proposal_id);
                events.push(system_event(
                    ctx.occurred_at_us,
                    ctx.scope,
                    ctx.job.config_hash,
                    KIND,
                    JournalPayload::RevisionProposalRecorded(Box::new(next)),
                ));
                applied = applied.saturating_add(1);
            }
        }
    }

    Ok((events, applied))
}
