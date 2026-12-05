use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    ids::{CommandId, RepositoryId, RevisionProposalId, SemanticDigestId},
    procedure::{ProcedureDraft, ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        Atom, AtomDraft, AtomKind, AtomLifecycleStatus, AtomProposalPayload, AtomScope, AtomValue,
        ProcedureProposalPayload, ProposalCreatedBy, ProposalEligibility, ProposalOperation,
        ProposalPayload, ProposalStatus, ProposalTargetId, ProposalTargetKind, RevisionProposal,
        SemanticDigest,
    },
};
use evertrace_store::{
    EventScope, JournalEventDraft, JournalPayload, ObjectDeletionCandidateAdmission,
    ObjectDeletionCandidateAdmissionView, SemanticCurrentView, projections::CurrentFacts,
};

use super::{KIND, system_event};
use crate::{
    provider::{
        AssetReconcileAction, AssetReconcileCandidate, AssetReconcileDraft, AssetReconcileOp,
    },
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
};

pub(super) const MAX_PROPOSAL_SOURCE_REFS: usize = 12;
pub(super) const FALLBACK_DIRECT_REFS: usize = 4;
const MAX_RECONCILE_CANDIDATES: usize = 6;
pub(super) const MIN_CANDIDATE_SIMILARITY: f64 = 0.12;
const HIGH_SIMILARITY_FALLBACK_SKIP: f64 = 0.55;
const INTRA_BATCH_DUPLICATE_SIMILARITY: f64 = 0.72;
const MAX_DOMAIN_REFS: usize = 256;

#[derive(Clone, Debug)]
pub(super) enum PreparedDraft {
    Atom {
        draft: Box<AtomDraft>,
        source_refs: Vec<String>,
    },
    Procedure {
        draft: Box<ProcedureDraft>,
        source_refs: Vec<String>,
    },
}

impl PreparedDraft {
    pub(super) fn asset_kind(&self) -> &'static str {
        match self {
            Self::Atom { .. } => "atom",
            Self::Procedure { .. } => "procedure",
        }
    }

    pub(super) fn source_refs(&self) -> &[String] {
        match self {
            Self::Atom { source_refs, .. } | Self::Procedure { source_refs, .. } => source_refs,
        }
    }

    fn search_text(&self) -> String {
        match self {
            Self::Atom { draft, .. } => atom_search_text(&draft.value),
            Self::Procedure { draft, .. } => procedure_search_text(draft),
        }
    }

    pub(super) fn to_reconcile_draft(
        &self,
        idx: usize,
        episode_time_us: i64,
    ) -> AssetReconcileDraft {
        match self {
            Self::Atom { draft, .. } => AssetReconcileDraft {
                draft_idx: idx,
                asset_kind: "atom",
                kind: format!("{:?}", draft.kind).to_ascii_lowercase(),
                title: draft.value.subject.clone(),
                predicate: Some(draft.value.predicate.clone()),
                text: draft.value.text.clone(),
                episode_time_us,
            },
            Self::Procedure { draft, .. } => AssetReconcileDraft {
                draft_idx: idx,
                asset_kind: "procedure",
                kind: format!("{:?}", draft.kind).to_ascii_lowercase(),
                title: draft.title.clone(),
                predicate: None,
                text: format!(
                    "{} | steps: {}",
                    draft.summary,
                    draft.actions.stages.join("; ")
                ),
                episode_time_us,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum CandidateTarget {
    ActiveAtom(Box<Atom>),
    ActiveProcedure(Box<ProcedureRevision>),
    PendingProposal(Box<RevisionProposal>),
}

#[derive(Clone, Debug)]
pub(super) struct CandidateEntry {
    pub(super) candidate_id: String,
    pub(super) source: &'static str,
    pub(super) asset_kind: &'static str,
    pub(super) kind: String,
    pub(super) title: String,
    pub(super) text: String,
    pub(super) created_at_us: i64,
    pub(super) features: BTreeSet<String>,
    pub(super) target: CandidateTarget,
}

impl CandidateEntry {
    pub(super) fn to_reconcile_candidate(&self) -> AssetReconcileCandidate {
        AssetReconcileCandidate {
            candidate_id: self.candidate_id.clone(),
            source: self.source,
            asset_kind: self.asset_kind,
            kind: self.kind.clone(),
            title: self.title.clone(),
            text: self.text.clone(),
            created_at_us: self.created_at_us,
        }
    }
}

pub(super) struct EmitCtx<'a> {
    pub(super) view: &'a SemanticCurrentView,
    pub(super) deletion_admission: &'a ObjectDeletionCandidateAdmissionView,
    pub(super) scope: &'a EventScope,
    pub(super) config_hash: [u8; 32],
    pub(super) occurred_at_us: i64,
    pub(super) digest_id: SemanticDigestId,
}

impl EmitCtx<'_> {
    fn submit_proposal(
        &self,
        events: &mut Vec<JournalEventDraft>,
        source_refs: &[String],
        target_kind: ProposalTargetKind,
        target_id: Option<ProposalTargetId>,
        base_revision_id: Option<RevisionId>,
        operation: ProposalOperation,
        payload: ProposalPayload,
    ) -> bool {
        let submit = SubmitProposalRequest {
            target_kind,
            target_id,
            base_revision_id,
            operation,
            payload,
            evidence_refs: vec![self.digest_id.to_string()],
            source_cohort_refs: source_refs.to_vec(),
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::Agent,
        };
        let command = match RevisionProposalService.submit_with_deletion_admission(
            self.view,
            self.deletion_admission,
            ProposalCommandContext {
                command_id: CommandId::new_v7(),
                occurred_at_us: self.occurred_at_us,
                effective_config_hash: self.config_hash,
                algorithm_revision: KIND.into(),
            },
            submit,
        ) {
            Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
                command,
                ..
            })) => command,
            Ok(_) => return false,
            Err(err) => {
                tracing::warn!(
                    target: "evertrace_lifecycle",
                    digest = %self.digest_id,
                    target_kind = ?target_kind,
                    error = ?err,
                    "asset extraction proposal submission rejected"
                );
                return false;
            }
        };
        for event in command.events() {
            events.push(system_event(
                self.occurred_at_us,
                self.scope,
                self.config_hash,
                event.payload.clone(),
            ));
        }
        true
    }

    fn emit_pending_successor(
        &self,
        events: &mut Vec<JournalEventDraft>,
        proposal_id: RevisionProposalId,
        updated_payload: Option<ProposalPayload>,
        new_source_refs: &[String],
    ) -> bool {
        let Some(existing) = self.view.proposals.get(&proposal_id) else {
            return false;
        };
        let Some(mut next) = build_pending_reconcile_successor(
            existing,
            updated_payload,
            self.digest_id,
            new_source_refs,
            self.occurred_at_us,
        ) else {
            return false;
        };
        let base_atom = next
            .base_revision_id
            .and_then(|id| self.view.atom_revisions.get(&id));
        match self.deletion_admission.classify_proposal(&next, base_atom) {
            Ok(ObjectDeletionCandidateAdmission::Clear) => {}
            Ok(ObjectDeletionCandidateAdmission::FixedSuppression) | Err(_) => return false,
            Ok(ObjectDeletionCandidateAdmission::HistoricalConflict { .. }) => {
                next.eligibility = ProposalEligibility::ManualRequired;
            }
        }
        events.push(system_event(
            self.occurred_at_us,
            self.scope,
            self.config_hash,
            JournalPayload::RevisionProposalRecorded(Box::new(next)),
        ));
        true
    }
}

fn atom_search_text(value: &AtomValue) -> String {
    format!(
        "{} {} {} {}",
        value.subject,
        value.predicate,
        value.object.as_deref().unwrap_or(""),
        value.text
    )
}

fn procedure_search_text(draft: &ProcedureDraft) -> String {
    format!(
        "{} {} {}",
        draft.title,
        draft.summary,
        draft.actions.stages.join(" ")
    )
}

fn atom_candidate(
    candidate_id: String,
    source: &'static str,
    kind: AtomKind,
    value: &AtomValue,
    created_at_us: i64,
    target: CandidateTarget,
) -> CandidateEntry {
    CandidateEntry {
        candidate_id,
        source,
        asset_kind: "atom",
        kind: format!("{kind:?}").to_ascii_lowercase(),
        title: value.subject.clone(),
        text: value.text.clone(),
        created_at_us,
        features: feature_set(&atom_search_text(value)),
        target,
    }
}

fn procedure_candidate(
    candidate_id: String,
    source: &'static str,
    draft: &ProcedureDraft,
    created_at_us: i64,
    target: CandidateTarget,
) -> CandidateEntry {
    CandidateEntry {
        candidate_id,
        source,
        asset_kind: "procedure",
        kind: format!("{:?}", draft.kind).to_ascii_lowercase(),
        title: draft.title.clone(),
        text: draft.summary.clone(),
        created_at_us,
        features: feature_set(&procedure_search_text(draft)),
        target,
    }
}

pub(super) fn select_supporting_refs(digest: &SemanticDigest, cited: &[String]) -> Vec<String> {
    let mut valid_refs: BTreeSet<String> = digest.selected_direct_refs.iter().cloned().collect();
    for delta in digest
        .application
        .decision_delta
        .iter()
        .chain(&digest.application.failed_routes)
        .chain(&digest.application.outcome_delta)
        .chain(&digest.application.resolved_items)
        .chain(&digest.application.open_loops)
    {
        for reference in &delta.direct_refs {
            if reference.starts_with("obs:") || reference.starts_with("src:") {
                valid_refs.insert(reference.clone());
            }
        }
    }

    let filter_valid = |refs: Vec<String>, cap: usize| {
        let mut out: Vec<String> = refs
            .into_iter()
            .filter(|r| valid_refs.contains(r.as_str()))
            .collect();
        out.sort();
        out.dedup();
        out.truncate(cap);
        out
    };

    let chosen = filter_valid(cited.to_vec(), MAX_PROPOSAL_SOURCE_REFS);
    if !chosen.is_empty() {
        return chosen;
    }

    let delta_refs: Vec<String> = digest
        .application
        .decision_delta
        .iter()
        .chain(&digest.application.failed_routes)
        .flat_map(|delta| delta.direct_refs.iter().cloned())
        .collect();
    let from_deltas = filter_valid(delta_refs, MAX_PROPOSAL_SOURCE_REFS);
    if !from_deltas.is_empty() {
        return from_deltas;
    }

    filter_valid(digest.selected_direct_refs.clone(), FALLBACK_DIRECT_REFS)
}

pub(super) fn episode_event_time_us(
    snapshot: &CurrentFacts,
    digest: &SemanticDigest,
    occurred_at_us: i64,
) -> i64 {
    let wanted: BTreeSet<&str> = digest
        .selected_direct_refs
        .iter()
        .map(String::as_str)
        .collect();
    snapshot
        .source_receipts()
        .filter_map(|(receipt, _)| {
            let obs_id = receipt.source_observation_id.to_string();
            wanted
                .contains(obs_id.as_str())
                .then_some(receipt.event_time_us)
        })
        .max()
        .unwrap_or_else(|| digest.created_at_us.min(occurred_at_us))
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
    )
}

pub(super) fn feature_set(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut ascii_buf = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_ascii = |buf: &mut String, set: &mut BTreeSet<String>| {
        if buf.len() >= 2 {
            set.insert(std::mem::take(buf));
        } else {
            buf.clear();
        }
    };
    let flush_cjk = |run: &mut Vec<char>, set: &mut BTreeSet<String>| {
        if run.len() == 1 {
            set.insert(run[0].to_string());
        } else {
            for pair in run.windows(2) {
                let mut gram = String::with_capacity(8);
                gram.push(pair[0]);
                gram.push(pair[1]);
                set.insert(gram);
            }
        }
        run.clear();
    };

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            flush_cjk(&mut cjk_run, &mut out);
            ascii_buf.push(ch.to_ascii_lowercase());
        } else if is_cjk(ch) {
            flush_ascii(&mut ascii_buf, &mut out);
            cjk_run.push(ch);
        } else {
            flush_ascii(&mut ascii_buf, &mut out);
            flush_cjk(&mut cjk_run, &mut out);
        }
    }
    flush_ascii(&mut ascii_buf, &mut out);
    flush_cjk(&mut cjk_run, &mut out);
    out
}

fn lexical_similarity(left: &BTreeSet<String>, right: &BTreeSet<String>) -> f64 {
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let intersection = left.intersection(right).count() as f64;
    if intersection == 0.0 {
        return 0.0;
    }
    let union = (left.len() + right.len()) as f64 - intersection;
    let min_len = left.len().min(right.len()) as f64;
    0.5 * (intersection / union) + 0.5 * (intersection / min_len)
}

fn atom_scope_repo(scope: &AtomScope) -> Option<RepositoryId> {
    match *scope {
        AtomScope::Repository {
            repository_instance_id,
        }
        | AtomScope::Worktree {
            repository_instance_id,
            ..
        } => Some(repository_instance_id),
        _ => None,
    }
}

fn procedure_scope_repo(scope: &ProcedureScope) -> Option<RepositoryId> {
    match *scope {
        ProcedureScope::Repository { repository_id }
        | ProcedureScope::Worktree { repository_id, .. } => Some(repository_id),
        ProcedureScope::Global => None,
    }
}

fn latest_repo_procedures(
    snapshot: &CurrentFacts,
    repo_id: RepositoryId,
) -> Vec<ProcedureRevision> {
    let mut latest: BTreeMap<evertrace_domain::ids::ProcedureId, ProcedureRevision> =
        BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() != Some("procedure_revision") {
            continue;
        }
        let Some(json) = row.payload_json.as_deref() else {
            continue;
        };
        let Ok(JournalPayload::ProcedureRevisionRecorded(rev)) =
            serde_json::from_str::<JournalPayload>(json)
        else {
            continue;
        };
        if procedure_scope_repo(&rev.draft.scope) != Some(repo_id) {
            continue;
        }
        if latest
            .get(&rev.procedure_id)
            .is_none_or(|cur| rev.revision_generation > cur.revision_generation)
        {
            latest.insert(rev.procedure_id, *rev);
        }
    }
    latest.into_values().collect()
}

pub(super) fn collect_repo_candidates(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    repo_id: RepositoryId,
) -> Vec<CandidateEntry> {
    let mut out = Vec::new();
    for atom in view.atoms.values() {
        if atom.lifecycle_status == AtomLifecycleStatus::Active
            && atom_scope_repo(&atom.scope) == Some(repo_id)
        {
            out.push(atom_candidate(
                atom.atom_id.to_string(),
                "active_atom",
                atom.kind,
                &atom.value,
                atom.created_at_us,
                CandidateTarget::ActiveAtom(Box::new(atom.clone())),
            ));
        }
    }
    for rev in latest_repo_procedures(snapshot, repo_id) {
        let draft = rev.draft.clone();
        out.push(procedure_candidate(
            rev.procedure_id.to_string(),
            "active_procedure",
            &draft,
            rev.created_at_us,
            CandidateTarget::ActiveProcedure(Box::new(rev)),
        ));
    }
    for proposal in view.proposals.values() {
        if !matches!(
            proposal.status,
            ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
        ) {
            continue;
        }
        match &proposal.payload {
            ProposalPayload::Atom(payload) => {
                if let AtomProposalPayload::Create { draft }
                | AtomProposalPayload::Replace { draft } = payload.as_ref()
                    && atom_scope_repo(&draft.scope) == Some(repo_id)
                {
                    out.push(atom_candidate(
                        proposal.proposal_id.to_string(),
                        "pending_proposal",
                        draft.kind,
                        &draft.value,
                        proposal.created_at_us,
                        CandidateTarget::PendingProposal(Box::new(proposal.clone())),
                    ));
                }
            }
            ProposalPayload::Procedure(payload) => {
                let draft = payload.draft();
                if procedure_scope_repo(&draft.scope) == Some(repo_id) {
                    out.push(procedure_candidate(
                        proposal.proposal_id.to_string(),
                        "pending_proposal",
                        draft,
                        proposal.created_at_us,
                        CandidateTarget::PendingProposal(Box::new(proposal.clone())),
                    ));
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn rank_candidates<'a>(
    draft: &PreparedDraft,
    candidates: &'a [CandidateEntry],
) -> Vec<(&'a CandidateEntry, f64)> {
    let draft_features = feature_set(&draft.search_text());
    let mut scored: Vec<(&CandidateEntry, f64)> = candidates
        .iter()
        .filter(|cand| cand.asset_kind == draft.asset_kind())
        .filter_map(|cand| {
            let score = lexical_similarity(&draft_features, &cand.features);
            (score >= MIN_CANDIDATE_SIMILARITY).then_some((cand, score))
        })
        .collect();
    scored.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.0.created_at_us.cmp(&a.0.created_at_us))
            .then_with(|| a.0.candidate_id.cmp(&b.0.candidate_id))
    });
    scored.truncate(MAX_RECONCILE_CANDIDATES);
    scored
}

fn merge_bounded_refs(existing: &[String], added: &[String], cap: usize) -> Vec<String> {
    let mut merged: BTreeSet<String> = existing.iter().cloned().collect();
    for reference in added {
        if merged.len() >= cap {
            break;
        }
        merged.insert(reference.clone());
    }
    merged.into_iter().collect()
}

fn replace_pending_payload(
    existing: &ProposalPayload,
    draft: PreparedDraft,
) -> Option<(ProposalPayload, Vec<String>)> {
    match (existing, draft) {
        (ProposalPayload::Atom(old_pl), PreparedDraft::Atom { draft, source_refs }) => {
            let payload = match old_pl.as_ref() {
                AtomProposalPayload::Create { .. } => AtomProposalPayload::Create { draft: *draft },
                AtomProposalPayload::Replace { .. } => {
                    AtomProposalPayload::Replace { draft: *draft }
                }
                _ => return None,
            };
            Some((ProposalPayload::Atom(Box::new(payload)), source_refs))
        }
        (ProposalPayload::Procedure(old_pl), PreparedDraft::Procedure { draft, source_refs }) => {
            let payload = match old_pl.as_ref() {
                ProcedureProposalPayload::Create { .. } => {
                    ProcedureProposalPayload::Create { draft: *draft }
                }
                ProcedureProposalPayload::Replace { .. } => {
                    ProcedureProposalPayload::Replace { draft: *draft }
                }
            };
            Some((ProposalPayload::Procedure(Box::new(payload)), source_refs))
        }
        _ => None,
    }
}

fn payload_evidence_refs_mut(payload: &mut ProposalPayload) -> Option<&mut Vec<String>> {
    match payload {
        ProposalPayload::Atom(pl) => match pl.as_mut() {
            AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft } => {
                Some(&mut draft.evidence_refs)
            }
            _ => None,
        },
        ProposalPayload::Procedure(pl) => match pl.as_mut() {
            ProcedureProposalPayload::Create { draft }
            | ProcedureProposalPayload::Replace { draft } => Some(&mut draft.evidence_refs),
        },
        _ => None,
    }
}

fn payload_evidence_refs(payload: &ProposalPayload) -> Option<&[String]> {
    match payload {
        ProposalPayload::Atom(pl) => match pl.as_ref() {
            AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft } => {
                Some(&draft.evidence_refs)
            }
            _ => None,
        },
        ProposalPayload::Procedure(pl) => Some(&pl.draft().evidence_refs),
        _ => None,
    }
}

fn build_pending_reconcile_successor(
    existing: &RevisionProposal,
    updated_payload: Option<ProposalPayload>,
    digest_id: SemanticDigestId,
    new_source_refs: &[String],
    occurred_at_us: i64,
) -> Option<RevisionProposal> {
    if !matches!(
        existing.status,
        ProposalStatus::Pending | ProposalStatus::Validating
    ) || existing.created_by != ProposalCreatedBy::Agent
        || occurred_at_us < existing.created_at_us
    {
        return None;
    }
    let mut next = existing.clone();
    next.proposal_revision_id = RevisionId::new_v7();
    next.parent_proposal_revision_id = Some(existing.proposal_revision_id);
    next.created_at_us = occurred_at_us;
    next.eligibility = ProposalEligibility::ManualRequired;
    next.review_reason = Some(KIND.into());
    next.evidence_refs = merge_bounded_refs(
        &existing.evidence_refs,
        &[digest_id.to_string()],
        MAX_DOMAIN_REFS,
    );
    if let Some(mut payload) = updated_payload {
        let cohort_cap = existing
            .source_cohort_refs
            .len()
            .max(MAX_PROPOSAL_SOURCE_REFS)
            .min(MAX_DOMAIN_REFS);
        next.source_cohort_refs =
            merge_bounded_refs(&existing.source_cohort_refs, new_source_refs, cohort_cap);
        let old_refs = payload_evidence_refs(&existing.payload)?;
        let new_refs = payload_evidence_refs_mut(&mut payload)?;
        let ref_cap = old_refs
            .len()
            .max(MAX_PROPOSAL_SOURCE_REFS)
            .min(MAX_DOMAIN_REFS);
        *new_refs = merge_bounded_refs(old_refs, new_refs, ref_cap);
        next.payload = payload;
    }
    next.source_cohort_hash = next.recompute_source_cohort_hash().ok()?;
    next.fingerprint = next.recompute_fingerprint().ok()?;
    existing.validate_successor(&next).ok()?;
    Some(next)
}

pub(super) fn apply_reconcile_plan(
    ctx: &EmitCtx<'_>,
    drafts: Vec<PreparedDraft>,
    offered: &[Vec<(String, CandidateEntry, f64)>],
    ops: &[AssetReconcileOp],
    reconcile_failed: bool,
    episode_time_us: i64,
) -> (Vec<JournalEventDraft>, usize) {
    let mut op_by_idx: BTreeMap<usize, &AssetReconcileOp> = BTreeMap::new();
    for op in ops {
        op_by_idx.entry(op.draft_idx).or_insert(op);
    }

    let mut events = Vec::new();
    let mut applied_count = 0_usize;
    let mut used_targets: BTreeSet<String> = BTreeSet::new();
    let mut emitted_features: Vec<(&'static str, BTreeSet<String>)> = Vec::new();

    for (idx, draft) in drafts.into_iter().enumerate() {
        let draft_kind = draft.asset_kind();
        let draft_features = feature_set(&draft.search_text());
        if emitted_features.iter().any(|(k, prev)| {
            *k == draft_kind
                && lexical_similarity(&draft_features, prev) >= INTRA_BATCH_DUPLICATE_SIMILARITY
        }) {
            continue;
        }
        let cands = offered.get(idx).map(Vec::as_slice).unwrap_or(&[]);
        let top_score = cands.first().map_or(0.0, |(_, _, s)| *s);
        let (action, target_id) = match op_by_idx.get(&idx) {
            Some(op) => (op.action, op.target_id.as_deref()),
            None if (reconcile_failed && top_score >= HIGH_SIMILARITY_FALLBACK_SKIP)
                || top_score >= INTRA_BATCH_DUPLICATE_SIMILARITY =>
            {
                (
                    AssetReconcileAction::Skip,
                    cands.first().map(|(id, _, _)| id.as_str()),
                )
            }
            None => (AssetReconcileAction::Add, None),
        };

        match action {
            AssetReconcileAction::Skip => {
                if let Some(tid) = target_id
                    && !used_targets.contains(tid)
                    && let Some((_, cand, _)) = cands.iter().find(|(id, _, _)| id == tid)
                    && let CandidateTarget::PendingProposal(existing) = &cand.target
                    && ctx.emit_pending_successor(&mut events, existing.proposal_id, None, &[])
                {
                    used_targets.insert(tid.to_owned());
                    applied_count += 1;
                }
            }
            AssetReconcileAction::Update => {
                let Some(tid) = target_id.filter(|tid| !used_targets.contains(*tid)) else {
                    continue;
                };
                let Some((_, cand, _)) = cands.iter().find(|(id, _, _)| id == tid) else {
                    continue;
                };
                if episode_time_us < cand.created_at_us {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        digest = %ctx.digest_id,
                        target = %tid,
                        episode_time_us,
                        target_created_at_us = cand.created_at_us,
                        "blocked asset reconcile update from older episode"
                    );
                    continue;
                }
                let updated = apply_update(ctx, &mut events, &cand.target, draft);
                if updated {
                    used_targets.insert(tid.to_owned());
                    emitted_features.push((draft_kind, draft_features));
                    applied_count += 1;
                }
            }
            AssetReconcileAction::Add => {
                if apply_create(ctx, &mut events, draft) {
                    emitted_features.push((draft_kind, draft_features));
                    applied_count += 1;
                }
            }
        }
    }

    (events, applied_count)
}

fn apply_update(
    ctx: &EmitCtx<'_>,
    events: &mut Vec<JournalEventDraft>,
    target: &CandidateTarget,
    draft: PreparedDraft,
) -> bool {
    match (target, draft) {
        (CandidateTarget::PendingProposal(existing), draft) => {
            let Some((next_pl, refs)) = replace_pending_payload(&existing.payload, draft) else {
                return false;
            };
            ctx.emit_pending_successor(events, existing.proposal_id, Some(next_pl), &refs)
        }
        (
            CandidateTarget::ActiveAtom(atom),
            PreparedDraft::Atom {
                mut draft,
                source_refs,
            },
        ) => {
            if atom.scope != draft.scope {
                return false;
            }
            draft.evidence_refs =
                merge_bounded_refs(&atom.evidence_refs, &draft.evidence_refs, MAX_DOMAIN_REFS);
            if draft.validate_unprivileged().is_err() {
                return false;
            }
            let payload = AtomProposalPayload::Replace { draft: *draft };
            payload.validate().is_ok()
                && ctx.submit_proposal(
                    events,
                    &source_refs,
                    ProposalTargetKind::Atom,
                    Some(ProposalTargetId::Atom(atom.atom_id)),
                    Some(atom.revision_id),
                    payload.operation(),
                    ProposalPayload::Atom(Box::new(payload)),
                )
        }
        (
            CandidateTarget::ActiveProcedure(proc_rev),
            PreparedDraft::Procedure {
                mut draft,
                source_refs,
            },
        ) => {
            if !proc_rev.draft.scope.contains(&draft.scope) {
                return false;
            }
            draft.evidence_refs = merge_bounded_refs(
                &proc_rev.draft.evidence_refs,
                &draft.evidence_refs,
                MAX_DOMAIN_REFS,
            );
            if draft.validate().is_err() {
                return false;
            }
            let payload = ProcedureProposalPayload::Replace { draft: *draft };
            ctx.submit_proposal(
                events,
                &source_refs,
                ProposalTargetKind::Procedure,
                Some(ProposalTargetId::Procedure(proc_rev.procedure_id)),
                Some(proc_rev.revision_id),
                payload.operation(),
                ProposalPayload::Procedure(Box::new(payload)),
            )
        }
        _ => false,
    }
}

fn apply_create(
    ctx: &EmitCtx<'_>,
    events: &mut Vec<JournalEventDraft>,
    draft: PreparedDraft,
) -> bool {
    match draft {
        PreparedDraft::Atom { draft, source_refs } => {
            let payload = AtomProposalPayload::Create { draft: *draft };
            payload.validate().is_ok()
                && ctx.submit_proposal(
                    events,
                    &source_refs,
                    ProposalTargetKind::Atom,
                    None,
                    None,
                    payload.operation(),
                    ProposalPayload::Atom(Box::new(payload)),
                )
        }
        PreparedDraft::Procedure { draft, source_refs } => {
            let payload = ProcedureProposalPayload::Create { draft: *draft };
            ctx.submit_proposal(
                events,
                &source_refs,
                ProposalTargetKind::Procedure,
                None,
                None,
                payload.operation(),
                ProposalPayload::Procedure(Box::new(payload)),
            )
        }
    }
}
