use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    ids::{
        AtomId, CommandId, RepositoryId, RevisionProposalId, SourceObservationId, SourceReceiptId,
        WorktreeId,
    },
    procedure::{ProcedureRevision, ProcedureScope},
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

use super::{normalize_atom_value, sanitize_single_line, system_event};
use crate::{
    provider::{
        AssetReconcileAction, AssetReconcileCandidate, AssetReconcileDraft, AssetReconcileOp,
        ProviderAtomValue,
    },
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
};

pub(crate) const MAX_PROPOSAL_SOURCE_REFS: usize = 12;
pub(super) const FALLBACK_DIRECT_REFS: usize = 4;
const MAX_RECONCILE_CANDIDATES: usize = 8;
const SMALL_SAME_KIND_POOL: usize = 12;
pub(super) const MIN_CANDIDATE_SIMILARITY: f64 = 0.12;
const HIGH_SIMILARITY_FALLBACK_SKIP: f64 = 0.55;
const INTRA_BATCH_DUPLICATE_SIMILARITY: f64 = 0.72;
const MAX_CANDIDATE_EVIDENCE_SNIPPETS: usize = 2;
const MAX_CANDIDATE_SNIPPET_BYTES: usize = 320;
pub(crate) const MAX_DOMAIN_REFS: usize = 256;

#[derive(Clone, Debug)]
pub(super) enum PreparedDraft {
    Atom {
        draft: Box<AtomDraft>,
        source_refs: Vec<String>,
    },
}

impl PreparedDraft {
    pub(super) fn asset_kind(&self) -> &'static str {
        match self {
            Self::Atom { .. } => "atom",
        }
    }

    pub(super) fn source_refs(&self) -> &[String] {
        match self {
            Self::Atom { source_refs, .. } => source_refs,
        }
    }

    fn kind_label(&self) -> String {
        match self {
            Self::Atom { draft, .. } => format!("{:?}", draft.kind).to_ascii_lowercase(),
        }
    }

    pub(super) fn search_text(&self) -> String {
        match self {
            Self::Atom { draft, .. } => atom_search_text(&draft.value),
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
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum CandidateTarget {
    ActiveAtom(Box<Atom>),
    PendingProposal(Box<RevisionProposal>),
}

#[derive(Clone, Debug)]
pub(crate) struct CandidateEntry {
    pub(crate) candidate_id: String,
    pub(crate) source: &'static str,
    pub(crate) asset_kind: &'static str,
    pub(crate) kind: String,
    pub(crate) title: String,
    pub(crate) text: String,
    pub(crate) created_at_us: i64,
    pub(crate) features: BTreeSet<String>,
    pub(crate) evidence_snippets: Vec<String>,
    pub(crate) target: CandidateTarget,
}

impl CandidateEntry {
    pub(super) fn to_reconcile_candidate(&self, episode_time_us: i64) -> AssetReconcileCandidate {
        let temporal_relation = match self.created_at_us.cmp(&episode_time_us) {
            std::cmp::Ordering::Less => "older_than_draft",
            std::cmp::Ordering::Equal => "same_time",
            std::cmp::Ordering::Greater => "newer_than_draft",
        };
        AssetReconcileCandidate {
            candidate_id: self.candidate_id.clone(),
            source: self.source,
            asset_kind: self.asset_kind,
            kind: self.kind.clone(),
            title: self.title.clone(),
            text: self.text.clone(),
            created_at_us: self.created_at_us,
            temporal_relation,
            evidence_snippets: self.evidence_snippets.clone(),
        }
    }
}

pub(crate) struct EmitCtx<'a> {
    pub(crate) view: &'a SemanticCurrentView,
    pub(crate) deletion_admission: &'a ObjectDeletionCandidateAdmissionView,
    pub(crate) scope: &'a EventScope,
    pub(crate) config_hash: [u8; 32],
    pub(crate) occurred_at_us: i64,
    pub(crate) algorithm_revision: &'static str,
    pub(crate) evidence_digests: Vec<String>,
}

impl EmitCtx<'_> {
    pub(crate) fn submit_proposal(
        &self,
        events: &mut Vec<JournalEventDraft>,
        evidence_digests: &[String],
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
            evidence_refs: evidence_digests.to_vec(),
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
                algorithm_revision: self.algorithm_revision.into(),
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
                    job_kind = self.algorithm_revision,
                    target_kind = ?target_kind,
                    error = ?err,
                    "proposal submission rejected"
                );
                return false;
            }
        };
        for event in command.events() {
            events.push(system_event(
                self.occurred_at_us,
                self.scope,
                self.config_hash,
                self.algorithm_revision,
                event.payload.clone(),
            ));
        }
        true
    }

    pub(crate) fn emit_pending_successor(
        &self,
        events: &mut Vec<JournalEventDraft>,
        proposal_id: RevisionProposalId,
        updated_payload: Option<ProposalPayload>,
        evidence_digests: &[String],
        new_source_refs: &[String],
    ) -> Option<RevisionId> {
        let existing = self.view.proposals.get(&proposal_id)?;
        let mut next = build_pending_reconcile_successor(
            existing,
            updated_payload,
            evidence_digests,
            new_source_refs,
            self.occurred_at_us,
            self.algorithm_revision,
        )?;
        let base_atom = next
            .base_revision_id
            .and_then(|id| self.view.atom_revisions.get(&id));
        match self.deletion_admission.classify_proposal(&next, base_atom) {
            Ok(ObjectDeletionCandidateAdmission::Clear) => {}
            Ok(ObjectDeletionCandidateAdmission::FixedSuppression) | Err(_) => return None,
            Ok(ObjectDeletionCandidateAdmission::HistoricalConflict { .. }) => {
                next.eligibility = ProposalEligibility::ManualRequired;
            }
        }
        let rev_id = next.proposal_revision_id;
        events.push(system_event(
            self.occurred_at_us,
            self.scope,
            self.config_hash,
            self.algorithm_revision,
            JournalPayload::RevisionProposalRecorded(Box::new(next)),
        ));
        Some(rev_id)
    }
}

pub(crate) fn atom_search_text(value: &AtomValue) -> String {
    format!(
        "{} {} {} {}",
        value.subject,
        value.predicate,
        value.object.as_deref().unwrap_or(""),
        value.text
    )
}

pub(crate) fn resolve_direct_obs_ref(snapshot: &CurrentFacts, reference: &str) -> Option<String> {
    if SourceObservationId::from_str(reference).is_ok() {
        return Some(reference.to_owned());
    }
    let receipt_id = SourceReceiptId::from_str(reference).ok()?;
    let (receipt, _) = snapshot.source_receipt(receipt_id)?;
    Some(receipt.source_observation_id.to_string())
}

pub(crate) fn collect_suppressed_obs_refs(
    snapshot: &CurrentFacts,
    obs_refs: &[String],
) -> BTreeSet<String> {
    let mut suppressed = BTreeSet::new();
    let mut sorted: Vec<String> = obs_refs
        .iter()
        .filter(|r| SourceObservationId::from_str(r).is_ok())
        .cloned()
        .collect();
    sorted.sort();
    sorted.dedup();
    for chunk in sorted.chunks(MAX_DOMAIN_REFS) {
        let Ok(admission) =
            ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(snapshot, chunk)
        else {
            suppressed.extend(chunk.iter().cloned());
            continue;
        };
        for r in chunk {
            if admission
                .source_refs_suppressed(std::slice::from_ref(r))
                .unwrap_or(true)
            {
                suppressed.insert(r.clone());
            }
        }
    }
    suppressed
}

pub(crate) fn load_grounded_obs_snippets(
    snapshot: &CurrentFacts,
    ordered_refs: &[String],
    repo_id: RepositoryId,
    max_items: usize,
    max_bytes: usize,
) -> Vec<(String, String)> {
    if ordered_refs.is_empty() || max_items == 0 || max_bytes == 0 {
        return Vec::new();
    }
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in ordered_refs {
        if let Some(obs) = resolve_direct_obs_ref(snapshot, raw)
            && seen.insert(obs.clone())
        {
            resolved.push(obs);
        }
    }
    if resolved.is_empty() {
        return Vec::new();
    }
    let suppressed = collect_suppressed_obs_refs(snapshot, &resolved);
    let mut out = Vec::new();
    for obs_ref in resolved {
        if out.len() >= max_items {
            break;
        }
        if suppressed.contains(obs_ref.as_str()) {
            continue;
        }
        let Ok(obs_id) = SourceObservationId::from_str(&obs_ref) else {
            continue;
        };
        let Some((surface, _)) = snapshot.evidence_surface(obs_id) else {
            continue;
        };
        if surface.repository_instance_id != Some(repo_id) || surface.validate().is_err() {
            continue;
        }
        let text = sanitize_single_line(&surface.protected_text, max_bytes);
        if !text.is_empty() {
            out.push((obs_ref, text));
        }
    }
    out
}

fn atom_candidate(
    candidate_id: String,
    source: &'static str,
    kind: AtomKind,
    value: &AtomValue,
    created_at_us: i64,
    evidence_snippets: Vec<String>,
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
        evidence_snippets,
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

pub(crate) fn episode_event_time_us(
    snapshot: &CurrentFacts,
    digest: &SemanticDigest,
    occurred_at_us: i64,
) -> i64 {
    digest
        .selected_direct_refs
        .iter()
        .filter_map(|reference| {
            reference
                .parse::<evertrace_domain::ids::SourceObservationId>()
                .ok()
        })
        .filter_map(|obs_id| {
            let (obs, _) = snapshot.source_observation(obs_id)?;
            let (receipt, _) = snapshot.source_receipt(obs.source_receipt_ref)?;
            (receipt.source_observation_id == obs_id).then_some(receipt.event_time_us)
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

pub(crate) fn feature_set(text: &str) -> BTreeSet<String> {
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

pub(crate) fn lexical_similarity(left: &BTreeSet<String>, right: &BTreeSet<String>) -> f64 {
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

pub(crate) fn cosine_similarity(left: &[f32], right: &[f32]) -> f64 {
    if left.is_empty() || left.len() != right.len() {
        return 0.0;
    }
    let (mut dot, mut norm_l, mut norm_r) = (0.0_f64, 0.0_f64, 0.0_f64);
    for (&a, &b) in left.iter().zip(right.iter()) {
        let (af, bf) = (f64::from(a), f64::from(b));
        dot += af * bf;
        norm_l += af * af;
        norm_r += bf * bf;
    }
    let denom = (norm_l * norm_r).sqrt();
    if denom > 0.0 { dot / denom } else { 0.0 }
}

pub(crate) fn atom_scope_repo(scope: &AtomScope) -> Option<RepositoryId> {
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

pub(crate) fn procedure_scope_repo(scope: &ProcedureScope) -> Option<RepositoryId> {
    match *scope {
        ProcedureScope::Repository { repository_id }
        | ProcedureScope::Worktree { repository_id, .. } => Some(repository_id),
        ProcedureScope::Global => None,
    }
}

pub(crate) fn proposal_scope_target(
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
    procedures: &BTreeMap<RevisionId, ProcedureRevision>,
) -> Option<(RepositoryId, Option<WorktreeId>)> {
    match &proposal.payload {
        ProposalPayload::Atom(payload) => {
            let scope = match payload.as_ref() {
                AtomProposalPayload::Create { draft }
                | AtomProposalPayload::Replace { draft }
                | AtomProposalPayload::Merge { draft, .. }
                | AtomProposalPayload::Reclassify { draft } => &draft.scope,
                AtomProposalPayload::Deprecate { .. } => {
                    let base = proposal.base_revision_id?;
                    &view.atom_revisions.get(&base)?.scope
                }
                AtomProposalPayload::Split { .. } => return None,
            };
            match *scope {
                AtomScope::Repository {
                    repository_instance_id,
                } => Some((repository_instance_id, None)),
                AtomScope::Worktree {
                    repository_instance_id,
                    worktree_instance_id,
                } => Some((repository_instance_id, Some(worktree_instance_id))),
                AtomScope::Global | AtomScope::Task { .. } => None,
            }
        }
        ProposalPayload::Procedure(payload) => {
            let scope = if let Some(draft) = payload.draft() {
                draft.scope
            } else {
                let base = proposal.base_revision_id?;
                procedures.get(&base)?.draft.scope
            };
            match scope {
                ProcedureScope::Repository { repository_id } => Some((repository_id, None)),
                ProcedureScope::Worktree {
                    repository_id,
                    worktree_id,
                } => Some((repository_id, Some(worktree_id))),
                ProcedureScope::Global => None,
            }
        }
        ProposalPayload::CoreMembership(_) | ProposalPayload::ReservedTarget { .. } => None,
    }
}

pub(crate) fn proposal_scope_repo(
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
    procedures: &BTreeMap<RevisionId, ProcedureRevision>,
) -> Option<RepositoryId> {
    proposal_scope_target(proposal, view, procedures).map(|(repo_id, _)| repo_id)
}

pub(crate) fn latest_repo_procedures(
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

fn candidate_snippets(
    snapshot: &CurrentFacts,
    refs: &[String],
    repo_id: RepositoryId,
) -> Vec<String> {
    load_grounded_obs_snippets(
        snapshot,
        refs,
        repo_id,
        MAX_CANDIDATE_EVIDENCE_SNIPPETS,
        MAX_CANDIDATE_SNIPPET_BYTES,
    )
    .into_iter()
    .map(|(_, text)| text)
    .collect()
}

pub(crate) fn collect_repo_candidates(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    repo_id: RepositoryId,
) -> Vec<CandidateEntry> {
    let mut out = Vec::new();
    for atom in view.atoms.values() {
        if atom.lifecycle_status == AtomLifecycleStatus::Active
            && atom_scope_repo(&atom.scope) == Some(repo_id)
        {
            let mut refs: Vec<String> = atom
                .source_observation_refs
                .iter()
                .map(ToString::to_string)
                .collect();
            refs.extend(atom.evidence_refs.iter().cloned());
            out.push(atom_candidate(
                atom.atom_id.to_string(),
                "active_atom",
                atom.kind,
                &atom.value,
                atom.created_at_us,
                candidate_snippets(snapshot, &refs, repo_id),
                CandidateTarget::ActiveAtom(Box::new(atom.clone())),
            ));
        }
    }
    for proposal in view.proposals.values() {
        if !matches!(
            proposal.status,
            ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
        ) {
            continue;
        }
        if let ProposalPayload::Atom(payload) = &proposal.payload
            && let AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft } =
                payload.as_ref()
            && atom_scope_repo(&draft.scope) == Some(repo_id)
        {
            let mut refs = draft.evidence_refs.clone();
            refs.extend(proposal.source_cohort_refs.iter().cloned());
            out.push(atom_candidate(
                proposal.proposal_id.to_string(),
                "pending_proposal",
                draft.kind,
                &draft.value,
                proposal.created_at_us,
                candidate_snippets(snapshot, &refs, repo_id),
                CandidateTarget::PendingProposal(Box::new(proposal.clone())),
            ));
        }
    }
    out
}

pub(super) fn rank_candidates<'a>(
    draft: &PreparedDraft,
    candidates: &'a [CandidateEntry],
    semantic_ranks: Option<&BTreeMap<String, usize>>,
) -> Vec<(&'a CandidateEntry, f64)> {
    let draft_features = feature_set(&draft.search_text());
    let draft_kind = draft.kind_label();
    let same_asset: Vec<&CandidateEntry> = candidates
        .iter()
        .filter(|cand| cand.asset_kind == draft.asset_kind())
        .collect();
    let same_kind_count = same_asset
        .iter()
        .filter(|cand| cand.kind == draft_kind)
        .count();
    let include_small_same_kind = same_kind_count <= SMALL_SAME_KIND_POOL;

    let mut scored: Vec<(&CandidateEntry, f64)> = same_asset
        .into_iter()
        .filter_map(|cand| {
            let lex = lexical_similarity(&draft_features, &cand.features);
            let sem_rank = semantic_ranks.and_then(|ranks| ranks.get(&cand.candidate_id).copied());
            let sem_boost = sem_rank.map_or(0.0, |rank| 0.55 / (1.0 + (rank as f64) * 0.25));
            let score = lex.max(sem_boost) + 0.25 * lex.min(sem_boost);
            if score >= MIN_CANDIDATE_SIMILARITY
                || sem_rank.is_some()
                || (include_small_same_kind && cand.kind == draft_kind)
            {
                Some((cand, score))
            } else {
                None
            }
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

pub(crate) fn merge_bounded_refs(existing: &[String], added: &[String], cap: usize) -> Vec<String> {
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
            let old_normative = match old_pl.as_ref() {
                AtomProposalPayload::Create { draft: old }
                | AtomProposalPayload::Replace { draft: old } => old.kind.is_normative(),
                _ => return None,
            };
            if old_normative && !draft.kind.is_normative() {
                return None;
            }
            let payload = match old_pl.as_ref() {
                AtomProposalPayload::Create { .. } => AtomProposalPayload::Create { draft: *draft },
                AtomProposalPayload::Replace { .. } => {
                    AtomProposalPayload::Replace { draft: *draft }
                }
                _ => return None,
            };
            Some((ProposalPayload::Atom(Box::new(payload)), source_refs))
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
            | ProcedureProposalPayload::Replace { draft }
            | ProcedureProposalPayload::Merge { draft, .. } => Some(&mut draft.evidence_refs),
            ProcedureProposalPayload::Deprecate { .. } => None,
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
        ProposalPayload::Procedure(pl) => pl.draft().map(|draft| draft.evidence_refs.as_slice()),
        _ => None,
    }
}

pub(crate) fn build_pending_reconcile_successor(
    existing: &RevisionProposal,
    updated_payload: Option<ProposalPayload>,
    evidence_digests: &[String],
    new_source_refs: &[String],
    occurred_at_us: i64,
    review_reason: &str,
) -> Option<RevisionProposal> {
    if !matches!(
        existing.status,
        ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
    ) || existing.created_by != ProposalCreatedBy::Agent
        || occurred_at_us < existing.created_at_us
    {
        return None;
    }
    let mut next = existing.clone();
    next.proposal_revision_id = RevisionId::new_v7();
    next.parent_proposal_revision_id = Some(existing.proposal_revision_id);
    if existing.status == ProposalStatus::Deferred {
        next.status = ProposalStatus::Pending;
        next.waiting_on.clear();
        next.reviewed_at_us = None;
    }
    next.created_at_us = occurred_at_us;
    next.eligibility = ProposalEligibility::ManualRequired;
    next.review_reason = Some(review_reason.into());
    next.evidence_refs =
        merge_bounded_refs(&existing.evidence_refs, evidence_digests, MAX_DOMAIN_REFS);
    if !new_source_refs.is_empty() || updated_payload.is_some() {
        let cohort_cap = if review_reason == evertrace_store::DEEP_DREAM_JOB_KIND {
            MAX_DOMAIN_REFS
        } else {
            existing
                .source_cohort_refs
                .len()
                .clamp(MAX_PROPOSAL_SOURCE_REFS, MAX_DOMAIN_REFS)
        };
        next.source_cohort_refs =
            merge_bounded_refs(&existing.source_cohort_refs, new_source_refs, cohort_cap);
    }
    if let Some(mut payload) = updated_payload {
        let old_refs = payload_evidence_refs(&existing.payload)?;
        let new_refs = payload_evidence_refs_mut(&mut payload)?;
        let ref_cap = if review_reason == evertrace_store::DEEP_DREAM_JOB_KIND {
            MAX_DOMAIN_REFS
        } else {
            old_refs
                .len()
                .clamp(MAX_PROPOSAL_SOURCE_REFS, MAX_DOMAIN_REFS)
        };
        *new_refs = merge_bounded_refs(old_refs, new_refs, ref_cap);
        next.payload = payload;
    }
    next.source_cohort_hash = next.recompute_source_cohort_hash().ok()?;
    next.fingerprint = next.recompute_fingerprint().ok()?;
    existing.validate_successor(&next).ok()?;
    Some(next)
}

fn resolve_mutable_target<'a>(
    ctx: &EmitCtx<'_>,
    cands: &'a [(String, CandidateEntry, f64)],
    target_id: Option<&'a str>,
    used_targets: &BTreeSet<String>,
    episode_time_us: i64,
    action_label: &'static str,
) -> Option<(&'a str, &'a CandidateEntry)> {
    let tid = target_id.filter(|tid| !used_targets.contains(*tid))?;
    let (_, cand, _) = cands.iter().find(|(id, _, _)| id == tid)?;
    if episode_time_us < cand.created_at_us {
        tracing::warn!(
            target: "evertrace_lifecycle",
            job_kind = ctx.algorithm_revision,
            action = action_label,
            target = %tid,
            episode_time_us,
            target_created_at_us = cand.created_at_us,
            "blocked asset reconcile mutation from older episode"
        );
        return None;
    }
    Some((tid, cand))
}

#[allow(clippy::type_complexity)]
pub(super) fn apply_reconcile_plan(
    ctx: &EmitCtx<'_>,
    drafts: Vec<PreparedDraft>,
    offered: &[Vec<(String, CandidateEntry, f64)>],
    ops: &[AssetReconcileOp],
    reconcile_failed: bool,
    episode_time_us: i64,
) -> (
    Vec<JournalEventDraft>,
    usize,
    Vec<AtomId>,
    Vec<(RevisionProposalId, RevisionId)>,
) {
    let mut op_by_idx: BTreeMap<usize, &AssetReconcileOp> = BTreeMap::new();
    for op in ops {
        op_by_idx.entry(op.draft_idx).or_insert(op);
    }

    let mut events = Vec::new();
    let mut applied_count = 0_usize;
    let mut corroborated_atoms = Vec::new();
    let mut corroborated_proposals = Vec::new();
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
        let op = op_by_idx.get(&idx).copied();
        let (action, target_id) = match op {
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
                {
                    match &cand.target {
                        CandidateTarget::PendingProposal(existing) => {
                            if let Some(next_rev) = ctx.emit_pending_successor(
                                &mut events,
                                existing.proposal_id,
                                None,
                                &ctx.evidence_digests,
                                &[],
                            ) {
                                corroborated_proposals.push((existing.proposal_id, next_rev));
                                used_targets.insert(tid.to_owned());
                                applied_count += 1;
                            }
                        }
                        CandidateTarget::ActiveAtom(atom) => {
                            corroborated_atoms.push(atom.atom_id);
                        }
                    }
                }
            }
            AssetReconcileAction::Update => {
                let Some((tid, cand)) = resolve_mutable_target(
                    ctx,
                    cands,
                    target_id,
                    &used_targets,
                    episode_time_us,
                    "update",
                ) else {
                    continue;
                };
                if let CandidateTarget::ActiveAtom(atom) = &cand.target {
                    corroborated_atoms.push(atom.atom_id);
                }
                let merged_value = op.and_then(|item| item.merged_value.as_ref());
                if apply_update(
                    ctx,
                    &mut events,
                    &cand.target,
                    draft,
                    merged_value,
                    &mut corroborated_proposals,
                ) {
                    used_targets.insert(tid.to_owned());
                    emitted_features.push((draft_kind, draft_features));
                    applied_count += 1;
                }
            }
            AssetReconcileAction::Deprecate => {
                let Some((tid, cand)) = resolve_mutable_target(
                    ctx,
                    cands,
                    target_id,
                    &used_targets,
                    episode_time_us,
                    "deprecate",
                ) else {
                    continue;
                };
                let reason = op.and_then(|item| item.reason.as_deref());
                if apply_deprecate(ctx, &mut events, &cand.target, draft.source_refs(), reason) {
                    used_targets.insert(tid.to_owned());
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

    (
        events,
        applied_count,
        corroborated_atoms,
        corroborated_proposals,
    )
}

fn apply_merged_atom_value(
    draft: &mut PreparedDraft,
    merged_value: Option<&ProviderAtomValue>,
) -> bool {
    let Some(merged) = merged_value else {
        return true;
    };
    let mut candidate: AtomValue = merged.clone().into();
    normalize_atom_value(&mut candidate);
    if !super::super::text_guard::validate_atom_value_quality(&candidate)
        || candidate.validate().is_err()
    {
        return false;
    }
    let PreparedDraft::Atom { draft, .. } = draft;
    draft.value = candidate;
    true
}

fn existing_atom_value(target: &CandidateTarget) -> Option<&AtomValue> {
    match target {
        CandidateTarget::ActiveAtom(atom) => Some(&atom.value),
        CandidateTarget::PendingProposal(proposal) => match &proposal.payload {
            ProposalPayload::Atom(pl) => match pl.as_ref() {
                AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft } => {
                    Some(&draft.value)
                }
                _ => None,
            },
            _ => None,
        },
    }
}

fn apply_update(
    ctx: &EmitCtx<'_>,
    events: &mut Vec<JournalEventDraft>,
    target: &CandidateTarget,
    mut draft: PreparedDraft,
    merged_value: Option<&ProviderAtomValue>,
    corroborated_proposals: &mut Vec<(RevisionProposalId, RevisionId)>,
) -> bool {
    if !apply_merged_atom_value(&mut draft, merged_value) {
        return false;
    }
    let PreparedDraft::Atom { draft: atom_d, .. } = &draft;
    if !super::super::text_guard::validate_atom_value_quality(&atom_d.value) {
        return false;
    }
    if existing_atom_value(target).is_some_and(|old| {
        super::super::text_guard::atom_refine_strips_all_anchors(old, &atom_d.value)
    }) {
        tracing::warn!(
            target: "evertrace_lifecycle",
            job_kind = ctx.algorithm_revision,
            "rejected anchor-stripping asset reconcile update"
        );
        return false;
    }
    match (target, draft) {
        (CandidateTarget::PendingProposal(existing), draft) => {
            let Some((next_pl, refs)) = replace_pending_payload(&existing.payload, draft) else {
                return false;
            };
            if let Some(next_rev) = ctx.emit_pending_successor(
                events,
                existing.proposal_id,
                Some(next_pl),
                &ctx.evidence_digests,
                &refs,
            ) {
                corroborated_proposals.push((existing.proposal_id, next_rev));
                true
            } else {
                false
            }
        }
        (
            CandidateTarget::ActiveAtom(atom),
            PreparedDraft::Atom {
                mut draft,
                source_refs,
            },
        ) => {
            if atom.scope != draft.scope || (atom.kind.is_normative() && !draft.kind.is_normative())
            {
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
                    &ctx.evidence_digests,
                    &source_refs,
                    ProposalTargetKind::Atom,
                    Some(ProposalTargetId::Atom(atom.atom_id)),
                    Some(atom.revision_id),
                    payload.operation(),
                    ProposalPayload::Atom(Box::new(payload)),
                )
        }
    }
}

fn apply_deprecate(
    ctx: &EmitCtx<'_>,
    events: &mut Vec<JournalEventDraft>,
    target: &CandidateTarget,
    source_refs: &[String],
    reason: Option<&str>,
) -> bool {
    let CandidateTarget::ActiveAtom(atom) = target else {
        return false;
    };
    let mut clean = sanitize_single_line(reason.unwrap_or(""), 1024);
    if clean.is_empty() {
        clean = "Obsolete or refuted by newer repository evidence".to_owned();
    }
    let payload = AtomProposalPayload::Deprecate { reason: clean };
    payload.validate().is_ok()
        && ctx.submit_proposal(
            events,
            &ctx.evidence_digests,
            source_refs,
            ProposalTargetKind::Atom,
            Some(ProposalTargetId::Atom(atom.atom_id)),
            Some(atom.revision_id),
            payload.operation(),
            ProposalPayload::Atom(Box::new(payload)),
        )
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
                    &ctx.evidence_digests,
                    &source_refs,
                    ProposalTargetKind::Atom,
                    None,
                    None,
                    payload.operation(),
                    ProposalPayload::Atom(Box::new(payload)),
                )
        }
    }
}
