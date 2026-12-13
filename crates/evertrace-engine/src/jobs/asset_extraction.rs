use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use evertrace_domain::{
    ids::{CommandId, JobId, SemanticDigestId},
    procedure::ProcedureDraft,
    revision::RevisionId,
    semantic::{
        AtomDraft, AtomProposalPayload, AtomProvenance, AtomScope, EpistemicStatus,
        SemanticCandidate, SemanticDigest, SemanticDigestStatus, ValidityInterval,
    },
    work::{EpisodeLifecycle, WorkEpisode},
};
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    ObjectDeletionCandidateAdmissionView, RuntimeSchedulerView, SemanticCurrentView, SourceKind,
    projections::CurrentFacts,
};

pub(crate) mod reconcile;

use self::reconcile::{
    CandidateEntry, EmitCtx, PreparedDraft, apply_reconcile_plan, collect_repo_candidates,
    episode_event_time_us, rank_candidates, select_supporting_refs,
};
use super::SynthesisPlanner;
use crate::provider::{
    AssetExtractionInput, AssetReconcileDraftGroup, AssetReconcileInput, ProviderError,
    ProviderExtractedAtom, SINGLE_HOP_SCHEMA_VERSION,
};

pub(crate) const KIND: &str = evertrace_store::ASSET_EXTRACTION_JOB_KIND;
const ASSET_EXTRACTION_MAX_INPUT_TOKENS: u64 = 16_384;
const ASSET_EXTRACTION_MAX_OUTPUT_TOKENS: u64 = 4_096;
const ASSET_RECONCILE_MAX_OUTPUT_TOKENS: u64 = 1_536;
const MAX_ATOMS_PER_EPISODE: usize = 2;

/// Value filter for Stage B single-episode Atom extraction:
/// - Requires an `LlmEnriched` digest on a closed WorkEpisode with repository scope.
/// - Requires at least one exploration or user-correction signal (with fallback for
///   legacy digests lacking explicit signal flags when they record failed routes or decisions).
/// - Reusable multi-step Procedures are no longer emitted from a single episode here;
///   they are distilled across multiple repository digests by `procedure_distillation_v1`.
fn digest_base_eligible(digest: &SemanticDigest, episode: &WorkEpisode) -> bool {
    digest.status == SemanticDigestStatus::LlmEnriched
        && digest.source_target.is_none()
        && episode.lifecycle_status == EpisodeLifecycle::Closed
        && episode.repository_instance_id.is_some()
        && !digest.selected_direct_refs.is_empty()
}

/// Signal-and-content gate for cross-episode procedure distillation (and legacy v1 extraction).
pub(crate) fn digest_has_distillation_signal(
    digest: &SemanticDigest,
    episode: &WorkEpisode,
) -> bool {
    if !digest_base_eligible(digest, episode) {
        return false;
    }
    let app = &digest.application;
    let has_signal = match (app.has_exploration, app.has_user_correction) {
        (Some(exp), Some(corr)) => exp || corr,
        (Some(exp), None) => exp,
        (None, Some(corr)) => corr,
        (None, None) => !app.failed_routes.is_empty() || !app.decision_delta.is_empty(),
    };
    has_signal
        && (app.approach.is_some()
            || app.key_insight.is_some()
            || !app.decision_delta.is_empty()
            || !app.failed_routes.is_empty()
            || !app.resolved_items.is_empty())
}

/// Digest eligibility for `asset_extraction_v1`: single-hop v2+ digests only enter extraction when
/// L1 synthesis emitted `AtomProposal::Create` candidates; legacy v1 digests reuse the signal gate.
pub(crate) fn digest_eligibility(digest: &SemanticDigest, episode: &WorkEpisode) -> bool {
    if digest.schema_version >= SINGLE_HOP_SCHEMA_VERSION {
        return digest_base_eligible(digest, episode)
            && digest.application.candidates.iter().any(|cand| {
                matches!(
                    cand,
                    SemanticCandidate::AtomProposal { payload, .. }
                        if matches!(payload.as_ref(), AtomProposalPayload::Create { .. })
                )
            });
    }
    digest_has_distillation_signal(digest, episode)
}

pub(crate) fn capped_wall_time_ms(
    planner: &SynthesisPlanner,
    max_wall_time: Duration,
) -> Result<u64, crate::semantic::SemanticServiceError> {
    let ms = planner
        .llm
        .timeout
        .seconds()
        .saturating_mul(1_000)
        .min(u64::try_from(max_wall_time.as_millis()).unwrap_or(u64::MAX))
        .min(
            planner
                .llm
                .daily_wall_time_budget
                .seconds()
                .saturating_mul(1_000),
        );
    (ms > 0)
        .then_some(ms)
        .ok_or(crate::semantic::SemanticServiceError::InvalidInput)
}

pub(crate) async fn check_refs_chunked<F, Fut>(
    refs: &[String],
    admission: &F,
) -> Result<(), ProviderError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    for chunk in refs.chunks(64) {
        admission(chunk.to_vec()).await?;
    }
    Ok(())
}

pub(crate) fn job_budget(
    planner: &SynthesisPlanner,
    max_wall_time: Duration,
) -> Result<JobBudget, crate::semantic::SemanticServiceError> {
    let max_wall_time_ms = capped_wall_time_ms(planner, max_wall_time)?;
    Ok(JobBudget {
        max_items: 1,
        max_bytes: Some(128 * 1024),
        max_input_tokens: Some(
            planner
                .llm
                .daily_input_token_budget
                .clamp(1, ASSET_EXTRACTION_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            planner
                .llm
                .daily_output_token_budget
                .clamp(1, ASSET_EXTRACTION_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(2),
        max_wall_time_ms,
    })
}

fn idempotency_key(digest_id: SemanticDigestId) -> String {
    format!("{KIND}:{digest_id}")
}

fn parse_digest_id(job: &DurableJob) -> Option<SemanticDigestId> {
    let tail = job.idempotency_key.strip_prefix(&format!("{KIND}:"))?;
    SemanticDigestId::from_str(tail).ok()
}

pub(crate) fn current_digests_with_seq(
    current: &CurrentFacts,
) -> BTreeMap<SemanticDigestId, (SemanticDigest, u64)> {
    let mut out = BTreeMap::new();
    for row in current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("semantic_digest"))
    {
        if let Some(json) = row.payload_json.as_deref()
            && let Ok(JournalPayload::SemanticDigestRecorded(digest)) =
                serde_json::from_str::<JournalPayload>(json)
        {
            out.insert(digest.semantic_digest_id, (*digest, row.source_event_seq));
        }
    }
    out
}

fn current_digests(current: &CurrentFacts) -> BTreeMap<SemanticDigestId, SemanticDigest> {
    current_digests_with_seq(current)
        .into_iter()
        .map(|(id, (digest, _))| (id, digest))
        .collect()
}

pub(crate) fn plan_jobs(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    planner: &SynthesisPlanner,
    effective_config_hash: [u8; 32],
    max_wall_time: Duration,
    limit: usize,
) -> Result<Vec<DurableJob>, crate::semantic::SemanticServiceError> {
    if limit == 0 || !planner.llm.enabled || planner.provider.is_none() {
        return Ok(Vec::new());
    }
    let Ok(budget) = job_budget(planner, max_wall_time) else {
        return Ok(Vec::new());
    };
    let episodes = super::synthesis::current_synthesis_episodes(snapshot)?;
    let digests = current_digests(snapshot);
    let covered: BTreeSet<(String, [u8; 32])> = view
        .jobs
        .iter()
        .filter(|job| job.kind == KIND && job.config_hash == effective_config_hash)
        .map(|job| (job.idempotency_key.clone(), job.config_hash))
        .collect();

    let mut planned = Vec::new();
    for episode in episodes.values() {
        if episode.lifecycle_status != EpisodeLifecycle::Closed
            || episode.semantic_digest_refs.is_empty()
        {
            continue;
        }
        for digest_ref in &episode.semantic_digest_refs {
            let Ok(digest_id) = SemanticDigestId::from_str(digest_ref) else {
                continue;
            };
            let Some(digest) = digests.get(&digest_id) else {
                continue;
            };
            if !digest_eligibility(digest, episode) {
                continue;
            }
            let key = idempotency_key(digest_id);
            if covered.contains(&(key.clone(), effective_config_hash)) {
                continue;
            }
            planned.push(DurableJob {
                job_id: JobId::new_v7(),
                idempotency_key: key,
                target_revision: episode.revision_id.to_string(),
                target_watermark: episode.source_watermark.max(1),
                target_generation: episode.revision_generation,
                kind: KIND.into(),
                algorithm_revision: KIND.into(),
                model_id: Some(planner.llm.model.clone()),
                priority: 2,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: effective_config_hash,
                budget: budget.clone(),
                terminal: None,
                lease_until_us: None,
            });
            if planned.len() >= limit {
                return Ok(planned);
            }
        }
    }
    Ok(planned)
}

pub(crate) fn system_event(
    occurred_at_us: i64,
    scope: &EventScope,
    config_hash: [u8; 32],
    algorithm_revision: &str,
    payload: JournalPayload,
) -> JournalEventDraft {
    JournalEventDraft {
        occurred_at_us,
        source_kind: SourceKind::System,
        scope: scope.clone(),
        causation_id: None,
        correlation_id: None,
        effective_config_hash: config_hash,
        algorithm_revision: algorithm_revision.into(),
        payload,
    }
}

fn resolve_target(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Option<(SemanticDigestId, WorkEpisode, SemanticDigest)> {
    let digest_id = parse_digest_id(job)?;
    let rev_id = RevisionId::from_str(&job.target_revision).ok()?;
    let episodes = super::synthesis::current_synthesis_episodes(snapshot).ok()?;
    let episode = episodes
        .values()
        .find(|ep| ep.revision_id == rev_id)?
        .clone();
    if episode.revision_generation != job.target_generation {
        return None;
    }
    let digest = current_digests(snapshot).remove(&digest_id)?;
    digest_eligibility(&digest, &episode).then_some((digest_id, episode, digest))
}

pub(crate) fn is_current(snapshot: &CurrentFacts, job: &DurableJob) -> bool {
    job.kind == KIND && job.algorithm_revision == KIND && resolve_target(snapshot, job).is_some()
}

pub(crate) fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let cleaned = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>();
    let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() <= max_bytes {
        return compact;
    }
    let end = compact.floor_char_boundary(max_bytes);
    compact[..end].trim_end().to_owned()
}

pub(crate) fn repository_display_name_from_row(row: &evertrace_store::ObjectRow) -> Option<String> {
    let json = row.payload_json.as_deref()?;
    let JournalPayload::RepositoryInstanceRecorded(repo) =
        serde_json::from_str::<JournalPayload>(json).ok()?
    else {
        return None;
    };
    let trimmed = repo.current_path.trim_end_matches(['/', '\\']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(trimmed);
    let clean = sanitize_single_line(base, 128);
    (!clean.is_empty()).then_some(clean)
}

pub(crate) fn repository_display_name(
    snapshot: &CurrentFacts,
    repo_id: evertrace_domain::ids::RepositoryId,
) -> Option<String> {
    let row = snapshot.other_row(&evertrace_store::repository::repository_row_id(&repo_id))?;
    repository_display_name_from_row(row)
}

fn is_valid_closed_constraint_value(
    field: evertrace_domain::semantic::ConstraintField,
    value: &evertrace_domain::semantic::ConstraintValue,
) -> bool {
    use evertrace_domain::semantic::{ConstraintField, ConstraintValue};
    if field == ConstraintField::RevisionActive {
        return matches!(value, ConstraintValue::Boolean(_));
    }
    let ConstraintValue::Text(raw) = value else {
        return false;
    };
    match field {
        ConstraintField::PhaseKind => matches!(
            raw.as_str(),
            "orient"
                | "inspect"
                | "reproduce"
                | "diagnose"
                | "design"
                | "implement"
                | "verify"
                | "execute"
                | "analyze"
                | "recover"
                | "deliver"
                | "unknown"
        ),
        ConstraintField::VerifierState => {
            matches!(
                raw.as_str(),
                "unverified" | "passed" | "failed" | "inconclusive"
            )
        }
        _ => false,
    }
}

fn is_allowed_extracted_constraint(expr: &evertrace_domain::semantic::ConstraintExpr) -> bool {
    use evertrace_domain::semantic::{ConstraintExpr, ConstraintField};
    match expr {
        ConstraintExpr::All { terms } | ConstraintExpr::Any { terms } => {
            terms.iter().all(is_allowed_extracted_constraint)
        }
        ConstraintExpr::Not { term } => is_allowed_extracted_constraint(term),
        ConstraintExpr::Eq { field, value } => is_valid_closed_constraint_value(*field, value),
        ConstraintExpr::In { field, values } => values
            .iter()
            .all(|value| is_valid_closed_constraint_value(*field, value)),
        ConstraintExpr::Exists { field } | ConstraintExpr::Changed { field } => {
            matches!(
                field,
                ConstraintField::PhaseKind
                    | ConstraintField::VerifierState
                    | ConstraintField::RevisionActive
            )
        }
        ConstraintExpr::Transitioned { field, from, to } => {
            is_valid_closed_constraint_value(*field, from)
                && is_valid_closed_constraint_value(*field, to)
        }
    }
}

pub(crate) fn sanitize_extracted_applicability(
    mut expr: evertrace_domain::semantic::ApplicabilityExpr,
) -> evertrace_domain::semantic::ApplicabilityExpr {
    use evertrace_domain::semantic::ApplicabilityExpr;
    if let ApplicabilityExpr::Constraint(inner) = &mut expr {
        normalize_constraint_expr(inner);
        if inner.validate().is_err() || !is_allowed_extracted_constraint(inner) {
            tracing::debug!(
                target: "evertrace_lifecycle",
                "downgraded unsupported LLM applicability_expr to always"
            );
            return ApplicabilityExpr::Always;
        }
    }
    expr
}

pub(crate) fn normalize_constraint_expr(expr: &mut evertrace_domain::semantic::ConstraintExpr) {
    use evertrace_domain::semantic::ConstraintExpr;
    match expr {
        ConstraintExpr::All { terms } | ConstraintExpr::Any { terms } => {
            for term in terms {
                normalize_constraint_expr(term);
            }
        }
        ConstraintExpr::Not { term } => normalize_constraint_expr(term),
        ConstraintExpr::In { values, .. } => {
            values.sort();
            values.dedup();
        }
        ConstraintExpr::Eq { .. }
        | ConstraintExpr::Exists { .. }
        | ConstraintExpr::Changed { .. }
        | ConstraintExpr::Transitioned { .. } => {}
    }
}

pub(crate) fn normalize_atom_value(value: &mut evertrace_domain::semantic::AtomValue) {
    value.text = sanitize_single_line(&value.text, 16 * 1024);
    value.subject = sanitize_single_line(&value.subject, 1024);
    value.predicate = sanitize_single_line(&value.predicate, 1024);
    value.object = value
        .object
        .as_deref()
        .map(|s| sanitize_single_line(s, 1024))
        .filter(|s| !s.is_empty());
    for q in &mut value.qualifiers {
        q.name = sanitize_single_line(&q.name, 1024);
        q.value = sanitize_single_line(&q.value, 1024);
    }
    value
        .qualifiers
        .retain(|q| !q.name.is_empty() && !q.value.is_empty());
    value.qualifiers.sort();
    value.qualifiers.dedup();
    value.qualifiers.truncate(64);
}

fn normalize_text_list(items: &mut Vec<String>, max_bytes: usize) {
    for item in items.iter_mut() {
        *item = sanitize_single_line(item, max_bytes);
    }
    items.retain(|s| !s.is_empty());
    items.truncate(64);
}

pub(crate) fn default_procedure_constraint_expr(
    active_match: bool,
) -> evertrace_domain::semantic::ConstraintExpr {
    evertrace_domain::semantic::ConstraintExpr::Eq {
        field: evertrace_domain::semantic::ConstraintField::RevisionActive,
        value: evertrace_domain::semantic::ConstraintValue::Boolean(active_match),
    }
}

pub(crate) fn sanitize_procedure_constraint_expr(
    expr: &mut evertrace_domain::semantic::ConstraintExpr,
    active_match: bool,
) {
    normalize_constraint_expr(expr);
    if expr.validate().is_err() || !is_allowed_extracted_constraint(expr) {
        tracing::debug!(
            target: "evertrace_lifecycle",
            active_match,
            "sanitized unsupported LLM procedure constraint_expr to revision_active default"
        );
        *expr = default_procedure_constraint_expr(active_match);
    }
}

pub(crate) fn normalize_procedure_draft(draft: &mut ProcedureDraft) {
    draft.title = sanitize_single_line(&draft.title, 2048);
    draft.summary = sanitize_single_line(&draft.summary, 2048);
    draft.when.stage = sanitize_single_line(&draft.when.stage, 2048);
    normalize_text_list(&mut draft.when.goals, 2048);
    normalize_text_list(&mut draft.when.targets, 2048);
    normalize_text_list(&mut draft.when.signals, 2048);
    normalize_text_list(&mut draft.when.requires, 2048);
    normalize_text_list(&mut draft.when.excludes, 2048);
    normalize_text_list(&mut draft.actions.stages, 2048);
    normalize_text_list(&mut draft.actions.avoid, 2048);
    for branch in &mut draft.actions.branches {
        branch.label = sanitize_single_line(&branch.label, 2048);
        normalize_text_list(&mut branch.stages, 2048);
        sanitize_procedure_constraint_expr(&mut branch.condition, true);
    }
    draft
        .actions
        .branches
        .retain(|b| !b.label.is_empty() && !b.stages.is_empty());
    draft.actions.branches.truncate(64);
    normalize_text_list(&mut draft.done.success, 2048);
    normalize_text_list(&mut draft.done.abort, 2048);
    normalize_text_list(&mut draft.done.verify, 2048);
    normalize_text_list(&mut draft.pitfalls, 2048);
    sanitize_procedure_constraint_expr(&mut draft.applicability_expr, true);
    sanitize_procedure_constraint_expr(&mut draft.avoid_expr, false);
    sanitize_procedure_constraint_expr(&mut draft.completion_expr, false);
}

pub(crate) fn build_extracted_atom_draft(
    atom: ProviderExtractedAtom,
    atom_scope: AtomScope,
    item_refs: Vec<String>,
    occurred_at_us: i64,
) -> Option<AtomDraft> {
    let mut value: evertrace_domain::semantic::AtomValue = atom.value.into();
    normalize_atom_value(&mut value);
    let applicability_expr = sanitize_extracted_applicability(atom.applicability_expr);
    let draft = AtomDraft {
        kind: atom.atom_kind,
        epistemic_status: if atom.atom_kind.is_normative() {
            EpistemicStatus::NotApplicable
        } else {
            EpistemicStatus::Unverified
        },
        value,
        scope: atom_scope,
        applicability_expr,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: occurred_at_us,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::LlmDerived],
        source_observation_refs: Vec::new(),
        evidence_refs: item_refs,
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    };
    draft.validate_unprivileged().ok().map(|()| draft)
}

fn prepare_drafts(
    output: crate::provider::AssetExtractionOutput,
    episode: &WorkEpisode,
    digest: &SemanticDigest,
    digest_id: SemanticDigestId,
    occurred_at_us: i64,
) -> Vec<PreparedDraft> {
    let atom_scope = match episode.repository_instance_id {
        Some(repository_instance_id) => AtomScope::Repository {
            repository_instance_id,
        },
        None => AtomScope::Task {
            task_id: episode.task_id,
        },
    };

    let mut prepared = Vec::new();
    for atom in output.atoms.into_iter().take(MAX_ATOMS_PER_EPISODE) {
        let item_refs = select_supporting_refs(digest, &atom.supporting_refs);
        let Some(draft) =
            build_extracted_atom_draft(atom, atom_scope.clone(), item_refs.clone(), occurred_at_us)
        else {
            tracing::warn!(
                target: "evertrace_lifecycle",
                digest = %digest_id,
                "asset extraction dropped invalid atom draft"
            );
            continue;
        };
        prepared.push(PreparedDraft::Atom {
            draft: Box::new(draft),
            source_refs: item_refs,
        });
    }
    prepared
}

fn prepare_single_hop_drafts(digest: &SemanticDigest) -> Vec<PreparedDraft> {
    let mut prepared = Vec::new();
    for cand in &digest.application.candidates {
        if prepared.len() >= MAX_ATOMS_PER_EPISODE {
            break;
        }
        let SemanticCandidate::AtomProposal { payload, .. } = cand else {
            continue;
        };
        let AtomProposalPayload::Create { draft } = payload.as_ref() else {
            continue;
        };
        if draft.validate_unprivileged().is_err() {
            continue;
        }
        let source_refs = select_supporting_refs(digest, &draft.evidence_refs);
        let mut normalized = draft.clone();
        normalized.evidence_refs = source_refs.clone();
        if normalized.validate_unprivileged().is_err() {
            continue;
        }
        prepared.push(PreparedDraft::Atom {
            draft: Box::new(normalized),
            source_refs,
        });
    }
    prepared
}

pub(crate) struct AssetExtractionOutcome {
    pub command: JournalCommand,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub calls: u32,
    pub wall_time_us: u64,
    pub corroborated_atoms: Vec<evertrace_domain::ids::AtomId>,
    pub corroborated_proposals: Vec<(evertrace_domain::ids::RevisionProposalId, RevisionId)>,
}

pub(crate) async fn execute<F, Fut>(
    writer: &crate::WriterHandle,
    planner: &SynthesisPlanner,
    embedding: &evertrace_domain::config::EmbeddingConfig,
    current: CurrentFacts,
    job: &DurableJob,
    occurred_at_us: i64,
    admission: F,
) -> Result<AssetExtractionOutcome, crate::semantic::SemanticServiceError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    let (digest_id, episode, digest) =
        resolve_target(&current, job).ok_or(crate::semantic::SemanticServiceError::BaseConflict)?;

    let episode_time_us = episode_event_time_us(&current, &digest, occurred_at_us);
    let mut all_source_refs = digest.selected_direct_refs.clone();
    all_source_refs.sort();
    all_source_refs.dedup();

    let scope = EventScope {
        task_id: Some(episode.task_id.to_string()),
        workstream_id: Some(episode.workstream_id.to_string()),
        ..EventScope::default()
    };
    let repository_name = episode
        .repository_instance_id
        .and_then(|id| repository_display_name(&current, id));
    drop(current);

    let Some(provider) = planner.provider.as_ref() else {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    };

    let check_all = || check_refs_chunked(&all_source_refs, &admission);
    let max_out = job
        .budget
        .max_output_tokens
        .unwrap_or(ASSET_EXTRACTION_MAX_OUTPUT_TOKENS);

    let (
        mut total_input_tokens,
        mut total_output_tokens,
        mut total_calls,
        mut total_wall_time_us,
        prepared_drafts,
    ) = if digest.schema_version >= SINGLE_HOP_SCHEMA_VERSION {
        (
            0_u64,
            0_u64,
            0_u32,
            0_u64,
            prepare_single_hop_drafts(&digest),
        )
    } else {
        let primary_targets = episode
            .phase_contract
            .primary_targets
            .iter()
            .take(16)
            .cloned()
            .collect();
        let input = AssetExtractionInput {
            repository_name: repository_name.clone(),
            episode_label: episode.phase_contract.phase_label.clone(),
            episode_goal: episode.phase_contract.local_goal.clone(),
            primary_targets,
            outcome_score: digest.application.outcome_score,
            key_insight: digest.application.key_insight.clone(),
            approach: digest.application.approach.clone(),
            decision_delta: digest.application.decision_delta.clone(),
            failed_routes: digest.application.failed_routes.clone(),
            outcome_delta: digest.application.outcome_delta.clone(),
            resolved_items: digest.application.resolved_items.clone(),
        };
        let outcome = provider
            .extract_assets(&input, max_out, &check_all)
            .await
            .map_err(|err| {
                tracing::warn!(
                    target: "evertrace_lifecycle",
                    digest = %digest_id,
                    error = ?err,
                    "asset extraction provider call failed"
                );
                match err {
                    ProviderError::Schema => crate::semantic::SemanticServiceError::InvalidInput,
                    _ => crate::semantic::SemanticServiceError::BaseConflict,
                }
            })?;
        let drafts = prepare_drafts(outcome.output, &episode, &digest, digest_id, occurred_at_us);
        (
            outcome.input_tokens,
            outcome.output_tokens,
            1_u32,
            outcome.wall_time_us,
            drafts,
        )
    };

    let mut offered_candidates: Vec<Vec<(String, CandidateEntry, f64)>> = Vec::new();
    let mut reconcile_ops = Vec::new();
    let mut reconcile_failed = false;

    if !prepared_drafts.is_empty()
        && let Some(repo_id) = episode.repository_instance_id
    {
        let pre_fresh = writer
            .project_current(true)
            .await
            .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
        let pre_view =
            SemanticCurrentView::from_rows(pre_fresh.frontier(), pre_fresh.other_rows())?;
        let pool = collect_repo_candidates(&pre_fresh, &pre_view, repo_id);
        let semantic_rank_maps = semantic_candidate_ranks(
            writer,
            embedding,
            &pre_fresh,
            repo_id,
            &prepared_drafts,
            &pool,
        )
        .await;
        drop(pre_fresh);

        let mut groups = Vec::new();
        for (idx, draft) in prepared_drafts.iter().enumerate() {
            let offered_for_draft: Vec<(String, CandidateEntry, f64)> = rank_candidates(
                draft,
                &pool,
                semantic_rank_maps.get(idx).and_then(Option::as_ref),
            )
            .into_iter()
            .map(|(cand, score)| (cand.candidate_id.clone(), cand.clone(), score))
            .collect();
            if !offered_for_draft.is_empty() {
                groups.push(AssetReconcileDraftGroup {
                    draft: draft.to_reconcile_draft(idx, episode_time_us),
                    candidates: offered_for_draft
                        .iter()
                        .map(|(_, cand, _)| cand.to_reconcile_candidate(episode_time_us))
                        .collect(),
                });
            }
            offered_candidates.push(offered_for_draft);
        }

        if !groups.is_empty() {
            let reconcile_max_out = max_out.min(ASSET_RECONCILE_MAX_OUTPUT_TOKENS);
            match provider
                .reconcile_assets(
                    &AssetReconcileInput {
                        repository_name,
                        groups,
                    },
                    reconcile_max_out,
                    &check_all,
                )
                .await
            {
                Ok(rec) => {
                    total_input_tokens = total_input_tokens.saturating_add(rec.input_tokens);
                    total_output_tokens = total_output_tokens.saturating_add(rec.output_tokens);
                    total_calls = total_calls.saturating_add(1);
                    total_wall_time_us = total_wall_time_us.saturating_add(rec.wall_time_us);
                    reconcile_ops = rec.output.ops;
                }
                Err(err) if !matches!(err, ProviderError::Schema) => {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        digest = %digest_id,
                        error = ?err,
                        "asset reconcile failed with retryable error; aborting write to prevent duplicates"
                    );
                    return Err(crate::semantic::SemanticServiceError::BaseConflict);
                }
                Err(err) => {
                    reconcile_failed = true;
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        digest = %digest_id,
                        error = ?err,
                        "asset reconcile returned invalid schema; using conservative fallback"
                    );
                }
            }
        }
    }

    check_refs_chunked(&all_source_refs, &admission)
        .await
        .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;

    let (mut events, created_proposals, corroborated_atoms, corroborated_proposals) =
        if prepared_drafts.is_empty() {
            (Vec::new(), 0, Vec::new(), Vec::new())
        } else {
            let fresh = writer
                .project_current(true)
                .await
                .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
            let view = SemanticCurrentView::from_rows(fresh.frontier(), fresh.other_rows())?;
            let candidate_refs: Vec<String> = prepared_drafts
                .iter()
                .flat_map(|d| d.source_refs().iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let deletion_admission =
                ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(
                    &fresh,
                    &candidate_refs,
                )?;
            let ctx = EmitCtx {
                view: &view,
                deletion_admission: &deletion_admission,
                scope: &scope,
                config_hash: job.config_hash,
                occurred_at_us,
                algorithm_revision: KIND,
                evidence_digests: vec![digest_id.to_string()],
            };
            apply_reconcile_plan(
                &ctx,
                prepared_drafts,
                &offered_candidates,
                &reconcile_ops,
                reconcile_failed,
                episode_time_us,
            )
        };

    let mut terminal = job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(format!("{digest_id}:{created_proposals}")),
    }));
    events.push(system_event(
        occurred_at_us,
        &scope,
        job.config_hash,
        KIND,
        JournalPayload::JobState(terminal),
    ));

    let command = JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    Ok(AssetExtractionOutcome {
        command,
        input_tokens: total_input_tokens,
        output_tokens: total_output_tokens,
        calls: total_calls,
        wall_time_us: total_wall_time_us,
        corroborated_atoms,
        corroborated_proposals,
    })
}

async fn semantic_candidate_ranks(
    writer: &crate::WriterHandle,
    embedding: &evertrace_domain::config::EmbeddingConfig,
    snapshot: &CurrentFacts,
    repo_id: evertrace_domain::ids::RepositoryId,
    drafts: &[PreparedDraft],
    pool: &[CandidateEntry],
) -> Vec<Option<BTreeMap<String, usize>>> {
    if !embedding.enabled || drafts.is_empty() || pool.is_empty() {
        return vec![None; drafts.len()];
    }
    let Ok(provider) = crate::provider::EmbeddingProvider::new(embedding) else {
        return vec![None; drafts.len()];
    };
    let batch_cap = usize::from(provider.batch_size()).max(1);
    let queries: Vec<String> = drafts
        .iter()
        .take(batch_cap)
        .map(PreparedDraft::search_text)
        .collect();
    let budget = provider.timeout().min(Duration::from_secs(6));
    let Ok(Ok(vectors)) = tokio::time::timeout(budget, provider.embed(&queries)).await else {
        return vec![None; drafts.len()];
    };
    let mut row_to_candidate = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if matches!(
            row.object_kind.as_deref(),
            Some("atom_revision" | "revision_proposal_revision")
        ) && let Some(obj_id) = row.object_id.as_deref()
        {
            row_to_candidate.insert(format!("search:object:{}", row.row_id), obj_id.to_owned());
        }
    }
    let filter = evertrace_store::SearchHardFilter {
        repository_id: Some(repo_id.to_string()),
        ..evertrace_store::SearchHardFilter::default()
    };
    let zvec_filter = evertrace_store::search::zvec_scope_filter(&filter);
    let model = provider.model().to_owned();
    let mut out = vec![None; drafts.len()];
    for (idx, vector) in vectors.into_iter().enumerate() {
        let Ok(hits) = writer
            .read_handle()
            .search_vectors(model.clone(), vector, zvec_filter.clone(), 16)
            .await
        else {
            continue;
        };
        let mut ranks = BTreeMap::new();
        for (rank, hit) in hits.into_iter().enumerate() {
            if let Some(cid) = row_to_candidate.get(&hit.row_id) {
                ranks.entry(cid.clone()).or_insert(rank);
            }
        }
        if !ranks.is_empty() {
            out[idx] = Some(ranks);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::reconcile::{
        CandidateTarget, FALLBACK_DIRECT_REFS, MIN_CANDIDATE_SIMILARITY, feature_set,
    };
    use super::*;
    use crate::provider::{AssetReconcileAction, AssetReconcileOp};
    use evertrace_domain::{
        ids::{RepositoryId, RevisionProposalId, TaskId, WorkEpisodeId, WorkstreamId},
        semantic::{
            ApplicabilityExpr, AtomKind, AtomProposalPayload, AtomValue, ProposalCreatedBy,
            ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus,
            ProposalTargetKind, RevisionProposal, SemanticCompleteness, SemanticDigestApplication,
            SemanticDigestTrigger, SemanticStructuredDelta,
        },
        work::{BoundaryStatus, CaptureSummary, PendingDeltaStats, PhaseContract, PhaseKind},
    };

    fn sample_episode(with_repo: bool) -> WorkEpisode {
        WorkEpisode {
            episode_id: WorkEpisodeId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: TaskId::new_v7(),
            workstream_id: WorkstreamId::new_v7(),
            repository_instance_id: with_repo.then(RepositoryId::new_v7),
            worktree_instance_id: None,
            phase_contract: PhaseContract {
                local_goal: "Resolve deadlock".into(),
                phase_kind: PhaseKind::Verify,
                phase_label: "Fix lock ordering".into(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "tests pass".into(),
                expected_state_transition: "deadlock fixed".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 1,
            semantic_watermark: 1,
            confirmation_watermark: 1,
            capture_watermark: 1,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["s1".into()],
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
            pending_semantic_delta: None,
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: Vec::new(),
        }
    }

    fn sample_digest(
        ep: &WorkEpisode,
        outcome_score: Option<u8>,
        has_exploration: Option<bool>,
        has_user_correction: Option<bool>,
    ) -> SemanticDigest {
        SemanticDigest {
            semantic_digest_id: SemanticDigestId::new_v7(),
            episode_id: Some(ep.episode_id),
            episode_revision_id: Some(ep.revision_id),
            task_id: Some(ep.task_id),
            repository_id: ep.repository_instance_id,
            worktree_id: ep.worktree_instance_id,
            from_watermark: 0,
            to_watermark: 1,
            episode_source_watermark: Some(1),
            episode_confirmation_watermark: Some(1),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            status: SemanticDigestStatus::LlmEnriched,
            selected_direct_refs: vec!["obs:019d0000-0000-7000-8000-000000000001".into()],
            application: SemanticDigestApplication {
                decision_delta: vec![SemanticStructuredDelta {
                    label: "lock_order".into(),
                    value: "Acquire lock_a before lock_b".into(),
                    direct_refs: Vec::new(),
                }],
                failed_routes: Vec::new(),
                outcome_delta: Vec::new(),
                open_loops: Vec::new(),
                resolved_items: Vec::new(),
                progress_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
                approach: Some("1. Enforced lock ordering.".into()),
                key_insight: Some("Lock ordering prevents AB-BA deadlock.".into()),
                outcome_score,
                has_exploration,
                has_user_correction,
            },
            model_id: "test-model".into(),
            prompt_hash: [1; 32],
            schema_version: 1,
            algorithm_revision: evertrace_store::SEMANTIC_SYNTHESIS_JOB_KIND.into(),
            effective_config_hash: [2; 32],
            job_fingerprint: [3; 32],
            created_at_us: 1_796_469_600_000_000,
            source_target: None,
        }
    }

    #[test]
    fn digest_eligibility_enforces_signal_and_repository_value_gate() {
        let ep = sample_episode(true);
        let ep_no_repo = sample_episode(false);

        let routine = sample_digest(&ep, Some(90), Some(false), Some(false));
        assert!(!digest_eligibility(&routine, &ep));

        let high_no_repo = sample_digest(&ep_no_repo, Some(90), Some(true), Some(false));
        assert!(!digest_eligibility(&high_no_repo, &ep_no_repo));

        let failed_lesson = sample_digest(&ep, Some(25), Some(true), Some(false));
        assert!(digest_eligibility(&failed_lesson, &ep));

        let verified_win = sample_digest(&ep, Some(85), Some(false), Some(true));
        assert!(digest_eligibility(&verified_win, &ep));
    }

    #[test]
    fn normalizes_unsorted_qualifiers_and_constraint_in_values_for_validation() {
        use evertrace_domain::semantic::{
            ConstraintExpr, ConstraintField, ConstraintValue, SemanticQualifier,
        };
        let mut val = AtomValue {
            text: "line1\nline2\tvalue".into(),
            subject: "subject\n".into(),
            predicate: "predicate".into(),
            object: Some("   ".into()),
            qualifiers: vec![
                SemanticQualifier {
                    name: "zeta".into(),
                    value: "2".into(),
                },
                SemanticQualifier {
                    name: "alpha".into(),
                    value: "1".into(),
                },
                SemanticQualifier {
                    name: "alpha".into(),
                    value: "1".into(),
                },
            ],
            critical_revision_refs: Vec::new(),
        };
        normalize_atom_value(&mut val);
        assert!(val.validate().is_ok());
        assert_eq!(val.object, None);
        assert_eq!(val.qualifiers.len(), 2);
        assert_eq!(val.qualifiers[0].name, "alpha");

        let mut expr = ConstraintExpr::In {
            field: ConstraintField::PhaseKind,
            values: vec![
                ConstraintValue::Text("verify".into()),
                ConstraintValue::Text("diagnose".into()),
                ConstraintValue::Text("verify".into()),
            ],
        };
        normalize_constraint_expr(&mut expr);
        assert!(expr.validate().is_ok());

        // Valid closed phase_kind/verifier_state constraints survive sanitization;
        // free-form or unknown LLM fields downgrade safely to Always.
        let kept = sanitize_extracted_applicability(ApplicabilityExpr::Constraint(expr.clone()));
        assert_eq!(kept, ApplicabilityExpr::Constraint(expr));

        for rejected in [
            ConstraintExpr::Eq {
                field: ConstraintField::OperationKind,
                value: ConstraintValue::Text("job_retirement".into()),
            },
            ConstraintExpr::Eq {
                field: ConstraintField::Toolchain,
                value: ConstraintValue::Text("git".into()),
            },
            ConstraintExpr::Eq {
                field: ConstraintField::PhaseKind,
                value: ConstraintValue::Text("invented_phase".into()),
            },
        ] {
            assert_eq!(
                sanitize_extracted_applicability(ApplicabilityExpr::Constraint(rejected)),
                ApplicabilityExpr::Always
            );
        }
    }

    #[test]
    fn select_supporting_refs_prefers_cited_then_delta_and_caps_fallback() {
        let ep = sample_episode(true);
        let mut digest = sample_digest(&ep, Some(80), Some(true), Some(false));
        digest.selected_direct_refs = (0..200).map(|i| format!("obs:{i:04}")).collect();
        digest.application.decision_delta[0].direct_refs =
            vec!["obs:0010".into(), "obs:0020".into()];

        let cited = select_supporting_refs(
            &digest,
            &["obs:0099".into(), "obs:invalid".into(), "obs:0005".into()],
        );
        assert_eq!(cited, vec!["obs:0005", "obs:0099"]);

        let from_delta = select_supporting_refs(&digest, &[]);
        assert_eq!(from_delta, vec!["obs:0010", "obs:0020"]);

        digest.application.decision_delta[0].direct_refs.clear();
        let fallback = select_supporting_refs(&digest, &[]);
        assert_eq!(fallback.len(), FALLBACK_DIRECT_REFS);
    }

    #[test]
    fn reconcile_plan_dedups_pending_updates_in_place_and_guards_time_order() {
        let repo = RepositoryId::new_v7();
        let make_atom_draft = |subject: &str, text: &str, obs: &str| AtomDraft {
            kind: AtomKind::Decision,
            epistemic_status: EpistemicStatus::NotApplicable,
            value: AtomValue {
                text: text.into(),
                subject: subject.into(),
                predicate: "要求".into(),
                object: Some("先独立盲审".into()),
                qualifiers: Vec::new(),
                critical_revision_refs: Vec::new(),
            },
            scope: AtomScope::Repository {
                repository_instance_id: repo,
            },
            applicability_expr: ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: ValidityInterval {
                valid_from_us: 2_000,
                valid_until_us: None,
            },
            provenance: vec![AtomProvenance::LlmDerived],
            source_observation_refs: Vec::new(),
            evidence_refs: vec![obs.into()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
        };

        let existing_draft =
            make_atom_draft("负例策略", "未盲审的竞争段不能自动当作负例样本", "obs:0001");
        let mut existing = RevisionProposal {
            proposal_id: RevisionProposalId::new_v7(),
            proposal_revision_id: RevisionId::new_v7(),
            parent_proposal_revision_id: None,
            target_kind: ProposalTargetKind::Atom,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                draft: existing_draft,
            })),
            evidence_refs: vec!["sdig:0001".into()],
            source_cohort_refs: vec!["obs:0001".into()],
            source_cohort_hash: [0; 32],
            fingerprint: [0; 32],
            eligibility: ProposalEligibility::ManualRequired,
            status: ProposalStatus::Pending,
            waiting_on: Vec::new(),
            review_reason: None,
            created_by: ProposalCreatedBy::Agent,
            acceptance: None,
            created_at_us: 5_000,
            reviewed_at_us: None,
        };
        existing.source_cohort_hash = existing.recompute_source_cohort_hash().unwrap();
        existing.fingerprint = existing.recompute_fingerprint().unwrap();

        let mut view = SemanticCurrentView::default();
        view.proposals
            .insert(existing.proposal_id, existing.clone());
        let admission = ObjectDeletionCandidateAdmissionView::from_rows(&[]).unwrap();

        let cand_text = "负例策略 要求 先独立盲审 未盲审的竞争段不能自动当作负例样本";
        let cand_entry = CandidateEntry {
            candidate_id: existing.proposal_id.to_string(),
            source: "pending_proposal",
            asset_kind: "atom",
            kind: "decision".into(),
            title: "负例策略".into(),
            text: "未盲审的竞争段不能自动当作负例样本".into(),
            created_at_us: existing.created_at_us,
            features: feature_set(cand_text),
            evidence_snippets: Vec::new(),
            target: CandidateTarget::PendingProposal(Box::new(existing.clone())),
        };

        let refined_draft = PreparedDraft::Atom {
            draft: Box::new(make_atom_draft(
                "负例策略",
                "未盲审竞争段禁止自动作为强负例，必须先经独立盲审再入训练集",
                "obs:0002",
            )),
            source_refs: vec!["obs:0002".into()],
        };
        let ranked = rank_candidates(&refined_draft, std::slice::from_ref(&cand_entry), None);
        assert_eq!(ranked.len(), 1);
        assert!(ranked[0].1 >= MIN_CANDIDATE_SIMILARITY);

        let offered = vec![vec![(
            cand_entry.candidate_id.clone(),
            cand_entry.clone(),
            ranked[0].1,
        )]];
        let ops = vec![AssetReconcileOp {
            draft_idx: 0,
            action: AssetReconcileAction::Update,
            target_id: Some(existing.proposal_id.to_string()),
            merged_value: Some(crate::provider::ProviderAtomValue {
                text: "合并后规则：未盲审竞争段不能自动当作负例，需独立盲审后再入训练集".into(),
                subject: "EverTrace 负例策略".into(),
                predicate: "入训练集前需先独立盲审".into(),
                object: None,
                qualifiers: Vec::new(),
            }),
            reason: Some("refined".into()),
        }];

        let scope = EventScope::default();
        let blocked_ctx = EmitCtx {
            view: &view,
            deletion_admission: &admission,
            scope: &scope,
            config_hash: [7; 32],
            occurred_at_us: 6_000,
            algorithm_revision: KIND,
            evidence_digests: vec![SemanticDigestId::new_v7().to_string()],
        };
        let (blocked_events, blocked_count, _, _) = apply_reconcile_plan(
            &blocked_ctx,
            vec![refined_draft.clone()],
            &offered,
            &ops,
            false,
            3_000,
        );
        assert_eq!(blocked_count, 0);
        assert!(blocked_events.is_empty());

        let new_digest = SemanticDigestId::new_v7();
        let ctx = EmitCtx {
            view: &view,
            deletion_admission: &admission,
            scope: &scope,
            config_hash: [7; 32],
            occurred_at_us: 6_000,
            algorithm_revision: KIND,
            evidence_digests: vec![new_digest.to_string()],
        };
        let (events, count, _, corroborated_proposals) =
            apply_reconcile_plan(&ctx, vec![refined_draft], &offered, &ops, false, 6_000);
        assert_eq!(count, 1);
        assert_eq!(events.len(), 1);
        assert_eq!(corroborated_proposals.len(), 1);
        let JournalPayload::RevisionProposalRecorded(updated) = &events[0].payload else {
            panic!("expected RevisionProposalRecorded");
        };
        assert_eq!(updated.proposal_id, existing.proposal_id);
        assert_eq!(
            updated.parent_proposal_revision_id,
            Some(existing.proposal_revision_id)
        );
        assert!(updated.evidence_refs.contains(&"sdig:0001".to_owned()));
        assert!(updated.evidence_refs.contains(&new_digest.to_string()));
        assert_eq!(
            updated.source_cohort_refs,
            vec!["obs:0001".to_owned(), "obs:0002".to_owned()]
        );
        let ProposalPayload::Atom(updated_pl) = &updated.payload else {
            panic!("expected Atom payload");
        };
        let AtomProposalPayload::Create {
            draft: merged_draft,
        } = updated_pl.as_ref()
        else {
            panic!("expected Create payload");
        };
        assert_eq!(merged_draft.value.subject, "EverTrace 负例策略");
        assert!(merged_draft.value.text.contains("合并后规则"));

        // Deprecate on an older active atom submits a ManualRequired deprecation proposal,
        // while an older episode targeting a newer active atom is blocked by time monotonicity.
        let active_atom = evertrace_domain::semantic::Atom {
            atom_id: evertrace_domain::ids::AtomId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            kind: AtomKind::Fact,
            epistemic_status: EpistemicStatus::Supported,
            lifecycle_status: evertrace_domain::semantic::AtomLifecycleStatus::Active,
            authority: evertrace_domain::semantic::AtomAuthority::UserExplicit,
            value: AtomValue {
                text: "旧机制：仅配置重载即可淘汰旧任务".into(),
                subject: "EverTrace 调度器重载".into(),
                predicate: "重载即淘汰".into(),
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
                valid_from_us: 4_000,
                valid_until_us: None,
            },
            provenance: vec![AtomProvenance::LlmDerived],
            user_authorization_provenance: None,
            policy_authority_provenance: None,
            source_observation_refs: Vec::new(),
            evidence_refs: vec!["obs:0001".into()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
            created_at_us: 5_000,
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
        };
        view.atoms.insert(active_atom.atom_id, active_atom.clone());
        view.atom_revisions
            .insert(active_atom.revision_id, active_atom.clone());
        let active_cand = CandidateEntry {
            candidate_id: active_atom.atom_id.to_string(),
            source: "active_atom",
            asset_kind: "atom",
            kind: "fact".into(),
            title: active_atom.value.subject.clone(),
            text: active_atom.value.text.clone(),
            created_at_us: active_atom.created_at_us,
            features: feature_set(&active_atom.value.text),
            evidence_snippets: Vec::new(),
            target: CandidateTarget::ActiveAtom(Box::new(active_atom.clone())),
        };
        assert_eq!(
            active_cand.to_reconcile_candidate(6_000).temporal_relation,
            "older_than_draft"
        );
        assert_eq!(
            active_cand.to_reconcile_candidate(4_000).temporal_relation,
            "newer_than_draft"
        );
        let dep_draft = PreparedDraft::Atom {
            draft: Box::new(make_atom_draft(
                "EverTrace 调度器重载",
                "仅配置重载不会触发旧任务淘汰，必须重启执行 tick",
                "obs:0004",
            )),
            source_refs: vec!["obs:0004".into()],
        };
        let dep_offered = vec![vec![(active_cand.candidate_id.clone(), active_cand, 0.5)]];
        let dep_ops = vec![AssetReconcileOp {
            draft_idx: 0,
            action: AssetReconcileAction::Deprecate,
            target_id: Some(active_atom.atom_id.to_string()),
            merged_value: None,
            reason: Some("Superseded by tick-driven retirement behavior".into()),
        }];
        let dep_ctx = EmitCtx {
            view: &view,
            deletion_admission: &admission,
            scope: &scope,
            config_hash: [7; 32],
            occurred_at_us: 7_000,
            algorithm_revision: KIND,
            evidence_digests: vec![new_digest.to_string()],
        };
        let (old_dep_ev, old_dep_cnt, _, _) = apply_reconcile_plan(
            &dep_ctx,
            vec![dep_draft.clone()],
            &dep_offered,
            &dep_ops,
            false,
            4_000,
        );
        assert_eq!(old_dep_cnt, 0);
        assert!(old_dep_ev.is_empty());

        let (dep_ev, dep_cnt, _, _) = apply_reconcile_plan(
            &dep_ctx,
            vec![dep_draft],
            &dep_offered,
            &dep_ops,
            false,
            7_000,
        );
        assert_eq!(dep_cnt, 1);
        let JournalPayload::RevisionProposalRecorded(dep_prop) = &dep_ev[0].payload else {
            panic!("expected deprecation proposal");
        };
        assert_eq!(dep_prop.operation, ProposalOperation::Deprecate);
        assert_eq!(dep_prop.eligibility, ProposalEligibility::ManualRequired);
        assert_eq!(
            dep_prop.target_id,
            Some(evertrace_domain::semantic::ProposalTargetId::Atom(
                active_atom.atom_id
            ))
        );

        // Small same-kind pool still surfaces low-lexical-overlap candidates for semantic reconcile.
        let different_wording = PreparedDraft::Atom {
            draft: Box::new(make_atom_draft(
                "blind review policy",
                "Require independent evaluation before admitting training candidates",
                "obs:0003",
            )),
            source_refs: vec!["obs:0003".into()],
        };
        let small_pool =
            rank_candidates(&different_wording, std::slice::from_ref(&cand_entry), None);
        assert_eq!(small_pool.len(), 1);
    }

    #[test]
    fn single_hop_v2_digest_gates_on_candidates_and_reuses_exact_drafts() {
        let episode = sample_episode(true);
        let mut digest = sample_digest(&episode, Some(90), Some(true), Some(false));
        digest.schema_version = SINGLE_HOP_SCHEMA_VERSION;
        digest.application.candidates.clear();
        assert!(!digest_eligibility(&digest, &episode));

        let obs_ref = "obs:019d0000-0000-7000-8000-000000000001".to_owned();
        let draft = AtomDraft {
            kind: evertrace_domain::semantic::AtomKind::Constraint,
            epistemic_status: EpistemicStatus::NotApplicable,
            value: evertrace_domain::semantic::AtomValue {
                subject: "EverTrace SQLite 同步模式".into(),
                predicate: "requires".into(),
                object: Some("PRAGMA synchronous = FULL".into()),
                text: "EverTrace store 必须保留 PRAGMA synchronous = FULL。".into(),
                qualifiers: Vec::new(),
                critical_revision_refs: Vec::new(),
            },
            scope: AtomScope::Repository {
                repository_instance_id: episode.repository_instance_id.unwrap(),
            },
            applicability_expr: evertrace_domain::semantic::ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: ValidityInterval {
                valid_from_us: 1_796_469_600_000_000,
                valid_until_us: None,
            },
            provenance: vec![AtomProvenance::LlmDerived],
            source_observation_refs: Vec::new(),
            evidence_refs: vec![obs_ref.clone()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
        };
        digest
            .application
            .candidates
            .push(SemanticCandidate::AtomProposal {
                target_id: None,
                base_revision_id: None,
                payload: Box::new(AtomProposalPayload::Create { draft }),
            });
        assert!(digest_eligibility(&digest, &episode));
        let prepared = prepare_single_hop_drafts(&digest);
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].source_refs(), &[obs_ref]);
    }

    #[test]
    fn load_grounded_obs_snippets_respects_order_repo_scope_and_suppression() {
        use evertrace_domain::evidence::{
            CaptureCompleteness, ContentTrust, EvidenceSurface, InstructionAuthority, SourceRole,
        };
        use evertrace_domain::ids::SourceObservationId;
        use evertrace_store::{ObjectRow, ProjectionSnapshot};

        let repo_a = RepositoryId::new_v7();
        let repo_b = RepositoryId::new_v7();
        let obs1 = SourceObservationId::from_digest([0x11; 32]);
        let obs2 = SourceObservationId::from_digest([0x22; 32]);
        let obs_other = SourceObservationId::from_digest([0x33; 32]);

        let mk_surface_row =
            |obs: SourceObservationId, repo: RepositoryId, seq: u64, text: &str| {
                let hash = evertrace_domain::evidence::evidence_span_hash(obs, 1, text).unwrap();
                let surface = EvidenceSurface {
                    source_observation_revision_ref: obs,
                    source_role: SourceRole::User,
                    content_trust: ContentTrust::UserStatement,
                    instruction_authority: InstructionAuthority::None,
                    task_id: None,
                    repository_instance_id: Some(repo),
                    worktree_instance_id: None,
                    event_time_us: (seq as i64) * 1_000,
                    recorded_at_us: (seq as i64) * 1_000,
                    source_sequence: seq,
                    capture_completeness: CaptureCompleteness::Complete,
                    canonicalization_version: 1,
                    span_hash: hash.iter().map(|b| format!("{b:02x}")).collect(),
                    projection_generation: 1,
                    protected_text: text.into(),
                };
                ObjectRow {
                    row_id: format!("projection:evidence_surface:{obs}"),
                    row_class: Some(evertrace_store::ObjectRowClass::Projection),
                    object_family: None,
                    object_kind: Some("evidence_surface".into()),
                    object_id: None,
                    current_revision_id: Some(obs.to_string()),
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
                    source_event_seq: seq,
                    projection_generation: 1,
                    payload_json: Some(
                        JournalPayload::EvidenceSurfaceRecorded(Box::new(surface))
                            .canonical_json()
                            .unwrap()
                            .into(),
                    ),
                }
            };

        let snapshot = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 3,
            rows: vec![
                mk_surface_row(obs1, repo_a, 1, "First user instruction"),
                mk_surface_row(obs2, repo_a, 2, "Second user correction"),
                mk_surface_row(obs_other, repo_b, 3, "Other repo secret"),
            ],
        })
        .unwrap();

        // Preserves caller priority order (obs2 before obs1) and filters cross-repo obs_other.
        let ordered = vec![obs2.to_string(), obs_other.to_string(), obs1.to_string()];
        let loaded =
            super::reconcile::load_grounded_obs_snippets(&snapshot, &ordered, repo_a, 2, 128);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].0, obs2.to_string());
        assert_eq!(loaded[0].1, "Second user correction");
        assert_eq!(loaded[1].0, obs1.to_string());
    }

    #[test]
    fn normalize_procedure_draft_sanitizes_fabricated_constraints_and_keeps_closed_enums() {
        use evertrace_domain::{
            procedure::{
                ProcedureActions, ProcedureBranch, ProcedureDone, ProcedureKind, ProcedureScope,
                ProcedureWhen,
            },
            semantic::{ConstraintExpr, ConstraintField, ConstraintValue},
        };
        let mut draft = ProcedureDraft {
            scope: ProcedureScope::Repository {
                repository_id: RepositoryId::new_v7(),
            },
            title: "Local daemon deploy".into(),
            summary: "Use when deploying local evertraced; do not use for schema migrations."
                .into(),
            kind: ProcedureKind::Workflow,
            when: ProcedureWhen {
                goals: vec!["deploy evertraced".into()],
                targets: vec!["evertraced".into()],
                signals: vec!["restart required".into()],
                stage: "deliver".into(),
                requires: vec!["cargo +1.97.1".into()],
                excludes: vec!["one-off data repair".into()],
            },
            condition_ir_version: 1,
            applicability_expr: ConstraintExpr::Eq {
                field: ConstraintField::ProjectFamily,
                value: ConstraintValue::Text("EverTrace".into()),
            },
            avoid_expr: ConstraintExpr::Eq {
                field: ConstraintField::OperationKind,
                value: ConstraintValue::Text("one-off".into()),
            },
            completion_expr: ConstraintExpr::Eq {
                field: ConstraintField::VerifierState,
                value: ConstraintValue::Text("passing".into()),
            },
            stage_alignment: None,
            actions: ProcedureActions {
                stages: vec!["cargo +1.97.1 build --release".into()],
                branches: vec![
                    ProcedureBranch {
                        label: "Failed verifier".into(),
                        condition: ConstraintExpr::Eq {
                            field: ConstraintField::VerifierState,
                            value: ConstraintValue::Text("failed".into()),
                        },
                        stages: vec!["inspect logs".into()],
                    },
                    ProcedureBranch {
                        label: "Stale jobs".into(),
                        condition: ConstraintExpr::Eq {
                            field: ConstraintField::ArtifactKind,
                            value: ConstraintValue::Text("stale scheduled jobs".into()),
                        },
                        stages: vec!["restart daemon".into()],
                    },
                ],
                avoid: vec!["never overwrite running binary in place".into()],
            },
            done: ProcedureDone {
                success: vec!["evertrace --doctor returns Normal".into()],
                abort: vec!["release build fails".into()],
                verify: vec!["evertrace --doctor".into()],
            },
            pitfalls: Vec::new(),
            evidence_refs: vec!["obs:1".into()],
            support_revision_refs: Vec::new(),
        };
        normalize_procedure_draft(&mut draft);
        assert_eq!(
            draft.applicability_expr,
            default_procedure_constraint_expr(true)
        );
        assert_eq!(draft.avoid_expr, default_procedure_constraint_expr(false));
        assert_eq!(
            draft.completion_expr,
            default_procedure_constraint_expr(false)
        );
        assert_eq!(
            draft.actions.branches[0].condition,
            ConstraintExpr::Eq {
                field: ConstraintField::VerifierState,
                value: ConstraintValue::Text("failed".into()),
            }
        );
        assert_eq!(
            draft.actions.branches[1].condition,
            default_procedure_constraint_expr(true)
        );
        draft.validate().unwrap();
    }

    #[test]
    fn hybrid_reconcile_ranker_recalls_zero_lexical_overlap_semantic_candidate() {
        let repo = RepositoryId::new_v7();
        let make_cand = |id: &str, text: &str| reconcile::CandidateEntry {
            candidate_id: id.into(),
            source: "active_atom",
            asset_kind: "atom",
            kind: "fact".into(),
            title: id.into(),
            text: text.into(),
            created_at_us: 100,
            features: feature_set(text),
            evidence_snippets: Vec::new(),
            target: CandidateTarget::ActiveAtom(Box::new(evertrace_domain::semantic::Atom {
                atom_id: evertrace_domain::ids::AtomId::new_v7(),
                revision_id: evertrace_domain::revision::RevisionId::new_v7(),
                parent_revision_id: None,
                kind: AtomKind::Fact,
                epistemic_status: evertrace_domain::semantic::EpistemicStatus::Supported,
                lifecycle_status: evertrace_domain::semantic::AtomLifecycleStatus::Active,
                authority: evertrace_domain::semantic::AtomAuthority::AgentInferred,
                value: AtomValue {
                    subject: id.into(),
                    predicate: "notes".into(),
                    object: None,
                    text: text.into(),
                    qualifiers: Vec::new(),
                    critical_revision_refs: Vec::new(),
                },
                scope: AtomScope::Repository {
                    repository_instance_id: repo,
                },
                condition_ir_version: 1,
                applicability_expr: ApplicabilityExpr::Always,
                future_cue_lifecycle_exprs: None,
                validity_interval: evertrace_domain::semantic::ValidityInterval {
                    valid_from_us: 1,
                    valid_until_us: None,
                },
                provenance: vec![evertrace_domain::semantic::AtomProvenance::LlmDerived],
                user_authorization_provenance: None,
                policy_authority_provenance: None,
                source_observation_refs: Vec::new(),
                evidence_refs: vec!["obs:1".into()],
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
                accepted_proposal_id: None,
                accepted_proposal_revision_id: None,
                created_at_us: 100,
            })),
        };
        // Fill > SMALL_SAME_KIND_POOL unrelated facts so small-pool fallback does not mask ranking.
        let mut pool: Vec<reconcile::CandidateEntry> = (0..14)
            .map(|i| {
                make_cand(
                    &format!("noise-{i}"),
                    &format!("unrelated hardware item {i}"),
                )
            })
            .collect();
        pool.push(make_cand("cn-oom", "内存溢出导致进程被内核终止"));

        let draft = reconcile::PreparedDraft::Atom {
            draft: Box::new(AtomDraft {
                kind: AtomKind::Fact,
                epistemic_status: evertrace_domain::semantic::EpistemicStatus::Unverified,
                value: AtomValue {
                    subject: "OOM crash".into(),
                    predicate: "causes".into(),
                    object: None,
                    text: "Out of memory kills worker process".into(),
                    qualifiers: Vec::new(),
                    critical_revision_refs: Vec::new(),
                },
                scope: AtomScope::Repository {
                    repository_instance_id: repo,
                },
                applicability_expr: ApplicabilityExpr::Always,
                future_cue_lifecycle_exprs: None,
                validity_interval: evertrace_domain::semantic::ValidityInterval {
                    valid_from_us: 200,
                    valid_until_us: None,
                },
                provenance: vec![evertrace_domain::semantic::AtomProvenance::LlmDerived],
                source_observation_refs: Vec::new(),
                evidence_refs: vec!["obs:2".into()],
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
            }),
            source_refs: vec!["obs:2".into()],
        };

        assert!(rank_candidates(&draft, &pool, None).is_empty());
        let sem = BTreeMap::from([("cn-oom".to_owned(), 0_usize)]);
        let hybrid = rank_candidates(&draft, &pool, Some(&sem));
        assert_eq!(hybrid.len(), 1);
        assert_eq!(hybrid[0].0.candidate_id, "cn-oom");
    }
}
