use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    config::{GlobalPromotionConfig, PromotionLevel},
    ids::ProcedureId,
    procedure::{
        PROCEDURE_ELIGIBILITY_VALIDATOR_REVISION, ProcedureActions, ProcedureAutoFullAudit,
        ProcedureDone, ProcedureEligibilityEvidence, ProcedurePublicationState, ProcedureRevision,
        ProcedureScope, ProcedureStateEvent, ProcedureStateReason,
    },
    query::{SearchContext, SearchIntent},
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, ConstraintState, ConstraintTruth, GlobalSupportState,
        ProcedureProposalPayload, ProposalAcceptanceAuthority, ProposalEligibility,
        ProposalPayload, ProposalStatus, ProposalTargetId, ProposalTargetKind, RevisionProposal,
    },
};
use evertrace_store::{
    JournalCommand, JournalEventDraft, JournalPayload, ObjectDeletionCandidateAdmission,
    ObjectDeletionCandidateAdmissionView, ProjectionSnapshot, SemanticCurrentView, StoreError,
};

use crate::semantic::{
    AtomAcceptanceContext, ProposalAcceptanceAudit, ProposalCommandContext, SemanticServiceError,
    accepted_edited_proposal_successor, accepted_proposal_successor,
    accepted_proposal_successor_with_audit, global_support_payloads, validate_current_support_refs,
};

const S24_ALGORITHM: &str = "s24-procedure-v1";
const MAX_CANDIDATES: usize = 64;

#[derive(Clone, Debug)]
pub enum ProcedureAcceptanceContext {
    Manual(AtomAcceptanceContext),
    AutoFull {
        evidence: ProcedureEligibilityEvidence,
        coverage: Option<Box<VerifiedProcedureCoverage>>,
    },
}

/// Only the current, protected inventory reader can construct this value. The
/// display summary is deliberately not accepted as an authorization token.
#[derive(Clone, Debug)]
pub struct VerifiedProcedureCoverage {
    summary: evertrace_domain::inventory::CapabilityCoverageSummary,
    frontier: u64,
    draft: evertrace_domain::procedure::ProcedureDraft,
    source_refs: Vec<String>,
    incremental_target: Option<(ProcedureId, RevisionId)>,
}

impl VerifiedProcedureCoverage {
    pub fn summary(&self) -> &evertrace_domain::inventory::CapabilityCoverageSummary {
        &self.summary
    }

    pub(crate) fn suppresses_duplicate_create(&self) -> bool {
        self.summary.equivalent_assets.iter().any(|value| {
            value.level == evertrace_domain::inventory::CapabilityEvidenceLevel::OutcomeSupported
        })
    }

    pub(crate) fn apply_incremental_boundary(
        &self,
        candidate: &mut evertrace_domain::semantic::SemanticCandidate,
    ) {
        let Some((id, revision)) = self.incremental_target else {
            return;
        };
        let evertrace_domain::semantic::SemanticCandidate::ProcedureProposal {
            target_id,
            base_revision_id,
            payload,
        } = candidate
        else {
            return;
        };
        if target_id.is_none()
            && base_revision_id.is_none()
            && matches!(payload.as_ref(), ProcedureProposalPayload::Create { draft } if draft == &self.draft)
        {
            *target_id = Some(id);
            *base_revision_id = Some(revision);
            **payload = ProcedureProposalPayload::Replace {
                draft: self.draft.clone(),
            };
        }
    }

    fn permits_auto_full(&self, view: &SemanticCurrentView, proposal: &RevisionProposal) -> bool {
        let ProposalPayload::Procedure(payload) = &proposal.payload else {
            return false;
        };
        self.frontier == view.frontier
            && payload.draft() == Some(&self.draft)
            && self.source_refs == proposal.source_cohort_refs
            && !self.summary.inventory_refs.is_empty()
            && self.summary.omissions.is_empty()
            && self.summary.equivalent_assets.is_empty()
            && self.incremental_target.is_none()
            && !self.summary.likely_redundant
    }
}

/// The proposal's real source cohort selects its session. A recent inventory
/// from another session or cwd is never a fallback, nor is an old installation
/// backfilled into a session that did not observe it.
pub async fn resolve_procedure_coverage(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    snapshot: &ProjectionSnapshot,
    draft: &evertrace_domain::procedure::ProcedureDraft,
    source_refs: &[String],
) -> Result<VerifiedProcedureCoverage, SemanticServiceError> {
    let source_facts = procedure_coverage_sources_from_rows(&snapshot.rows, source_refs)?;
    resolve_procedure_coverage_core(
        writer,
        bindings,
        runtime,
        (snapshot.frontier, snapshot.rows.as_slice()),
        source_facts,
        draft,
        source_refs,
    )
    .await
}

pub(crate) async fn resolve_procedure_coverage_current(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    current: &evertrace_store::projections::CurrentFacts,
    draft: &evertrace_domain::procedure::ProcedureDraft,
    source_refs: &[String],
) -> Result<VerifiedProcedureCoverage, SemanticServiceError> {
    let source_facts = procedure_coverage_sources_from_current(current, source_refs)?;
    resolve_procedure_coverage_core(
        writer,
        bindings,
        runtime,
        (current.frontier(), current.other_rows()),
        source_facts,
        draft,
        source_refs,
    )
    .await
}

struct ProcedureCoverageSources {
    observations: Vec<(evertrace_domain::evidence::SourceObservation, u64)>,
    receipts: Vec<(evertrace_domain::evidence::SourceReceipt, u64)>,
}

fn procedure_coverage_sources_from_rows(
    rows: &[evertrace_store::ObjectRow],
    source_refs: &[String],
) -> Result<ProcedureCoverageSources, SemanticServiceError> {
    use std::collections::{BTreeMap, BTreeSet};
    let refs = source_refs.iter().collect::<BTreeSet<_>>();
    let mut observations = BTreeMap::new();
    let mut receipt_ids = BTreeSet::new();
    for row in rows.iter().filter(|row| {
        row.object_kind.as_deref() == Some("source_observation")
            && row.object_id.as_ref().is_some_and(|id| refs.contains(id))
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SemanticServiceError::InvalidInput)?,
        )
        .map_err(|_| SemanticServiceError::InvalidInput)?;
        payload
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        let JournalPayload::SourceObservationRecorded(value) = payload else {
            return Err(SemanticServiceError::InvalidInput);
        };
        receipt_ids.insert(value.source_receipt_ref.to_string());
        observations.insert(value.source_observation_id, (*value, row.source_event_seq));
    }
    let receipts = rows
        .iter()
        .filter(|row| {
            row.object_kind.as_deref() == Some("source_receipt")
                && row
                    .object_id
                    .as_ref()
                    .is_some_and(|id| refs.contains(id) || receipt_ids.contains(id))
        })
        .map(|row| {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| SemanticServiceError::InvalidInput)?;
            payload
                .validate()
                .map_err(|_| SemanticServiceError::InvalidInput)?;
            let JournalPayload::SourceReceiptRecorded(value) = payload else {
                return Err(SemanticServiceError::InvalidInput);
            };
            Ok((*value, row.source_event_seq))
        })
        .collect::<Result<Vec<_>, SemanticServiceError>>()?;
    Ok(ProcedureCoverageSources {
        observations: observations.into_values().collect(),
        receipts,
    })
}

fn procedure_coverage_sources_from_current(
    current: &evertrace_store::projections::CurrentFacts,
    source_refs: &[String],
) -> Result<ProcedureCoverageSources, SemanticServiceError> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut observations = BTreeMap::new();
    let mut receipt_ids = BTreeSet::new();
    let mut selected_observations = BTreeSet::new();
    for reference in source_refs {
        if let Ok(id) = reference.parse::<evertrace_domain::ids::SourceObservationId>()
            && id.to_string() == *reference
        {
            selected_observations.insert(id);
        }
    }
    for id in selected_observations {
        if let Some((observation, seq)) = current.source_observation(id) {
            receipt_ids.insert(observation.source_receipt_ref);
            observations.insert(
                observation.source_observation_id,
                (observation.as_ref().clone(), seq),
            );
        }
    }
    let mut selected_receipts = BTreeSet::new();
    for reference in source_refs {
        if let Ok(id) = reference.parse::<evertrace_domain::ids::SourceReceiptId>() {
            selected_receipts.insert(id);
        }
    }
    selected_receipts.extend(receipt_ids);
    let receipts = selected_receipts
        .into_iter()
        .filter_map(|id| {
            current
                .source_receipt(id)
                .map(|(receipt, seq)| (receipt.as_ref().clone(), seq))
        })
        .collect();
    Ok(ProcedureCoverageSources {
        observations: observations.into_values().collect(),
        receipts,
    })
}

async fn resolve_procedure_coverage_core(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    current_rows: (u64, &[evertrace_store::ObjectRow]),
    source_facts: ProcedureCoverageSources,
    draft: &evertrace_domain::procedure::ProcedureDraft,
    source_refs: &[String],
) -> Result<VerifiedProcedureCoverage, SemanticServiceError> {
    let (frontier, rows) = current_rows;
    use evertrace_domain::inventory::{
        CapabilityCoverageMatch, CapabilityCoverageOmission as Omission, CapabilityCoverageSummary,
        CapabilityEvidenceLevel,
    };
    use std::collections::BTreeSet;
    let mut coverage = CapabilityCoverageSummary {
        omissions: vec![Omission::NaturalExecutionUnobserved],
        ..CapabilityCoverageSummary::default()
    };
    let refs = source_refs
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut sessions = BTreeSet::new();
    let mut source_boundaries = std::collections::BTreeMap::new();
    let mut complete_capture = !refs.is_empty();
    let mut receipts = BTreeSet::new();
    let mut resolved_refs = BTreeSet::new();
    for (value, _) in &source_facts.observations {
        if !refs.contains(value.source_observation_id.to_string().as_str()) {
            continue;
        }
        receipts.insert(value.source_receipt_ref.to_string());
        resolved_refs.insert(value.source_observation_id.to_string());
    }
    for (value, seq) in &source_facts.receipts {
        let receipt_id = value.source_receipt_id.to_string();
        if !refs.contains(receipt_id.as_str()) && !receipts.contains(&receipt_id) {
            continue;
        }
        let boundary = (*seq, value.event_time_us.min(value.recorded_at_us));
        if let (Some(repository), Some(worktree)) =
            (value.repository_instance_id, value.worktree_instance_id)
        {
            source_boundaries
                .entry((
                    format!("session:{}", value.source_session_ref),
                    repository,
                    worktree,
                ))
                .and_modify(|old: &mut (u64, i64)| {
                    *old = (old.0.min(boundary.0), old.1.min(boundary.1))
                })
                .or_insert(boundary);
        }
        sessions.insert(format!("session:{}", value.source_session_ref));
        resolved_refs.insert(receipt_id);
        receipts.remove(&value.source_receipt_id.to_string());
        complete_capture &= value.capture_completeness
            == evertrace_domain::evidence::CaptureCompleteness::Complete
            && value.close_watermark.is_some();
    }
    if sessions.is_empty() {
        coverage.omissions.push(Omission::SessionUnobserved);
    }
    if sessions.is_empty()
        || !complete_capture
        || !receipts.is_empty()
        || refs
            .iter()
            .any(|reference| !resolved_refs.contains(*reference))
    {
        coverage
            .omissions
            .push(Omission::HistoricalCaptureUnobserved);
    }
    let active = bindings.active_inventory_contexts();
    let mut candidates = std::collections::BTreeMap::new();
    let mut historical = std::collections::BTreeMap::new();
    let mut incremental_targets = Vec::new();
    let inventory_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut inventory_bytes = 0usize;
    let mut inventory_items = 0usize;
    #[derive(serde::Deserialize)]
    struct InventoryContextRow {
        value: InventoryContextValue,
    }
    #[derive(serde::Deserialize)]
    struct InventoryContextValue {
        context: evertrace_domain::inventory::InventoryContext,
    }
    if !sessions.is_empty() {
        for row in rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("capability_inventory"))
        {
            if std::time::Instant::now() >= inventory_deadline {
                coverage.omissions.push(Omission::CandidateLimit);
                break;
            }
            if row.repository_id.as_ref().is_some_and(|id| {
                !source_boundaries
                    .keys()
                    .any(|(_, repository, _)| repository.to_string() == *id)
            }) {
                continue;
            }
            let context: InventoryContextRow = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| SemanticServiceError::InvalidInput)?;
            if !source_boundaries.keys().any(|(_, repository, worktree)| {
                *repository == context.value.context.repository_id
                    && *worktree == context.value.context.worktree_id
            }) {
                continue;
            }
            inventory_items += 1;
            inventory_bytes += row.payload_json.as_ref().map_or(0, |payload| payload.len());
            if inventory_items > 256 || inventory_bytes > 2 * 1024 * 1024 {
                coverage.omissions.push(Omission::CandidateLimit);
                break;
            }
            let JournalPayload::CapabilityInventoryRecorded(value) = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| SemanticServiceError::InvalidInput)?
            else {
                return Err(SemanticServiceError::InvalidInput);
            };
            let scope = ProcedureScope::Worktree {
                repository_id: value.context.repository_id,
                worktree_id: value.context.worktree_id,
            };
            if draft.scope.contains(&scope)
                && source_boundaries.keys().any(|(_, repository, worktree)| {
                    *repository == value.context.repository_id
                        && *worktree == value.context.worktree_id
                })
                && active.iter().any(|(host, report)| {
                    host.cwd.to_str() == Some(value.context.cwd.as_str())
                        && host.home.to_str() == Some(value.context.host_home.as_str())
                        && host.config_root.to_str()
                            == Some(value.context.host_config_root.as_str())
                        && host.profile == value.context.host_profile
                        && report.adapter_manifest_id == value.context.adapter_manifest_id
                })
            {
                for ((session, repository, worktree), &(seq, time)) in &source_boundaries {
                    if !historical_inventory_at_source(
                        &value,
                        row.source_event_seq,
                        (session, *repository, *worktree),
                        (seq, time),
                    ) {
                        continue;
                    }
                    let entry = historical
                        .entry((session.clone(), value.context.clone()))
                        .or_insert((row.source_event_seq, value.clone()));
                    if row.source_event_seq > entry.0 {
                        *entry = (row.source_event_seq, value.clone());
                    }
                }
                let entry = candidates
                    .entry(value.context.clone())
                    .or_insert((row.source_event_seq, value.clone()));
                if row.source_event_seq > entry.0 {
                    *entry = (row.source_event_seq, value);
                }
                if candidates.len() > 4 {
                    coverage.omissions.push(Omission::CandidateLimit);
                    break;
                }
            }
        }
    }
    if candidates.is_empty() {
        coverage.omissions.push(Omission::InventoryMissing);
    }
    let contexts = source_boundaries
        .keys()
        .map(|(_, repository, worktree)| (*repository, *worktree))
        .collect::<BTreeSet<_>>();
    for (session, repository, worktree) in source_boundaries.keys() {
        let related = candidates
            .keys()
            .filter(|context| {
                context.repository_id == *repository && context.worktree_id == *worktree
            })
            .collect::<Vec<_>>();
        if related.is_empty()
            || related
                .iter()
                .any(|context| !historical.contains_key(&(session.clone(), (*context).clone())))
        {
            coverage
                .omissions
                .push(Omission::HistoricalCaptureUnobserved);
        }
    }
    for ((session, _), (_, fact)) in &historical {
        if coverage.inventory_refs.len() >= 8 || std::time::Instant::now() >= inventory_deadline {
            coverage.omissions.push(Omission::CandidateLimit);
            break;
        }
        match crate::repository::read_procedure_historical_inventory(
            writer,
            bindings,
            runtime,
            rows,
            fact,
            (
                session,
                source_boundaries[&(
                    session.clone(),
                    fact.context.repository_id,
                    fact.context.worktree_id,
                )],
            ),
            inventory_deadline,
        )
        .await
        .map_err(|_| SemanticServiceError::InvalidInput)?
        {
            Some(inventory) => {
                if !coverage.inventory_refs.contains(&fact.job_id) {
                    coverage.inventory_refs.push(fact.job_id);
                }
                if inventory.sources.iter().any(|source| !source.observed) {
                    coverage.omissions.push(Omission::SourceUnobserved);
                }
            }
            None => coverage
                .omissions
                .push(Omission::HistoricalCaptureUnobserved),
        }
    }
    let mut present = BTreeSet::new();
    for (_, (_, fact)) in candidates.into_iter().take(4) {
        if std::time::Instant::now() >= inventory_deadline
            || coverage.inventory_refs.len() >= 8 && !coverage.inventory_refs.contains(&fact.job_id)
        {
            coverage.omissions.push(Omission::CandidateLimit);
            break;
        }
        let Some(inventory) = crate::repository::read_inventory_before(
            writer,
            bindings,
            runtime,
            &fact,
            inventory_deadline,
        )
        .await
        .map_err(|_| SemanticServiceError::InvalidInput)?
        else {
            coverage.omissions.push(Omission::InventoryStale);
            continue;
        };
        if !coverage.inventory_refs.contains(&fact.job_id) {
            if coverage.inventory_refs.len() == 8 {
                coverage.omissions.push(Omission::CandidateLimit);
                continue;
            }
            coverage.inventory_refs.push(fact.job_id);
        }
        coverage.unobserved_sources += inventory
            .sources
            .iter()
            .filter(|source| !source.observed)
            .count() as u32;
        if coverage.unobserved_sources != 0 {
            coverage.omissions.push(Omission::SourceUnobserved);
        }
        for signature in &inventory.signatures {
            if !present.insert((
                (signature.scope.clone(), signature.source_path.clone()),
                signature.content_cas_ref.clone(),
            )) {
                continue;
            }
            coverage.present_assets += 1;
            let (
                Some(triggers),
                Some(preconditions),
                Some(actions),
                Some(outputs),
                Some(validation),
                Some(boundaries),
            ) = (
                &signature.triggers,
                &signature.preconditions,
                &signature.key_actions,
                &signature.outputs,
                &signature.validation,
                &signature.failure_boundaries,
            )
            else {
                coverage.unknown_contracts += 1;
                continue;
            };
            if triggers == &draft.when.goals
                && preconditions == &draft.when.requires
                && actions == &draft.actions.stages
                && outputs == &draft.done.success
                && validation == &draft.done.verify
                && boundaries == &draft.pitfalls
            {
                coverage.equivalent_assets.push(CapabilityCoverageMatch {
                    revision_ref: signature.content_cas_ref.clone(),
                    level: CapabilityEvidenceLevel::Present,
                });
            }
        }
        if coverage.unknown_contracts != 0 {
            coverage.omissions.push(Omission::ContractUnknown);
        }
    }
    let usage = usage::ProcedureUsageCurrentView::from_coverage_rows(
        frontier,
        rows,
        &contexts,
        inventory_deadline,
    )?;
    if usage.is_none() {
        coverage.omissions.push(Omission::CandidateLimit);
    }
    if let Some(usage) = usage {
        for (index, (procedure, level)) in usage
            .coverage_procedures(draft.scope, &contexts)
            .enumerate()
        {
            if index == MAX_CANDIDATES {
                coverage.omissions.push(Omission::CandidateLimit);
                break;
            }
            coverage.present_assets += 1;
            if equivalent_procedure_contract(&procedure.draft, draft) {
                coverage.equivalent_assets.push(CapabilityCoverageMatch {
                    revision_ref: procedure.revision_id.to_string(),
                    level,
                });
            } else if level == CapabilityEvidenceLevel::OutcomeSupported
                && procedure.draft.scope == draft.scope
                && extends_procedure_boundaries(&procedure.draft, draft)
            {
                incremental_targets.push((procedure.procedure_id, procedure.revision_id));
            }
        }
    }
    coverage.inventory_refs.sort();
    coverage.inventory_refs.dedup();
    coverage
        .equivalent_assets
        .sort_by(|left, right| left.revision_ref.cmp(&right.revision_ref));
    coverage
        .equivalent_assets
        .dedup_by(|left, right| left.revision_ref == right.revision_ref);
    if coverage.equivalent_assets.len() > MAX_CANDIDATES {
        coverage.equivalent_assets.truncate(MAX_CANDIDATES);
        coverage.omissions.push(Omission::CandidateLimit);
    }
    coverage.omissions.sort();
    coverage.omissions.dedup();
    let incremental_target = (incremental_targets.len() == 1).then(|| incremental_targets[0]);
    coverage.incremental_base_revision = incremental_target.map(|(_, revision)| revision);
    if !coverage.validate() {
        return Err(SemanticServiceError::InvalidInput);
    }
    Ok(VerifiedProcedureCoverage {
        summary: coverage,
        frontier,
        draft: draft.clone(),
        source_refs: source_refs.to_vec(),
        incremental_target,
    })
}

pub(crate) fn historical_inventory_at_source(
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
    sequence: u64,
    source: (
        &str,
        evertrace_domain::ids::RepositoryId,
        evertrace_domain::ids::WorktreeId,
    ),
    boundary: (u64, i64),
) -> bool {
    sequence <= boundary.0
        && fact.recorded_at_us <= boundary.1
        && fact
            .evidence_refs
            .iter()
            .any(|reference| reference == source.0)
        && fact.context.repository_id == source.1
        && fact.context.worktree_id == source.2
}

fn extends_procedure_boundaries(
    left: &evertrace_domain::procedure::ProcedureDraft,
    right: &evertrace_domain::procedure::ProcedureDraft,
) -> bool {
    if right.pitfalls.len() <= left.pitfalls.len()
        || !left
            .pitfalls
            .iter()
            .all(|boundary| right.pitfalls.contains(boundary))
    {
        return false;
    }
    let mut comparable = right.clone();
    comparable.pitfalls.clone_from(&left.pitfalls);
    equivalent_procedure_contract(left, &comparable)
}

fn equivalent_procedure_contract(
    left: &evertrace_domain::procedure::ProcedureDraft,
    right: &evertrace_domain::procedure::ProcedureDraft,
) -> bool {
    left.scope.contains(&right.scope)
        && left.kind == right.kind
        && left.when == right.when
        && left.condition_ir_version == right.condition_ir_version
        && left.applicability_expr == right.applicability_expr
        && left.avoid_expr == right.avoid_expr
        && left.completion_expr == right.completion_expr
        && left.stage_alignment == right.stage_alignment
        && left.actions == right.actions
        && left.done == right.done
        && left.pitfalls == right.pitfalls
}

pub(crate) struct EditedProcedureAcceptance<'a> {
    pub(crate) source: AtomAcceptanceContext,
    pub(crate) original: &'a RevisionProposal,
}

enum ProcedureAcceptanceInput<'a> {
    Standard(ProcedureAcceptanceContext),
    SupportRepair(AtomAcceptanceContext),
    Edited(EditedProcedureAcceptance<'a>),
}

#[derive(Debug)]
pub enum ProcedureAcceptanceResolution {
    NoDelta,
    AcceptedExisting {
        proposal: Box<evertrace_domain::semantic::RevisionProposal>,
        command: JournalCommand,
    },
    Command {
        proposal: Box<evertrace_domain::semantic::RevisionProposal>,
        procedure: Box<ProcedureRevision>,
        state: Box<ProcedureStateEvent>,
        command: JournalCommand,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn accept_procedure(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    acceptance_context: ProcedureAcceptanceContext,
    current: Option<&ProcedureRevision>,
    current_publication: Option<ProcedurePublicationState>,
    global_config: &GlobalPromotionConfig,
) -> Result<ProcedureAcceptanceResolution, SemanticServiceError> {
    accept_procedure_inner(
        view,
        context,
        proposal_id,
        current,
        current_publication,
        &[],
        global_config,
        ProcedureAcceptanceInput::Standard(acceptance_context),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn accept_procedure_merge(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    acceptance_context: ProcedureAcceptanceContext,
    current: Option<&ProcedureRevision>,
    current_publication: Option<ProcedurePublicationState>,
    merged_inputs: &[(ProcedureRevision, ProcedurePublicationState)],
    global_config: &GlobalPromotionConfig,
) -> Result<ProcedureAcceptanceResolution, SemanticServiceError> {
    accept_procedure_inner(
        view,
        context,
        proposal_id,
        current,
        current_publication,
        merged_inputs,
        global_config,
        ProcedureAcceptanceInput::Standard(acceptance_context),
    )
}

pub(crate) fn accept_procedure_support_repair(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    source: AtomAcceptanceContext,
    current: &ProcedureRevision,
    global_config: &GlobalPromotionConfig,
) -> Result<ProcedureAcceptanceResolution, SemanticServiceError> {
    accept_procedure_inner(
        view,
        context,
        proposal_id,
        Some(current),
        Some(ProcedurePublicationState::ReviewHold),
        &[],
        global_config,
        ProcedureAcceptanceInput::SupportRepair(source),
    )
}

pub(crate) fn accept_procedure_edited(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    acceptance: EditedProcedureAcceptance<'_>,
    current: Option<&ProcedureRevision>,
    current_publication: Option<ProcedurePublicationState>,
    global_config: &GlobalPromotionConfig,
) -> Result<ProcedureAcceptanceResolution, SemanticServiceError> {
    accept_procedure_inner(
        view,
        context,
        proposal_id,
        current,
        current_publication,
        &[],
        global_config,
        ProcedureAcceptanceInput::Edited(acceptance),
    )
}

#[allow(clippy::too_many_arguments)]
fn accept_procedure_inner(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    current: Option<&ProcedureRevision>,
    current_publication: Option<ProcedurePublicationState>,
    merged_inputs: &[(ProcedureRevision, ProcedurePublicationState)],
    global_config: &GlobalPromotionConfig,
    acceptance: ProcedureAcceptanceInput<'_>,
) -> Result<ProcedureAcceptanceResolution, SemanticServiceError> {
    let support_repair = matches!(acceptance, ProcedureAcceptanceInput::SupportRepair(_));
    let (acceptance_context, edit_original) = match acceptance {
        ProcedureAcceptanceInput::Standard(context) => (context, None),
        ProcedureAcceptanceInput::SupportRepair(source) => {
            (ProcedureAcceptanceContext::Manual(source), None)
        }
        ProcedureAcceptanceInput::Edited(edited) => (
            ProcedureAcceptanceContext::Manual(edited.source),
            Some(edited.original),
        ),
    };
    let proposal = view
        .proposals
        .get(&proposal_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if edit_original.is_some_and(|original| original.validate_edit_candidate(proposal).is_err()) {
        return Err(SemanticServiceError::InvalidInput);
    }
    if proposal.target_kind != ProposalTargetKind::Procedure || !proposal.status.is_open() {
        return Err(SemanticServiceError::UnsupportedTarget);
    }
    let ProposalPayload::Procedure(payload) = &proposal.payload else {
        return Err(SemanticServiceError::UnsupportedTarget);
    };
    payload
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    if matches!(payload.as_ref(), ProcedureProposalPayload::Deprecate { .. }) {
        if support_repair || edit_original.is_some() {
            return Err(SemanticServiceError::InvalidInput);
        }
        let ProcedureAcceptanceContext::Manual(manual) = acceptance_context else {
            return Err(SemanticServiceError::InvalidInput);
        };
        let current = current.ok_or(SemanticServiceError::BaseConflict)?;
        let publication = current_publication.ok_or(SemanticServiceError::BaseConflict)?;
        if proposal.target_id != Some(ProposalTargetId::Procedure(current.procedure_id))
            || proposal.base_revision_id != Some(current.revision_id)
            || !matches!(
                publication,
                ProcedurePublicationState::ActiveProbationary
                    | ProcedurePublicationState::ActiveStable
                    | ProcedurePublicationState::ReviewHold
                    | ProcedurePublicationState::Suspended
            )
        {
            return Err(SemanticServiceError::BaseConflict);
        }
        require_manual_scope(&manual, current.draft.scope)?;
        let accepted_target = AcceptedProposalTarget::Procedure {
            procedure_id: current.procedure_id,
            procedure_revision_id: current.revision_id,
            auto_full_audit: None,
        };
        let accepted_rev_id = RevisionId::new_v7();
        let (accepted, mut payloads) = accepted_proposal_successor(
            proposal,
            &context,
            &manual,
            accepted_rev_id,
            accepted_target,
        )?;
        let mut evidence_refs = proposal.evidence_refs.clone();
        evidence_refs.push(accepted.proposal_revision_id.to_string());
        if let ProposalAcceptanceAuthority::WebAcceptance {
            user_source_observation_ref,
            ..
        } = manual.authority_basis()?
        {
            evidence_refs.push(user_source_observation_ref.to_string());
        }
        evidence_refs.sort();
        evidence_refs.dedup();
        evidence_refs.truncate(256);
        let state = ProcedureStateEvent {
            state_event_id: RevisionId::new_v7(),
            procedure_revision_id: current.revision_id,
            from_state: Some(publication),
            to_state: ProcedurePublicationState::Superseded,
            reason: ProcedureStateReason::Manual,
            resume_state: None,
            evidence_refs,
            created_at_us: context.occurred_at_us,
        };
        state
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        payloads.push(JournalPayload::ProcedureStateRecorded(Box::new(state)));
        let command = JournalCommand::new(
            context.command_id,
            payloads
                .into_iter()
                .map(|payload| {
                    JournalEventDraft::runtime(
                        context.occurred_at_us,
                        context.effective_config_hash,
                        S24_ALGORITHM,
                        payload,
                    )
                })
                .collect(),
        )?;
        return Ok(ProcedureAcceptanceResolution::AcceptedExisting {
            proposal: Box::new(accepted),
            command,
        });
    }
    let draft = payload.draft().ok_or(SemanticServiceError::InvalidInput)?;
    draft
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    if support_repair {
        let base = current.ok_or(SemanticServiceError::BaseConflict)?;
        if proposal.procedure_support_replacement().is_none()
            || draft.support_revision_refs == base.draft.support_revision_refs
            || ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                draft: base.draft.clone(),
            }))
            .validate_support_replacement(&proposal.payload)
            .is_err()
        {
            return Err(SemanticServiceError::InvalidInput);
        }
    } else if draft.evidence_refs.iter().any(|reference| {
        !proposal.evidence_refs.contains(reference)
            && !proposal.source_cohort_refs.contains(reference)
    }) {
        return Err(SemanticServiceError::InvalidInput);
    }
    let (procedure_id, generation, parent, superseded_states) = match payload.as_ref() {
        ProcedureProposalPayload::Create { .. } => {
            if current.is_some()
                || current_publication.is_some()
                || proposal.target_id.is_some()
                || proposal.base_revision_id.is_some()
            {
                return Err(SemanticServiceError::BaseConflict);
            }
            (ProcedureId::new_v7(), 1, None, Vec::new())
        }
        ProcedureProposalPayload::Replace { .. } => {
            let current = current.ok_or(SemanticServiceError::BaseConflict)?;
            let publication = current_publication.ok_or(SemanticServiceError::BaseConflict)?;
            if proposal.target_id != Some(ProposalTargetId::Procedure(current.procedure_id))
                || proposal.base_revision_id != Some(current.revision_id)
                || !current.draft.scope.contains(&draft.scope)
            {
                return Err(SemanticServiceError::BaseConflict);
            }
            if current.draft == *draft {
                if !matches!(
                    publication,
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                ) {
                    return Err(SemanticServiceError::BaseConflict);
                }
                let ProcedureAcceptanceContext::Manual(manual) = acceptance_context else {
                    return Ok(ProcedureAcceptanceResolution::NoDelta);
                };
                require_manual_scope(&manual, draft.scope)?;
                let accepted_target = AcceptedProposalTarget::Procedure {
                    procedure_id: current.procedure_id,
                    procedure_revision_id: current.revision_id,
                    auto_full_audit: None,
                };
                let (accepted, payloads) = if let Some(original) = edit_original {
                    accepted_edited_proposal_successor(
                        original,
                        proposal,
                        &context,
                        &manual,
                        RevisionId::new_v7(),
                        accepted_target,
                    )?
                } else {
                    accepted_proposal_successor(
                        proposal,
                        &context,
                        &manual,
                        RevisionId::new_v7(),
                        accepted_target,
                    )?
                };
                let command = JournalCommand::new(
                    context.command_id,
                    payloads
                        .into_iter()
                        .map(|payload| {
                            JournalEventDraft::runtime(
                                context.occurred_at_us,
                                context.effective_config_hash,
                                S24_ALGORITHM,
                                payload,
                            )
                        })
                        .collect(),
                )?;
                return Ok(ProcedureAcceptanceResolution::AcceptedExisting {
                    proposal: Box::new(accepted),
                    command,
                });
            }
            (
                current.procedure_id,
                current.revision_generation.saturating_add(1),
                Some(current.revision_id),
                vec![(current.revision_id, publication)],
            )
        }
        ProcedureProposalPayload::Merge {
            merged_revision_refs,
            ..
        } => {
            if support_repair
                || edit_original.is_some()
                || !matches!(acceptance_context, ProcedureAcceptanceContext::Manual(_))
            {
                return Err(SemanticServiceError::InvalidInput);
            }
            let current = current.ok_or(SemanticServiceError::BaseConflict)?;
            let publication = current_publication.ok_or(SemanticServiceError::BaseConflict)?;
            if proposal.target_id != Some(ProposalTargetId::Procedure(current.procedure_id))
                || proposal.base_revision_id != Some(current.revision_id)
                || !merged_revision_refs.contains(&current.revision_id)
                || !matches!(
                    publication,
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                )
            {
                return Err(SemanticServiceError::BaseConflict);
            }
            let input_map: BTreeMap<RevisionId, (&ProcedureRevision, ProcedurePublicationState)> =
                merged_inputs
                    .iter()
                    .map(|(rev, state)| (rev.revision_id, (rev, *state)))
                    .collect();
            let mut proc_ids = BTreeSet::new();
            let mut to_supersede = Vec::with_capacity(merged_revision_refs.len());
            for rev_id in merged_revision_refs {
                let (rev, pub_state) = input_map
                    .get(rev_id)
                    .copied()
                    .ok_or(SemanticServiceError::BaseConflict)?;
                if !matches!(
                    pub_state,
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                ) || rev.draft.kind != draft.kind
                    || !rev.draft.scope.contains(&draft.scope)
                {
                    return Err(SemanticServiceError::BaseConflict);
                }
                proc_ids.insert(rev.procedure_id);
                to_supersede.push((*rev_id, pub_state));
            }
            if proc_ids.len() < 2 {
                return Err(SemanticServiceError::BaseConflict);
            }
            (
                current.procedure_id,
                current.revision_generation.saturating_add(1),
                Some(current.revision_id),
                to_supersede,
            )
        }
        ProcedureProposalPayload::Deprecate { .. } => unreachable!(),
    };
    let revision_id = RevisionId::new_v7();
    let procedure = ProcedureRevision {
        procedure_id,
        revision_id,
        parent_revision_id: parent,
        revision_generation: generation,
        draft: draft.clone(),
        source_watermark: view.frontier.saturating_add(1),
        created_at_us: context.occurred_at_us,
    };
    procedure
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let (accepted, mut payloads) = match acceptance_context {
        ProcedureAcceptanceContext::Manual(manual) => {
            require_manual_scope(&manual, draft.scope)?;
            let accepted_target = AcceptedProposalTarget::Procedure {
                procedure_id,
                procedure_revision_id: revision_id,
                auto_full_audit: None,
            };
            if let Some(original) = edit_original {
                accepted_edited_proposal_successor(
                    original,
                    proposal,
                    &context,
                    &manual,
                    RevisionId::new_v7(),
                    accepted_target,
                )?
            } else {
                accepted_proposal_successor(
                    proposal,
                    &context,
                    &manual,
                    RevisionId::new_v7(),
                    accepted_target,
                )?
            }
        }
        ProcedureAcceptanceContext::AutoFull {
            mut evidence,
            coverage,
        } => {
            let coverage = coverage
                .filter(|coverage| coverage.permits_auto_full(view, proposal))
                .ok_or(SemanticServiceError::InvalidInput)?;
            evidence.redundancy_check_passed = true;
            let global = matches!(draft.scope, ProcedureScope::Global);
            if proposal.eligibility != ProposalEligibility::AutoEligibleFull
                || global && global_config.procedure != PromotionLevel::FullAuto
                || !evidence
                    .auto_eligible_full(global, global_config.procedure == PromotionLevel::FullAuto)
            {
                return Err(SemanticServiceError::InvalidInput);
            }
            let observation = evidence
                .verifier_observation_ref
                .ok_or(SemanticServiceError::InvalidInput)?;
            accepted_proposal_successor_with_audit(
                proposal,
                &context,
                RevisionId::new_v7(),
                AcceptedProposalTarget::Procedure {
                    procedure_id,
                    procedure_revision_id: revision_id,
                    auto_full_audit: Some(Box::new(ProcedureAutoFullAudit {
                        validator_revision: PROCEDURE_ELIGIBILITY_VALIDATOR_REVISION.into(),
                        eligibility: evidence,
                        procedure_promotion_level: global_config.procedure,
                        eligible: true,
                        capability_inventory_refs: Some(coverage.summary.inventory_refs),
                    })),
                },
                ProposalAcceptanceAudit {
                    reviewer_identity: format!("objective_evidence:{observation}"),
                    acceptance_event_ref: observation.to_string(),
                    authority_basis: ProposalAcceptanceAuthority::ObjectiveEvidence {
                        user_source_observation_ref: observation,
                    },
                },
            )?
        }
    };
    let state = ProcedureStateEvent {
        state_event_id: RevisionId::new_v7(),
        procedure_revision_id: revision_id,
        from_state: None,
        to_state: ProcedurePublicationState::ActiveProbationary,
        reason: ProcedureStateReason::Accepted,
        resume_state: None,
        evidence_refs: proposal.evidence_refs.clone(),
        created_at_us: context.occurred_at_us,
    };
    payloads.extend([
        JournalPayload::ProcedureRevisionRecorded(Box::new(procedure.clone())),
        JournalPayload::ProcedureStateRecorded(Box::new(state.clone())),
    ]);
    for (old_revision, old_publication) in superseded_states {
        payloads.push(JournalPayload::ProcedureStateRecorded(Box::new(
            ProcedureStateEvent {
                state_event_id: RevisionId::new_v7(),
                procedure_revision_id: old_revision,
                from_state: Some(old_publication),
                to_state: ProcedurePublicationState::Superseded,
                reason: ProcedureStateReason::Replaced,
                resume_state: None,
                evidence_refs: proposal.evidence_refs.clone(),
                created_at_us: context.occurred_at_us,
            },
        )));
    }
    if !draft.support_revision_refs.is_empty() {
        validate_current_support_refs(view, &draft.support_revision_refs, revision_id)?;
    }
    if matches!(draft.scope, ProcedureScope::Global) {
        payloads.extend(global_support_payloads(
            revision_id.to_string(),
            draft.support_revision_refs.clone(),
            &accepted,
            serde_json::to_string(&draft.applicability_expr)
                .map_err(|_| SemanticServiceError::InvalidInput)?,
            evertrace_domain::semantic::SupportThresholdSnapshot {
                minimum_surviving_support: 1,
                require_authorization: true,
            },
            context.occurred_at_us,
        )?);
    }
    let command = JournalCommand::new(
        context.command_id,
        payloads
            .into_iter()
            .map(|payload| {
                JournalEventDraft::runtime(
                    context.occurred_at_us,
                    context.effective_config_hash,
                    S24_ALGORITHM,
                    payload,
                )
            })
            .collect(),
    )?;
    Ok(ProcedureAcceptanceResolution::Command {
        proposal: Box::new(accepted),
        procedure: Box::new(procedure),
        state: Box::new(state),
        command,
    })
}

fn require_manual_scope(
    manual: &AtomAcceptanceContext,
    scope: ProcedureScope,
) -> Result<(), SemanticServiceError> {
    let authority = manual.authority_basis()?;
    match authority {
        ProposalAcceptanceAuthority::WebAcceptance {
            authorized_scope_ceiling,
            ..
        } if authorized_scope_ceiling.contains(&scope.into()) => Ok(()),
        _ => Err(SemanticServiceError::InvalidInput),
    }
}

pub fn publication_event(
    revision: &ProcedureRevision,
    from: ProcedurePublicationState,
    to: ProcedurePublicationState,
    reason: ProcedureStateReason,
    resume_state: Option<ProcedurePublicationState>,
    evidence_refs: Vec<String>,
    created_at_us: i64,
) -> Result<ProcedureStateEvent, SemanticServiceError> {
    let event = ProcedureStateEvent {
        state_event_id: RevisionId::new_v7(),
        procedure_revision_id: revision.revision_id,
        from_state: Some(from),
        to_state: to,
        reason,
        resume_state,
        evidence_refs,
        created_at_us,
    };
    event
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    Ok(event)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProcedurePhase {
    BeforeEntry,
    AtEntry,
    InProgress,
    RecoverableDeviation,
    AlreadyCompleted,
    Incompatible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcedureGuidanceMode {
    Normal,
    GuardrailOnly,
}

#[derive(Clone, Debug)]
pub struct ProcedureCandidate {
    pub revision: ProcedureRevision,
    pub publication: ProcedurePublicationState,
    pub global_support: Option<GlobalSupportState>,
    pub phase: Option<ProcedurePhase>,
    pub lexical_rank: u32,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProcedureDecision {
    Reject,
    Defer,
    Apply,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutedProcedure {
    pub procedure_id: ProcedureId,
    pub revision_id: RevisionId,
    pub decision: ProcedureDecision,
    pub publication: ProcedurePublicationState,
    pub mode: ProcedureGuidanceMode,
    pub reason: &'static str,
    pub phase: Option<ProcedurePhase>,
    pub lexical_rank: u32,
    pub actions: Option<ProcedureActions>,
    pub avoid: Vec<String>,
    pub done: Option<ProcedureDone>,
    pub excludes: Vec<String>,
    pub pitfalls: Vec<String>,
    route_proof: ProcedureRouteProof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcedureRouteProof {
    procedure_id: ProcedureId,
    revision_id: RevisionId,
    decision: ProcedureDecision,
    publication: ProcedurePublicationState,
    task_id: Option<evertrace_domain::ids::TaskId>,
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    worktree_id: Option<evertrace_domain::ids::WorktreeId>,
    phase: Option<ProcedurePhase>,
    failure_signature: Option<String>,
    eligibility: ConstraintTruth,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcedureRouteResult {
    pub status: &'static str,
    pub items: Vec<RoutedProcedure>,
}

pub struct ProcedureRouter;

impl ProcedureRouter {
    #[allow(clippy::too_many_arguments)]
    pub fn route(
        context: &SearchContext,
        candidates: Vec<ProcedureCandidate>,
        current: &ConstraintState,
        previous: Option<&ConstraintState>,
        scenario_fresh: bool,
        unresolved_competing: bool,
        sibling_exploration: bool,
        explicit_reuse: bool,
    ) -> ProcedureRouteResult {
        if context.intent == SearchIntent::HistoryLookup {
            return ProcedureRouteResult {
                status: "history_lookup_bypass",
                items: Vec::new(),
            };
        }
        if candidates.len() > MAX_CANDIDATES || context.validate().is_err() {
            return empty();
        }
        let mode = if !explicit_reuse && (unresolved_competing || sibling_exploration) {
            ProcedureGuidanceMode::GuardrailOnly
        } else {
            ProcedureGuidanceMode::Normal
        };
        let routed = candidates
            .into_iter()
            .filter_map(|candidate| {
                evaluate_candidate(context, candidate, current, previous, scenario_fresh, mode)
            })
            .collect::<Vec<_>>();
        select_route_result(routed)
    }
}

fn select_route_result(mut routed: Vec<RoutedProcedure>) -> ProcedureRouteResult {
    routed.sort_by_key(route_rank);
    let apply = routed
        .iter()
        .position(|item| item.decision == ProcedureDecision::Apply)
        .map(|index| routed.remove(index));
    let apply_probationary = apply
        .as_ref()
        .is_some_and(|item| item.publication == ProcedurePublicationState::ActiveProbationary);
    let defer = routed.into_iter().find(|item| {
        item.decision == ProcedureDecision::Defer
            && !(apply_probationary
                && item.publication == ProcedurePublicationState::ActiveProbationary)
    });
    let mut items = Vec::new();
    if let Some(apply) = apply {
        items.push(apply);
    }
    if let Some(defer) = defer {
        items.push(defer);
    }
    if items.is_empty() {
        empty()
    } else {
        ProcedureRouteResult {
            status: "ok",
            items,
        }
    }
}

fn evaluate_candidate(
    context: &SearchContext,
    candidate: ProcedureCandidate,
    current: &ConstraintState,
    previous: Option<&ConstraintState>,
    scenario_fresh: bool,
    mode: ProcedureGuidanceMode,
) -> Option<RoutedProcedure> {
    if !scope_matches(candidate.revision.draft.scope, context)
        || !matches!(
            candidate.publication,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        )
        || matches!(candidate.revision.draft.scope, ProcedureScope::Global)
            && candidate.global_support != Some(GlobalSupportState::Valid)
        || matches!(
            candidate.phase,
            Some(ProcedurePhase::AlreadyCompleted | ProcedurePhase::Incompatible)
        )
    {
        return None;
    }
    let applicability = candidate
        .revision
        .draft
        .applicability_expr
        .evaluate(current, previous);
    let avoid = candidate
        .revision
        .draft
        .avoid_expr
        .evaluate(current, previous);
    let completion = candidate
        .revision
        .draft
        .completion_expr
        .evaluate(current, previous);
    if applicability == ConstraintTruth::False
        || avoid == ConstraintTruth::True
        || completion == ConstraintTruth::True
    {
        return None;
    }
    let recoverable = candidate.phase != Some(ProcedurePhase::RecoverableDeviation)
        || !candidate.revision.draft.actions.branches.is_empty()
        || !candidate.revision.draft.done.abort.is_empty();
    let (decision, reason) = if !scenario_fresh {
        (ProcedureDecision::Defer, "insufficient_context")
    } else if candidate.phase.is_none()
        || applicability == ConstraintTruth::Unknown
        || avoid == ConstraintTruth::Unknown
        || completion == ConstraintTruth::Unknown
        || !recoverable
    {
        (ProcedureDecision::Defer, "unknown_condition")
    } else {
        (ProcedureDecision::Apply, "applicable")
    };
    let guardrail = mode == ProcedureGuidanceMode::GuardrailOnly;
    Some(RoutedProcedure {
        procedure_id: candidate.revision.procedure_id,
        revision_id: candidate.revision.revision_id,
        decision,
        publication: candidate.publication,
        mode,
        reason,
        phase: candidate.phase,
        lexical_rank: candidate.lexical_rank,
        actions: (!guardrail && decision == ProcedureDecision::Apply)
            .then(|| candidate.revision.draft.actions.clone()),
        avoid: candidate.revision.draft.actions.avoid.clone(),
        done: (guardrail || decision == ProcedureDecision::Apply).then(|| {
            if guardrail {
                ProcedureDone {
                    success: Vec::new(),
                    abort: candidate.revision.draft.done.abort.clone(),
                    verify: candidate.revision.draft.done.verify.clone(),
                }
            } else {
                candidate.revision.draft.done.clone()
            }
        }),
        excludes: candidate.revision.draft.when.excludes.clone(),
        pitfalls: candidate.revision.draft.pitfalls.clone(),
        route_proof: ProcedureRouteProof {
            procedure_id: candidate.revision.procedure_id,
            revision_id: candidate.revision.revision_id,
            decision,
            publication: candidate.publication,
            task_id: context.task_id,
            repository_id: context.repository_id,
            worktree_id: context.worktree_id,
            phase: candidate.phase,
            failure_signature: current.bindings.iter().find_map(|binding| {
                if binding.field == evertrace_domain::semantic::ConstraintField::FailureSignature
                    && let evertrace_domain::semantic::ConstraintValue::Text(value) = &binding.value
                {
                    Some(value.clone())
                } else {
                    None
                }
            }),
            eligibility: applicability,
        },
    })
}

fn route_rank(value: &RoutedProcedure) -> (u8, u8, Option<ProcedurePhase>, u32, ProcedureId) {
    (
        match value.decision {
            ProcedureDecision::Apply => 0,
            ProcedureDecision::Defer => 1,
            ProcedureDecision::Reject => 2,
        },
        if value.publication == ProcedurePublicationState::ActiveStable {
            0
        } else {
            1
        },
        value.phase,
        value.lexical_rank,
        value.procedure_id,
    )
}

fn scope_matches(scope: ProcedureScope, context: &SearchContext) -> bool {
    match scope {
        ProcedureScope::Global => true,
        ProcedureScope::Repository { repository_id } => {
            context.repository_id == Some(repository_id)
        }
        ProcedureScope::Worktree {
            repository_id,
            worktree_id,
        } => {
            context.repository_id == Some(repository_id) && context.worktree_id == Some(worktree_id)
        }
    }
}

fn empty() -> ProcedureRouteResult {
    ProcedureRouteResult {
        status: "no_applicable_procedure",
        items: Vec::new(),
    }
}

pub(crate) async fn readable_revisions(
    writer: &crate::WriterHandle,
    snapshot: &ProjectionSnapshot,
    report: Option<&evertrace_codex::CodexCapabilities>,
    config: [u8; 32],
    scope: (
        Option<evertrace_domain::ids::RepositoryId>,
        Option<evertrace_domain::ids::WorktreeId>,
    ),
    selected: Option<&BTreeSet<String>>,
    deadline: std::time::Instant,
) -> Result<BTreeSet<String>, SemanticServiceError> {
    readable_revisions_from_rows(
        writer,
        &snapshot.rows,
        report,
        config,
        scope,
        selected,
        deadline,
    )
    .await
}

pub(crate) async fn readable_revisions_from_rows(
    writer: &crate::WriterHandle,
    all_rows: &[evertrace_store::ObjectRow],
    report: Option<&evertrace_codex::CodexCapabilities>,
    config: [u8; 32],
    scope: (
        Option<evertrace_domain::ids::RepositoryId>,
        Option<evertrace_domain::ids::WorktreeId>,
    ),
    selected: Option<&BTreeSet<String>>,
    deadline: std::time::Instant,
) -> Result<BTreeSet<String>, SemanticServiceError> {
    let mut output = BTreeSet::new();
    let (repository, worktree) = scope;
    let Some(repository) = repository else {
        return Ok(output);
    };
    if selected.is_some_and(BTreeSet::is_empty) {
        return Ok(output);
    }
    let mut refs_index = BTreeMap::<&str, Vec<&evertrace_store::ObjectRow>>::new();
    let mut lookup = BTreeMap::new();
    let mut current = BTreeMap::<&str, &evertrace_store::ObjectRow>::new();
    for row in all_rows {
        lookup.insert(row.row_id.as_str(), row);
        for reference in row
            .object_id
            .iter()
            .chain(row.current_revision_id.iter())
            .collect::<BTreeSet<_>>()
        {
            refs_index.entry(reference).or_default().push(row);
        }
        if matches!(
            row.object_kind.as_deref(),
            Some("revision_proposal_revision" | "procedure_revision")
        ) {
            let id = row.object_id.as_deref().ok_or(StoreError::StoreCorrupt)?;
            match current.get(id) {
                Some(previous) if previous.source_event_seq > row.source_event_seq => {}
                Some(previous) if previous.source_event_seq == row.source_event_seq => {
                    return Err(StoreError::StoreCorrupt.into());
                }
                _ => {
                    current.insert(id, row);
                }
            }
        }
    }
    let candidate_rows = current
        .values()
        .filter(|row| {
            row.object_kind.as_deref() == Some("revision_proposal_revision")
                && matches!(row.lifecycle.as_deref(), Some("pending" | "validating"))
                && selected.is_none_or(|ids| {
                    row.current_revision_id
                        .as_ref()
                        .is_some_and(|id| ids.contains(id))
                })
        })
        .collect::<Vec<_>>();
    if candidate_rows.is_empty() {
        return Ok(output);
    }
    let deletion = ObjectDeletionCandidateAdmissionView::from_rows(all_rows)?;
    let mut candidates = Vec::new();
    let mut union = BTreeMap::new();
    for row in candidate_rows {
        let JournalPayload::RevisionProposalRecorded(proposal) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(StoreError::StoreCorrupt.into());
        };
        proposal.validate().map_err(|_| StoreError::StoreCorrupt)?;
        if row.row_class != Some(evertrace_store::objects::ObjectRowClass::Object)
            || row.object_id.as_deref() != Some(proposal.proposal_id.to_string().as_str())
            || row.current_revision_id.as_deref()
                != Some(proposal.proposal_revision_id.to_string().as_str())
        {
            return Err(StoreError::StoreCorrupt.into());
        }
        let ProposalPayload::Procedure(payload) = &proposal.payload else {
            continue;
        };
        if let Some(ProposalTargetId::Procedure(id)) = proposal.target_id
            && proposal.base_revision_id.is_none_or(|revision| {
                current.get(id.to_string().as_str()).is_none_or(|base_row| {
                    base_row.object_kind.as_deref() != Some("procedure_revision")
                        || base_row.current_revision_id.as_deref()
                            != Some(revision.to_string().as_str())
                })
            })
        {
            continue;
        }
        let proc_scope = if let Some(draft) = payload.draft() {
            draft.scope
        } else {
            let Some(ProposalTargetId::Procedure(id)) = proposal.target_id else {
                continue;
            };
            let Some(base_row) = current.get(id.to_string().as_str()) else {
                continue;
            };
            let JournalPayload::ProcedureRevisionRecorded(base_proc) = serde_json::from_str(
                base_row
                    .payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?
            else {
                return Err(StoreError::StoreCorrupt.into());
            };
            base_proc.draft.scope
        };
        let in_scope = match proc_scope {
            ProcedureScope::Worktree {
                repository_id,
                worktree_id,
            } => repository_id == repository && Some(worktree_id) == worktree,
            ProcedureScope::Repository { repository_id } => repository_id == repository,
            ProcedureScope::Global => false,
        };
        if !in_scope
            || !matches!(
                proposal.status,
                ProposalStatus::Pending | ProposalStatus::Validating
            )
            || !matches!(
                deletion.classify_proposal(&proposal, None)?,
                ObjectDeletionCandidateAdmission::Clear
            )
        {
            continue;
        }
        let mut refs = proposal.source_cohort_refs.clone();
        refs.extend(proposal.evidence_refs.clone());
        if let Some(draft) = payload.draft() {
            refs.extend(draft.evidence_refs.clone());
        }
        if let Some(merged) = payload.merged_revision_refs() {
            refs.extend(merged.iter().map(ToString::to_string));
        }
        refs.sort();
        refs.dedup();
        if refs
            .iter()
            .any(|reference| !refs_index.contains_key(reference.as_str()))
        {
            continue;
        }
        let rows = refs
            .iter()
            .flat_map(|reference| refs_index[reference.as_str()].iter().copied())
            .map(|row| (row.row_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        if rows.len() > 64 {
            continue;
        }
        union.extend(rows.iter().map(|(id, row)| (*id, *row)));
        candidates.push((
            proposal.proposal_revision_id.to_string(),
            rows.into_values().collect::<Vec<_>>(),
        ));
    }
    if candidates.is_empty() {
        return Ok(output);
    }
    let rows = union.into_values().collect::<Vec<_>>();
    let contexts = crate::repository::row_repository_contexts_from_scopes(all_rows.iter(), &rows)
        .map_err(|_| StoreError::StoreCorrupt)?;
    let ids = contexts
        .values()
        .flatten()
        .copied()
        .chain([repository])
        .collect();
    let blocked_repositories =
        crate::repository::blocked_repositories_before(writer, ids, report, config, deadline)
            .await
            .map_err(|_| StoreError::StoreCorrupt)?;
    if blocked_repositories.contains(&repository) {
        return Ok(output);
    }
    let blocked_sources = crate::session_import::blocked_source_rows_from_rows_before(
        writer,
        report,
        all_rows,
        &rows,
        config,
        Some(&lookup),
        Some(deadline),
    )
    .await
    .map_err(|_| StoreError::StoreCorrupt)?;
    for (revision, rows) in candidates {
        if rows.iter().all(|row| {
            !blocked_sources.contains(&row.row_id)
                && contexts[row.row_id.as_str()].is_disjoint(&blocked_repositories)
        }) {
            output.insert(revision);
        }
    }
    Ok(output)
}

pub(crate) mod alignment;
pub use alignment::StageTrace;
mod usage;
pub use usage::*;
