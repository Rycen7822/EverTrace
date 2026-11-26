use super::*;
use crate::semantic::human_acceptance::{
    core_member_base, core_replacement_current, global_atom_creation_support_current, now_us,
};
use evertrace_domain::semantic::{CoreMembershipProposalPayload, ProposalPayload};

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HumanSemanticContent {
    Digest(Box<evertrace_domain::semantic::SemanticDigest>),
    Atom(Box<evertrace_domain::semantic::Atom>),
    Procedure(Box<evertrace_domain::procedure::ProcedureRevision>),
    CoreMembership(Box<evertrace_domain::semantic::CoreMembership>),
}

pub use evertrace_domain::query::HumanContentState;

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSemanticDetail {
    pub object_ref: Option<String>,
    pub revision_ref: Option<String>,
    pub state: HumanContentState,
    pub preview: Option<String>,
    pub original_bytes: u64,
    pub content: Option<HumanSemanticContent>,
}

const MAX_CONTENT_BYTES: usize = 32 * 1024;
pub(super) const READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);

pub(super) fn display_name(value: &str) -> String {
    value
        .split(|ch: char| ch.is_whitespace() || ch.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn capture_page(context: evertrace_store::CaptureCurrentContext) -> HumanPage {
    let items = context
        .items
        .iter()
        .map(|current| summary_fields(&current.selected, HumanSurface::Explorer))
        .collect();
    let (status, degraded_reasons) = failed_job_status(context.has_failed_job);
    HumanPage {
        diagnostics: None,
        frontier: context.frontier,
        status,
        degraded_reasons,
        items,
        next_cursor: context.next_cursor,
    }
}

impl HumanGovernanceService {
    pub async fn web_core_anchor(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
    ) -> Result<Option<HumanSemanticDetail>, HumanGovernanceError> {
        if proposal.core_creation().is_none() && proposal.core_member_base().is_none() {
            return Ok(None);
        }
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(None);
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        self.web_core_anchor_at(&snapshot, &view, proposal).await
    }

    pub(crate) async fn web_core_anchor_at(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        proposal: &RevisionProposal,
    ) -> Result<Option<HumanSemanticDetail>, HumanGovernanceError> {
        let ProposalPayload::CoreMembership(payload) = &proposal.payload else {
            return Ok(None);
        };
        let deadline = std::time::Instant::now() + READ_DEADLINE;
        let atom = match payload.as_ref() {
            CoreMembershipProposalPayload::Create {
                atom_revision_id,
                scope_identity,
            } => {
                let at = now_us()?;
                scope_identity
                    .reviewable_atom(*atom_revision_id, view.atoms.values())
                    .filter(|atom| {
                        atom.validity_interval.contains(at)
                            && !view.unresolved_conflicts().contains(atom_revision_id)
                    })
            }
            CoreMembershipProposalPayload::Deprecate { .. }
            | CoreMembershipProposalPayload::Replace { .. } => {
                let Some((atom, member, row)) = core_member_base(snapshot, view, proposal)? else {
                    return Ok(None);
                };
                if proposal.core_replacement_atom().is_some() {
                    let Some(candidate) = core_replacement_current(
                        snapshot,
                        view,
                        proposal,
                        atom,
                        &member,
                        now_us()?,
                    )?
                    else {
                        return Ok(None);
                    };
                    if !self
                        .web_current_object_accessible(
                            snapshot,
                            "atom_revision",
                            &candidate.atom_id.to_string(),
                            &candidate.revision_id.to_string(),
                        )
                        .await?
                    {
                        return Ok(None);
                    }
                }
                match self.readable_row(snapshot, row, deadline).await {
                    Ok(()) => Some(atom),
                    Err(export::Failure::Denied) => None,
                    Err(_) => return Err(HumanGovernanceError::Store),
                }
            }
            CoreMembershipProposalPayload::DeclareConflict { .. }
            | CoreMembershipProposalPayload::ResolveConflict { .. } => None,
        };
        let Some(atom) = atom else { return Ok(None) };
        let reference = atom.revision_id.to_string();
        let Some((row, _)) = super::super::actions::select_object_row(snapshot, &reference)
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if row.object_kind.as_deref() != Some("atom_revision")
            || row.current_revision_id.as_deref() != Some(reference.as_str())
        {
            return Err(HumanGovernanceError::Store);
        }
        // A readable Global Atom is not necessarily a valid current support for a new membership.
        if proposal.core_creation().is_some()
            && atom.scope == evertrace_domain::semantic::AtomScope::Global
            && row.support_state.as_deref() != Some("valid")
        {
            return Ok(None);
        }
        match self.readable_row(snapshot, row, deadline).await {
            Ok(()) => {
                let detail = present(row)?;
                match detail.content.as_ref() {
                    Some(HumanSemanticContent::Atom(value)) if value.as_ref() == atom => {
                        Ok(Some(detail))
                    }
                    None => Ok(None),
                    _ => Err(HumanGovernanceError::Store),
                }
            }
            Err(export::Failure::Denied) => Ok(None),
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    pub async fn web_core_conflict_current(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
    ) -> Result<bool, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(false);
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        self.web_core_conflict_current_at(&snapshot, &view, proposal)
            .await
    }

    pub(crate) async fn web_core_conflict_current_at(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        let declaration = proposal.core_conflict_declaration();
        let Some((left, right, scope)) = declaration.or_else(|| proposal.core_conflict()) else {
            return Ok(false);
        };
        let current = |revision| {
            let atom = view.atom_revisions.get(&revision)?;
            (view.atoms.get(&atom.atom_id) == Some(atom)).then_some(atom)
        };
        let (Some(left), Some(right)) = (current(left), current(right)) else {
            return Ok(false);
        };
        let known = scope.admits_web_conflict(left, right)
            || view.proposals.values().any(|proposal| {
                proposal.declares_core_conflict(left.revision_id, right.revision_id)
            });
        if !scope.matches_protected_conflict_pair(left, right) || known == declaration.is_some() {
            return Ok(false);
        }
        self.proposal_accessible(snapshot, proposal).await
    }

    pub async fn web_merge_accessible(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
    ) -> Result<bool, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if frontier != snapshot.frontier {
            return Ok(false);
        }
        self.web_merge_accessible_at(&snapshot, proposal).await
    }

    pub(crate) async fn web_merge_accessible_at(
        &self,
        snapshot: &ProjectionSnapshot,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        let Some(inputs) = proposal.atom_merge_inputs() else {
            return Ok(true);
        };
        let mut pending = inputs
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        let deadline = std::time::Instant::now() + READ_DEADLINE;
        let index = export::presentation_index(snapshot, deadline)
            .map_err(|_| HumanGovernanceError::Store)?;
        for row in snapshot
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
        {
            if !row
                .current_revision_id
                .as_deref()
                .is_some_and(|id| pending.remove(id))
            {
                continue;
            }
            match self
                .readable_indexed_row(snapshot, row, &index, deadline)
                .await
            {
                Ok(()) => (),
                Err(export::Failure::Corrupt) => return Err(HumanGovernanceError::Store),
                Err(_) => return Ok(false),
            }
            if pending.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn web_review_base_current(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
    ) -> Result<bool, HumanGovernanceError> {
        if proposal.base_revision_id.is_none() {
            return Ok(true);
        }
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        Ok(snapshot.frontier == frontier && self.web_base_accessible(&snapshot, proposal).await?)
    }

    pub async fn web_reauthorization_current(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
        reference: &ObjectReauthorizationRef,
    ) -> Result<bool, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(false);
        }
        let admission = ObjectDeletionCandidateAdmissionView::from_snapshot(&snapshot)
            .and_then(|view| view.classify_proposal(proposal, None))
            .map_err(|_| HumanGovernanceError::Store)?;
        if !admission.permits_web_acceptance(Some(reference)) {
            return Ok(false);
        }
        if proposal.global_atom_creation_draft().is_none() {
            return Ok(true);
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        global_atom_creation_support_current(&snapshot, &view, proposal)
    }

    pub async fn web_global_creation_current(
        &self,
        proposal: &RevisionProposal,
        frontier: u64,
    ) -> Result<bool, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(false);
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        self.web_global_creation_current_at(&snapshot, &view, proposal)
            .await
    }

    pub(crate) async fn web_global_creation_current_at(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        if !Self::web_global_support_current(snapshot, view, proposal, now_us()?)? {
            return Ok(false);
        }
        self.proposal_accessible(snapshot, proposal).await
    }

    pub(crate) fn web_global_support_current(
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        proposal: &RevisionProposal,
        at_us: i64,
    ) -> Result<bool, HumanGovernanceError> {
        let Some(draft) = proposal.web_global_creation_draft() else {
            return Ok(false);
        };
        let blocked = snapshot
            .data_rows()
            .filter(|row| {
                row.object_kind.as_deref() == Some("atom_revision")
                    && row
                        .support_state
                        .as_deref()
                        .is_some_and(|state| state != "valid")
            })
            .filter_map(|row| row.current_revision_id.as_deref())
            .collect::<BTreeSet<_>>();
        let deletions = ObjectDeletionCurrentView::from_snapshot(snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let retained = |atom: &evertrace_domain::semantic::Atom| {
            !deletions.events.contains_key(&ObjectDeletionTarget::Atom {
                atom_id: atom.atom_id,
            })
        };
        Ok(draft.web_global_support_ready(
            view.atoms.values().filter(|atom| retained(atom)),
            |revision| {
                let atom = view.atom_revisions.get(&revision)?;
                (view.atoms.get(&atom.atom_id) == Some(atom)
                    && !blocked.contains(revision.to_string().as_str())
                    && retained(atom))
                .then_some(atom)
            },
            at_us,
        ))
    }

    pub async fn web_procedure_edit_coverage(
        &self,
        proposal: &RevisionProposal,
        draft: &evertrace_domain::procedure::ProcedureDraft,
        frontier: u64,
    ) -> Result<Option<evertrace_domain::inventory::CapabilityCoverageSummary>, HumanGovernanceError>
    {
        let (Some(runtime), Some(bindings)) = (&self.runtime_snapshot, &self.inventory_bindings)
        else {
            return Ok(None);
        };
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok(None);
        }
        let coverage = crate::procedure::resolve_procedure_coverage(
            &self.writer,
            bindings,
            runtime,
            &snapshot,
            draft,
            &proposal.source_cohort_refs,
        )
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        Ok(Some(coverage.summary().clone()))
    }

    pub(crate) async fn web_base_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        let (kind, id) = match proposal.target_id {
            Some(ProposalTargetId::Procedure(id)) => ("procedure_revision", id.to_string()),
            Some(ProposalTargetId::Atom(id)) => ("atom_revision", id.to_string()),
            Some(ProposalTargetId::CoreMembership(id)) => ("core_membership", id.to_string()),
            _ => return Ok(proposal.base_revision_id.is_none()),
        };
        let Some(base) = proposal.base_revision_id else {
            return Ok(false);
        };
        self.web_current_object_accessible(snapshot, kind, &id, &base.to_string())
            .await
    }

    pub async fn web_creation_scope_available(
        &self,
        scope: evertrace_domain::semantic::HumanCreationScope,
        frontier: u64,
    ) -> Result<bool, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        Ok(snapshot.frontier == frontier
            && self.web_creation_scope_accessible(&snapshot, scope).await?)
    }

    pub(crate) async fn web_creation_scope_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        scope: evertrace_domain::semantic::HumanCreationScope,
    ) -> Result<bool, HumanGovernanceError> {
        use evertrace_domain::semantic::HumanCreationScope;
        let deadline = std::time::Instant::now() + READ_DEADLINE;
        let (kind, id) = match scope {
            HumanCreationScope::Task { task_id } => ("task", task_id.to_string()),
            HumanCreationScope::Repository {
                repository_instance_id,
            } => ("repository", repository_instance_id.to_string()),
        };
        let Some((row, true)) = super::super::actions::select_object_row(snapshot, &id)
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(false);
        };
        if row.object_kind.as_deref() != Some(kind) || row.object_id.as_deref() != Some(&id) {
            return Ok(false);
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        match (scope, payload) {
            (HumanCreationScope::Task { task_id }, JournalPayload::TaskRecorded(task))
                if task.task_id == task_id && !task.lifecycle.is_terminal() =>
            {
                match self.readable_row(snapshot, row, deadline).await {
                    Ok(()) => Ok(true),
                    Err(export::Failure::Denied) => Ok(false),
                    Err(_) => Err(HumanGovernanceError::Store),
                }
            }
            (
                HumanCreationScope::Repository {
                    repository_instance_id,
                },
                JournalPayload::RepositoryInstanceRecorded(repository),
            ) if repository.repository_id == repository_instance_id => {
                let report = match &self.session_report {
                    Some(value) => value.read().await.clone(),
                    None => None,
                };
                let (denied, _) = crate::repository::repository_read_assessment(
                    &self.writer,
                    [repository_instance_id].into_iter().collect(),
                    &crate::repository::RepositoryReadAuthority::retained(report.as_ref()),
                    deadline,
                )
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
                Ok(denied.is_empty())
            }
            _ => Ok(false),
        }
    }

    pub(crate) async fn web_current_object_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        kind: &str,
        id: &str,
        reference: &str,
    ) -> Result<bool, HumanGovernanceError> {
        let Some((row, true)) = super::super::actions::select_object_row(snapshot, &reference)
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(false);
        };
        if row.object_kind.as_deref() != Some(kind)
            || row.object_id.as_deref() != Some(id)
            || row.current_revision_id.as_deref() != Some(reference)
        {
            return Ok(false);
        }
        match self
            .readable_row(snapshot, row, std::time::Instant::now() + READ_DEADLINE)
            .await
        {
            Ok(()) => Ok(true),
            Err(export::Failure::Denied) => Ok(false),
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    pub(super) async fn semantic_details(
        &self,
        snapshot: &ProjectionSnapshot,
        items: &mut [HumanSummary],
    ) -> Result<(), HumanGovernanceError> {
        if !items.iter().any(|item| {
            matches!(
                item.object_kind.as_str(),
                "atom_revision"
                    | "procedure_revision"
                    | "core_membership"
                    | "revision_proposal_revision"
                    | "semantic_digest"
            )
        }) {
            return Ok(());
        }
        let deadline = std::time::Instant::now() + READ_DEADLINE;
        let index = export::presentation_index(snapshot, deadline)
            .map_err(|_| HumanGovernanceError::Store)?;
        for item in items {
            let Some(row) = snapshot.row(&item.stable_key) else {
                continue;
            };
            if !matches!(
                row.object_kind.as_deref(),
                Some(
                    "atom_revision"
                        | "semantic_digest"
                        | "procedure_revision"
                        | "core_membership"
                        | "revision_proposal_revision"
                )
            ) {
                continue;
            }
            // Candidate and base have separate access decisions. A missing base
            // must never change proposal eligibility or substitute the current revision.
            match self
                .readable_indexed_row(snapshot, row, &index, deadline)
                .await
            {
                Ok(()) => {}
                Err(export::Failure::Corrupt) => return Err(HumanGovernanceError::Store),
                Err(error) => {
                    item.proposal_review = None;
                    item.semantic_detail = Some(unavailable(
                        row.object_id.clone(),
                        row.current_revision_id.clone(),
                        access_state(error),
                    ));
                    continue;
                }
            }
            if row.object_kind.as_deref() != Some("revision_proposal_revision") {
                item.semantic_detail = Some(present(row)?);
            }
            if let Some(proposal) = &item.proposal {
                let Some(base) = proposal.base_revision_id else {
                    continue;
                };
                let reference = base.to_string();
                let selected = super::super::actions::select_object_row(snapshot, &reference)
                    .map_err(|_| HumanGovernanceError::Store)?;
                let Some((base_row, _)) = selected else {
                    item.proposal_base = Some(unavailable(
                        None,
                        Some(reference),
                        HumanContentState::Missing,
                    ));
                    continue;
                };
                let target_matches = match proposal.target_id {
                    Some(ProposalTargetId::Atom(id)) => {
                        base_row.object_kind.as_deref() == Some("atom_revision")
                            && base_row.object_id.as_deref() == Some(id.to_string().as_str())
                    }
                    Some(ProposalTargetId::Procedure(id)) => {
                        base_row.object_kind.as_deref() == Some("procedure_revision")
                            && base_row.object_id.as_deref() == Some(id.to_string().as_str())
                    }
                    Some(ProposalTargetId::CoreMembership(id)) => {
                        base_row.object_kind.as_deref() == Some("core_membership")
                            && base_row.object_id.as_deref() == Some(id.to_string().as_str())
                    }
                    None => false,
                };
                if !target_matches
                    || base_row.current_revision_id.as_deref() != Some(reference.as_str())
                {
                    item.proposal_base = Some(unavailable(
                        None,
                        Some(reference),
                        HumanContentState::Missing,
                    ));
                    continue;
                }
                item.proposal_base = Some(
                    match self.readable_row(snapshot, base_row, deadline).await {
                        Ok(()) => present(base_row)?,
                        Err(export::Failure::Corrupt) => return Err(HumanGovernanceError::Store),
                        Err(error) => unavailable(
                            base_row.object_id.clone(),
                            Some(reference),
                            access_state(error),
                        ),
                    },
                );
            }
        }
        Ok(())
    }
}

pub(super) fn access_state(error: export::Failure) -> HumanContentState {
    match error {
        export::Failure::Denied => HumanContentState::AccessDenied,
        _ => HumanContentState::Unavailable,
    }
}

fn unavailable(
    object_ref: Option<String>,
    revision_ref: Option<String>,
    state: HumanContentState,
) -> HumanSemanticDetail {
    HumanSemanticDetail {
        object_ref,
        revision_ref,
        state,
        preview: None,
        original_bytes: 0,
        content: None,
    }
}

pub(super) fn semantic_value(
    row: &ObjectRow,
) -> Result<Option<(HumanSemanticContent, Option<String>)>, HumanGovernanceError> {
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)?;
    let (content, preview, object, revision) = match payload {
        JournalPayload::SemanticDigestRecorded(value) => {
            value.validate().map_err(|_| HumanGovernanceError::Store)?;
            let preview = value
                .application
                .progress_delta
                .iter()
                .chain(&value.application.decision_delta)
                .chain(&value.application.outcome_delta)
                .chain(&value.application.open_loops)
                .chain(&value.application.failed_routes)
                .chain(&value.application.resolved_items)
                .next()
                .map(|delta| delta.value.chars().take(160).collect());
            let object = value.semantic_digest_id.to_string();
            (
                HumanSemanticContent::Digest(value),
                preview,
                object.clone(),
                object,
            )
        }
        JournalPayload::AtomRecorded(value) => {
            let preview = value.value.text.chars().take(160).collect::<String>();
            let object = value.atom_id.to_string();
            let revision = value.revision_id.to_string();
            (
                HumanSemanticContent::Atom(value),
                Some(preview),
                object,
                revision,
            )
        }
        JournalPayload::ProcedureRevisionRecorded(value) => {
            let preview = value.draft.title.chars().take(160).collect::<String>();
            let object = value.procedure_id.to_string();
            let revision = value.revision_id.to_string();
            (
                HumanSemanticContent::Procedure(value),
                Some(preview),
                object,
                revision,
            )
        }
        JournalPayload::CoreMembershipRecorded(value) => {
            let object = value.core_membership_id.to_string();
            let revision = value.membership_revision_id.to_string();
            (
                HumanSemanticContent::CoreMembership(value),
                None,
                object,
                revision,
            )
        }
        _ => return Ok(None),
    };
    if row.object_id.as_deref() != Some(object.as_str())
        || row.current_revision_id.as_deref() != Some(revision.as_str())
    {
        return Err(HumanGovernanceError::Store);
    }
    Ok(Some((content, preview)))
}

pub(super) fn present(row: &ObjectRow) -> Result<HumanSemanticDetail, HumanGovernanceError> {
    let Some((content, preview)) = semantic_value(row)? else {
        return Ok(unavailable(
            row.object_id.clone(),
            row.current_revision_id.clone(),
            HumanContentState::Unsupported,
        ));
    };
    let original_bytes = serde_json::to_vec(&content)
        .map_err(|_| HumanGovernanceError::Store)?
        .len();
    let fits = original_bytes <= MAX_CONTENT_BYTES;
    Ok(HumanSemanticDetail {
        object_ref: row.object_id.clone(),
        revision_ref: row.current_revision_id.clone(),
        state: if fits {
            HumanContentState::Ready
        } else {
            HumanContentState::TooLarge
        },
        preview,
        original_bytes: original_bytes as u64,
        content: fits.then_some(content),
    })
}
