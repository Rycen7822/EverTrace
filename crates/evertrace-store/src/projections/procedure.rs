use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    ids::{ProcedureId, ProcedureNegativeEvidenceId, ProcedureUsageId},
    procedure::{
        ProcedureNegativeEvidence, ProcedureNegativeReviewEvent, ProcedureNegativeReviewStatus,
        ProcedurePublicationState, ProcedureRevision, ProcedureScope, ProcedureStateEvent,
        ProcedureStateReason, ProcedureUsageRevision,
    },
    revision::RevisionId,
    semantic::{GlobalSupportState, GlobalSupportValidationEvent},
};

use crate::{JournalPayload, ObjectFamily, ObjectRow, ObjectRowClass, ObjectRowKind, StoreError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NegativeReviewActionReason {
    ResolveAsIneffective,
    DismissAttribution,
    ConfirmHarm,
    SuccessorSuperseded,
}

impl NegativeReviewActionReason {
    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "resolve_as_ineffective" => Some(Self::ResolveAsIneffective),
            "dismiss_attribution" => Some(Self::DismissAttribution),
            "confirm_harm" => Some(Self::ConfirmHarm),
            "successor_replay_fixed" => Some(Self::SuccessorSuperseded),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct DeferredSupportHold {
    hold: RevisionId,
    legacy_pending: Option<RevisionId>,
    completed: Option<RevisionId>,
}

#[derive(Clone, Default)]
pub(super) struct ProcedureState {
    procedures: BTreeMap<ProcedureId, (ProcedureRevision, u64)>,
    revisions: BTreeMap<RevisionId, (ProcedureRevision, u64)>,
    events: BTreeMap<RevisionId, (ProcedureStateEvent, u64)>,
    current_publication: BTreeMap<RevisionId, (ProcedureStateEvent, u64)>,
    // Derived from validated historical command cohorts, never from timestamps or projected objects.
    deferred_support_holds: BTreeMap<RevisionId, DeferredSupportHold>,
    usage_revisions: BTreeMap<RevisionId, (ProcedureUsageRevision, u64)>,
    usages: BTreeMap<ProcedureUsageId, (ProcedureUsageRevision, u64)>,
    negative_evidence: BTreeMap<ProcedureNegativeEvidenceId, (ProcedureNegativeEvidence, u64)>,
    negative_evidence_by_revision: BTreeMap<RevisionId, BTreeSet<ProcedureNegativeEvidenceId>>,
    negative_reviews: BTreeMap<RevisionId, (ProcedureNegativeReviewEvent, u64)>,
    current_negative_reviews:
        BTreeMap<ProcedureNegativeEvidenceId, (ProcedureNegativeReviewEvent, u64)>,
}

impl ProcedureState {
    pub(super) fn deleted_negative_ids(
        &self,
        revisions: &BTreeSet<RevisionId>,
    ) -> BTreeSet<ProcedureNegativeEvidenceId> {
        if revisions.is_empty() {
            return BTreeSet::new();
        }
        self.negative_evidence
            .values()
            .filter_map(|(value, _)| {
                revisions
                    .contains(&value.procedure_revision_id)
                    .then_some(value.negative_evidence_id)
            })
            .collect()
    }
    pub(super) fn publication_row(
        &self,
        event_id: RevisionId,
        generation: u64,
    ) -> Result<ObjectRow, StoreError> {
        let (event, seq) = self.events.get(&event_id).ok_or(StoreError::StoreCorrupt)?;
        let revision = self
            .revisions
            .get(&event.procedure_revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        let payload = JournalPayload::ProcedureStateRecorded(Box::new(event.clone()));
        let (repository_id, worktree_id) = scope_columns(revision.0.draft.scope);
        Ok(ObjectRow {
            row_id: format!("object:procedure_state:{event_id}"),
            row_kind: ObjectRowKind::Data,
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Procedure),
            object_kind: Some("procedure_state_event".into()),
            object_id: Some(format!("procedure_state:{}", event.procedure_revision_id)),
            current_revision_id: Some(event_id.to_string()),
            lifecycle: Some("active".into()),
            epistemic: None,
            authority: None,
            publication_state: Some(publication(event.to_state).into()),
            support_state: None,
            project_id: None,
            repository_id,
            worktree_id,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some(payload.canonical_json()?.into()),
            source_event_seq: *seq,
            projection_generation: generation,
        })
    }

    pub(super) fn negative_review_row(
        &self,
        review_id: RevisionId,
        generation: u64,
    ) -> Result<Option<ObjectRow>, StoreError> {
        let Some((review, seq)) = self.negative_reviews.get(&review_id) else {
            return Ok(None);
        };
        let negative = self
            .negative_evidence
            .get(&review.negative_evidence_id)
            .ok_or(StoreError::StoreCorrupt)?;
        let payload = JournalPayload::ProcedureNegativeReviewRecorded(Box::new(review.clone()));
        Ok(Some(ObjectRow {
            row_id: format!("object:procedure_negative_review:{review_id}"),
            row_kind: ObjectRowKind::Data,
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Procedure),
            object_kind: Some("procedure_negative_review".into()),
            object_id: Some(review.negative_evidence_id.to_string()),
            current_revision_id: Some(review_id.to_string()),
            lifecycle: Some(
                match review.status {
                    ProcedureNegativeReviewStatus::Pending => "pending",
                    ProcedureNegativeReviewStatus::Upheld => "upheld",
                    ProcedureNegativeReviewStatus::Dismissed => "dismissed",
                    ProcedureNegativeReviewStatus::Superseded => "superseded",
                }
                .into(),
            ),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: negative
                .0
                .local_context
                .as_ref()
                .and_then(|value| value.repository_id)
                .map(|id| id.to_string()),
            worktree_id: negative
                .0
                .local_context
                .as_ref()
                .and_then(|value| value.worktree_id)
                .map(|id| id.to_string()),
            task_id: Some(negative.0.task_id.to_string()),
            workstream_id: None,
            session_id: Some(negative.0.session_id.clone()),
            payload_json: Some(payload.canonical_json()?.into()),
            source_event_seq: *seq,
            projection_generation: generation,
        }))
    }

    pub(super) fn forget(
        &mut self,
        procedure_ids: &BTreeSet<ProcedureId>,
        revision_ids: &BTreeSet<RevisionId>,
    ) {
        self.procedures.retain(|id, _| !procedure_ids.contains(id));
        self.revisions.retain(|id, _| !revision_ids.contains(id));
        self.events
            .retain(|_, (event, _)| !revision_ids.contains(&event.procedure_revision_id));
        self.current_publication
            .retain(|id, _| !revision_ids.contains(id));
        self.usage_revisions
            .retain(|_, (usage, _)| !revision_ids.contains(&usage.procedure_revision_id));
        self.usages
            .retain(|_, (usage, _)| !revision_ids.contains(&usage.procedure_revision_id));
        let negative_ids = self.deleted_negative_ids(revision_ids);
        self.negative_evidence
            .retain(|id, _| !negative_ids.contains(id));
        self.negative_evidence_by_revision
            .retain(|id, _| !revision_ids.contains(id));
        self.negative_reviews
            .retain(|_, (review, _)| !negative_ids.contains(&review.negative_evidence_id));
        self.current_negative_reviews
            .retain(|id, _| !negative_ids.contains(id));
    }

    pub(super) fn revision(&self, id: RevisionId) -> Option<&ProcedureRevision> {
        self.revisions.get(&id).map(|(value, _)| value)
    }

    pub(super) fn revision_entry(&self, id: RevisionId) -> Option<(&ProcedureRevision, u64)> {
        self.revisions.get(&id).map(|(value, seq)| (value, *seq))
    }

    pub(super) fn publication(&self, id: RevisionId) -> Option<ProcedurePublicationState> {
        self.current_publication
            .get(&id)
            .map(|(value, _)| value.to_state)
    }

    pub(super) fn procedure_support_repair_ready(&self, revision: RevisionId) -> bool {
        self.current_publication
            .get(&revision)
            .is_some_and(|(event, _)| event.is_support_review_hold() || is_harm_hold(event))
            && !self.has_active_harm(revision)
    }

    pub(super) fn deletion_procedure_impacts(
        &self,
        revision_ids: &BTreeSet<RevisionId>,
    ) -> Vec<crate::purge::ObjectDeletionProcedureImpact> {
        let mut impacts = self
            .procedures
            .values()
            .filter_map(|(revision, _)| {
                if revision_ids.contains(&revision.revision_id) {
                    return None;
                }
                let trigger_refs = revision
                    .draft
                    .support_revision_refs
                    .iter()
                    .filter(|support| revision_ids.contains(support))
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                if trigger_refs.is_empty() {
                    return None;
                }
                let current_state = self
                    .current_publication
                    .get(&revision.revision_id)?
                    .0
                    .clone();
                matches!(
                    current_state.to_state,
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                )
                .then_some(crate::purge::ObjectDeletionProcedureImpact {
                    current_state,
                    trigger_refs,
                })
            })
            .collect::<Vec<_>>();
        impacts.sort_by_key(|impact| impact.current_state.procedure_revision_id);
        impacts
    }

    fn current_global_publication(&self, revision: RevisionId) -> Option<&ProcedureStateEvent> {
        let procedure = self.revision(revision)?;
        if procedure.draft.scope != ProcedureScope::Global
            || self.procedures.get(&procedure.procedure_id)?.0.revision_id != revision
        {
            return None;
        }
        self.current_publication
            .get(&revision)
            .map(|(state, _)| state)
    }

    fn active_global_publication(&self, revision: RevisionId) -> Option<&ProcedureStateEvent> {
        let state = self.current_global_publication(revision)?;
        matches!(
            state.to_state,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        )
        .then_some(state)
    }

    pub(super) fn missed_support_hold(
        &self,
        validation: &GlobalSupportValidationEvent,
    ) -> Option<crate::purge::ObjectDeletionProcedureImpact> {
        if validation.state != GlobalSupportState::Insufficient {
            return None;
        }
        let state = self.active_global_publication(validation.successor_ref.parse().ok()?)?;
        Some(crate::purge::ObjectDeletionProcedureImpact {
            current_state: state.clone(),
            trigger_refs: vec![validation.validation_revision_id.to_string()],
        })
    }

    pub(super) fn validate_startup_support_holds(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let Some((_, at, config, _)) = events.first() else {
            return Err(error);
        };
        let mut impacts = Vec::with_capacity(events.len());
        let mut payloads = Vec::with_capacity(events.len());
        for (payload, event_at, event_config, algorithm) in events {
            let JournalPayload::ProcedureStateRecorded(hold) = payload else {
                return Err(error);
            };
            let [reference] = hold.evidence_refs.as_slice() else {
                return Err(error);
            };
            let id = reference.parse().map_err(|_| error)?;
            let validation = support.validation(id).ok_or(error)?;
            if *algorithm != STARTUP_PROCEDURE_SUPPORT_HOLD_REVISION
                || event_at != at
                || event_config != config
                || support.current_validation(validation.support_contract_ref) != Some(validation)
            {
                return Err(error);
            }
            let impact = self.missed_support_hold(validation).ok_or(error)?;
            impacts.push(impact);
            payloads.push(*payload);
        }
        self.validate_support_review_holds(&impacts, *at, &payloads, error)
    }

    pub(super) fn validate_web_suspension(
        &self,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        if !events
            .iter()
            .any(|event| event.3 == WEB_PROCEDURE_SUSPEND_REVISION)
        {
            return Ok(());
        }
        let [(JournalPayload::ProcedureStateRecorded(stop), at, _, _)] = events else {
            return Err(error);
        };
        let current = self
            .current_publication
            .get(&stop.procedure_revision_id)
            .map(|(event, _)| event)
            .ok_or(error)?;
        if !self.is_current_revision_id(stop.procedure_revision_id)
            || !current.can_suspend_manually()
            || !stop.is_manual_suspension()
            || stop.from_state != Some(current.to_state)
            || stop.evidence_refs != [current.state_event_id.to_string()]
            || stop.created_at_us != *at
        {
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn validate_web_support_holds(
        &self,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        use evertrace_domain::semantic::ProposalAcceptanceAuthority;
        let web_acceptance = events.iter().any(|(payload, _, _, _)| matches!(payload,
            JournalPayload::RevisionProposalRecorded(proposal) if proposal.acceptance.as_ref().is_some_and(|accepted|
                matches!(accepted.authority_basis, ProposalAcceptanceAuthority::WebAcceptance { .. }))));
        if !web_acceptance
            && !events
                .iter()
                .any(|event| event.3 == WEB_PROCEDURE_SUPPORT_HOLD_REVISION)
        {
            return Ok(());
        }
        let mut holds = Vec::new();
        let mut expected = BTreeMap::new();
        for (payload, at, config, algorithm) in events {
            let marked = *algorithm == WEB_PROCEDURE_SUPPORT_HOLD_REVISION;
            match payload {
                JournalPayload::GlobalSupportValidationRecorded(pending)
                    if web_acceptance
                        && pending.state == GlobalSupportState::RevalidationPending =>
                {
                    let id = pending.successor_ref.parse().map_err(|_| error)?;
                    match self.active_global_publication(id) {
                        Some(current) if marked => {
                            if expected
                                .insert(id, (current, pending, at, config))
                                .is_some()
                            {
                                return Err(error);
                            }
                        }
                        // Historical Web fanout did not emit a publication event.
                        Some(_) if error != StoreError::StoreCorrupt => return Err(error),
                        _ if marked => return Err(error),
                        _ => {}
                    }
                }
                JournalPayload::ProcedureStateRecorded(hold)
                    if web_acceptance && hold.is_support_review_hold() =>
                {
                    if !marked {
                        return Err(error);
                    }
                    holds.push((*payload, hold, at, config));
                }
                _ if marked => return Err(error),
                _ => {}
            }
        }
        for (payload, hold, at, config) in holds {
            let (current, pending, expected_at, expected_config) =
                expected.remove(&hold.procedure_revision_id).ok_or(error)?;
            if (at, config) != (expected_at, expected_config) || *at != pending.created_at_us {
                return Err(error);
            }
            let impact = crate::purge::ObjectDeletionProcedureImpact {
                current_state: current.clone(),
                trigger_refs: vec![pending.validation_revision_id.to_string()],
            };
            self.validate_support_review_holds(&[impact], *at, &[payload], error)?;
        }
        expected.is_empty().then_some(()).ok_or(error)
    }

    pub(super) fn remember_deferred_support_cohort<'a>(
        &mut self,
        support: &super::scenario_core::ScenarioCoreState,
        events: impl Iterator<Item = (&'a JournalPayload, i64, [u8; 32], &'a str)> + Clone,
    ) {
        use evertrace_domain::purge::{ObjectDeletionPhase, ScopePurgeStage};
        if events.clone().any(|(payload, _, _, _)| match payload {
            JournalPayload::ObjectDeletionLedgerRecorded(event) => {
                event.phase == ObjectDeletionPhase::Pending
            }
            JournalPayload::ScopePurgeProgressRecorded(event) => {
                event.stage == ScopePurgeStage::Pending
            }
            _ => false,
        }) {
            let pending = events
                .clone()
                .filter_map(|(payload, _, _, _)| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value)
                        if value.state == GlobalSupportState::RevalidationPending =>
                    {
                        Some((value.successor_ref.as_str(), value.validation_revision_id))
                    }
                    _ => None,
                })
                .collect::<BTreeMap<_, _>>();
            for (payload, _, _, _) in events.clone() {
                if let JournalPayload::ProcedureStateRecorded(hold) = payload
                    && hold.is_support_review_hold()
                    && let Some(&pending) =
                        pending.get(hold.procedure_revision_id.to_string().as_str())
                    && hold.evidence_refs != [pending.to_string()]
                {
                    self.deferred_support_holds.insert(
                        hold.procedure_revision_id,
                        DeferredSupportHold {
                            hold: hold.state_event_id,
                            legacy_pending: Some(pending),
                            completed: None,
                        },
                    );
                }
            }
        }
        for (payload, at, config, _) in events.clone() {
            let JournalPayload::GlobalSupportValidationRecorded(valid) = payload else {
                continue;
            };
            let Some(hold) = self.support_hold_candidate(support, valid) else {
                continue;
            };
            let revision = hold.procedure_revision_id;
            let legacy_pending = self.legacy_support_pending(hold);
            // A local quarantine used to suppress this publication event. Recover only a proven, omitted final step.
            if self.has_unbounded_harm_except(revision, None)
                || legacy_pending.is_none() && !self.has_active_harm(revision)
                || !support_job_completed(valid, at, config, events.clone())
                || events.clone().any(|(payload, _, _, _)| {
                    matches!(payload, JournalPayload::ProcedureStateRecorded(state)
                    if state.procedure_revision_id == revision)
                })
            {
                continue;
            }
            self.deferred_support_holds.insert(
                revision,
                DeferredSupportHold {
                    hold: hold.state_event_id,
                    legacy_pending,
                    completed: Some(valid.validation_revision_id),
                },
            );
        }
    }

    pub(super) fn forget_deferred_support_hold(
        &mut self,
        procedure: ProcedureId,
        undo: Option<&mut super::AdmissionUndo>,
    ) {
        if let Some((revision, _)) = self.procedures.get(&procedure) {
            let revision_id = revision.revision_id;
            if let Some(prev) = self.deferred_support_holds.remove(&revision_id)
                && let Some(undo) = undo
            {
                undo.push(move |state| {
                    state
                        .procedure
                        .deferred_support_holds
                        .insert(revision_id, prev);
                });
            }
        }
    }

    pub(super) fn purge_deferred_support_holds(
        &mut self,
        revisions: &BTreeSet<RevisionId>,
        undo: Option<&mut super::AdmissionUndo>,
    ) {
        if let Some(undo) = undo {
            let removed = revisions
                .iter()
                .filter_map(|id| {
                    self.deferred_support_holds
                        .remove(id)
                        .map(|hold| (*id, hold))
                })
                .collect::<Vec<_>>();
            if !removed.is_empty() {
                undo.push(move |state| {
                    for (id, hold) in removed {
                        state.procedure.deferred_support_holds.insert(id, hold);
                    }
                });
            }
        } else {
            self.deferred_support_holds
                .retain(|id, _| !revisions.contains(id));
        }
    }

    fn legacy_support_pending(&self, hold: &ProcedureStateEvent) -> Option<RevisionId> {
        self.deferred_support_holds
            .get(&hold.procedure_revision_id)
            .filter(|proof| proof.hold == hold.state_event_id)?
            .legacy_pending
    }

    fn support_hold_anchor(&self, hold: &ProcedureStateEvent) -> Option<RevisionId> {
        if !hold.is_support_review_hold() {
            return None;
        }
        if let Some(pending) = self.legacy_support_pending(hold) {
            return Some(pending);
        }
        let [reference] = hold.evidence_refs.as_slice() else {
            return None;
        };
        reference.parse().ok()
    }

    fn support_hold_candidate(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        valid: &GlobalSupportValidationEvent,
    ) -> Option<&ProcedureStateEvent> {
        let revision = valid.successor_ref.parse().ok()?;
        let hold = self.current_global_publication(revision)?;
        let pending = support.current_validation(valid.support_contract_ref)?;
        let anchor = self.support_hold_anchor(hold)?;
        support_hold_can_restore(hold, anchor, pending, valid, support.validation_history())
            .then_some(hold)
    }

    fn harm_hold_can_restore(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        hold: &ProcedureStateEvent,
        valid: &GlobalSupportValidationEvent,
        closing: Option<ProcedureNegativeEvidenceId>,
    ) -> bool {
        let [reference] = hold.evidence_refs.as_slice() else {
            return false;
        };
        let Ok(origin) = reference.parse() else {
            return false;
        };
        if !self.current_negative_reviews.contains_key(&origin)
            || self.has_unbounded_harm_except(hold.procedure_revision_id, closing)
        {
            return false;
        }
        let seq = self.current_publication[&hold.procedure_revision_id].1;
        let mut prior = None;
        for (event, event_seq) in support
            .validation_entries()
            .filter(|(event, _)| event.support_contract_ref == valid.support_contract_ref)
        {
            if event_seq <= seq && prior.is_none_or(|(_, previous)| event_seq > previous) {
                prior = Some((event.state, event_seq));
            }
            if event_seq > seq
                && matches!(
                    event.state,
                    GlobalSupportState::Insufficient | GlobalSupportState::Invalidated
                )
            {
                return false;
            }
        }
        prior.is_some_and(|(state, _)| state == GlobalSupportState::Valid)
    }

    fn overlap_support_restoration(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        valid: &GlobalSupportValidationEvent,
    ) -> Option<&ProcedureStateEvent> {
        let revision = valid.successor_ref.parse().ok()?;
        let hold = self.current_global_publication(revision)?;
        let pending = support.current_validation(valid.support_contract_ref)?;
        (is_harm_hold(hold)
            && pending.state == GlobalSupportState::RevalidationPending
            && valid.state == GlobalSupportState::Valid
            && pending.successor_ref == valid.successor_ref
            && pending.dependency_generation == valid.dependency_generation
            && self.harm_hold_can_restore(support, hold, valid, None))
        .then_some(hold)
    }

    fn support_restoration_basis(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        valid: &GlobalSupportValidationEvent,
        overlap_enabled: bool,
    ) -> Option<(&ProcedureStateEvent, Option<&'static str>)> {
        if overlap_enabled && let Some(hold) = self.overlap_support_restoration(support, valid) {
            return Some((hold, Some(PROCEDURE_SUPPORT_OVERLAP_REVISION)));
        }
        let hold = self.support_hold_candidate(support, valid)?;
        let revision = hold.procedure_revision_id;
        let legacy = self
            .legacy_support_pending(hold)
            .is_some()
            .then_some(LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION);
        if self.has_active_harm(revision) {
            return (overlap_enabled && !self.has_unbounded_harm_except(revision, None))
                .then_some((hold, legacy.or(Some(PROCEDURE_SUPPORT_OVERLAP_REVISION))));
        }
        Some((hold, legacy))
    }

    pub(super) fn support_restoration(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        valid: &GlobalSupportValidationEvent,
    ) -> Option<(JournalPayload, Option<&'static str>)> {
        let (hold, version) = self.support_restoration_basis(support, valid, true)?;
        let event = support_restore_event(
            RevisionId::new_v7(),
            hold.procedure_revision_id,
            valid.validation_revision_id,
            valid.created_at_us,
        );
        Some((
            JournalPayload::ProcedureStateRecorded(Box::new(event)),
            version,
        ))
    }

    fn global_review_can_restore(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        negative: &ProcedureNegativeEvidence,
    ) -> bool {
        let revision = negative.procedure_revision_id;
        let Some(hold) = self.current_global_publication(revision) else {
            return false;
        };
        let Some(valid) = support.current_validation_for_successor(&revision.to_string()) else {
            return false;
        };
        if !self
            .current_negative_reviews
            .get(&negative.negative_evidence_id)
            .is_some_and(|(review, _)| negative.is_unresolved_unbounded_harm(review.status))
            || valid.state != GlobalSupportState::Valid
        {
            return false;
        }
        let closing = Some(negative.negative_evidence_id);
        if is_harm_hold(hold) {
            return self.harm_hold_can_restore(support, hold, valid, closing);
        }
        if self.has_unbounded_harm_except(revision, closing) {
            return false;
        }
        let Some(anchor) = self.support_hold_anchor(hold) else {
            return false;
        };
        let history = support
            .validation_history()
            .filter(|event| event.support_contract_ref == valid.support_contract_ref);
        let Some(pending) = history.clone().find(|event| {
            event.dependency_generation == valid.dependency_generation
                && event.state == GlobalSupportState::RevalidationPending
        }) else {
            return false;
        };
        support_hold_can_restore(
            hold,
            anchor,
            pending,
            valid,
            history.filter(|event| event.validation_revision_id != valid.validation_revision_id),
        )
    }

    pub(super) fn global_review_restoration(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        negative: ProcedureNegativeEvidenceId,
        at: i64,
    ) -> Option<(JournalPayload, Option<&'static str>)> {
        let (fact, _) = self.negative_evidence.get(&negative)?;
        self.global_review_can_restore(support, fact).then(|| {
            let revision = fact.procedure_revision_id;
            let version = if self
                .legacy_support_pending(&self.current_publication[&revision].0)
                .is_some()
            {
                PROCEDURE_LEGACY_OVERLAP_REVIEW_REVISION
            } else {
                PROCEDURE_GLOBAL_OVERLAP_REVIEW_REVISION
            };
            let event = ProcedureStateEvent {
                state_event_id: RevisionId::new_v7(),
                procedure_revision_id: revision,
                from_state: Some(ProcedurePublicationState::ReviewHold),
                to_state: ProcedurePublicationState::ActiveProbationary,
                reason: ProcedureStateReason::Manual,
                resume_state: None,
                evidence_refs: vec![negative.to_string()],
                created_at_us: at,
            };
            (
                JournalPayload::ProcedureStateRecorded(Box::new(event)),
                Some(version),
            )
        })
    }

    fn missed_legacy_support_restore(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        revision: RevisionId,
    ) -> Option<RevisionId> {
        let hold = self.current_global_publication(revision)?;
        let proof = self.deferred_support_holds.get(&revision)?;
        let valid = support.validation(proof.completed?)?;
        (hold.is_support_review_hold()
            && hold.state_event_id == proof.hold
            && !self.has_unbounded_harm_except(revision, None)
            && support.current_validation(valid.support_contract_ref) == Some(valid))
        .then_some(valid.validation_revision_id)
    }

    pub(super) fn missed_legacy_support_restores(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        at: i64,
    ) -> Vec<JournalPayload> {
        self.deferred_support_holds
            .keys()
            .filter_map(|&revision| {
                let valid = self.missed_legacy_support_restore(support, revision)?;
                Some(JournalPayload::ProcedureStateRecorded(Box::new(
                    support_restore_event(RevisionId::new_v7(), revision, valid, at),
                )))
            })
            .collect()
    }

    pub(super) fn validate_startup_legacy_support_restores(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let mut restored = BTreeSet::new();
        for (payload, at, config, algorithm) in events {
            let JournalPayload::ProcedureStateRecorded(event) = payload else {
                return Err(error);
            };
            let valid = self
                .missed_legacy_support_restore(support, event.procedure_revision_id)
                .ok_or(error)?;
            if *algorithm != STARTUP_LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION
                || (*at, *config) != (events[0].1, events[0].2)
                || !restored.insert(event.procedure_revision_id)
                || event.as_ref()
                    != &support_restore_event(
                        event.state_event_id,
                        event.procedure_revision_id,
                        valid,
                        *at,
                    )
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn validate_support_restoration(
        &self,
        support: &super::scenario_core::ScenarioCoreState,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let mut restored = BTreeSet::new();
        for (payload, at, config, algorithm) in events {
            let marker = match *algorithm {
                LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION | PROCEDURE_SUPPORT_OVERLAP_REVISION => {
                    Some(*algorithm)
                }
                _ => None,
            };
            let JournalPayload::GlobalSupportValidationRecorded(valid) = payload else {
                if marker.is_some() {
                    return Err(error);
                }
                continue;
            };
            let overlap = error != StoreError::StoreCorrupt || marker.is_some();
            let Some((hold, version)) = self.support_restoration_basis(support, valid, overlap)
            else {
                if marker.is_some() {
                    return Err(error);
                }
                continue;
            };
            let revision = hold.procedure_revision_id;
            let mut restorations = events.iter().filter(|(payload, _, _, _)| matches!(payload,
                JournalPayload::ProcedureStateRecorded(event) if event.procedure_revision_id == revision));
            let restoration = restorations.next();
            // A historical Forget result never emitted this state event. Retain its bytes on replay.
            if marker.is_none()
                && restoration.is_none()
                && error == StoreError::StoreCorrupt
                && version == Some(LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION)
            {
                continue;
            }
            if marker != version
                || !support_job_completed(valid, *at, *config, events.iter().copied())
                || !matches!(restoration, Some((JournalPayload::ProcedureStateRecorded(event), event_at, event_config, _))
                    if event_at == at && event_config == config && event.as_ref() ==
                        &support_restore_event(event.state_event_id, revision, valid.validation_revision_id, *at))
                || restorations.next().is_some()
                || !restored.insert(revision)
            {
                return Err(error);
            }
        }
        for (payload, _, _, _) in events {
            if let JournalPayload::ProcedureStateRecorded(event) = payload
                && event.reason == ProcedureStateReason::SupportRestored
                && !restored.contains(&event.procedure_revision_id)
                && let Some((hold, _)) = self.current_publication.get(&event.procedure_revision_id)
                && (is_harm_hold(hold) && error != StoreError::StoreCorrupt
                    || self
                        .support_hold_anchor(hold)
                        .and_then(|id| support.validation(id))
                        .is_some_and(|anchor| {
                            anchor.state == GlobalSupportState::RevalidationPending
                                && anchor.successor_ref == event.procedure_revision_id.to_string()
                        }))
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn validate_support_closure_hold(
        &self,
        events: &[(&JournalPayload, i64, [u8; 32], &str)],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let marked = events
            .iter()
            .filter(|(_, _, _, algorithm)| *algorithm == PROCEDURE_SUPPORT_HOLD_REVISION)
            .collect::<Vec<_>>();
        // Old terminal jobs were allowed to omit the publication event; replay their exact bytes.
        if marked.is_empty() && error == StoreError::StoreCorrupt {
            return Ok(());
        }
        let mut expected = None;
        for (payload, at, config, algorithm) in events {
            let JournalPayload::GlobalSupportValidationRecorded(validation) = payload else {
                continue;
            };
            if validation.state != GlobalSupportState::Insufficient {
                continue;
            }
            let revision = validation.successor_ref.parse().map_err(|_| error)?;
            let Some(state) = self.active_global_publication(revision) else {
                continue;
            };
            if !events.iter().any(|(payload, _, _, _)| matches!(payload, JournalPayload::JobState(job)
                    if job.kind == "support_closure" && job.state == crate::JobStatus::Succeeded
                        && job.target_revision == validation.successor_ref && job.target_generation == validation.dependency_generation
                        && job.terminal.as_ref().and_then(|audit| audit.result_ref.as_deref())
                            == Some(validation.validation_revision_id.to_string().as_str())))
            {
                continue;
            }
            let impact = crate::purge::ObjectDeletionProcedureImpact {
                current_state: state.clone(),
                trigger_refs: validation
                    .invalid_or_missing_refs
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            };
            if *algorithm != PROCEDURE_SUPPORT_HOLD_REVISION
                || *at != validation.created_at_us
                || expected.replace((impact, *at, config)).is_some()
            {
                return Err(error);
            }
        }
        match (expected, marked.as_slice()) {
            (None, []) => Ok(()),
            (Some((impact, at, config)), [_]) => {
                let states = events
                    .iter()
                    .filter_map(|(payload, event_at, event_config, _)| {
                        matches!(payload, JournalPayload::ProcedureStateRecorded(_)).then_some(
                            (*event_at == at && event_config == config)
                                .then_some(*payload)
                                .ok_or(error),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.validate_support_review_holds(&[impact], at, &states, error)
            }
            _ => Err(error),
        }
    }

    pub(super) fn validate_deletion_support_holds(
        &self,
        impacts: &[crate::purge::ObjectDeletionProcedureImpact],
        occurred_at_us: i64,
        payloads: &[&JournalPayload],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let linked = crate::purge::bind_deletion_procedure_holds(impacts, payloads.iter().copied())
            .map_err(|_| error)?;
        match self.validate_support_review_holds(&linked, occurred_at_us, payloads, error) {
            // Older durable deletion commands recorded the erased support references instead.
            Err(StoreError::StoreCorrupt)
                if error == StoreError::StoreCorrupt && linked != impacts =>
            {
                self.validate_support_review_holds(impacts, occurred_at_us, payloads, error)
            }
            result => result,
        }
    }

    pub(super) fn validate_support_review_holds(
        &self,
        impacts: &[crate::purge::ObjectDeletionProcedureImpact],
        occurred_at_us: i64,
        payloads: &[&JournalPayload],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let mut actual = BTreeMap::new();
        for payload in payloads {
            let JournalPayload::ProcedureStateRecorded(event) = payload else {
                continue;
            };
            if actual
                .insert(event.procedure_revision_id, event.as_ref())
                .is_some()
            {
                return Err(error);
            }
        }
        if actual.len() != impacts.len() {
            return Err(error);
        }
        for impact in impacts {
            let current = &impact.current_state;
            let event = *actual.get(&current.procedure_revision_id).ok_or(error)?;
            if self
                .current_publication
                .get(&current.procedure_revision_id)
                .is_none_or(|(state, _)| state != current)
                || event.state_event_id == current.state_event_id
                || event.procedure_revision_id != current.procedure_revision_id
                || event.from_state != Some(current.to_state)
                || event.to_state != ProcedurePublicationState::ReviewHold
                || event.reason != evertrace_domain::procedure::ProcedureStateReason::SupportPending
                || event.resume_state != Some(current.to_state)
                || event.evidence_refs != impact.trigger_refs
                || event.created_at_us != occurred_at_us
                || event.validate().is_err()
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn usage_row(
        &self,
        revision: RevisionId,
        generation: u64,
    ) -> Result<Option<ObjectRow>, StoreError> {
        self.usage_revisions
            .get(&revision)
            .map(|(value, seq)| procedure_usage_row(revision, value, *seq, generation))
            .transpose()
    }

    pub(super) fn negative_row(
        &self,
        id: ProcedureNegativeEvidenceId,
        generation: u64,
    ) -> Result<Option<ObjectRow>, StoreError> {
        let status = self
            .current_negative_reviews
            .get(&id)
            .map(|(review, _)| review.status);
        self.negative_evidence
            .get(&id)
            .map(|(value, seq)| procedure_negative_row(id, value, status, *seq, generation))
            .transpose()
    }

    pub(super) fn usage(&self, id: ProcedureUsageId) -> Option<&ProcedureUsageRevision> {
        self.usages.get(&id).map(|(value, _)| value)
    }

    pub(super) fn negative_entry(
        &self,
        id: ProcedureNegativeEvidenceId,
    ) -> Option<(&ProcedureNegativeEvidence, u64)> {
        self.negative_evidence
            .get(&id)
            .map(|(value, seq)| (value, *seq))
    }

    pub(super) fn negative_entries(
        &self,
    ) -> impl Iterator<Item = (&ProcedureNegativeEvidence, u64)> {
        self.negative_evidence
            .values()
            .map(|(value, seq)| (value, *seq))
    }

    pub(super) fn usage_revision(&self, id: RevisionId) -> Option<&ProcedureUsageRevision> {
        self.usage_revisions.get(&id).map(|(value, _)| value)
    }

    pub(super) fn usage_revision_entries(
        &self,
    ) -> impl Iterator<Item = (&ProcedureUsageRevision, u64)> {
        self.usage_revisions
            .values()
            .map(|(value, seq)| (value, *seq))
    }

    pub(super) fn current_negative_review(
        &self,
        id: ProcedureNegativeEvidenceId,
    ) -> Option<&(ProcedureNegativeReviewEvent, u64)> {
        self.current_negative_reviews.get(&id)
    }

    pub(super) fn negative_review_revision(
        &self,
        id: RevisionId,
    ) -> Option<&(ProcedureNegativeReviewEvent, u64)> {
        self.negative_reviews.get(&id)
    }

    pub(super) fn negative_review_entries(
        &self,
    ) -> impl Iterator<Item = (&ProcedureNegativeReviewEvent, u64)> {
        self.negative_reviews
            .values()
            .map(|(value, seq)| (value, *seq))
    }

    pub(super) fn state_event_entries(&self) -> impl Iterator<Item = (&ProcedureStateEvent, u64)> {
        self.events.values().map(|(value, seq)| (value, *seq))
    }

    fn has_unbounded_harm_except(
        &self,
        revision: RevisionId,
        except: Option<ProcedureNegativeEvidenceId>,
    ) -> bool {
        self.negative_evidence_by_revision
            .get(&revision)
            .into_iter()
            .flatten()
            .filter(|&&id| Some(id) != except)
            .any(|id| {
                self.current_negative_reviews
                    .get(id)
                    .is_some_and(|(review, _)| {
                        self.negative_evidence[id]
                            .0
                            .is_unresolved_unbounded_harm(review.status)
                    })
            })
    }

    fn has_active_harm(&self, procedure_revision_id: RevisionId) -> bool {
        self.negative_evidence_by_revision
            .get(&procedure_revision_id)
            .into_iter()
            .flat_map(BTreeSet::iter)
            .any(|negative_evidence_id| {
                self.current_negative_reviews
                    .get(negative_evidence_id)
                    .is_some_and(|(review, _)| {
                        matches!(
                            review.status,
                            ProcedureNegativeReviewStatus::Pending
                                | ProcedureNegativeReviewStatus::Upheld
                        )
                    })
                    && self
                        .negative_evidence
                        .get(negative_evidence_id)
                        .is_some_and(|(negative, _)| {
                            negative.level
                                != evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective
                        })
            })
    }

    pub(super) fn local_quarantined(
        &self,
        procedure_revision_id: RevisionId,
        context: &evertrace_domain::procedure::ProcedureLocalContext,
    ) -> bool {
        self.negative_evidence_by_revision
            .get(&procedure_revision_id)
            .into_iter()
            .flat_map(BTreeSet::iter)
            .any(|negative_evidence_id| {
                self.current_negative_reviews
                    .get(negative_evidence_id)
                    .is_some_and(|(review, _)| {
                        matches!(
                            review.status,
                            ProcedureNegativeReviewStatus::Pending
                                | ProcedureNegativeReviewStatus::Upheld
                        )
                    })
                    && self
                        .negative_evidence
                        .get(negative_evidence_id)
                        .is_some_and(|(negative, _)| {
                            negative.level
                                == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                                && negative
                                    .local_context
                                    .as_ref()
                                    .is_some_and(|local| local.compatible(context))
                        })
            })
    }

    fn valid_promotion_cohort(
        &self,
        tasks: &BTreeMap<evertrace_domain::ids::TaskId, (evertrace_domain::work::Task, u64)>,
        event: &ProcedureStateEvent,
        payloads: &[&JournalPayload],
    ) -> bool {
        if self.has_active_harm(event.procedure_revision_id) || event.evidence_refs.len() < 3 {
            return false;
        }
        let mut current = self
            .usages
            .values()
            .map(|(usage, _)| (usage.procedure_usage_id, usage))
            .collect::<BTreeMap<_, _>>();
        for payload in payloads {
            if let JournalPayload::ProcedureUsageRecorded(usage) = payload {
                current.insert(usage.procedure_usage_id, usage);
            }
        }
        let cohort = current
            .values()
            .filter(|usage| {
                usage.procedure_revision_id == event.procedure_revision_id
                    && usage.outcome_supported == evertrace_domain::procedure::ProcedureTruth::True
                    && event
                        .evidence_refs
                        .contains(&usage.usage_revision_id.to_string())
            })
            .collect::<Vec<_>>();
        cohort.len() == event.evidence_refs.len()
            && cohort.iter().enumerate().all(|(index, usage)| {
                let Some((task, _)) = tasks.get(&usage.task_id) else {
                    return false;
                };
                task.continuation_of_task_id.is_none()
                    && task.split_from_task_id.is_none()
                    && cohort[..index].iter().all(|prior| {
                        prior.task_id != usage.task_id
                            && tasks.get(&prior.task_id).is_some_and(|(prior_task, _)| {
                                prior_task
                                    .request_root_refs
                                    .iter()
                                    .all(|reference| !task.request_root_refs.contains(reference))
                            })
                    })
            })
    }

    pub(super) fn has_usage_anchor(&self, value: &ProcedureUsageRevision) -> bool {
        self.usages.values().any(|(current, _)| {
            current.procedure_usage_id != value.procedure_usage_id
                && current.procedure_revision_id == value.procedure_revision_id
                && current.task_id == value.task_id
                && current.exposure_episode_revision_id == value.exposure_episode_revision_id
                && current.decision_boundary_ref == value.decision_boundary_ref
        })
    }

    pub(super) fn validate_command_cohort<'a>(
        &self,
        tasks: &BTreeMap<evertrace_domain::ids::TaskId, (evertrace_domain::work::Task, u64)>,
        accepted_edits: &BTreeSet<evertrace_domain::ids::RevisionProposalId>,
        strict_harm_release: bool,
        global_review_support: Option<(&super::scenario_core::ScenarioCoreState, bool)>,
        payloads: impl IntoIterator<Item = &'a JournalPayload>,
    ) -> Result<(), StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        for proposal in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::RevisionProposalRecorded(value)
                if value.status == evertrace_domain::semantic::ProposalStatus::Accepted =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }) {
            let Some(evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
                procedure_id,
                procedure_revision_id,
                ..
            }) = proposal
                .acceptance
                .as_ref()
                .map(|acceptance| &acceptance.accepted_target)
            else {
                continue;
            };
            let evertrace_domain::semantic::ProposalPayload::Procedure(procedure_payload) =
                &proposal.payload
            else {
                return Err(StoreError::StoreCorrupt);
            };
            let materialized = payloads
                .iter()
                .filter_map(|payload| match payload {
                    JournalPayload::ProcedureRevisionRecorded(value)
                        if value.procedure_id == *procedure_id
                            && value.revision_id == *procedure_revision_id =>
                    {
                        Some(value.as_ref())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let web = proposal.acceptance.as_ref().is_some_and(|acceptance| {
                matches!(
                    acceptance.authority_basis,
                    evertrace_domain::semantic::ProposalAcceptanceAuthority::WebAcceptance { .. }
                )
            });
            let support_repair = proposal.procedure_support_replacement().is_some();
            if web || support_repair {
                use ProcedurePublicationState as S;
                use evertrace_domain::procedure::ProcedureStateReason as R;
                let mut states = payloads
                    .iter()
                    .filter_map(|payload| match payload {
                        JournalPayload::ProcedureStateRecorded(state)
                            if web && state.is_support_review_hold() =>
                        {
                            None
                        }
                        JournalPayload::ProcedureStateRecorded(state) => {
                            Some((state.procedure_revision_id, state.to_state, state.reason))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                states.sort_by_key(|state| state.0);
                let mut expected = Vec::new();
                if !materialized.is_empty() {
                    expected.push((*procedure_revision_id, S::ActiveProbationary, R::Accepted));
                    if let Some(base) = proposal.base_revision_id {
                        expected.push((base, S::Superseded, R::Replaced));
                    }
                    expected.sort_by_key(|state| state.0);
                }
                if states != expected {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            if web || support_repair || accepted_edits.contains(&proposal.proposal_id) {
                if payloads
                    .iter()
                    .filter(|payload| {
                        matches!(payload, JournalPayload::ProcedureRevisionRecorded(_))
                    })
                    .count()
                    != materialized.len()
                {
                    return Err(StoreError::StoreCorrupt);
                }
                match materialized.as_slice() {
                    [revision]
                        if revision.draft == *procedure_payload.draft()
                            && match proposal.operation {
                                evertrace_domain::semantic::ProposalOperation::Create => {
                                    proposal.target_id.is_none()
                                        && proposal.base_revision_id.is_none()
                                        && revision.parent_revision_id.is_none()
                                        && revision.revision_generation == 1
                                }
                                evertrace_domain::semantic::ProposalOperation::Replace => {
                                    proposal.target_id
                                        == Some(
                                            evertrace_domain::semantic::ProposalTargetId::Procedure(
                                                *procedure_id,
                                            ),
                                        )
                                        && revision.parent_revision_id == proposal.base_revision_id
                                }
                                _ => false,
                            } =>
                    {
                        continue;
                    }
                    [] => {}
                    _ => return Err(StoreError::StoreCorrupt),
                }
            } else if !materialized.is_empty() {
                continue;
            }
            let current = self
                .procedures
                .get(procedure_id)
                .map(|(revision, _)| revision)
                .ok_or(StoreError::StoreCorrupt)?;
            if proposal.operation != evertrace_domain::semantic::ProposalOperation::Replace
                || !matches!(
                    procedure_payload.as_ref(),
                    evertrace_domain::semantic::ProcedureProposalPayload::Replace { .. }
                )
                || proposal.target_id
                    != Some(evertrace_domain::semantic::ProposalTargetId::Procedure(
                        *procedure_id,
                    ))
                || proposal.base_revision_id != Some(*procedure_revision_id)
                || current.revision_id != *procedure_revision_id
                || current.draft != *procedure_payload.draft()
                || !matches!(
                    self.publication(*procedure_revision_id),
                    Some(
                        ProcedurePublicationState::ActiveProbationary
                            | ProcedurePublicationState::ActiveStable
                    )
                )
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for stable in payloads.iter().filter_map(|payload| {
            match payload {
            JournalPayload::ProcedureStateRecorded(value)
                if value.to_state == ProcedurePublicationState::ActiveStable
                    && value.reason
                        == evertrace_domain::procedure::ProcedureStateReason::ObjectiveSuccesses =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }
        }) {
            if self.publication(stable.procedure_revision_id)
                != Some(ProcedurePublicationState::ActiveProbationary)
                || !self.valid_promotion_cohort(tasks, stable, &payloads)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for negative in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => Some(value.as_ref()),
            _ => None,
        }) {
            let usage = self
                .usages
                .get(&negative.procedure_usage_id)
                .map(|(usage, _)| usage)
                .ok_or(StoreError::StoreCorrupt)?;
            let expected_review_refs = {
                let mut refs = negative.evidence_refs.clone();
                refs.push(usage.usage_revision_id.to_string());
                refs.sort();
                refs.dedup();
                refs
            };
            if payloads
                .iter()
                .filter(|payload| {
                    matches!(payload,
                        JournalPayload::ProcedureNegativeReviewRecorded(review)
                            if review.negative_evidence_id == negative.negative_evidence_id
                                && review.review_generation == 1
                                && review.status == ProcedureNegativeReviewStatus::Pending
                                && review.created_at_us == negative.created_at_us
                                && review.evidence_refs == expected_review_refs)
                })
                .count()
                != 1
            {
                return Err(StoreError::StoreCorrupt);
            }
            let (current, _) = self
                .current_publication
                .get(&negative.procedure_revision_id)
                .ok_or(StoreError::StoreCorrupt)?;
            let current_state = current.to_state;
            let expected = match negative.level {
                evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective => None,
                evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                    if negative.attribution_basis
                        == evertrace_domain::procedure::ProcedureAttributionBasis::ResolvedLocalized =>
                {
                    None
                }
                evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                    if matches!(
                        current_state,
                        ProcedurePublicationState::ActiveProbationary
                            | ProcedurePublicationState::ActiveStable
                    ) => Some(ProcedurePublicationState::ReviewHold),
                evertrace_domain::procedure::ProcedureNegativeLevel::ConfirmedHarm
                    if matches!(
                        current_state,
                        ProcedurePublicationState::ActiveProbationary
                            | ProcedurePublicationState::ActiveStable
                            | ProcedurePublicationState::ReviewHold
                    ) => Some(ProcedurePublicationState::Suspended),
                _ => None,
            };
            let states = payloads
                .iter()
                .filter_map(|payload| match payload {
                    JournalPayload::ProcedureStateRecorded(event)
                        if event.procedure_revision_id == negative.procedure_revision_id
                            && event.evidence_refs
                                == vec![negative.negative_evidence_id.to_string()] =>
                    {
                        Some(event.to_state)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            // Old manually suspended assets could collect confirmed evidence without a second publication event.
            let recorded_confirmation = current.is_manual_suspension()
                && negative.level
                    == evertrace_domain::procedure::ProcedureNegativeLevel::ConfirmedHarm
                && states == [ProcedurePublicationState::Suspended];
            if states.as_slice() != expected.as_slice() && !recorded_confirmation {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for review in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::ProcedureNegativeReviewRecorded(value)
                if value.review_generation == 1 =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }) {
            if payloads
                .iter()
                .filter(|payload| {
                    matches!(payload,
                        JournalPayload::ProcedureNegativeEvidenceRecorded(negative)
                            if negative.negative_evidence_id == review.negative_evidence_id)
                })
                .count()
                != 1
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let mut reviewed_procedures = BTreeSet::new();
        for review in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::ProcedureNegativeReviewRecorded(value)
                if value.review_generation > 1 =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }) {
            let negative = self
                .negative_evidence
                .get(&review.negative_evidence_id)
                .map(|(value, _)| value)
                .ok_or(StoreError::StoreCorrupt)?;
            let current = self
                .current_negative_reviews
                .get(&review.negative_evidence_id)
                .map(|(value, _)| value)
                .ok_or(StoreError::StoreCorrupt)?;
            if review.predecessor_review_event_id != Some(current.review_event_id)
                || review.review_generation != current.review_generation + 1
            {
                return Err(StoreError::StoreCorrupt);
            }
            let action = NegativeReviewActionReason::parse(&review.reason)
                .ok_or(StoreError::StoreCorrupt)?;
            if strict_harm_release && !reviewed_procedures.insert(negative.procedure_revision_id) {
                return Err(StoreError::StoreCorrupt);
            }
            let publication = self
                .current_publication
                .get(&negative.procedure_revision_id)
                .map(|(event, _)| event);
            let held =
                publication.filter(|event| event.to_state == ProcedurePublicationState::ReviewHold);
            let resume_after_review = || -> Result<_, StoreError> {
                let Some(held) = held.filter(|_| negative.local_context.is_none()) else {
                    return Ok(None);
                };
                let restored = if let Some((support, marked)) = global_review_support
                    && self
                        .revision(negative.procedure_revision_id)
                        .is_some_and(|p| p.draft.scope == ProcedureScope::Global)
                {
                    if !marked {
                        return Err(StoreError::StoreCorrupt);
                    }
                    if !self.global_review_can_restore(support, negative) {
                        return Ok(None);
                    }
                    ProcedurePublicationState::ActiveProbationary
                } else if strict_harm_release {
                    if !is_harm_hold(held)
                        || self.has_unbounded_harm_except(
                            held.procedure_revision_id,
                            Some(negative.negative_evidence_id),
                        )
                    {
                        return Ok(None);
                    }
                    ProcedurePublicationState::ActiveProbationary
                } else {
                    // Preserve the original transition for previously admitted reviews.
                    held.resume_state.ok_or(StoreError::StoreCorrupt)?
                };
                Ok(Some((restored, ProcedureStateReason::Manual)))
            };
            let expected_state = match action {
                NegativeReviewActionReason::ResolveAsIneffective
                    if current.status == ProcedureNegativeReviewStatus::Pending
                        && negative.level
                            == evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective
                        && review.status == ProcedureNegativeReviewStatus::Dismissed
                        && review.successor_usage_revision_id.is_none()
                        && review.evidence_refs == negative.evidence_refs =>
                {
                    None
                }
                NegativeReviewActionReason::DismissAttribution
                    if current.status == ProcedureNegativeReviewStatus::Pending
                        && negative.level
                            == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                        && review.status == ProcedureNegativeReviewStatus::Dismissed
                        && review.successor_usage_revision_id.is_none() =>
                {
                    resume_after_review()?
                }
                NegativeReviewActionReason::ConfirmHarm
                    if current.status == ProcedureNegativeReviewStatus::Pending
                        && negative.level
                            == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                        && negative.local_context.is_none()
                        && review.status == ProcedureNegativeReviewStatus::Upheld
                        && review.successor_usage_revision_id.is_none() =>
                {
                    publication
                        .filter(|event| event.can_confirm_reviewed_harm())
                        .ok_or(StoreError::StoreCorrupt)?;
                    Some((
                        ProcedurePublicationState::Suspended,
                        evertrace_domain::procedure::ProcedureStateReason::ConfirmedHarm,
                    ))
                }
                NegativeReviewActionReason::SuccessorSuperseded
                    if matches!(
                        current.status,
                        ProcedureNegativeReviewStatus::Pending
                            | ProcedureNegativeReviewStatus::Upheld
                    ) && review.status == ProcedureNegativeReviewStatus::Superseded =>
                {
                    resume_after_review()?
                }
                _ => return Err(StoreError::StoreCorrupt),
            };
            if matches!(
                action,
                NegativeReviewActionReason::ResolveAsIneffective
                    | NegativeReviewActionReason::DismissAttribution
                    | NegativeReviewActionReason::ConfirmHarm
            ) && payloads.iter().any(|payload| {
                matches!(
                    payload,
                    JournalPayload::ProcedureNegativeEvidenceRecorded(_)
                )
            }) {
                return Err(StoreError::StoreCorrupt);
            }
            let states = payloads
                .iter()
                .filter_map(|payload| match payload {
                    JournalPayload::ProcedureStateRecorded(event)
                        if event.procedure_revision_id == negative.procedure_revision_id
                            && event.from_state == publication.map(|prior| prior.to_state)
                            && event.evidence_refs
                                == vec![negative.negative_evidence_id.to_string()] =>
                    {
                        Some(event.as_ref())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            match (expected_state, states.as_slice()) {
                (None, []) => {}
                (Some((to_state, reason)), [state])
                    if state.to_state == to_state
                        && state.reason == reason
                        && state.resume_state.is_none()
                        && state.created_at_us == review.created_at_us => {}
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        for state in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::ProcedureStateRecorded(value)
                if value.from_state == Some(ProcedurePublicationState::ReviewHold)
                    && value.reason
                        == evertrace_domain::procedure::ProcedureStateReason::Manual
                    && value.evidence_refs.len() == 1 =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }) {
            let Ok(negative_id) = state.evidence_refs[0].parse::<ProcedureNegativeEvidenceId>()
            else {
                continue;
            };
            if self.negative_evidence.contains_key(&negative_id)
                && payloads
                    .iter()
                    .filter(|payload| {
                        matches!(payload,
                        JournalPayload::ProcedureNegativeReviewRecorded(review)
                            if review.negative_evidence_id == negative_id
                                && review.review_generation > 1
                                && matches!(
                                    review.status,
                                    ProcedureNegativeReviewStatus::Dismissed
                                        | ProcedureNegativeReviewStatus::Superseded
                                ))
                    })
                    .count()
                    != 1
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for state in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::ProcedureStateRecorded(value)
                if matches!(
                    value.reason,
                    evertrace_domain::procedure::ProcedureStateReason::SuspectedHarm
                        | evertrace_domain::procedure::ProcedureStateReason::ConfirmedHarm
                ) =>
            {
                Some(value.as_ref())
            }
            _ => None,
        }) {
            let new_negative_count = payloads.iter().filter(|payload| {
                matches!(payload,
                    JournalPayload::ProcedureNegativeEvidenceRecorded(negative)
                        if negative.procedure_revision_id == state.procedure_revision_id
                            && state.evidence_refs == vec![negative.negative_evidence_id.to_string()])
            }).count();
            let confirmed_existing_count = state
                .evidence_refs
                .first()
                .and_then(|reference| reference.parse::<ProcedureNegativeEvidenceId>().ok())
                .filter(|negative_id| {
                    self.negative_evidence.get(negative_id).is_some_and(|(negative, _)| {
                        negative.procedure_revision_id == state.procedure_revision_id
                            && negative.level
                                == evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                            && negative.local_context.is_none()
                    })
                })
                .map_or(0, |negative_id| {
                    payloads
                        .iter()
                        .filter(|payload| {
                            matches!(payload,
                                JournalPayload::ProcedureNegativeReviewRecorded(review)
                                    if review.negative_evidence_id == negative_id
                                        && review.status == ProcedureNegativeReviewStatus::Upheld
                                        && NegativeReviewActionReason::parse(&review.reason)
                                            == Some(NegativeReviewActionReason::ConfirmHarm))
                        })
                        .count()
                });
            let valid = match state.reason {
                evertrace_domain::procedure::ProcedureStateReason::SuspectedHarm => {
                    new_negative_count == 1 && confirmed_existing_count == 0
                }
                evertrace_domain::procedure::ProcedureStateReason::ConfirmedHarm => {
                    (new_negative_count == 1 && confirmed_existing_count == 0)
                        || (new_negative_count == 0 && confirmed_existing_count == 1)
                }
                _ => false,
            };
            if !valid {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(())
    }

    pub(super) fn contains_revision_ref(&self, reference: &str) -> bool {
        reference
            .parse::<RevisionId>()
            .is_ok_and(|revision_id| self.revisions.contains_key(&revision_id))
    }

    pub(super) fn is_current_revision_id(&self, revision_id: RevisionId) -> bool {
        self.revisions
            .get(&revision_id)
            .is_some_and(|(revision, _)| {
                self.current_revision(revision.procedure_id)
                    .is_some_and(|current| current.revision_id == revision_id)
            })
    }

    pub(super) fn revision_refs(&self) -> impl Iterator<Item = &RevisionId> {
        self.revisions.keys()
    }

    pub(super) fn effect_usages(
        &self,
    ) -> impl Iterator<Item = (&evertrace_domain::procedure::ProcedureUsageRevision, u64)> {
        self.usages.values().map(|(usage, seq)| (usage, *seq))
    }

    pub(super) fn controlled_usage_anchor(
        &self,
        procedure_revision_id: RevisionId,
        attempt_id: evertrace_domain::ids::AttemptId,
    ) -> Result<Option<&evertrace_domain::procedure::ProcedureUsageRevision>, StoreError> {
        let mut matches = self.usages.values().filter_map(|(usage, _)| {
            (usage.procedure_revision_id == procedure_revision_id
                && usage.attempt_ids.contains(&attempt_id))
            .then_some(usage)
        });
        let value = matches.next();
        if matches.next().is_some() {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(value)
    }

    pub(super) fn effect_negative_usage_state(
        &self,
    ) -> (BTreeSet<ProcedureUsageId>, BTreeMap<ProcedureUsageId, u64>) {
        let mut active = BTreeSet::new();
        let mut watermarks = BTreeMap::new();
        for (negative_id, (review, review_seq)) in &self.current_negative_reviews {
            let Some((negative, negative_seq)) = self.negative_evidence.get(negative_id) else {
                continue;
            };
            watermarks
                .entry(negative.procedure_usage_id)
                .and_modify(|watermark: &mut u64| {
                    *watermark = (*watermark).max(*negative_seq).max(*review_seq);
                })
                .or_insert((*negative_seq).max(*review_seq));
            if matches!(
                review.status,
                ProcedureNegativeReviewStatus::Pending | ProcedureNegativeReviewStatus::Upheld
            ) {
                active.insert(negative.procedure_usage_id);
            }
        }
        (active, watermarks)
    }

    pub(super) fn effect_rows(
        &self,
        episodes: &BTreeMap<RevisionId, (evertrace_domain::work::WorkEpisode, u64)>,
        snapshots: &BTreeMap<
            evertrace_domain::ids::WorktreeSnapshotId,
            (evertrace_domain::repository::WorktreeSnapshot, u64),
        >,
        worktrees: &BTreeMap<
            evertrace_domain::ids::WorktreeId,
            (evertrace_domain::repository::WorktreeInstance, u64),
        >,
        results: &BTreeMap<RevisionId, (evertrace_domain::semantic::ResultEvidence, u64)>,
        artifacts: &BTreeMap<RevisionId, (evertrace_domain::work::WorkArtifact, u64)>,
        generation: u64,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        use evertrace_domain::{
            procedure::{
                ObservationalUsageInput, ProcedureContextAnchor, ProcedureEffectContext,
                ProcedureTruth,
            },
            semantic::{ConstraintBinding, ConstraintField, ConstraintValue},
        };

        let mut inputs = Vec::new();
        let mut cohort_watermarks = BTreeMap::new();
        let (active_negative_usages, negative_usage_watermarks) =
            self.effect_negative_usage_state();
        let current_artifacts = current_effect_artifacts(artifacts);
        for (usage, seq) in self.effect_usages() {
            let (episode, episode_seq) = episodes
                .get(&usage.exposure_episode_revision_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if episode.task_id != usage.task_id
                || episode.workstream_id != usage.workstream_id
                || episode.repository_instance_id != usage.local_context.repository_id
                || episode.worktree_instance_id != usage.local_context.worktree_id
            {
                return Err(StoreError::StoreCorrupt);
            }
            let outcome_supported = usage.outcome_supported == ProcedureTruth::True;
            let revision = self
                .current_revision_by_id(usage.procedure_revision_id)
                .ok_or(StoreError::StoreCorrupt)?;
            let fields = revision.draft.applicability_expr.referenced_fields();
            let mut bindings = Vec::new();
            if fields.contains(&ConstraintField::Phase) {
                bindings.push(ConstraintBinding {
                    field: ConstraintField::Phase,
                    value: ConstraintValue::Text(effect_phase(usage.local_context.phase).into()),
                });
            }
            if fields.contains(&ConstraintField::FailureSignature)
                && let Some(value) = &usage.local_context.failure_signature
            {
                bindings.push(ConstraintBinding {
                    field: ConstraintField::FailureSignature,
                    value: ConstraintValue::Text(value.clone()),
                });
            }
            bindings.sort_by_key(|binding| binding.field);
            let anchor = match (
                usage.local_context.repository_id,
                usage.local_context.worktree_id,
            ) {
                (Some(repository_id), Some(worktree_id)) => {
                    let Some(snapshot_id) = episode.entry_worktree_snapshot_id else {
                        continue;
                    };
                    let snapshot = snapshots
                        .get(&snapshot_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    let worktree = worktrees
                        .get(&worktree_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if snapshot.0.worktree_instance_id != worktree_id
                        || worktree.0.repository_instance_id != repository_id
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    ProcedureContextAnchor::Repository {
                        repository_id,
                        worktree_id,
                        worktree_snapshot_id: snapshot_id,
                        worktree_lineage: worktree_id.to_string(),
                    }
                }
                (None, None) => {
                    let fixture_refs = observational_effect_refs(
                        usage,
                        episode,
                        results,
                        artifacts,
                        &current_artifacts,
                    );
                    if fixture_refs.is_empty() {
                        continue;
                    }
                    ProcedureContextAnchor::NonRepository { fixture_refs }
                }
                _ => return Err(StoreError::StoreCorrupt),
            };
            let context = ProcedureEffectContext {
                procedure_revision_id: usage.procedure_revision_id,
                task_id: usage.task_id,
                anchor,
                operands: bindings,
                phase_kind: usage.local_context.phase,
                failure_signature: usage.local_context.failure_signature.clone(),
                toolchain: "unknown".into(),
                model_revision: "unknown".into(),
                harness_revision: "unknown".into(),
                algorithm_revision: "unknown".into(),
                budget: 0,
                acceptance_boundary: usage.decision_boundary_ref.clone(),
            };
            context.validate().map_err(|_| StoreError::StoreCorrupt)?;
            let source_watermark = usage
                .source_watermark
                .max(seq)
                .max(*episode_seq)
                .max(
                    episode
                        .entry_worktree_snapshot_id
                        .and_then(|id| snapshots.get(&id).map(|(_, seq)| *seq))
                        .unwrap_or(0),
                )
                .max(
                    negative_usage_watermarks
                        .get(&usage.procedure_usage_id)
                        .copied()
                        .unwrap_or(0),
                );
            let fingerprint = context
                .fingerprint()
                .map_err(|_| StoreError::StoreCorrupt)?;
            cohort_watermarks
                .entry((usage.procedure_revision_id, fingerprint))
                .and_modify(|watermark: &mut u64| {
                    *watermark = (*watermark).max(source_watermark);
                })
                .or_insert(source_watermark);
            if !outcome_supported && !active_negative_usages.contains(&usage.procedure_usage_id) {
                continue;
            }
            inputs.push(ObservationalUsageInput {
                procedure_usage_id: usage.procedure_usage_id,
                context,
                outcome_supported,
                evidence_refs: usage.evidence_refs.clone(),
                source_watermark,
            });
        }
        evertrace_domain::procedure::compile_observational_effects(inputs)
            .map_err(|_| StoreError::StoreCorrupt)?
            .into_iter()
            .map(|mut projection| {
                if let Some(watermark) = cohort_watermarks.get(&(
                    projection.procedure_revision_id,
                    projection.context_fingerprint_hash,
                )) {
                    projection.source_watermark = projection.source_watermark.max(*watermark);
                }
                super::procedure_effect::row(projection, generation)
            })
            .collect()
    }

    pub(super) fn current_revision(
        &self,
        procedure_id: evertrace_domain::ids::ProcedureId,
    ) -> Option<&ProcedureRevision> {
        self.procedures
            .get(&procedure_id)
            .map(|(revision, _)| revision)
    }

    pub(super) fn current_revision_by_id(
        &self,
        revision_id: RevisionId,
    ) -> Option<&ProcedureRevision> {
        self.revisions
            .get(&revision_id)
            .map(|(revision, _)| revision)
    }

    pub(super) fn revisions_for_deletion(
        &self,
        procedure_id: evertrace_domain::ids::ProcedureId,
    ) -> impl Iterator<Item = &ProcedureRevision> {
        self.revisions
            .values()
            .map(|(revision, _)| revision)
            .filter(move |revision| revision.procedure_id == procedure_id)
    }

    pub(super) fn all_revisions(&self) -> impl Iterator<Item = &ProcedureRevision> {
        self.revisions.values().map(|(revision, _)| revision)
    }

    pub(super) fn live_source_reference_strings(
        &self,
        excluded_revisions: &BTreeSet<RevisionId>,
    ) -> BTreeSet<String> {
        let mut refs = BTreeSet::new();
        for (revision, _) in self.procedures.values() {
            if !excluded_revisions.contains(&revision.revision_id) {
                refs.extend(revision.draft.evidence_refs.iter().cloned());
            }
        }
        for (event, _) in self.current_publication.values() {
            if !excluded_revisions.contains(&event.procedure_revision_id) {
                refs.extend(event.evidence_refs.iter().cloned());
            }
        }
        for (usage, _) in self.usages.values() {
            if !excluded_revisions.contains(&usage.procedure_revision_id) {
                refs.extend(usage.evidence_refs.iter().cloned());
            }
        }
        for (negative, _) in self.negative_evidence.values() {
            if !excluded_revisions.contains(&negative.procedure_revision_id) {
                refs.extend(negative.evidence_refs.iter().cloned());
            }
        }
        for (negative_id, (review, _)) in &self.current_negative_reviews {
            if self
                .negative_evidence
                .get(negative_id)
                .is_some_and(|(negative, _)| {
                    !excluded_revisions.contains(&negative.procedure_revision_id)
                })
            {
                refs.extend(review.evidence_refs.iter().cloned());
            }
        }
        refs
    }

    pub(super) fn apply(
        &mut self,
        payload: JournalPayload,
        seq: u64,
        undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<bool, StoreError> {
        match payload {
            JournalPayload::ProcedureRevisionRecorded(value) => {
                let value = *value;
                if let Some((current, _)) = self.procedures.get(&value.procedure_id) {
                    current
                        .validate_successor(&value)
                        .map_err(|_| StoreError::StoreCorrupt)?;
                } else if value.parent_revision_id.is_some() || value.revision_generation != 1 {
                    return Err(StoreError::StoreCorrupt);
                }
                let (revision_id, procedure_id) = (value.revision_id, value.procedure_id);
                super::AdmissionUndo::insert_revision_and_current(
                    undo,
                    (&mut self.revisions, revision_id),
                    (&mut self.procedures, procedure_id),
                    (value, seq),
                    |s| (&mut s.procedure.revisions, &mut s.procedure.procedures),
                )?;
                Ok(true)
            }
            JournalPayload::ProcedureStateRecorded(value) => {
                let value = *value;
                validate_publication_event(
                    &self.revisions,
                    &self.events,
                    &self.current_publication,
                    &value,
                )?;
                let event_id = value.state_event_id;
                let procedure_revision_id = value.procedure_revision_id;
                if self.events.contains_key(&event_id) {
                    return Err(StoreError::StoreCorrupt);
                }
                self.events.insert(event_id, (value.clone(), seq));
                let removed_hold = if self
                    .deferred_support_holds
                    .get(&procedure_revision_id)
                    .is_some_and(|proof| proof.hold != event_id)
                {
                    self.deferred_support_holds.remove(&procedure_revision_id)
                } else {
                    None
                };
                let prev = self
                    .current_publication
                    .insert(procedure_revision_id, (value, seq));
                if let Some(undo) = undo {
                    undo.push(move |state| {
                        state.procedure.events.remove(&event_id);
                        if let Some(hold) = removed_hold {
                            state
                                .procedure
                                .deferred_support_holds
                                .insert(procedure_revision_id, hold);
                        }
                        super::restore_map_entry(
                            &mut state.procedure.current_publication,
                            procedure_revision_id,
                            prev,
                        );
                    });
                }
                Ok(true)
            }
            JournalPayload::ProcedureUsageRecorded(value) => {
                let value = *value;
                self.apply_usage(value, seq, undo)
            }
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                let value = *value;
                if !value.validate()
                    || self
                        .negative_evidence
                        .contains_key(&value.negative_evidence_id)
                    || !self.revisions.contains_key(&value.procedure_revision_id)
                    || self
                        .usages
                        .get(&value.procedure_usage_id)
                        .is_none_or(|(usage, _)| {
                            usage.procedure_revision_id != value.procedure_revision_id
                                || usage.task_id != value.task_id
                                || usage.action_aligned
                                    != evertrace_domain::procedure::ProcedureTruth::True
                                || value.created_at_us < usage.created_at_us
                                || value.attribution_basis
                                    == evertrace_domain::procedure::ProcedureAttributionBasis::ResolvedLocalized
                                    && value.local_context.as_ref() != Some(&usage.local_context)
                        })
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let procedure_revision_id = value.procedure_revision_id;
                let negative_evidence_id = value.negative_evidence_id;
                let inserted_index = self
                    .negative_evidence_by_revision
                    .entry(procedure_revision_id)
                    .or_default()
                    .insert(negative_evidence_id);
                self.negative_evidence
                    .insert(negative_evidence_id, (value, seq));
                if let Some(undo) = undo {
                    undo.push(move |state| {
                        state
                            .procedure
                            .negative_evidence
                            .remove(&negative_evidence_id);
                        if inserted_index
                            && let Some(ids) = state
                                .procedure
                                .negative_evidence_by_revision
                                .get_mut(&procedure_revision_id)
                        {
                            ids.remove(&negative_evidence_id);
                            if ids.is_empty() {
                                state
                                    .procedure
                                    .negative_evidence_by_revision
                                    .remove(&procedure_revision_id);
                            }
                        }
                    });
                }
                Ok(true)
            }
            JournalPayload::ProcedureNegativeReviewRecorded(value) => {
                let value = *value;
                self.apply_negative_review(value, seq, undo)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn restore(&mut self, payload: JournalPayload, seq: u64) -> Result<(), StoreError> {
        match payload {
            JournalPayload::ProcedureRevisionRecorded(value) => {
                let value = *value;
                if self
                    .revisions
                    .insert(value.revision_id, (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::ProcedureStateRecorded(value) => {
                let value = *value;
                if self
                    .events
                    .insert(value.state_event_id, (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::ProcedureUsageRecorded(value) => {
                let value = *value;
                if self
                    .usage_revisions
                    .insert(value.usage_revision_id, (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                let value = *value;
                let procedure_revision_id = value.procedure_revision_id;
                let negative_evidence_id = value.negative_evidence_id;
                if self
                    .negative_evidence
                    .insert(value.negative_evidence_id, (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
                self.negative_evidence_by_revision
                    .entry(procedure_revision_id)
                    .or_default()
                    .insert(negative_evidence_id);
            }
            JournalPayload::ProcedureNegativeReviewRecorded(value) => {
                let value = *value;
                if self
                    .negative_reviews
                    .insert(value.review_event_id, (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            _ => return Err(StoreError::StoreCorrupt),
        }
        Ok(())
    }

    pub(super) fn rebuild(&mut self) -> Result<(), StoreError> {
        self.procedures.clear();
        let mut revisions = self.revisions.values().cloned().collect::<Vec<_>>();
        revisions.sort_by_key(|(value, _)| (value.procedure_id, value.revision_generation));
        for (value, seq) in revisions {
            value.validate().map_err(|_| StoreError::StoreCorrupt)?;
            if let Some((current, current_seq)) = self.procedures.get(&value.procedure_id) {
                current
                    .validate_successor(&value)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                if seq <= *current_seq {
                    return Err(StoreError::StoreCorrupt);
                }
            } else if value.revision_generation != 1 || value.parent_revision_id.is_some() {
                return Err(StoreError::StoreCorrupt);
            }
            self.procedures.insert(value.procedure_id, (value, seq));
        }
        self.current_publication.clear();
        let mut applied_events = BTreeMap::new();
        let mut events = self.events.values().cloned().collect::<Vec<_>>();
        events.sort_by_key(|(_, seq)| *seq);
        for (event, seq) in events {
            let (_, revision_seq) = self
                .revisions
                .get(&event.procedure_revision_id)
                .ok_or(StoreError::StoreCorrupt)?;
            let previous = self.current_publication.get(&event.procedure_revision_id);
            if seq <= *revision_seq || previous.is_some_and(|entry| seq <= entry.1) {
                return Err(StoreError::StoreCorrupt);
            }
            validate_publication_event(
                &self.revisions,
                &applied_events,
                &self.current_publication,
                &event,
            )?;
            self.current_publication
                .insert(event.procedure_revision_id, (event.clone(), seq));
            applied_events.insert(event.state_event_id, (event, seq));
        }
        if self
            .revisions
            .keys()
            .any(|revision_id| !self.current_publication.contains_key(revision_id))
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.usages.clear();
        let mut usage_revisions = self.usage_revisions.values().cloned().collect::<Vec<_>>();
        usage_revisions.sort_by_key(|(_, seq)| *seq);
        let stored_usage_revisions = std::mem::take(&mut self.usage_revisions);
        for (usage, seq) in usage_revisions {
            self.apply_usage(usage, seq, None)?;
        }
        if self.usage_revisions.len() != stored_usage_revisions.len() {
            return Err(StoreError::StoreCorrupt);
        }
        self.current_negative_reviews.clear();
        let mut reviews = self.negative_reviews.values().cloned().collect::<Vec<_>>();
        reviews.sort_by_key(|(_, seq)| *seq);
        let stored_reviews = std::mem::take(&mut self.negative_reviews);
        for (review, seq) in reviews {
            self.apply_negative_review(review, seq, None)?;
        }
        if self.negative_reviews.len() != stored_reviews.len()
            || self.negative_evidence.values().any(|(negative, _)| {
                !negative.validate()
                    || self
                        .usages
                        .get(&negative.procedure_usage_id)
                        .is_none_or(|(usage, _)| {
                            usage.procedure_revision_id != negative.procedure_revision_id
                                || usage.task_id != negative.task_id
                                || usage.action_aligned
                                    != evertrace_domain::procedure::ProcedureTruth::True
                        })
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.negative_evidence_by_revision.clear();
        for (negative_evidence_id, (negative, _)) in &self.negative_evidence {
            self.negative_evidence_by_revision
                .entry(negative.procedure_revision_id)
                .or_default()
                .insert(*negative_evidence_id);
        }
        Ok(())
    }

    fn apply_usage(
        &mut self,
        value: ProcedureUsageRevision,
        seq: u64,
        undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<bool, StoreError> {
        if !value.validate() || !self.revisions.contains_key(&value.procedure_revision_id) {
            return Err(StoreError::StoreCorrupt);
        }
        if let Some((current, current_seq)) = self.usages.get(&value.procedure_usage_id) {
            if seq <= *current_seq || !current.validate_successor(&value) {
                return Err(StoreError::StoreCorrupt);
            }
        } else if value.revision_generation != 1 || value.predecessor_revision_id.is_some() {
            return Err(StoreError::StoreCorrupt);
        }
        let (usage_revision_id, usage_id) = (value.usage_revision_id, value.procedure_usage_id);
        super::AdmissionUndo::insert_revision_and_current(
            undo,
            (&mut self.usage_revisions, usage_revision_id),
            (&mut self.usages, usage_id),
            (value, seq),
            |s| (&mut s.procedure.usage_revisions, &mut s.procedure.usages),
        )?;
        Ok(true)
    }

    fn apply_negative_review(
        &mut self,
        value: ProcedureNegativeReviewEvent,
        seq: u64,
        undo: Option<&mut super::AdmissionUndo>,
    ) -> Result<bool, StoreError> {
        if !value.validate()
            || !self
                .negative_evidence
                .contains_key(&value.negative_evidence_id)
        {
            return Err(StoreError::StoreCorrupt);
        }
        if let Some((current, current_seq)) = self
            .current_negative_reviews
            .get(&value.negative_evidence_id)
        {
            if seq <= *current_seq
                || value.created_at_us < current.created_at_us
                || value.predecessor_review_event_id != Some(current.review_event_id)
                || value.review_generation != current.review_generation + 1
                || !matches!(
                    (current.status, value.status),
                    (
                        ProcedureNegativeReviewStatus::Pending,
                        ProcedureNegativeReviewStatus::Upheld
                            | ProcedureNegativeReviewStatus::Dismissed
                            | ProcedureNegativeReviewStatus::Superseded
                    ) | (
                        ProcedureNegativeReviewStatus::Upheld,
                        ProcedureNegativeReviewStatus::Dismissed
                            | ProcedureNegativeReviewStatus::Superseded
                    )
                )
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else {
            let negative = &self.negative_evidence[&value.negative_evidence_id].0;
            let usage = self
                .usage_revisions
                .values()
                .filter(|(usage, usage_seq)| {
                    usage.procedure_usage_id == negative.procedure_usage_id && *usage_seq < seq
                })
                .max_by_key(|(_, usage_seq)| *usage_seq)
                .map(|(usage, _)| usage)
                .ok_or(StoreError::StoreCorrupt)?;
            let mut expected_refs = negative.evidence_refs.clone();
            expected_refs.push(usage.usage_revision_id.to_string());
            expected_refs.sort();
            expected_refs.dedup();
            if value.review_generation != 1
                || value.status != ProcedureNegativeReviewStatus::Pending
                || value.created_at_us != negative.created_at_us
                || value.evidence_refs != expected_refs
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let (review_event_id, negative_evidence_id) =
            (value.review_event_id, value.negative_evidence_id);
        super::AdmissionUndo::insert_revision_and_current(
            undo,
            (&mut self.negative_reviews, review_event_id),
            (&mut self.current_negative_reviews, negative_evidence_id),
            (value, seq),
            |s| {
                (
                    &mut s.procedure.negative_reviews,
                    &mut s.procedure.current_negative_reviews,
                )
            },
        )?;
        Ok(true)
    }

    pub(super) fn revision_row(
        &self,
        revision_id: RevisionId,
        generation: u64,
        support_state: Option<&str>,
    ) -> Result<ObjectRow, StoreError> {
        let (value, seq) = self
            .revisions
            .get(&revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        let payload = JournalPayload::ProcedureRevisionRecorded(Box::new(value.clone()));
        let (repository_id, worktree_id) = scope_columns(value.draft.scope);
        Ok(ObjectRow {
            row_id: format!("object:procedure:{}:{revision_id}", value.procedure_id),
            row_kind: ObjectRowKind::Data,
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Procedure),
            object_kind: Some("procedure_revision".into()),
            object_id: Some(value.procedure_id.to_string()),
            current_revision_id: Some(revision_id.to_string()),
            lifecycle: Some("active".into()),
            epistemic: None,
            authority: None,
            publication_state: self
                .current_publication
                .get(&revision_id)
                .map(|entry| publication(entry.0.to_state).into()),
            support_state: support_state.map(str::to_owned),
            project_id: None,
            repository_id,
            worktree_id,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some(payload.canonical_json()?.into()),
            source_event_seq: *seq,
            projection_generation: generation,
        })
    }

    pub(super) fn rows(
        &self,
        generation: u64,
        support: &super::scenario_core::ScenarioCoreState,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        let mut rows = Vec::new();
        let support_states = support.successor_support_states();
        for revision_id in self.revisions.keys() {
            rows.push(self.revision_row(
                *revision_id,
                generation,
                support_states.get(&revision_id.to_string()).copied(),
            )?);
        }
        for event_id in self.events.keys() {
            rows.push(self.publication_row(*event_id, generation)?);
        }
        for (revision_id, (usage, seq)) in &self.usage_revisions {
            rows.push(procedure_usage_row(*revision_id, usage, *seq, generation)?);
        }
        for (negative_id, (negative, seq)) in &self.negative_evidence {
            let status = self
                .current_negative_reviews
                .get(negative_id)
                .map(|(review, _)| review.status);
            rows.push(procedure_negative_row(
                *negative_id,
                negative,
                status,
                *seq,
                generation,
            )?);
        }
        for review_id in self.negative_reviews.keys() {
            rows.push(
                self.negative_review_row(*review_id, generation)?
                    .ok_or(StoreError::StoreCorrupt)?,
            );
        }
        Ok(rows)
    }
}

fn procedure_usage_row(
    revision_id: RevisionId,
    usage: &ProcedureUsageRevision,
    seq: u64,
    generation: u64,
) -> Result<ObjectRow, StoreError> {
    let payload = JournalPayload::ProcedureUsageRecorded(Box::new(usage.clone()));
    Ok(ObjectRow {
        row_id: format!("object:procedure_usage:{revision_id}"),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Procedure),
        object_kind: Some("procedure_usage_revision".into()),
        object_id: Some(usage.procedure_usage_id.to_string()),
        current_revision_id: Some(revision_id.to_string()),
        lifecycle: Some("active".into()),
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: usage.local_context.repository_id.map(|id| id.to_string()),
        worktree_id: usage.local_context.worktree_id.map(|id| id.to_string()),
        task_id: Some(usage.task_id.to_string()),
        workstream_id: Some(usage.workstream_id.to_string()),
        session_id: None,
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq: seq,
        projection_generation: generation,
    })
}

fn procedure_negative_row(
    negative_id: ProcedureNegativeEvidenceId,
    negative: &ProcedureNegativeEvidence,
    status: Option<ProcedureNegativeReviewStatus>,
    seq: u64,
    generation: u64,
) -> Result<ObjectRow, StoreError> {
    let payload = JournalPayload::ProcedureNegativeEvidenceRecorded(Box::new(negative.clone()));
    Ok(ObjectRow {
        row_id: format!("object:procedure_negative:{negative_id}"),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Procedure),
        object_kind: Some("procedure_negative_evidence".into()),
        object_id: Some(negative_id.to_string()),
        current_revision_id: Some(negative_id.to_string()),
        lifecycle: status
            .map(|status| match status {
                ProcedureNegativeReviewStatus::Pending => "pending",
                ProcedureNegativeReviewStatus::Upheld => "upheld",
                ProcedureNegativeReviewStatus::Dismissed => "dismissed",
                ProcedureNegativeReviewStatus::Superseded => "superseded",
            })
            .map(str::to_owned),
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: negative
            .local_context
            .as_ref()
            .and_then(|value| value.repository_id)
            .map(|id| id.to_string()),
        worktree_id: negative
            .local_context
            .as_ref()
            .and_then(|value| value.worktree_id)
            .map(|id| id.to_string()),
        task_id: Some(negative.task_id.to_string()),
        workstream_id: None,
        session_id: Some(negative.session_id.clone()),
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq: seq,
        projection_generation: generation,
    })
}

fn validate_publication_event(
    revisions: &BTreeMap<RevisionId, (ProcedureRevision, u64)>,
    history: &BTreeMap<RevisionId, (ProcedureStateEvent, u64)>,
    current_publication: &BTreeMap<RevisionId, (ProcedureStateEvent, u64)>,
    event: &ProcedureStateEvent,
) -> Result<(), StoreError> {
    event.validate().map_err(|_| StoreError::StoreCorrupt)?;
    let prior = current_publication
        .get(&event.procedure_revision_id)
        .map(|(value, _)| value);
    if !revisions.contains_key(&event.procedure_revision_id)
        || event.from_state != prior.map(|value| value.to_state)
        || event.from_state == Some(ProcedurePublicationState::Suspended)
            && event.to_state == ProcedurePublicationState::Suspended
            && !prior.is_some_and(ProcedureStateEvent::is_manual_suspension)
        || event.to_state == ProcedurePublicationState::ActiveProbationary
            && history.values().any(|(prior, _)| {
                prior.procedure_revision_id == event.procedure_revision_id
                    && prior.reason
                        == evertrace_domain::procedure::ProcedureStateReason::ConfirmedHarm
            })
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn is_harm_hold(event: &ProcedureStateEvent) -> bool {
    event.to_state == ProcedurePublicationState::ReviewHold
        && event.reason == ProcedureStateReason::SuspectedHarm
}

pub enum ProcedureRestorationTrigger {
    Support(Box<GlobalSupportValidationEvent>),
    Review {
        negative: ProcedureNegativeEvidenceId,
        at: i64,
    },
}

pub const PROCEDURE_GLOBAL_OVERLAP_REVIEW_REVISION: &str = "procedure_global_hold_review_v1";
pub const PROCEDURE_LEGACY_OVERLAP_REVIEW_REVISION: &str = "procedure_legacy_hold_review_v1";
pub const PROCEDURE_SUPPORT_OVERLAP_REVISION: &str = "procedure_harm_hold_support_v1";
pub const PROCEDURE_HARM_REVIEW_REVISION: &str = "procedure_harm_review_v2";
pub const PROCEDURE_SUPPORT_HOLD_REVISION: &str = "support_closure_procedure_hold_v1";
pub const STARTUP_PROCEDURE_SUPPORT_HOLD_REVISION: &str = "startup_procedure_support_hold_v1";
pub const WEB_PROCEDURE_SUPPORT_HOLD_REVISION: &str = "web_procedure_support_hold_v1";
pub const WEB_PROCEDURE_SUSPEND_REVISION: &str = "web_procedure_suspend_v1";
pub const LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION: &str = "support_closure_procedure_restore_v1";
pub const STARTUP_LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION: &str =
    "startup_legacy_procedure_support_restore_v1";

fn support_restore_event(
    id: RevisionId,
    procedure: RevisionId,
    validation: RevisionId,
    at: i64,
) -> ProcedureStateEvent {
    ProcedureStateEvent {
        state_event_id: id,
        procedure_revision_id: procedure,
        from_state: Some(ProcedurePublicationState::ReviewHold),
        to_state: ProcedurePublicationState::ActiveProbationary,
        reason: ProcedureStateReason::SupportRestored,
        resume_state: None,
        evidence_refs: vec![validation.to_string()],
        created_at_us: at,
    }
}

fn support_job_completed<'a>(
    valid: &GlobalSupportValidationEvent,
    at: i64,
    config: [u8; 32],
    mut events: impl Iterator<Item = (&'a JournalPayload, i64, [u8; 32], &'a str)>,
) -> bool {
    let reference = valid.validation_revision_id.to_string();
    let idempotency_key = format!(
        "support:{}:{}",
        valid.support_contract_ref, valid.dependency_generation
    );
    at == valid.created_at_us && events.any(|(payload, job_at, job_config, _)| matches!(payload,
        JournalPayload::JobState(job)
            if job.kind == "support_closure" && job.state == crate::JobStatus::Succeeded
                && job.target_revision == valid.successor_ref && job.target_generation == valid.dependency_generation
                && job.idempotency_key == idempotency_key && job_at == at && job_config == config
                && job.terminal.as_ref().and_then(|audit| audit.result_ref.as_deref()) == Some(reference.as_str())))
}

/// The hold may span consecutive pending generations, but not a completed support verdict.
fn support_hold_can_restore<'a>(
    hold: &ProcedureStateEvent,
    anchor: RevisionId,
    pending: &GlobalSupportValidationEvent,
    valid: &GlobalSupportValidationEvent,
    history: impl Iterator<Item = &'a GlobalSupportValidationEvent>,
) -> bool {
    if pending.successor_ref != hold.procedure_revision_id.to_string()
        || pending.state != GlobalSupportState::RevalidationPending
        || valid.state != GlobalSupportState::Valid
        || valid.successor_ref != pending.successor_ref
        || valid.support_contract_ref != pending.support_contract_ref
        || valid.dependency_generation != pending.dependency_generation
    {
        return false;
    }
    if anchor == pending.validation_revision_id {
        return pending.created_at_us == hold.created_at_us;
    }
    let mut anchor_generation = None;
    let mut last_verdict = 0;
    for validation in
        history.filter(|event| event.support_contract_ref == pending.support_contract_ref)
    {
        if validation.state != GlobalSupportState::RevalidationPending {
            last_verdict = last_verdict.max(validation.dependency_generation);
        } else if validation.validation_revision_id == anchor
            && validation.created_at_us == hold.created_at_us
        {
            anchor_generation = Some(validation.dependency_generation);
        }
    }
    anchor_generation.is_some_and(|generation| {
        last_verdict < generation && generation < pending.dependency_generation
    })
}

fn scope_columns(scope: ProcedureScope) -> (Option<String>, Option<String>) {
    match scope {
        ProcedureScope::Worktree {
            repository_id,
            worktree_id,
        } => (
            Some(repository_id.to_string()),
            Some(worktree_id.to_string()),
        ),
        ProcedureScope::Repository { repository_id } => (Some(repository_id.to_string()), None),
        ProcedureScope::Global => (None, None),
    }
}

pub(super) const fn publication(state: ProcedurePublicationState) -> &'static str {
    match state {
        ProcedurePublicationState::ActiveProbationary => "active_probationary",
        ProcedurePublicationState::ReviewHold => "review_hold",
        ProcedurePublicationState::ActiveStable => "active_stable",
        ProcedurePublicationState::Suspended => "suspended",
        ProcedurePublicationState::RolledBack => "rolled_back",
        ProcedurePublicationState::Superseded => "superseded",
    }
}

fn current_effect_artifacts(
    artifacts: &BTreeMap<RevisionId, (evertrace_domain::work::WorkArtifact, u64)>,
) -> BTreeMap<evertrace_domain::ids::WorkArtifactId, RevisionId> {
    let mut current = BTreeMap::<_, (RevisionId, u64)>::new();
    for (revision_id, (artifact, seq)) in artifacts {
        current
            .entry(artifact.work_artifact_id)
            .and_modify(|value| {
                if value.1 < *seq {
                    *value = (*revision_id, *seq);
                }
            })
            .or_insert((*revision_id, *seq));
    }
    current
        .into_iter()
        .map(|(id, (revision, _))| (id, revision))
        .collect()
}

fn observational_effect_refs(
    usage: &evertrace_domain::procedure::ProcedureUsageRevision,
    episode: &evertrace_domain::work::WorkEpisode,
    results: &BTreeMap<RevisionId, (evertrace_domain::semantic::ResultEvidence, u64)>,
    artifacts: &BTreeMap<RevisionId, (evertrace_domain::work::WorkArtifact, u64)>,
    current_artifacts: &BTreeMap<evertrace_domain::ids::WorkArtifactId, RevisionId>,
) -> Vec<String> {
    use evertrace_domain::work::ArtifactActor;
    let actor = ArtifactActor::WorkEpisode(episode.episode_id);
    usage
        .evidence_refs
        .iter()
        .filter(|reference| {
            let explicit = effect_episode_refs(episode).any(|value| value == *reference);
            let Ok(revision_id) = reference.parse::<RevisionId>() else {
                return false;
            };
            if let Some((artifact, _)) = artifacts.get(&revision_id) {
                return explicit || effect_artifact_has_actor(artifact, actor);
            }
            results.get(&revision_id).is_some_and(|(result, _)| {
                explicit
                    || result.raw_artifact_refs.iter().any(|id| {
                        current_artifacts
                            .get(id)
                            .and_then(|revision| artifacts.get(revision))
                            .is_some_and(|(artifact, _)| effect_artifact_has_actor(artifact, actor))
                    })
            })
        })
        .cloned()
        .collect()
}

fn effect_artifact_has_actor(
    artifact: &evertrace_domain::work::WorkArtifact,
    actor: evertrace_domain::work::ArtifactActor,
) -> bool {
    artifact.revision.produced_by_refs.contains(&actor)
        || artifact.revision.consumed_by_refs.contains(&actor)
}

fn effect_episode_refs(
    episode: &evertrace_domain::work::WorkEpisode,
) -> impl Iterator<Item = &String> {
    episode
        .completed_outcome_refs
        .iter()
        .chain(&episode.selected_outcome_refs)
        .chain(&episode.verification_refs)
        .chain(&episode.semantic_digest_refs)
}

const fn effect_phase(value: evertrace_domain::procedure::ProcedureUsagePhase) -> &'static str {
    use evertrace_domain::procedure::ProcedureUsagePhase;
    match value {
        ProcedureUsagePhase::BeforeEntry => "before_entry",
        ProcedureUsagePhase::AtEntry => "at_entry",
        ProcedureUsagePhase::InProgress => "in_progress",
        ProcedureUsagePhase::RecoverableDeviation => "recoverable_deviation",
        ProcedureUsagePhase::AlreadyCompleted => "already_completed",
        ProcedureUsagePhase::Incompatible => "incompatible",
    }
}

#[cfg(test)]
mod tests {
    use evertrace_domain::{
        procedure::{
            ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureStateReason,
            ProcedureWhen,
        },
        semantic::{ConstraintExpr, ConstraintField},
    };

    use super::*;

    fn revision(generation: u32, parent: Option<RevisionId>) -> ProcedureRevision {
        ProcedureRevision {
            procedure_id: ProcedureId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: parent,
            revision_generation: generation,
            draft: ProcedureDraft {
                scope: ProcedureScope::Global,
                title: "title".into(),
                summary: "summary".into(),
                kind: ProcedureKind::Workflow,
                when: ProcedureWhen {
                    goals: vec!["goal".into()],
                    targets: vec!["target".into()],
                    signals: vec!["signal".into()],
                    stage: "stage".into(),
                    requires: Vec::new(),
                    excludes: Vec::new(),
                },
                condition_ir_version: 1,
                applicability_expr: ConstraintExpr::Exists {
                    field: ConstraintField::Phase,
                },
                avoid_expr: ConstraintExpr::Exists {
                    field: ConstraintField::FailureSignature,
                },
                completion_expr: ConstraintExpr::Exists {
                    field: ConstraintField::VerifierState,
                },
                stage_alignment: None,
                actions: ProcedureActions {
                    stages: vec!["stage".into()],
                    branches: Vec::new(),
                    avoid: Vec::new(),
                },
                done: ProcedureDone {
                    success: vec!["success".into()],
                    abort: vec!["abort".into()],
                    verify: vec!["verify".into()],
                },
                pitfalls: Vec::new(),
                evidence_refs: vec!["evidence".into()],
                support_revision_refs: vec![RevisionId::new_v7()],
            },
            source_watermark: 1,
            created_at_us: 1,
        }
    }

    fn state_event(
        revision_id: RevisionId,
        from_state: Option<ProcedurePublicationState>,
        to_state: ProcedurePublicationState,
        reason: ProcedureStateReason,
        created_at_us: i64,
    ) -> ProcedureStateEvent {
        ProcedureStateEvent {
            state_event_id: RevisionId::new_v7(),
            procedure_revision_id: revision_id,
            from_state,
            to_state,
            reason,
            resume_state: None,
            evidence_refs: vec!["evidence".into()],
            created_at_us,
        }
    }

    fn state_with_initial() -> (ProcedureState, ProcedureRevision) {
        let root = revision(1, None);
        let mut state = ProcedureState::default();
        state
            .apply(
                JournalPayload::ProcedureRevisionRecorded(Box::new(root.clone())),
                1,
                None,
            )
            .unwrap();
        state
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    None,
                    ProcedurePublicationState::ActiveProbationary,
                    ProcedureStateReason::Accepted,
                    1,
                ))),
                2,
                None,
            )
            .unwrap();
        (state, root)
    }

    #[test]
    fn restore_rebuild_rejects_orphan_revision_and_missing_initial_publication() {
        let mut state = ProcedureState::default();
        state
            .restore(
                JournalPayload::ProcedureRevisionRecorded(Box::new(revision(
                    2,
                    Some(RevisionId::new_v7()),
                ))),
                1,
            )
            .unwrap();
        assert!(state.rebuild().is_err());

        let root = revision(1, None);
        let mut state = ProcedureState::default();
        state
            .restore(
                JournalPayload::ProcedureRevisionRecorded(Box::new(root.clone())),
                1,
            )
            .unwrap();
        assert!(state.rebuild().is_err());
        state
            .restore(
                JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                    state_event_id: RevisionId::new_v7(),
                    procedure_revision_id: root.revision_id,
                    from_state: None,
                    to_state: ProcedurePublicationState::ActiveProbationary,
                    reason: ProcedureStateReason::Accepted,
                    resume_state: None,
                    evidence_refs: vec!["evidence".into()],
                    created_at_us: 1,
                })),
                2,
            )
            .unwrap();
        state.rebuild().unwrap();
    }

    #[test]
    fn restore_rebuild_rejects_child_revision_before_parent() {
        let root = revision(1, None);
        let mut child = root.clone();
        child.revision_id = RevisionId::new_v7();
        child.parent_revision_id = Some(root.revision_id);
        child.revision_generation = 2;
        child.draft.summary = "changed summary".into();
        child.source_watermark = 2;
        child.created_at_us = 2;
        let mut state = ProcedureState::default();
        state
            .restore(JournalPayload::ProcedureRevisionRecorded(Box::new(root)), 2)
            .unwrap();
        state
            .restore(
                JournalPayload::ProcedureRevisionRecorded(Box::new(child)),
                1,
            )
            .unwrap();
        assert!(state.rebuild().is_err());
    }

    #[test]
    fn restore_rebuild_rejects_initial_state_before_revision() {
        let root = revision(1, None);
        let mut state = ProcedureState::default();
        state
            .restore(
                JournalPayload::ProcedureRevisionRecorded(Box::new(root.clone())),
                2,
            )
            .unwrap();
        state
            .restore(
                JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                    state_event_id: RevisionId::new_v7(),
                    procedure_revision_id: root.revision_id,
                    from_state: None,
                    to_state: ProcedurePublicationState::ActiveProbationary,
                    reason: ProcedureStateReason::Accepted,
                    resume_state: None,
                    evidence_refs: vec!["evidence".into()],
                    created_at_us: 1,
                })),
                1,
            )
            .unwrap();
        assert!(state.rebuild().is_err());
    }

    #[test]
    fn restore_rebuild_rejects_non_increasing_state_sequence() {
        let root = revision(1, None);
        let first_event_id = "018f0000-0000-7000-8000-000000000001".parse().unwrap();
        let second_event_id = "018f0000-0000-7000-8000-000000000002".parse().unwrap();
        let mut state = ProcedureState::default();
        state
            .restore(
                JournalPayload::ProcedureRevisionRecorded(Box::new(root.clone())),
                1,
            )
            .unwrap();
        state
            .restore(
                JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                    state_event_id: first_event_id,
                    procedure_revision_id: root.revision_id,
                    from_state: None,
                    to_state: ProcedurePublicationState::ActiveProbationary,
                    reason: ProcedureStateReason::Accepted,
                    resume_state: None,
                    evidence_refs: vec!["evidence".into()],
                    created_at_us: 2,
                })),
                2,
            )
            .unwrap();
        state
            .restore(
                JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
                    state_event_id: second_event_id,
                    procedure_revision_id: root.revision_id,
                    from_state: Some(ProcedurePublicationState::ActiveProbationary),
                    to_state: ProcedurePublicationState::ActiveStable,
                    reason: ProcedureStateReason::ObjectiveSuccesses,
                    resume_state: None,
                    evidence_refs: vec!["evidence".into()],
                    created_at_us: 3,
                })),
                2,
            )
            .unwrap();
        assert!(state.rebuild().is_err());
    }

    #[test]
    fn rollback_restores_non_harm_revision_and_harm_history_never_reactivates() {
        let (mut rollback, root) = state_with_initial();
        rollback
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::ActiveProbationary),
                    ProcedurePublicationState::Superseded,
                    ProcedureStateReason::Replaced,
                    2,
                ))),
                3,
                None,
            )
            .unwrap();
        rollback
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::Superseded),
                    ProcedurePublicationState::ActiveProbationary,
                    ProcedureStateReason::Rollback,
                    3,
                ))),
                4,
                None,
            )
            .unwrap();

        let (mut restored, root) = state_with_initial();
        restored
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::ActiveProbationary),
                    ProcedurePublicationState::Suspended,
                    ProcedureStateReason::SupportPending,
                    2,
                ))),
                3,
                None,
            )
            .unwrap();
        restored
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::Suspended),
                    ProcedurePublicationState::ActiveProbationary,
                    ProcedureStateReason::SupportRestored,
                    3,
                ))),
                4,
                None,
            )
            .unwrap();

        let (mut harmed, root) = state_with_initial();
        harmed
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::ActiveProbationary),
                    ProcedurePublicationState::Suspended,
                    ProcedureStateReason::ConfirmedHarm,
                    2,
                ))),
                3,
                None,
            )
            .unwrap();
        assert!(
            harmed
                .apply(
                    JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                        root.revision_id,
                        Some(ProcedurePublicationState::Suspended),
                        ProcedurePublicationState::ActiveProbationary,
                        ProcedureStateReason::SupportRestored,
                        3,
                    ))),
                    4,
                    None,
                )
                .is_err()
        );
        harmed
            .apply(
                JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                    root.revision_id,
                    Some(ProcedurePublicationState::Suspended),
                    ProcedurePublicationState::Superseded,
                    ProcedureStateReason::Replaced,
                    4,
                ))),
                5,
                None,
            )
            .unwrap();
        assert!(
            harmed
                .apply(
                    JournalPayload::ProcedureStateRecorded(Box::new(state_event(
                        root.revision_id,
                        Some(ProcedurePublicationState::Superseded),
                        ProcedurePublicationState::ActiveProbationary,
                        ProcedureStateReason::Rollback,
                        5,
                    ))),
                    6,
                    None,
                )
                .is_err()
        );
    }

    #[test]
    fn rebuild_rejects_reactivation_after_confirmed_harm() {
        let root = revision(1, None);
        let events = [
            state_event(
                root.revision_id,
                None,
                ProcedurePublicationState::ActiveProbationary,
                ProcedureStateReason::Accepted,
                1,
            ),
            state_event(
                root.revision_id,
                Some(ProcedurePublicationState::ActiveProbationary),
                ProcedurePublicationState::Suspended,
                ProcedureStateReason::ConfirmedHarm,
                2,
            ),
            state_event(
                root.revision_id,
                Some(ProcedurePublicationState::Suspended),
                ProcedurePublicationState::ActiveProbationary,
                ProcedureStateReason::SupportRestored,
                3,
            ),
        ];
        let mut state = ProcedureState::default();
        state
            .restore(JournalPayload::ProcedureRevisionRecorded(Box::new(root)), 1)
            .unwrap();
        for (offset, event) in events.into_iter().enumerate() {
            state
                .restore(
                    JournalPayload::ProcedureStateRecorded(Box::new(event)),
                    offset as u64 + 2,
                )
                .unwrap();
        }
        assert!(state.rebuild().is_err());
    }
}
