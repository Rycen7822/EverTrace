use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    config::DreamingConfig,
    ids::{AtomId, CommandId, CoreMembershipId, RevisionProposalId, TaskId, WorktreeId},
    query::MemoryVitalityState,
    repository::WorktreeLifecycle,
    revision::RevisionId,
    semantic::{
        Atom, AtomAuthority, AtomLifecycleStatus, AtomProposalPayload, AtomProvenance, AtomScope,
        CoreMembership, MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON,
        MECHANICAL_FORGETTING_EXPIRED_REASON, ProposalCreatedBy, ProposalPayload, ProposalStatus,
        RevisionProposal,
    },
};
use evertrace_store::{
    DormantReason, EventScope, JournalCommand, JournalEventDraft, JournalPayload,
    MECHANICAL_FORGETTING_JOB_KIND, ObjectDeletionCurrentView, SemanticCurrentView, StoreError,
    VitalityEntry, VitalityKey, VitalityObjectKind, VitalityStore, VitalitySweepStats,
    projections::CurrentFacts, vitality::FULL_FADE_BPS,
};

use super::asset_extraction::system_event;
use crate::{
    jobs::{WriterActorError, WriterHandle},
    procedure::ProcedureUsageCurrentView,
};

pub const KIND: &str = MECHANICAL_FORGETTING_JOB_KIND;
const MAX_PROPOSAL_EXPIRATIONS_PER_SWEEP: usize = 64;

fn is_explicit_agent_add(proposal: &RevisionProposal) -> bool {
    matches!(
        &proposal.payload,
        ProposalPayload::Atom(payload)
            if matches!(
                payload.as_ref(),
                AtomProposalPayload::Create { draft }
                    if draft.provenance.contains(&AtomProvenance::AgentClaimed)
            )
    )
}

#[derive(Debug, Default)]
pub struct MechanicalForgettingPlan {
    pub proposal_events: Vec<JournalEventDraft>,
    pub vitality_updates: Vec<(VitalityKey, VitalityEntry)>,
    pub vitality_prune: Vec<VitalityKey>,
    pub proposal_audit_prune: Vec<String>,
    pub live_negative_pair_ids: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MechanicalForgettingRunOutcome {
    pub expired_proposals: usize,
    pub sweep: VitalitySweepStats,
    pub proposal_commit_stale: bool,
}

fn secs_to_us(seconds: u64) -> i64 {
    i64::try_from(seconds.saturating_mul(1_000_000)).unwrap_or(i64::MAX)
}

/// Linear fade multiplier in basis points (`[10000 - max_pct*100, 10000]`).
pub(crate) fn compute_fade_bps(
    effective_idle_us: i64,
    fade_after_us: i64,
    dormant_after_us: i64,
    max_penalty_pct: u8,
) -> u16 {
    let max_penalty_bps = u32::from(max_penalty_pct.min(50)) * 100;
    if max_penalty_bps == 0 || effective_idle_us <= fade_after_us {
        return FULL_FADE_BPS;
    }
    let span = dormant_after_us.saturating_sub(fade_after_us);
    if span <= 0 || effective_idle_us >= dormant_after_us {
        return FULL_FADE_BPS.saturating_sub(max_penalty_bps as u16);
    }
    let elapsed = (effective_idle_us - fade_after_us) as u128;
    let penalty = ((elapsed * u128::from(max_penalty_bps)) / (span as u128))
        .min(u128::from(max_penalty_bps)) as u16;
    FULL_FADE_BPS.saturating_sub(penalty)
}

/// Pure deterministic evaluation of all 4 governed classes plus hard exemptions.
pub fn evaluate_mechanical_forgetting(
    snapshot: &CurrentFacts,
    dreaming: &DreamingConfig,
    vitality: &VitalityStore,
    config_hash: [u8; 32],
    now_us: i64,
) -> Result<MechanicalForgettingPlan, StoreError> {
    let semantic = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    let usage =
        ProcedureUsageCurrentView::from_promotion_rows(snapshot.frontier(), snapshot.other_rows())
            .map_err(|_| StoreError::StoreCorrupt)?;
    let deletions =
        ObjectDeletionCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows().iter())?;

    let (active_core_atoms, terminal_tasks, closed_worktrees, deferred_timestamps) =
        collect_auxiliary_state(snapshot, &semantic)?;
    let existing = vitality.entries_snapshot();

    let mut plan = MechanicalForgettingPlan::default();
    let scope = EventScope::default();
    let max_defers = usize::from(dreaming.forgetting_proposal_max_defers);
    let proposal_expire_us = secs_to_us(dreaming.forgetting_proposal_expire_after.seconds());

    // 1. Agent Pending/Deferred proposal expiry (standard journal Rejected, no non-resurrection guard).
    let mut open_proposal_ids = BTreeSet::new();
    for proposal in semantic.proposals.values() {
        if proposal.status.is_open() || proposal.status == ProposalStatus::Deferred {
            open_proposal_ids.insert(proposal.proposal_id.to_string());
        }
        if plan.proposal_events.len() >= MAX_PROPOSAL_EXPIRATIONS_PER_SWEEP {
            continue;
        }
        if proposal.created_by != ProposalCreatedBy::Agent
            || is_explicit_agent_add(proposal)
            || !matches!(
                proposal.status,
                ProposalStatus::Pending | ProposalStatus::Deferred
            )
        {
            continue;
        }
        let audit = vitality.proposal_audit_info(
            &proposal.proposal_id.to_string(),
            &proposal.proposal_revision_id.to_string(),
        );
        let deferred_times = deferred_timestamps
            .get(&proposal.proposal_id)
            .map_or(0, |revs| {
                revs.values()
                    .filter(|&&created_at_us| created_at_us > audit.last_recurred_at_us)
                    .count()
            });
        let ignored_times = usize::from(audit.ignore_count);
        let effective_created_at = proposal.created_at_us.max(audit.last_recurred_at_us);
        let age_us = now_us.saturating_sub(effective_created_at);
        let reason = if deferred_times >= max_defers || ignored_times >= max_defers {
            Some(MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON)
        } else if age_us >= proposal_expire_us {
            Some(MECHANICAL_FORGETTING_EXPIRED_REASON)
        } else {
            None
        };
        if let Some(reason) = reason {
            let mut closed = proposal.clone();
            closed.proposal_revision_id = RevisionId::new_v7();
            closed.parent_proposal_revision_id = Some(proposal.proposal_revision_id);
            closed.status = ProposalStatus::Rejected;
            closed.waiting_on.clear();
            closed.acceptance = None;
            closed.review_reason = Some(reason.to_owned());
            closed.reviewed_at_us = Some(now_us.max(proposal.created_at_us));
            if proposal.validate_successor(&closed).is_ok() {
                plan.proposal_events.push(system_event(
                    now_us,
                    &scope,
                    config_hash,
                    KIND,
                    JournalPayload::RevisionProposalRecorded(Box::new(closed)),
                ));
                plan.proposal_audit_prune
                    .push(proposal.proposal_id.to_string());
            }
        }
    }

    let ephemeral_dormant_us = secs_to_us(dreaming.forgetting_ephemeral_dormant_after.seconds());
    let fade_after_us = secs_to_us(dreaming.forgetting_atom_fade_after.seconds());
    let atom_dormant_us = secs_to_us(dreaming.forgetting_atom_dormant_after.seconds());
    let extended_dormant_us = secs_to_us(dreaming.forgetting_atom_extended_dormant_after.seconds());
    let weak_bonus_us = secs_to_us(dreaming.forgetting_weak_refresh_bonus.seconds());
    let max_streak = dreaming.forgetting_weak_refresh_max_streak;
    let max_penalty_pct = dreaming.forgetting_fade_max_penalty_pct;
    let min_penalty_bps = FULL_FADE_BPS.saturating_sub(u16::from(max_penalty_pct) * 100);

    let mut governed_keys = BTreeSet::<VitalityKey>::new();

    // 2 & 4. Governed descriptive Agent Atoms (closed ephemeral scopes + repo-level decay).
    for atom in semantic.atoms.values() {
        if !is_governed_atom(atom, &active_core_atoms, &deletions) {
            continue;
        }
        let key = (VitalityObjectKind::Atom, atom.atom_id.to_string());
        governed_keys.insert(key.clone());
        let prev = existing.get(&key);
        let base = prev
            .cloned()
            .unwrap_or_else(|| VitalityEntry::fresh_active(now_us));

        let closed_scope_at = match atom.scope {
            AtomScope::Task { task_id } => terminal_tasks.get(&task_id).copied(),
            AtomScope::Worktree {
                worktree_instance_id,
                ..
            } => closed_worktrees.get(&worktree_instance_id).copied(),
            AtomScope::Repository { .. } | AtomScope::Global => None,
        };

        let next = if let Some(closed_at) = closed_scope_at {
            let anchor = atom
                .created_at_us
                .max(closed_at)
                .max(base.last_strong_use_at_us)
                .max(base.last_corroborated_at_us)
                .max(base.manual_wake_at_us);
            let idle = now_us.saturating_sub(anchor).max(0);
            if idle >= ephemeral_dormant_us {
                transition_entry(
                    base,
                    MemoryVitalityState::Dormant,
                    min_penalty_bps,
                    Some(DormantReason::ScopeClosed),
                    now_us,
                )
            } else {
                transition_entry(
                    base,
                    MemoryVitalityState::Active,
                    FULL_FADE_BPS,
                    None,
                    now_us,
                )
            }
        } else {
            let anchor = atom
                .created_at_us
                .max(base.last_strong_use_at_us)
                .max(base.last_corroborated_at_us)
                .max(base.manual_wake_at_us);
            let weak_credit = if base.state == MemoryVitalityState::Dormant {
                0
            } else {
                i64::from(base.weak_streak.min(max_streak)).saturating_mul(weak_bonus_us)
            };
            let effective_idle = now_us
                .saturating_sub(anchor)
                .max(0)
                .saturating_sub(weak_credit);
            let dormant_threshold =
                if base.strong_use_count >= dreaming.forgetting_atom_extension_min_strong_uses {
                    extended_dormant_us
                } else {
                    atom_dormant_us
                };
            if effective_idle >= dormant_threshold {
                transition_entry(
                    base,
                    MemoryVitalityState::Dormant,
                    min_penalty_bps,
                    Some(DormantReason::IdleExpired),
                    now_us,
                )
            } else if effective_idle >= fade_after_us {
                let bps = compute_fade_bps(
                    effective_idle,
                    fade_after_us,
                    dormant_threshold,
                    max_penalty_pct,
                );
                transition_entry(base, MemoryVitalityState::Fading, bps, None, now_us)
            } else {
                transition_entry(
                    base,
                    MemoryVitalityState::Active,
                    FULL_FADE_BPS,
                    None,
                    now_us,
                )
            }
        };

        if should_persist_vitality(prev, &next) {
            plan.vitality_updates.push((key, next));
        }
    }

    // 3. Governed Probationary Procedures (`ActiveProbationary` only; `ActiveStable` is exempt).
    let prob_dormant_us = secs_to_us(dreaming.forgetting_probationary_dormant_after.seconds());
    let min_no_pos = u32::from(dreaming.forgetting_probationary_min_usages_no_positive);
    for (proc_rev, last_exec_us, executed_count, positive_count) in
        usage.probationary_usage_summaries()
    {
        if deletions.events.contains_key(
            &evertrace_domain::purge::ObjectDeletionTarget::Procedure {
                procedure_id: proc_rev.procedure_id,
            },
        ) {
            continue;
        }
        let key = (
            VitalityObjectKind::Procedure,
            proc_rev.procedure_id.to_string(),
        );
        governed_keys.insert(key.clone());
        let prev = existing.get(&key);
        let mut base = prev
            .cloned()
            .unwrap_or_else(|| VitalityEntry::fresh_active(now_us));
        if last_exec_us > base.last_strong_use_at_us {
            base.last_strong_use_at_us = last_exec_us;
            base.weak_streak = 0;
        }
        base.strong_use_count = base.strong_use_count.max(positive_count);

        let anchor = proc_rev
            .created_at_us
            .max(base.last_strong_use_at_us)
            .max(base.last_corroborated_at_us)
            .max(base.manual_wake_at_us);
        let weak_credit = if base.state == MemoryVitalityState::Dormant {
            0
        } else {
            i64::from(base.weak_streak.min(max_streak)).saturating_mul(weak_bonus_us)
        };
        let effective_idle = now_us
            .saturating_sub(anchor)
            .max(0)
            .saturating_sub(weak_credit);

        let next = if executed_count >= min_no_pos && positive_count == 0 {
            transition_entry(
                base,
                MemoryVitalityState::Dormant,
                min_penalty_bps,
                Some(DormantReason::ProbationaryNoPositive),
                now_us,
            )
        } else if effective_idle >= prob_dormant_us {
            transition_entry(
                base,
                MemoryVitalityState::Dormant,
                min_penalty_bps,
                Some(DormantReason::ProbationaryIdle),
                now_us,
            )
        } else if effective_idle >= fade_after_us || (executed_count > 0 && positive_count == 0) {
            let idle_bps = compute_fade_bps(
                effective_idle,
                fade_after_us,
                prob_dormant_us,
                max_penalty_pct,
            );
            // Mild extra penalty per unverified execution without positive outcome, capped by min_penalty_bps.
            let extra_penalty_bps = if positive_count == 0 {
                u16::try_from(executed_count.saturating_mul(500)).unwrap_or(1_500)
            } else {
                0
            };
            let bps = idle_bps
                .saturating_sub(extra_penalty_bps)
                .max(min_penalty_bps);
            transition_entry(base, MemoryVitalityState::Fading, bps, None, now_us)
        } else {
            transition_entry(
                base,
                MemoryVitalityState::Active,
                FULL_FADE_BPS,
                None,
                now_us,
            )
        };

        if should_persist_vitality(prev, &next) {
            plan.vitality_updates.push((key, next));
        }
    }

    // Prune sidecar entries for objects that became exempt, terminal, or forgotten.
    for key in existing.keys() {
        if !governed_keys.contains(key) {
            plan.vitality_prune.push(key.clone());
        }
    }
    for proposal in semantic.proposals.values() {
        let id = proposal.proposal_id.to_string();
        if !open_proposal_ids.contains(&id) && vitality.has_proposal_audit(&id) {
            plan.proposal_audit_prune.push(id);
        }
    }

    plan.live_negative_pair_ids = open_proposal_ids;
    for atom in semantic.atoms.values() {
        if atom.lifecycle_status == AtomLifecycleStatus::Active {
            plan.live_negative_pair_ids.insert(atom.atom_id.to_string());
        }
    }
    for rev_str in usage.searchable_procedure_revisions(true) {
        if let Ok(rev) = RevisionId::from_str(&rev_str)
            && let Some(proc_rev) = usage.current_procedure_by_revision(rev)
        {
            plan.live_negative_pair_ids
                .insert(proc_rev.procedure_id.to_string());
        }
    }

    Ok(plan)
}

pub async fn run_mechanical_forgetting(
    writer: &WriterHandle,
    snapshot: &CurrentFacts,
    dreaming: &DreamingConfig,
    vitality: &VitalityStore,
    config_hash: [u8; 32],
    now_us: i64,
) -> Result<MechanicalForgettingRunOutcome, StoreError> {
    let plan = evaluate_mechanical_forgetting(snapshot, dreaming, vitality, config_hash, now_us)?;
    let mut expired_proposals = 0;
    let mut proposal_commit_stale = false;

    if !plan.proposal_events.is_empty() {
        let count = plan.proposal_events.len();
        let command = JournalCommand::new(CommandId::new_v7(), plan.proposal_events)
            .map_err(|_| StoreError::InvalidInput)?;
        match writer
            .commit_if_frontier(command, now_us, snapshot.frontier())
            .await
        {
            Ok(outcome) => {
                if !outcome.replayed {
                    expired_proposals = count;
                }
            }
            Err(WriterActorError::StaleFrontier) => {
                proposal_commit_stale = true;
            }
            Err(_) => return Err(StoreError::Io),
        }
    }

    let sweep = vitality.apply_sweep_batch(
        plan.vitality_updates,
        plan.vitality_prune,
        plan.proposal_audit_prune,
        now_us,
    )?;
    let _ = vitality.prune_negative_pairs_not_in(&plan.live_negative_pair_ids);
    vitality.note_frontier(snapshot.frontier());

    Ok(MechanicalForgettingRunOutcome {
        expired_proposals,
        sweep,
        proposal_commit_stale,
    })
}

pub(crate) fn is_governed_atom(
    atom: &Atom,
    active_core_atoms: &BTreeSet<AtomId>,
    deletions: &ObjectDeletionCurrentView,
) -> bool {
    atom.lifecycle_status == AtomLifecycleStatus::Active
        && atom.authority == AtomAuthority::AgentInferred
        && atom.kind.is_descriptive()
        && !matches!(atom.scope, AtomScope::Global)
        && !active_core_atoms.contains(&atom.atom_id)
        && !deletions
            .events
            .contains_key(&evertrace_domain::purge::ObjectDeletionTarget::Atom {
                atom_id: atom.atom_id,
            })
}

fn transition_entry(
    mut entry: VitalityEntry,
    state: MemoryVitalityState,
    fade_multiplier_bps: u16,
    dormant_reason: Option<DormantReason>,
    now_us: i64,
) -> VitalityEntry {
    match state {
        MemoryVitalityState::Dormant => {
            if entry.state != MemoryVitalityState::Dormant {
                entry.dormant_at_us = Some(now_us);
            }
            entry.dormant_reason = dormant_reason.or(entry.dormant_reason);
        }
        MemoryVitalityState::Active | MemoryVitalityState::Fading => {
            entry.dormant_at_us = None;
            entry.dormant_reason = None;
        }
    }
    entry.state = state;
    entry.fade_multiplier_bps = fade_multiplier_bps;
    entry.updated_at_us = now_us;
    entry
}

fn should_persist_vitality(prev: Option<&VitalityEntry>, next: &VitalityEntry) -> bool {
    match prev {
        None => {
            next.state != MemoryVitalityState::Active
                || next.fade_multiplier_bps != FULL_FADE_BPS
                || next.strong_use_count > 0
                || next.last_strong_use_at_us > 0
        }
        Some(prev) => {
            prev.state != next.state
                || prev.fade_multiplier_bps != next.fade_multiplier_bps
                || prev.dormant_reason != next.dormant_reason
                || prev.last_strong_use_at_us != next.last_strong_use_at_us
                || prev.strong_use_count != next.strong_use_count
                || prev.weak_streak != next.weak_streak
        }
    }
}

#[allow(clippy::type_complexity)]
fn collect_auxiliary_state(
    snapshot: &CurrentFacts,
    semantic: &SemanticCurrentView,
) -> Result<
    (
        BTreeSet<AtomId>,
        BTreeMap<TaskId, i64>,
        BTreeMap<WorktreeId, i64>,
        BTreeMap<RevisionProposalId, BTreeMap<RevisionId, i64>>,
    ),
    StoreError,
> {
    let mut latest_core: BTreeMap<CoreMembershipId, (u64, CoreMembership)> = BTreeMap::new();
    let mut latest_tasks: BTreeMap<TaskId, (u64, evertrace_domain::work::Task)> = BTreeMap::new();
    let mut latest_worktrees: BTreeMap<
        WorktreeId,
        (u64, evertrace_domain::repository::WorktreeInstance),
    > = BTreeMap::new();
    let mut deferred_revs: BTreeMap<RevisionProposalId, BTreeMap<RevisionId, i64>> =
        BTreeMap::new();

    for row in snapshot.other_data_rows() {
        let Some(payload_json) = row.payload_json.as_deref() else {
            continue;
        };
        let Ok(payload) = serde_json::from_str::<JournalPayload>(payload_json) else {
            continue;
        };
        match payload {
            JournalPayload::CoreMembershipRecorded(member) => {
                let replace = latest_core
                    .get(&member.core_membership_id)
                    .is_none_or(|(seq, _)| row.source_event_seq >= *seq);
                if replace {
                    latest_core.insert(member.core_membership_id, (row.source_event_seq, *member));
                }
            }
            JournalPayload::TaskRecorded(task) => {
                let replace = latest_tasks
                    .get(&task.task_id)
                    .is_none_or(|(seq, _)| row.source_event_seq >= *seq);
                if replace {
                    latest_tasks.insert(task.task_id, (row.source_event_seq, *task));
                }
            }
            JournalPayload::WorktreeInstanceRecorded(worktree) => {
                let replace = latest_worktrees
                    .get(&worktree.worktree_instance_id)
                    .is_none_or(|(seq, _)| row.source_event_seq >= *seq);
                if replace {
                    latest_worktrees.insert(
                        worktree.worktree_instance_id,
                        (row.source_event_seq, *worktree),
                    );
                }
            }
            JournalPayload::RevisionProposalRecorded(proposal)
                if proposal.status == ProposalStatus::Deferred =>
            {
                deferred_revs
                    .entry(proposal.proposal_id)
                    .or_default()
                    .insert(proposal.proposal_revision_id, proposal.created_at_us);
            }
            _ => {}
        }
    }

    let atom_by_revision: BTreeMap<RevisionId, AtomId> = semantic
        .atoms
        .values()
        .map(|atom| (atom.revision_id, atom.atom_id))
        .collect();
    let mut active_core_atoms = BTreeSet::new();
    for (_, member) in latest_core.into_values() {
        if member.active
            && let Some(atom_id) = atom_by_revision.get(&member.atom_revision_id)
        {
            active_core_atoms.insert(*atom_id);
        }
    }

    let mut terminal_tasks = BTreeMap::new();
    for (task_id, (_, task)) in latest_tasks {
        if task.lifecycle.is_terminal()
            && let Some(closed_at) = task.closed_at_us
        {
            terminal_tasks.insert(task_id, closed_at);
        }
    }

    let mut closed_worktrees = BTreeMap::new();
    for (wt_id, (_, wt)) in latest_worktrees {
        if matches!(
            wt.lifecycle,
            WorktreeLifecycle::Archived | WorktreeLifecycle::Removed | WorktreeLifecycle::Pruned
        ) {
            closed_worktrees.insert(wt_id, wt.recorded_at_us);
        }
    }

    Ok((
        active_core_atoms,
        terminal_tasks,
        closed_worktrees,
        deferred_revs,
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use evertrace_domain::{
        ids::{
            CoreMembershipId, ProcedureId, ProcedureUsageId, RepositoryId, SourceObservationId,
            TaskId, WorkstreamId, WorktreeId,
        },
        procedure::{
            ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureLocalContext,
            ProcedurePublicationState, ProcedureRevision, ProcedureScope, ProcedureStateEvent,
            ProcedureStateReason, ProcedureTruth, ProcedureUsagePhase, ProcedureUsageRevision,
            ProcedureUsageRouteDecision, ProcedureUsageStage, ProcedureWhen,
        },
        repository::{GitRegistrationState, PathObservation, WorktreeInstance, WorktreeKind},
        semantic::{
            ApplicabilityExpr, AtomDraft, AtomKind, AtomProposalPayload, AtomProvenance, AtomValue,
            ConstraintExpr, ConstraintField, CoreScopeIdentity, EpistemicStatus,
            ProposalEligibility, ProposalOperation, ProposalPayload, ProposalTargetKind,
            ProposalWaitingOn, RevisionProposal, UserAuthorizationMode,
            UserAuthorizationProvenance, ValidityInterval,
        },
        work::{Task, TaskIdentityConfidence, TaskLifecycle},
    };
    use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot};

    const DAY_US: i64 = 86_400 * 1_000_000;

    struct TempDirGuard(std::path::PathBuf);
    impl TempDirGuard {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("evertrace-mf-{}", AtomId::new_v7()));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn row_for(
        seq: u64,
        object_kind: &str,
        object_id: &str,
        rev_id: &str,
        payload: &JournalPayload,
    ) -> ObjectRow {
        ObjectRow {
            row_id: format!("{object_kind}:{rev_id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(match object_kind {
                "procedure_revision" | "procedure_state_event" | "procedure_usage_revision" => {
                    ObjectFamily::Procedure
                }
                "revision_proposal_revision" => ObjectFamily::RevisionProposal,
                "task" | "worktree_instance" => ObjectFamily::Work,
                _ => ObjectFamily::Atom,
            }),
            object_kind: Some(object_kind.into()),
            object_id: Some(object_id.into()),
            current_revision_id: Some(rev_id.into()),
            lifecycle: Some("active".into()),
            source_event_seq: seq,
            payload_json: Some(serde_json::to_string(payload).unwrap().into()),
            projection_generation: 1,
            ..ObjectRow::default()
        }
    }

    fn make_atom(
        kind: AtomKind,
        authority: AtomAuthority,
        scope: AtomScope,
        created_at_us: i64,
    ) -> Atom {
        let is_global = matches!(scope, AtomScope::Global);
        let user_obs = SourceObservationId::from_digest([2; 32]);
        let user_auth =
            (authority == AtomAuthority::UserExplicit).then(|| UserAuthorizationProvenance {
                mode: UserAuthorizationMode::WebAcceptance,
                user_source_observation_ref: user_obs,
                source_message_hash: [3; 32],
                exact_value_hash: [4; 32],
                authorized_scope_ceiling: scope.clone(),
                acceptance_event_ref: Some(RevisionId::new_v7().to_string()),
            });
        let mut atom = Atom {
            atom_id: AtomId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            kind,
            epistemic_status: if kind.is_normative() {
                EpistemicStatus::NotApplicable
            } else {
                EpistemicStatus::Unverified
            },
            lifecycle_status: AtomLifecycleStatus::Active,
            authority,
            value: AtomValue {
                subject: "subject".into(),
                predicate: "is".into(),
                object: None,
                text: "body".into(),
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
                vec![AtomProvenance::LlmDerived]
            },
            user_authorization_provenance: user_auth,
            policy_authority_provenance: None,
            source_observation_refs: if authority == AtomAuthority::UserExplicit {
                vec![user_obs]
            } else {
                Vec::new()
            },
            evidence_refs: vec!["obs:1".into()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: if is_global {
                vec![RevisionId::new_v7()]
            } else {
                Vec::new()
            },
            contradicts_revision_refs: Vec::new(),
            accepted_proposal_id: (authority == AtomAuthority::UserExplicit)
                .then(RevisionProposalId::new_v7),
            accepted_proposal_revision_id: (authority == AtomAuthority::UserExplicit)
                .then(RevisionId::new_v7),
            created_at_us,
        };
        if let Some(auth) = atom.user_authorization_provenance.as_mut() {
            auth.exact_value_hash = atom.value.exact_hash().unwrap();
        }
        atom.validate().unwrap_or_else(|e| {
            panic!(
                "invalid atom {:?} {:?} {:?}: {e:?}",
                atom.kind, atom.authority, atom.scope
            )
        });
        atom
    }

    fn make_proposal(
        repo: RepositoryId,
        created_by: ProposalCreatedBy,
        status: ProposalStatus,
        created_at_us: i64,
    ) -> RevisionProposal {
        let draft = AtomDraft {
            kind: AtomKind::Claim,
            epistemic_status: EpistemicStatus::Unverified,
            value: AtomValue {
                subject: format!("sub-{}", RevisionId::new_v7()),
                predicate: "notes".into(),
                object: None,
                text: "detail".into(),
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
            source_observation_refs: Vec::new(),
            evidence_refs: vec!["obs:1".into()],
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
            evidence_refs: vec!["obs:1".into()],
            source_cohort_refs: vec!["obs:1".into()],
            source_cohort_hash: [1; 32],
            fingerprint: [0; 32],
            status,
            eligibility: ProposalEligibility::ManualRequired,
            created_by,
            waiting_on: if status == ProposalStatus::Deferred {
                vec![ProposalWaitingOn::NewEvidence]
            } else {
                Vec::new()
            },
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

    #[test]
    fn fade_bps_respects_bounds_and_max_penalty_cap() {
        assert_eq!(
            compute_fade_bps(5 * DAY_US, 7 * DAY_US, 30 * DAY_US, 30),
            10_000
        );
        assert_eq!(
            compute_fade_bps(7 * DAY_US, 7 * DAY_US, 30 * DAY_US, 30),
            10_000
        );
        let mid = compute_fade_bps(18 * DAY_US + DAY_US / 2, 7 * DAY_US, 30 * DAY_US, 30);
        assert!((8_450..=8_550).contains(&mid));
        assert_eq!(
            compute_fade_bps(30 * DAY_US, 7 * DAY_US, 30 * DAY_US, 30),
            7_000
        );
        assert_eq!(
            compute_fade_bps(99 * DAY_US, 7 * DAY_US, 30 * DAY_US, 30),
            7_000
        );
    }

    #[test]
    fn exemptions_tiered_dormancy_weak_cap_and_proposal_expiry_all_work_deterministically() {
        let dir = TempDirGuard::new();
        let vitality = VitalityStore::open(&dir.0, (1, 1), 100).unwrap();
        let dreaming = DreamingConfig::default();
        let repo = RepositoryId::new_v7();
        let t0 = 1_000 * DAY_US;
        let mut rows = Vec::new();
        let mut seq = 1_u64;

        // Hard-exempt atoms: UserExplicit, Constraint, Global, and Core-promoted descriptive Agent atom.
        let user_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::UserExplicit,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let constraint_atom = make_atom(
            AtomKind::Constraint,
            AtomAuthority::UserExplicit,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let global_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::UserExplicit,
            AtomScope::Global,
            t0,
        );
        let core_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let core_membership = CoreMembership {
            core_membership_id: CoreMembershipId::new_v7(),
            membership_revision_id: RevisionId::new_v7(),
            atom_revision_id: core_atom.revision_id,
            scope_identity: CoreScopeIdentity::Repository(repo),
            support_contract_ref: RevisionId::new_v7(),
            authorization_revision_refs: vec![RevisionId::new_v7()],
            supersedes_membership_revision_id: None,
            created_by_acceptance_ref: RevisionId::new_v7(),
            active: true,
        };
        for a in [&user_atom, &constraint_atom, &global_atom, &core_atom] {
            rows.push(row_for(
                seq,
                "atom_revision",
                &a.atom_id.to_string(),
                &a.revision_id.to_string(),
                &JournalPayload::AtomRecorded(Box::new(a.clone())),
            ));
            seq += 1;
        }
        rows.push(row_for(
            seq,
            "core_membership",
            &core_membership.core_membership_id.to_string(),
            &core_membership.membership_revision_id.to_string(),
            &JournalPayload::CoreMembershipRecorded(Box::new(core_membership)),
        ));
        seq += 1;

        // Governed atoms: (a) repo atom fading/dormant, (b) strongly-used repo atom (60d extension),
        // (c) weak-hit noisy atom (capped at 3*3d=9d, still goes dormant at 40d), (d) closed Task & Worktree atoms.
        let repo_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let strong_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let weak_noisy_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Repository {
                repository_instance_id: repo,
            },
            t0,
        );
        let task_id = TaskId::new_v7();
        let closed_task = Task {
            task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: vec!["req:1".into()],
            canonical_goal: "done task".into(),
            scope_memberships: Vec::new(),
            identity_confidence: TaskIdentityConfidence::Explicit,
            lifecycle: TaskLifecycle::Completed,
            continuation_of_task_id: None,
            split_from_task_id: None,
            split_into_task_ids: Vec::new(),
            merged_from_task_ids: Vec::new(),
            merged_into_task_id: None,
            created_at_us: t0,
            closed_at_us: Some(t0 + DAY_US),
            source_watermark: 1,
        };
        let task_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Task { task_id },
            t0,
        );
        let wt_id = WorktreeId::new_v7();
        let archived_wt = WorktreeInstance {
            worktree_instance_id: wt_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo,
            kind: WorktreeKind::Linked,
            lifecycle: WorktreeLifecycle::Archived,
            current_path: Some("/repo/wt".into()),
            path_history: vec![PathObservation {
                path: "/repo/wt".into(),
                first_observed_at_us: t0,
                last_observed_at_us: t0,
                evidence_refs: vec!["obs:1".into()],
            }],
            git_admin_path_history: vec![PathObservation {
                path: "/repo/.git/worktrees/wt".into(),
                first_observed_at_us: t0,
                last_observed_at_us: t0,
                evidence_refs: vec!["obs:1".into()],
            }],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "ev:1".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: t0 + DAY_US,
        };
        let wt_atom = make_atom(
            AtomKind::Claim,
            AtomAuthority::AgentInferred,
            AtomScope::Worktree {
                repository_instance_id: repo,
                worktree_instance_id: wt_id,
            },
            t0,
        );
        rows.push(row_for(
            seq,
            "task",
            &task_id.to_string(),
            &closed_task.revision_id.to_string(),
            &JournalPayload::TaskRecorded(Box::new(closed_task)),
        ));
        seq += 1;
        rows.push(row_for(
            seq,
            "worktree_instance",
            &wt_id.to_string(),
            &wt_id.to_string(),
            &JournalPayload::WorktreeInstanceRecorded(Box::new(archived_wt)),
        ));
        seq += 1;
        for a in [
            &repo_atom,
            &strong_atom,
            &weak_noisy_atom,
            &task_atom,
            &wt_atom,
        ] {
            rows.push(row_for(
                seq,
                "atom_revision",
                &a.atom_id.to_string(),
                &a.revision_id.to_string(),
                &JournalPayload::AtomRecorded(Box::new(a.clone())),
            ));
            seq += 1;
        }

        // Procedures: one ActiveProbationary with 3 no-positive executions, one ActiveStable (exempt).
        let make_proc = |state: ProcedurePublicationState| {
            let pid = ProcedureId::new_v7();
            let rev_id = RevisionId::new_v7();
            let rev = ProcedureRevision {
                procedure_id: pid,
                revision_id: rev_id,
                parent_revision_id: None,
                revision_generation: 1,
                draft: ProcedureDraft {
                    scope: ProcedureScope::Repository {
                        repository_id: repo,
                    },
                    title: "proc".into(),
                    summary: "sum".into(),
                    kind: ProcedureKind::Workflow,
                    when: ProcedureWhen {
                        goals: vec!["verify".into()],
                        targets: vec!["repo".into()],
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
                        stages: vec!["step".into()],
                        branches: Vec::new(),
                        avoid: Vec::new(),
                    },
                    done: ProcedureDone {
                        success: vec!["ok".into()],
                        abort: Vec::new(),
                        verify: vec!["check".into()],
                    },
                    pitfalls: Vec::new(),
                    evidence_refs: vec!["obs:1".into()],
                    support_revision_refs: Vec::new(),
                },
                source_watermark: 1,
                created_at_us: t0,
            };
            let st_init = ProcedureStateEvent {
                state_event_id: RevisionId::new_v7(),
                procedure_revision_id: rev_id,
                from_state: None,
                to_state: ProcedurePublicationState::ActiveProbationary,
                reason: ProcedureStateReason::Accepted,
                resume_state: None,
                evidence_refs: vec!["obs:1".into()],
                created_at_us: t0,
            };
            let st_promoted =
                (state == ProcedurePublicationState::ActiveStable).then(|| ProcedureStateEvent {
                    state_event_id: RevisionId::new_v7(),
                    procedure_revision_id: rev_id,
                    from_state: Some(ProcedurePublicationState::ActiveProbationary),
                    to_state: ProcedurePublicationState::ActiveStable,
                    reason: ProcedureStateReason::ObjectiveSuccesses,
                    resume_state: None,
                    evidence_refs: vec!["obs:1".into()],
                    created_at_us: t0 + 1,
                });
            (rev, st_init, st_promoted)
        };
        let (prob_proc, prob_init, prob_prom) =
            make_proc(ProcedurePublicationState::ActiveProbationary);
        let (stable_proc, stable_init, stable_prom) =
            make_proc(ProcedurePublicationState::ActiveStable);
        for (rev, init, prom) in [
            (&prob_proc, &prob_init, &prob_prom),
            (&stable_proc, &stable_init, &stable_prom),
        ] {
            rows.push(row_for(
                seq,
                "procedure_revision",
                &rev.procedure_id.to_string(),
                &rev.revision_id.to_string(),
                &JournalPayload::ProcedureRevisionRecorded(Box::new(rev.clone())),
            ));
            seq += 1;
            rows.push(row_for(
                seq,
                "procedure_state_event",
                &rev.procedure_id.to_string(),
                &init.state_event_id.to_string(),
                &JournalPayload::ProcedureStateRecorded(Box::new(init.clone())),
            ));
            seq += 1;
            if let Some(st) = prom {
                rows.push(row_for(
                    seq,
                    "procedure_state_event",
                    &rev.procedure_id.to_string(),
                    &st.state_event_id.to_string(),
                    &JournalPayload::ProcedureStateRecorded(Box::new(st.clone())),
                ));
                seq += 1;
            }
        }
        for i in 0..3 {
            let u = ProcedureUsageRevision {
                procedure_usage_id: ProcedureUsageId::new_v7(),
                usage_revision_id: RevisionId::new_v7(),
                predecessor_revision_id: None,
                revision_generation: 1,
                procedure_revision_id: prob_proc.revision_id,
                task_id,
                workstream_id: WorkstreamId::new_v7(),
                exposure_episode_revision_id: RevisionId::new_v7(),
                decision_boundary_ref: "b:1".into(),
                route_decision: ProcedureUsageRouteDecision::Apply,
                stage: ProcedureUsageStage::Action,
                attempt_ids: Vec::new(),
                action_episode_revision_ids: Vec::new(),
                verification_episode_revision_ids: Vec::new(),
                action_operation_refs: Vec::new(),
                verification_operation_refs: Vec::new(),
                work_binding_revision_refs: Vec::new(),
                scope_effect_refs: Vec::new(),
                correlation_state: evertrace_domain::procedure::ProcedureCorrelationState::Resolved,
                eligible: ProcedureTruth::True,
                action_aligned: ProcedureTruth::True,
                verifier_aligned: ProcedureTruth::Unknown,
                outcome_supported: ProcedureTruth::Unknown,
                local_context: ProcedureLocalContext {
                    repository_id: Some(repo),
                    worktree_id: None,
                    phase: ProcedureUsagePhase::InProgress,
                    failure_signature: None,
                },
                source_watermark: 1,
                evidence_refs: vec!["obs:1".into()],
                created_at_us: t0 + i * DAY_US,
            };
            rows.push(row_for(
                seq,
                "procedure_usage_revision",
                &u.procedure_usage_id.to_string(),
                &u.usage_revision_id.to_string(),
                &JournalPayload::ProcedureUsageRecorded(Box::new(u)),
            ));
            seq += 1;
        }

        // Proposals: Agent old (>7d), Agent ignored 2x (young), User old (>7d, exempt).
        let old_agent_prop =
            make_proposal(repo, ProposalCreatedBy::Agent, ProposalStatus::Pending, t0);
        let ignored_agent_prop = make_proposal(
            repo,
            ProposalCreatedBy::Agent,
            ProposalStatus::Pending,
            t0 + 39 * DAY_US,
        );
        let old_user_prop =
            make_proposal(repo, ProposalCreatedBy::User, ProposalStatus::Pending, t0);
        for p in [&old_agent_prop, &ignored_agent_prop, &old_user_prop] {
            rows.push(row_for(
                seq,
                "revision_proposal_revision",
                &p.proposal_id.to_string(),
                &p.proposal_revision_id.to_string(),
                &JournalPayload::RevisionProposalRecorded(Box::new(p.clone())),
            ));
            seq += 1;
        }
        vitality
            .increment_proposal_ignore(
                ignored_agent_prop.proposal_id.to_string(),
                ignored_agent_prop.proposal_revision_id.to_string(),
                t0 + 39 * DAY_US,
            )
            .unwrap();
        vitality
            .increment_proposal_ignore(
                ignored_agent_prop.proposal_id.to_string(),
                ignored_agent_prop.proposal_revision_id.to_string(),
                t0 + 39 * DAY_US + 1,
            )
            .unwrap();

        // Give strong_atom 3 strong uses at t0, and weak_noisy_atom 10 weak hits.
        for _ in 0..3 {
            vitality.record_strong_use(
                VitalityObjectKind::Atom,
                strong_atom.atom_id.to_string(),
                true,
                true,
                t0,
            );
        }
        for i in 0..10 {
            vitality.record_weak_hits(
                vec![(
                    VitalityObjectKind::Atom,
                    weak_noisy_atom.atom_id.to_string(),
                )],
                dreaming.forgetting_weak_refresh_max_streak,
                t0 + i * DAY_US,
            );
        }
        vitality.flush().unwrap();

        let snapshot = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: seq,
            rows,
        })
        .unwrap();
        let plan = evaluate_mechanical_forgetting(
            &snapshot,
            &dreaming,
            &vitality,
            [9; 32],
            t0 + 40 * DAY_US,
        )
        .unwrap();

        // Proposals: both Agent proposals expire; User proposal is untouched.
        assert_eq!(plan.proposal_events.len(), 2);
        let expired_ids: BTreeMap<RevisionProposalId, Option<String>> = plan
            .proposal_events
            .iter()
            .filter_map(|ev| match &ev.payload {
                JournalPayload::RevisionProposalRecorded(p) => {
                    assert_eq!(p.status, ProposalStatus::Rejected);
                    Some((p.proposal_id, p.review_reason.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            expired_ids
                .get(&old_agent_prop.proposal_id)
                .and_then(|v| v.as_deref()),
            Some(MECHANICAL_FORGETTING_EXPIRED_REASON)
        );
        assert_eq!(
            expired_ids
                .get(&ignored_agent_prop.proposal_id)
                .and_then(|v| v.as_deref()),
            Some(MECHANICAL_FORGETTING_DEFERRED_LIMIT_REASON)
        );
        assert!(!expired_ids.contains_key(&old_user_prop.proposal_id));

        let by_key: BTreeMap<VitalityKey, VitalityEntry> =
            plan.vitality_updates.into_iter().collect();
        // Exempt items never appear in vitality updates.
        for exempt in [&user_atom, &constraint_atom, &global_atom, &core_atom] {
            assert!(!by_key.contains_key(&(VitalityObjectKind::Atom, exempt.atom_id.to_string())));
        }
        assert!(!by_key.contains_key(&(
            VitalityObjectKind::Procedure,
            stable_proc.procedure_id.to_string()
        )));

        // Repo atom (40d >= 30d) -> dormant; weak_noisy_atom (40d - 9d cap = 31d >= 30d) -> dormant!
        assert_eq!(
            by_key[&(VitalityObjectKind::Atom, repo_atom.atom_id.to_string())].state,
            MemoryVitalityState::Dormant
        );
        assert_eq!(
            by_key[&(
                VitalityObjectKind::Atom,
                weak_noisy_atom.atom_id.to_string()
            )]
                .state,
            MemoryVitalityState::Dormant
        );
        // Strong atom (3 uses -> 60d window; 40d is fading with >= 7000 bps!).
        let strong_entry = &by_key[&(VitalityObjectKind::Atom, strong_atom.atom_id.to_string())];
        assert_eq!(strong_entry.state, MemoryVitalityState::Fading);
        assert!(
            strong_entry.fade_multiplier_bps >= 7_000 && strong_entry.fade_multiplier_bps < 10_000
        );

        // Closed Task & Worktree atoms -> dormant with ScopeClosed.
        assert_eq!(
            by_key[&(VitalityObjectKind::Atom, task_atom.atom_id.to_string())].dormant_reason,
            Some(DormantReason::ScopeClosed)
        );
        assert_eq!(
            by_key[&(VitalityObjectKind::Atom, wt_atom.atom_id.to_string())].dormant_reason,
            Some(DormantReason::ScopeClosed)
        );
        // Probationary procedure with 3 no-positive executions -> dormant with ProbationaryNoPositive.
        assert_eq!(
            by_key[&(
                VitalityObjectKind::Procedure,
                prob_proc.procedure_id.to_string()
            )]
                .dormant_reason,
            Some(DormantReason::ProbationaryNoPositive)
        );
    }

    #[test]
    fn explicit_agent_add_proposals_are_exempt_from_mechanical_expiry() {
        let now = 100 * DAY_US;
        let repo = RepositoryId::new_v7();
        let mut explicit_prop = make_proposal(
            repo,
            ProposalCreatedBy::Agent,
            ProposalStatus::Pending,
            now - 30 * DAY_US,
        );
        if let ProposalPayload::Atom(payload) = &mut explicit_prop.payload
            && let AtomProposalPayload::Create { draft } = payload.as_mut()
        {
            draft.provenance = vec![AtomProvenance::AgentClaimed];
        }
        explicit_prop.fingerprint = explicit_prop.recompute_fingerprint().unwrap();
        let bg_prop = make_proposal(
            repo,
            ProposalCreatedBy::Agent,
            ProposalStatus::Pending,
            now - 30 * DAY_US,
        );

        let mut rows = Vec::new();
        for (idx, p) in [&explicit_prop, &bg_prop].into_iter().enumerate() {
            rows.push(ObjectRow {
                row_id: format!("object:revision_proposal:{}", p.proposal_revision_id),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::RevisionProposal),
                object_kind: Some("revision_proposal_revision".into()),
                object_id: Some(p.proposal_id.to_string()),
                current_revision_id: Some(p.proposal_revision_id.to_string()),
                repository_id: Some(repo.to_string()),
                source_event_seq: (idx as u64) + 1,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::RevisionProposalRecorded(Box::new(
                        p.clone(),
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            });
        }
        let snapshot = CurrentFacts::try_from(ProjectionSnapshot { frontier: 2, rows }).unwrap();
        let dir = TempDirGuard::new();
        let vitality = VitalityStore::open(&dir.0, (1, 1), 2).unwrap();
        let plan = evaluate_mechanical_forgetting(
            &snapshot,
            &DreamingConfig::default(),
            &vitality,
            [0x42; 32],
            now,
        )
        .unwrap();
        let expired: BTreeSet<RevisionProposalId> = plan
            .proposal_events
            .iter()
            .filter_map(|e| match &e.payload {
                JournalPayload::RevisionProposalRecorded(p) => Some(p.proposal_id),
                _ => None,
            })
            .collect();
        assert!(!expired.contains(&explicit_prop.proposal_id));
        assert!(expired.contains(&bg_prop.proposal_id));
    }

    #[test]
    fn proposal_recurrence_resets_defer_ignore_and_age_decay() {
        let now = 100 * DAY_US;
        let repo = RepositoryId::new_v7();
        let pending = make_proposal(
            repo,
            ProposalCreatedBy::Agent,
            ProposalStatus::Pending,
            now - 26 * DAY_US,
        );
        let mut def1 = pending.clone();
        def1.proposal_revision_id = RevisionId::new_v7();
        def1.parent_proposal_revision_id = Some(pending.proposal_revision_id);
        def1.status = ProposalStatus::Deferred;
        def1.waiting_on = vec![ProposalWaitingOn::NewEvidence];
        def1.created_at_us = now - 25 * DAY_US;
        def1.reviewed_at_us = Some(now - 25 * DAY_US);
        def1.review_reason = Some("deep_dream_v1".into());
        pending.validate_successor(&def1).unwrap();

        let mut mid = def1.clone();
        mid.proposal_revision_id = RevisionId::new_v7();
        mid.parent_proposal_revision_id = Some(def1.proposal_revision_id);
        mid.status = ProposalStatus::Pending;
        mid.waiting_on.clear();
        mid.reviewed_at_us = None;
        mid.created_at_us = now - 22 * DAY_US;
        mid.evidence_refs.push("sdig:mid".into());
        mid.fingerprint = mid.recompute_fingerprint().unwrap();
        def1.validate_successor(&mid).unwrap();

        let mut def2 = mid.clone();
        def2.proposal_revision_id = RevisionId::new_v7();
        def2.parent_proposal_revision_id = Some(mid.proposal_revision_id);
        def2.status = ProposalStatus::Deferred;
        def2.waiting_on = vec![ProposalWaitingOn::NewEvidence];
        def2.created_at_us = now - 20 * DAY_US;
        def2.reviewed_at_us = Some(now - 20 * DAY_US);
        def2.review_reason = Some("deep_dream_v1".into());
        mid.validate_successor(&def2).unwrap();

        let mut rows = Vec::new();
        for (idx, p) in [&pending, &def1, &mid, &def2].into_iter().enumerate() {
            rows.push(ObjectRow {
                row_id: format!("object:revision_proposal:{}", p.proposal_revision_id),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::RevisionProposal),
                object_kind: Some("revision_proposal_revision".into()),
                object_id: Some(p.proposal_id.to_string()),
                current_revision_id: Some(p.proposal_revision_id.to_string()),
                repository_id: Some(repo.to_string()),
                source_event_seq: (idx as u64) + 1,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::RevisionProposalRecorded(Box::new(
                        p.clone(),
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            });
        }
        let snapshot = CurrentFacts::try_from(ProjectionSnapshot { frontier: 4, rows }).unwrap();
        let dir = TempDirGuard::new();
        let vitality = VitalityStore::open(&dir.0, (1, 1), 4).unwrap();
        let dreaming = DreamingConfig {
            forgetting_proposal_max_defers: 2,
            ..DreamingConfig::default()
        };

        // Before recurrence: 2 historical defers and >14d age trigger expiry.
        let before =
            evaluate_mechanical_forgetting(&snapshot, &dreaming, &vitality, [1; 32], now).unwrap();
        assert_eq!(before.proposal_events.len(), 1);

        // Recording recurrence at now - 2 days resets age, ignore count, and historical defers.
        vitality
            .record_proposal_recurrence(
                pending.proposal_id.to_string(),
                def2.proposal_revision_id.to_string(),
                now - 2 * DAY_US,
            )
            .unwrap();
        let after =
            evaluate_mechanical_forgetting(&snapshot, &dreaming, &vitality, [1; 32], now).unwrap();
        assert!(after.proposal_events.is_empty());
        assert!(
            !after
                .proposal_audit_prune
                .contains(&pending.proposal_id.to_string()),
            "deferred proposal audit record must not be pruned while still active/deferred"
        );
    }
}
