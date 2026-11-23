//! Request-local interpretation of readable canonical semantic revisions.
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use evertrace_codex::HostProbeReport;
use evertrace_domain::{
    query::SearchContext,
    revision::RevisionId,
    semantic::{
        Atom, AtomAuthority, DescriptiveResolutionState, EpistemicStatus, NormativeResolutionState,
        ProposalAcceptanceAuthority, SemanticResolution,
    },
};
use evertrace_store::{JournalPayload, ObjectRow, ProjectionSnapshot, SemanticCurrentView};

use crate::semantic::{
    CurrentPolicyBinding, DescriptiveFactResolver, NormativeInstructionResolver, ResolverContext,
    descriptive_applicable, normative_precondition, scope_applies,
};

use super::SearchError;

pub(crate) struct SemanticSearchResolution {
    pub frontier: u64,
    pub states: BTreeMap<String, SemanticResolution>,
    pub(crate) inherited_global_constraints: BTreeSet<String>,
    pub incomplete: bool,
}

impl SemanticSearchResolution {
    pub fn for_human_read(
        snapshot: &ProjectionSnapshot,
        readable: &BTreeSet<String>,
        index: &BTreeMap<&str, Vec<&ObjectRow>>,
        query: &SearchContext,
        report: Option<&HostProbeReport>,
        now_us: i64,
        deadline: Instant,
    ) -> Result<(Self, BTreeSet<String>), SearchError> {
        let view = SemanticCurrentView::from_snapshot(snapshot)?;
        let CoreReadState {
            unavailable: unavailable_core_revisions,
            global,
            checks: mut dependencies,
        } = core_read_state(snapshot, readable, index, deadline)?;
        // A human read has no managed execution binding. Unknown phase/verifier
        // fields stay absent rather than borrowing another session's state.
        let mut context = ResolverContext {
            task_id: query.task_id,
            repository_instance_id: query.repository_id.or_else(|| {
                query
                    .worktree_id
                    .and_then(|id| crate::service::active_worktree_repository(snapshot, id))
            }),
            worktree_instance_id: query.worktree_id,
            now_us,
            globally_supported_revisions: snapshot
                .data_rows()
                .filter(|row| {
                    row.object_kind.as_deref() == Some("atom_revision")
                        && row.support_state.as_deref() == Some("valid")
                })
                .filter_map(|row| row.current_revision_id.as_deref()?.parse().ok())
                .collect(),
            unavailable_core_revisions,
            ..ResolverContext::default()
        };
        let atoms = view
            .atoms
            .values()
            .filter(|atom| readable.contains(&atom.revision_id.to_string()))
            .cloned()
            .collect::<Vec<_>>();
        if let Some(report) = report
            && let Some(evidence) = report.current_project_policy_evidence()
        {
            for atom in &atoms {
                context
                    .current_policy_bindings
                    .extend(current_policy_binding(
                        atom,
                        report,
                        &evidence,
                        |reference| match index.get(reference)?.as_slice() {
                            [row] => Some(*row),
                            _ => None,
                        },
                    ));
            }
        }
        // An unreturned rule can still shadow a returned one. Its source
        // permission is part of this interpretation and must be rechecked too.
        dependencies.extend(atoms.iter().map(|atom| atom.revision_id.to_string()));
        let (normative_atoms, descriptive_atoms): (Vec<_>, Vec<_>) =
            atoms.into_iter().partition(|atom| atom.kind.is_normative());
        let normative = NormativeInstructionResolver.resolve(&normative_atoms, &context);
        let descriptive = DescriptiveFactResolver.resolve(&descriptive_atoms, &context);
        let mut states = BTreeMap::new();
        let mut incomplete = false;
        for resolution in normative {
            if matches!(
                resolution.state,
                NormativeResolutionState::ApplicabilityUnknown
                    | NormativeResolutionState::SupportUnavailable
            ) && view
                .atom_revisions
                .get(&resolution.revision_id)
                .is_some_and(|atom| scope_applies(&atom.scope, &context))
            {
                incomplete = true;
            }
            states.insert(
                resolution.revision_id.to_string(),
                SemanticResolution::Normative(resolution.state),
            );
        }
        for resolution in descriptive {
            states.insert(
                resolution.revision_id.to_string(),
                SemanticResolution::Descriptive(resolution.state),
            );
        }
        // A readable predecessor is historical, never the current active rule.
        for atom in view.atom_revisions.values() {
            if !readable.contains(&atom.revision_id.to_string()) {
                continue;
            }
            states
                .entry(atom.revision_id.to_string())
                .or_insert_with(|| {
                    if atom.kind.is_normative() {
                        SemanticResolution::Normative(NormativeResolutionState::Shadowed)
                    } else {
                        SemanticResolution::Descriptive(DescriptiveResolutionState::Underdetermined)
                    }
                });
        }
        let inherited_global_constraints = global
            .into_iter()
            .filter(|id| {
                states.get(id)
                    == Some(&SemanticResolution::Normative(
                        NormativeResolutionState::Active,
                    ))
            })
            .collect();
        Ok((
            Self {
                frontier: snapshot.frontier,
                states,
                inherited_global_constraints,
                incomplete,
            },
            dependencies,
        ))
    }

    pub fn active_references(&self) -> Vec<String> {
        self.states
            .iter()
            .filter(|(_, state)| {
                **state == SemanticResolution::Normative(NormativeResolutionState::Active)
            })
            .map(|(reference, _)| reference.clone())
            .collect()
    }
}

#[derive(Default)]
struct CoreReadState {
    unavailable: BTreeSet<RevisionId>,
    global: BTreeSet<String>,
    checks: BTreeSet<String>,
}

fn core_read_state(
    snapshot: &ProjectionSnapshot,
    readable: &BTreeSet<String>,
    index: &BTreeMap<&str, Vec<&ObjectRow>>,
    deadline: Instant,
) -> Result<CoreReadState, SearchError> {
    let mut members = BTreeMap::new();
    let mut state = CoreReadState::default();
    for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("core_membership"))
    {
        if Instant::now() >= deadline {
            return Err(SearchError::Unsupported);
        }
        let JournalPayload::CoreMembershipRecorded(member) = decode(row)? else {
            return Err(SearchError::Corrupt);
        };
        if readable.contains(&member.atom_revision_id.to_string()) {
            state.unavailable.insert(member.atom_revision_id);
            members.insert(member.membership_revision_id, member);
        }
    }
    for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("l3_core_projection"))
    {
        let projection =
            evertrace_store::projections::l3_core_projection(row)?.ok_or(SearchError::Corrupt)?;
        'candidates: for revision in projection.active_membership_revision_ids {
            if Instant::now() >= deadline {
                return Err(SearchError::Unsupported);
            }
            let Some(member) = members.get(&revision) else {
                continue;
            };
            // The compiler chooses current, conflict-free memberships with valid support; the request
            // still needs present and readable contract, authorization, and acknowledgement sources.
            if !member.active
                || member.scope_identity != projection.scope_identity
                || projection
                    .atom_revision_ids
                    .binary_search(&member.atom_revision_id)
                    .is_err()
            {
                return Err(SearchError::Corrupt);
            }
            let mut required = vec![
                revision.to_string(),
                member.support_contract_ref.to_string(),
            ];
            for authorization in &member.authorization_revision_refs {
                let authorization = authorization.to_string();
                let Some([row]) = index.get(authorization.as_str()).map(Vec::as_slice) else {
                    continue 'candidates;
                };
                let JournalPayload::RevisionProposalRecorded(proposal) = decode(row)? else {
                    return Err(SearchError::Corrupt);
                };
                let Some(acceptance) = proposal.acceptance else {
                    continue 'candidates;
                };
                let source = match acceptance.authority_basis {
                    ProposalAcceptanceAuthority::CurrentTaskExactMessage {
                        user_source_observation_ref,
                    }
                    | ProposalAcceptanceAuthority::TuiAcceptance {
                        user_source_observation_ref,
                        ..
                    }
                    | ProposalAcceptanceAuthority::WebAcceptance {
                        user_source_observation_ref,
                        ..
                    }
                    | ProposalAcceptanceAuthority::ObjectiveEvidence {
                        user_source_observation_ref,
                    } => user_source_observation_ref,
                };
                required.extend([authorization, source.to_string()]);
            }
            if required.iter().all(|id| readable.contains(id)) {
                state.unavailable.remove(&member.atom_revision_id);
                state.checks.extend(required);
                if member.scope_identity == evertrace_domain::semantic::CoreScopeIdentity::Global {
                    state.global.insert(member.atom_revision_id.to_string());
                }
            }
        }
    }
    Ok(state)
}

fn decode(row: &ObjectRow) -> Result<JournalPayload, SearchError> {
    serde_json::from_str(row.payload_json.as_deref().ok_or(SearchError::Corrupt)?)
        .map_err(|_| SearchError::Corrupt)
}

fn current_policy_binding<'a>(
    atom: &Atom,
    report: &HostProbeReport,
    evidence: &evertrace_codex::policy::PolicyEvidence,
    lookup: impl Fn(&str) -> Option<&'a ObjectRow>,
) -> Option<CurrentPolicyBinding> {
    let provenance = atom.policy_authority_provenance.as_ref()?;
    atom.source_observation_refs.iter().find_map(|id| {
        let JournalPayload::SourceObservationRecorded(observation) =
            decode(lookup(&id.to_string())?).ok()?
        else {
            return None;
        };
        let JournalPayload::SourceReceiptRecorded(receipt) =
            decode(lookup(&observation.source_receipt_ref.to_string())?).ok()?
        else {
            return None;
        };
        CurrentPolicyBinding::from_verified_host_probe(
            report,
            evidence,
            provenance.clone(),
            &observation,
            &receipt,
        )
        .ok()
    })
}

/// The exact read already authorized this closure. Individual preconditions do not prove
/// dominance over unreturned rules, so ordinary MCP must not use them to grant guidance.
pub(crate) fn project_policy_precondition(
    selected: &evertrace_store::projections::StoredFieldsContext,
    report: &HostProbeReport,
    query: &SearchContext,
    now_us: i64,
) -> Option<NormativeResolutionState> {
    let JournalPayload::AtomRecorded(atom) = decode(selected.selected.as_ref()?).ok()? else {
        return None;
    };
    if atom.authority != AtomAuthority::ProjectPolicy {
        return None;
    }
    let mut context = ResolverContext {
        task_id: query.task_id,
        repository_instance_id: query.repository_id,
        worktree_instance_id: query.worktree_id,
        now_us,
        ..ResolverContext::default()
    };
    if let Some(evidence) = report.current_project_policy_evidence() {
        context
            .current_policy_bindings
            .extend(current_policy_binding(
                &atom,
                report,
                &evidence,
                |reference| {
                    let mut matches = selected
                        .rows
                        .iter()
                        .filter(|row| row.object_id.as_deref() == Some(reference));
                    let row = matches.next()?;
                    matches.next().is_none().then_some(row)
                },
            ));
    }
    Some(normative_precondition(&atom, &context))
}

pub(super) fn supported_current_atom(
    checked: &evertrace_store::projections::StoredFieldsContext,
    query: &SearchContext,
    now_us: i64,
) -> bool {
    let Some(row) = checked
        .selected
        .as_ref()
        .filter(|row| row.epistemic.as_deref() == Some("supported"))
    else {
        return false;
    };
    let Ok(JournalPayload::AtomRecorded(atom)) = decode(row) else {
        return false;
    };
    let mut context = ResolverContext {
        task_id: query.task_id,
        repository_instance_id: query.repository_id,
        worktree_instance_id: query.worktree_id,
        now_us,
        ..ResolverContext::default()
    };
    if row.support_state.as_deref() == Some("valid") && checked.current_support_validation.is_some()
    {
        context
            .globally_supported_revisions
            .insert(atom.revision_id);
    }
    atom.epistemic_status == EpistemicStatus::Supported && descriptive_applicable(&atom, &context)
}

pub(super) fn active_rule(candidate: &evertrace_domain::query::SearchCandidate) -> bool {
    candidate.semantic_resolution
        == Some(SemanticResolution::Normative(
            NormativeResolutionState::Active,
        ))
}
