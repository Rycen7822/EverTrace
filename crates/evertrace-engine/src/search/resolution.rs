//! Request-local interpretation of readable canonical semantic revisions.
use std::collections::{BTreeMap, BTreeSet};

use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    error::ErrorCode,
    query::RetrievalBudget,
    revision::RevisionId,
    semantic::{
        Atom, AtomAuthority, CoreScopeIdentity, L3CoreProjection, NormativeKey,
        NormativeResolutionState, ProposalAcceptanceAuthority, SemanticResolution,
    },
};
use evertrace_store::{
    JournalPayload, ObjectRow, SearchHardFilter, SearchIndex, projections::StoredFieldsContext,
    search::RelationDirection,
};

use crate::semantic::{CurrentPolicyBinding, ResolverContext, normative_precondition};

use super::{ATOM_SUPERSEDES, SearchError, detail::SearchReadAccess};

pub(crate) struct SemanticSearchResolution {
    pub states: BTreeMap<String, SemanticResolution>,
    pub(crate) inherited_global_constraints: BTreeSet<String>,
    pub(crate) core_members: BTreeMap<String, (CoreScopeIdentity, RevisionId)>,
    pub incomplete: bool,
}

impl SemanticSearchResolution {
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

pub(super) fn acceptance_source(
    authority: &ProposalAcceptanceAuthority,
) -> evertrace_domain::ids::SourceObservationId {
    match authority {
        ProposalAcceptanceAuthority::CurrentTaskExactMessage {
            user_source_observation_ref,
        }
        | ProposalAcceptanceAuthority::WebAcceptance {
            user_source_observation_ref,
            ..
        }
        | ProposalAcceptanceAuthority::ObjectiveEvidence {
            user_source_observation_ref,
        }
        | ProposalAcceptanceAuthority::CoreAutomatic {
            user_source_observation_ref,
            ..
        } => *user_source_observation_ref,
    }
}

fn decode(row: &ObjectRow) -> Result<JournalPayload, SearchError> {
    serde_json::from_str(row.payload_json.as_deref().ok_or(SearchError::Corrupt)?)
        .map_err(|_| SearchError::Corrupt)
}

fn current_policy_binding<'a>(
    atom: &Atom,
    report: &CodexCapabilities,
    evidence: &evertrace_codex::policy::ProjectPolicyEvidence,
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

pub(crate) struct CurrentRule {
    key: NormativeKey,
    rank: (u8, u8),
    pub state: NormativeResolutionState,
}

/// A read-authorized current Atom, evaluated without inferring a winner from the returned set.
pub(crate) fn current_rule_precondition(
    selected: &StoredFieldsContext,
    report: Option<&CodexCapabilities>,
    context: &ResolverContext,
) -> Option<CurrentRule> {
    let JournalPayload::AtomRecorded(atom) = decode(selected.selected.as_ref()?).ok()? else {
        return None;
    };
    rule_precondition(&atom, selected, report, context, false)
}

fn rule_precondition(
    atom: &Atom,
    selected: &StoredFieldsContext,
    report: Option<&CodexCapabilities>,
    context: &ResolverContext,
    core: bool,
) -> Option<CurrentRule> {
    if !atom.kind.is_normative()
        || !matches!(
            atom.authority,
            AtomAuthority::UserExplicit | AtomAuthority::ProjectPolicy
        )
    {
        return None;
    }
    let mut context = context.clone();
    if core && atom.scope == evertrace_domain::semantic::AtomScope::Global {
        context
            .globally_supported_revisions
            .insert(atom.revision_id);
    }
    if atom.authority == AtomAuthority::ProjectPolicy
        && let Some(report) = report
        && let Some(evidence) = report.current_project_policy_evidence()
    {
        context
            .current_policy_bindings
            .extend(current_policy_binding(
                atom,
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
    Some(CurrentRule {
        key: NormativeKey::from_atom(atom),
        rank: atom.normative_rank(),
        state: normative_precondition(atom, &context),
    })
}

/// Resolve the verified scope's rules and existing active L3 as one structured channel.
pub(crate) async fn scoped_rule_semantics(
    index: &SearchIndex,
    access: &SearchReadAccess<'_>,
    context: &ResolverContext,
    budget: &mut RetrievalBudget,
    report: Option<&tokio::sync::RwLock<Option<CodexCapabilities>>>,
) -> SemanticSearchResolution {
    let mut semantics = SemanticSearchResolution {
        states: BTreeMap::new(),
        inherited_global_constraints: BTreeSet::new(),
        core_members: BTreeMap::new(),
        incomplete: false,
    };
    let cap = budget.candidates_remaining as usize;
    let discovery = async {
        let snapshot = index
            .snapshot_after_validated_frontier(access.frontier)
            .await
            .ok()?;
        if snapshot.frontier() != access.frontier
            || snapshot.authoritative_frontier() != access.frontier
        {
            return None;
        }
        let rows = snapshot
            .scoped_rule_rows(context.task_id, context.worktree_instance_id, cap + 1)
            .await
            .ok()?;
        let mut projections = snapshot
            .core_projections(context.repository_instance_id)
            .await
            .ok()??;
        let available = cap.saturating_sub(rows.len());
        if projections
            .iter()
            .map(|view| view.atom_revision_ids.len())
            .sum::<usize>()
            > available
            && let Some(current) = current_projected_core(&snapshot, &projections, available).await
        {
            projections = current;
        }
        Some((rows, projections))
    };
    let expires = tokio::time::Instant::from_std(access.deadline);
    let Some((scoped, mut projections)) = tokio::time::timeout_at(expires, discovery)
        .await
        .ok()
        .flatten()
    else {
        semantics.incomplete = true;
        return semantics;
    };
    // Do not activate an arbitrary prefix. Lower-scoped Core can be skipped, but not
    // used as proof against an unexamined explicit replacement.
    if scoped.len() > cap {
        semantics.incomplete = true;
        return semantics;
    }
    let mut rules = BTreeMap::new();
    let mut roots = BTreeSet::new();
    for row in scoped {
        let (Some(id), Some(key)) = (row.candidate_id, row.source_ref) else {
            semantics.incomplete = true;
            continue;
        };
        let proof = async {
            let selected = access
                .checked_current(&key, &id, "atom_revision")
                .await
                .ok()?;
            read_rule_precondition(&selected, report, context).await
        };
        match tokio::time::timeout_at(expires, proof).await {
            Ok(Some(rule)) => {
                semantics.incomplete |= unproved_rule(&rule);
                roots.insert(id.clone());
                rules.insert(id, rule);
            }
            Ok(None) => semantics.incomplete = true,
            Err(_) => {
                semantics.incomplete = true;
                return semantics;
            }
        }
    }
    let local = rules
        .values()
        .filter(|rule| rule.state == NormativeResolutionState::Active)
        .count();
    let core = projections
        .iter()
        .map(|core| core.active_membership_revision_ids.len())
        .sum::<usize>();
    if local + core > cap {
        semantics.incomplete = true;
        projections.clear();
    }
    for projection in projections {
        for revision in projection.active_membership_revision_ids {
            let scope = &projection.scope_identity;
            let proof = tokio::time::timeout_at(
                expires,
                checked_core_rule(access, scope, revision, report, context),
            )
            .await;
            match proof {
                Ok(Ok((atom, rule)))
                    if projection.atom_revision_ids.binary_search(&atom).is_ok() =>
                {
                    let id = atom.to_string();
                    semantics
                        .core_members
                        .insert(id.clone(), (scope.clone(), revision));
                    semantics.incomplete |= unproved_rule(&rule);
                    roots.insert(id.clone());
                    rules.insert(id, rule);
                }
                _ => semantics.incomplete = true,
            }
        }
    }
    let admitted = semantics.core_members.keys().cloned().collect();
    let (cohort, explicit) = resolve_scoped_rules(
        index, access, context, report, &mut rules, &admitted, budget,
    )
    .await;
    semantics.incomplete |= cohort || explicit;
    semantics.core_members.retain(|id, _| {
        rules
            .get(id)
            .is_some_and(|rule| rule.state == NormativeResolutionState::Active)
    });
    for id in roots {
        if rules
            .get(&id)
            .is_some_and(|rule| rule.state == NormativeResolutionState::Active)
        {
            if semantics
                .core_members
                .get(&id)
                .is_some_and(|(scope, _)| *scope == CoreScopeIdentity::Global)
            {
                semantics.inherited_global_constraints.insert(id.clone());
            }
            semantics.states.insert(
                id,
                SemanticResolution::Normative(NormativeResolutionState::Active),
            );
        }
    }
    semantics
}

// A stale projected revision cannot spend a current candidate slot. Rebind only the known Core
// operands on the same index pin; a genuinely larger or ambiguous current set still fails closed.
async fn current_projected_core(
    snapshot: &evertrace_store::SearchSnapshot,
    projections: &[L3CoreProjection],
    available: usize,
) -> Option<Vec<L3CoreProjection>> {
    if available == 0 || available > 64 {
        return None;
    }
    let nominated = projections
        .iter()
        .flat_map(|view| view.atom_revision_ids.iter().map(ToString::to_string))
        .collect();
    let atoms = snapshot
        .current_core_atoms(nominated, available + 1)
        .await
        .ok()?;
    if atoms.len() > available {
        return None;
    }
    if atoms.is_empty() {
        return Some(Vec::new());
    }
    let edges = snapshot
        .adjacent_relations(
            &atoms,
            &["core_membership_to_atom_revision".into()],
            RelationDirection::Incoming,
            65,
        )
        .await
        .ok()??
        .edges;
    if edges.len() >= 65 {
        return None;
    }
    let atoms = atoms
        .iter()
        .map(|id| id.parse::<RevisionId>().ok())
        .collect::<Option<BTreeSet<_>>>()?;
    let mut remaining = atoms.clone();
    let mut bindings = BTreeMap::new();
    for edge in edges {
        let member = edge.source_id?.parse::<RevisionId>().ok()?;
        let atom = edge.target_id?.parse::<RevisionId>().ok()?;
        if bindings.insert(member, atom).is_some() {
            return None;
        }
    }
    let mut current = Vec::new();
    for projection in projections {
        let mut view = projection.clone();
        view.atom_revision_ids.retain(|atom| atoms.contains(atom));
        view.active_membership_revision_ids.retain(|revision| {
            bindings.get(revision).is_some_and(|atom| {
                view.atom_revision_ids.binary_search(atom).is_ok() && remaining.remove(atom)
            })
        });
        view.validate().ok()?;
        if !view.atom_revision_ids.is_empty() {
            current.push(view);
        }
    }
    remaining.is_empty().then_some(current)
}

fn unproved_rule(rule: &CurrentRule) -> bool {
    matches!(
        rule.state,
        NormativeResolutionState::ApplicabilityUnknown
            | NormativeResolutionState::SupportUnavailable
    )
}

pub(crate) async fn checked_core_rule(
    access: &SearchReadAccess<'_>,
    scope: &CoreScopeIdentity,
    revision: RevisionId,
    report: Option<&tokio::sync::RwLock<Option<CodexCapabilities>>>,
    context: &ResolverContext,
) -> Result<(RevisionId, CurrentRule), ErrorCode> {
    let read = access.checked_core_membership(revision).await?;
    let object = || -> Option<_> {
        let find = |reference: &str| {
            let mut matches = read.rows.iter().filter(|row| {
                row.object_id.as_deref() == Some(reference)
                    || row.current_revision_id.as_deref() == Some(reference)
            });
            let row = matches.next()?;
            matches.next().is_none().then_some(row)
        };
        let JournalPayload::CoreMembershipRecorded(member) =
            decode(read.selected.as_ref()?).ok()?
        else {
            return None;
        };
        if !member.active
            || &member.scope_identity != scope
            || member.membership_revision_id != revision
        {
            return None;
        }
        let JournalPayload::AtomRecorded(atom) =
            decode(find(&member.atom_revision_id.to_string())?).ok()?
        else {
            return None;
        };
        if !scope.permits_atom(&atom) || atom.revision_id != member.atom_revision_id {
            return None;
        }
        let JournalPayload::GlobalSupportContractRecorded(contract) =
            decode(find(&member.support_contract_ref.to_string())?).ok()?
        else {
            return None;
        };
        if contract.support_contract_revision_id != member.support_contract_ref {
            return None;
        }
        let mut approvals = BTreeSet::new();
        for id in &member.authorization_revision_refs {
            let JournalPayload::RevisionProposalRecorded(proposal) =
                decode(find(&id.to_string())?).ok()?
            else {
                return None;
            };
            approvals.insert(acceptance_source(&proposal.acceptance?.authority_basis));
        }
        for id in &contract.support_revision_refs {
            find(&id.to_string())?;
        }
        Some((atom, approvals))
    };
    let (atom, approvals) = object().ok_or(ErrorCode::Untrusted)?;
    for source in approvals {
        access.check_evidence(&source.to_string()).await?;
    }
    let live = match report {
        Some(report) => Some(report.read().await),
        None => None,
    };
    let rule = rule_precondition(
        &atom,
        &read,
        live.as_deref().and_then(Option::as_ref),
        context,
        true,
    )
    .ok_or(ErrorCode::Untrusted)?;
    Ok((atom.revision_id, rule))
}

/// Review the strictly stronger peers for returned rules, then run explicit updates before ranking keys.
pub(crate) async fn resolve_scoped_rules(
    index: &SearchIndex,
    access: &SearchReadAccess<'_>,
    context: &ResolverContext,
    report: Option<&tokio::sync::RwLock<Option<CodexCapabilities>>>,
    rules: &mut BTreeMap<String, CurrentRule>,
    proved_core: &BTreeSet<String>,
    budget: &mut RetrievalBudget,
) -> (bool, bool) {
    use NormativeResolutionState::{Active, ApplicabilityUnknown, Shadowed, SupportUnavailable};

    let mut keys: BTreeMap<_, (u8, u8)> = BTreeMap::new();
    for rule in rules.values().filter(|rule| rule.state == Active) {
        keys.entry(rule.key.clone())
            .and_modify(|rank| *rank = (*rank).min(rule.rank))
            .or_insert(rule.rank);
    }
    if keys.is_empty() {
        return (false, false);
    }
    let visible_ids = rules.keys().cloned().collect::<Vec<_>>();
    let get_peers = async {
        let snapshot = index
            .snapshot_after_validated_frontier(access.frontier)
            .await
            .ok()?;
        if snapshot.frontier() != access.frontier
            || snapshot.authoritative_frontier() != access.frontier
        {
            return None;
        }
        let scope = (
            context.task_id.map(|id| id.to_string()),
            context.repository_instance_id.map(|id| id.to_string()),
            context.worktree_instance_id.map(|id| id.to_string()),
        );
        let peers = snapshot.stronger_rule_peers(scope, &keys).await.ok()??;
        let ids = visible_ids
            .into_iter()
            .chain(peers.iter().filter_map(|(row, _)| row.candidate_id.clone()))
            .collect::<BTreeSet<_>>();
        let ids = ids.into_iter().collect::<Vec<_>>();
        Some((peers, core_candidates(&snapshot, &ids).await?))
    };
    let expires = tokio::time::Instant::from_std(access.deadline);
    let checked = async {
        let (peers, core) = get_peers.await?;
        let mut incomplete = BTreeSet::new();
        for (id, rule) in rules.iter_mut() {
            if rule.state == Active && core.contains(id) && !proved_core.contains(id) {
                rule.state = SupportUnavailable;
                incomplete.insert(rule.key.clone());
            }
        }
        for (row, key) in peers {
            let id = row.candidate_id.as_deref()?;
            if let Some(rule) = rules.get(id) {
                if rule.state == ApplicabilityUnknown {
                    incomplete.insert(key);
                }
                continue;
            }
            if budget.consume_candidate_text(row.text.len()).is_err() {
                incomplete.insert(key);
                continue;
            }
            let mut rule = match access
                .checked_current(row.source_ref.as_deref()?, id, "atom_revision")
                .await
            {
                Ok(selected) => read_rule_precondition(&selected, report, context).await?,
                Err(ErrorCode::Untrusted) => continue,
                Err(_) => {
                    incomplete.insert(key);
                    continue;
                }
            };
            if rule.key != key {
                return None;
            }
            if rule.state == ApplicabilityUnknown || rule.state == Active && core.contains(id) {
                incomplete.insert(key);
                rule.state = SupportUnavailable;
            }
            rules.insert(id.to_owned(), rule);
        }
        Some(incomplete)
    };
    let checked = tokio::time::timeout_at(expires, Box::pin(checked))
        .await
        .ok()
        .flatten();
    let prechecked: BTreeSet<_> = rules
        .iter()
        .filter_map(|(id, rule)| (rule.state == Active).then_some(id.clone()))
        .collect();
    let explicit =
        apply_explicit_rule_updates(index, access, context, report, rules, proved_core, budget)
            .await;
    let mut incomplete = checked.unwrap_or_else(|| keys.into_keys().collect());
    let mut unresolved = !incomplete.is_empty();
    // An explicitly unresolved stronger peer cannot prove same-key dominance or its absence.
    incomplete.extend(prechecked.iter().filter_map(|id| {
        let rule = rules.get(id)?;
        (rule.state == SupportUnavailable).then(|| rule.key.clone())
    }));
    let mut winners: BTreeMap<_, (u8, u8)> = BTreeMap::new();
    for rule in rules.values().filter(|rule| rule.state == Active) {
        winners
            .entry(rule.key.clone())
            .and_modify(|rank| *rank = (*rank).max(rule.rank))
            .or_insert(rule.rank);
    }
    for rule in rules.values_mut().filter(|rule| rule.state == Active) {
        if winners.get(&rule.key).is_some_and(|rank| *rank > rule.rank) {
            rule.state = Shadowed;
        } else if incomplete.contains(&rule.key) {
            rule.state = SupportUnavailable;
            unresolved = true;
        }
    }
    (unresolved, explicit)
}

async fn core_candidates(
    snapshot: &evertrace_store::SearchSnapshot,
    ids: &[String],
) -> Option<BTreeSet<String>> {
    let edges = snapshot
        .adjacent_relations(
            ids,
            &["core_membership_to_atom_revision".into()],
            RelationDirection::Incoming,
            65,
        )
        .await
        .ok()??
        .edges;
    (edges.len() < 65).then(|| {
        edges
            .into_iter()
            .filter_map(|edge| edge.target_id)
            .collect()
    })
}

async fn read_rule_precondition(
    selected: &StoredFieldsContext,
    report: Option<&tokio::sync::RwLock<Option<CodexCapabilities>>>,
    context: &ResolverContext,
) -> Option<CurrentRule> {
    let live = match report {
        Some(report) => Some(report.read().await),
        None => None,
    };
    current_rule_precondition(selected, live.as_deref().and_then(Option::as_ref), context)
}

/// Positive incoming supersession is conclusive even before proving same-key precedence:
/// the resolver applies explicit updates before removing superseded rules from its precedence groups.
async fn apply_explicit_rule_updates(
    index: &SearchIndex,
    access: &SearchReadAccess<'_>,
    context: &ResolverContext,
    report: Option<&tokio::sync::RwLock<Option<CodexCapabilities>>>,
    states: &mut BTreeMap<String, CurrentRule>,
    proved_core: &BTreeSet<String>,
    budget: &mut RetrievalBudget,
) -> bool {
    let roots = states
        .iter()
        .filter_map(|(id, rule)| {
            (rule.state == NormativeResolutionState::Active).then_some(id.clone())
        })
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return false;
    }
    let evaluated = async {
        budget.hops_remaining = budget.hops_remaining.checked_sub(1)?;
        let snapshot = index
            .snapshot_after_validated_frontier(access.frontier)
            .await
            .ok()?;
        if snapshot.frontier() != access.frontier
            || snapshot.authoritative_frontier() != access.frontier
        {
            return None;
        }
        let edges = snapshot
            .adjacent_relations(
                &roots,
                &[ATOM_SUPERSEDES.into()],
                RelationDirection::Incoming,
                65,
            )
            .await
            .ok()??
            .edges;
        if edges.len() == 65 {
            return None;
        }
        let mut targets = BTreeMap::<String, BTreeSet<String>>::new();
        for edge in edges {
            targets
                .entry(edge.source_id?)
                .or_default()
                .insert(edge.target_id?);
        }
        if targets.is_empty() {
            return Some((BTreeSet::new(), BTreeSet::new()));
        }
        let filter = SearchHardFilter {
            object_only: true,
            current_only: true,
            object_kind: Some("atom_revision".into()),
            lifecycle: Some("active".into()),
            ..Default::default()
        };
        let ids = targets.keys().cloned().collect::<Vec<_>>();
        let mut rows = snapshot
            .structured(&ids, &filter, ids.len() + 1)
            .await
            .ok()?;
        if rows.len() > ids.len() {
            return None;
        }
        let task = context.task_id.map(|id| id.to_string());
        let repository = context.repository_instance_id.map(|id| id.to_string());
        let worktree = context.worktree_instance_id.map(|id| id.to_string());
        rows.retain(|row| {
            matches!(
                row.authority.as_deref(),
                Some("user_explicit" | "project_policy")
            ) && row.epistemic.as_deref() == Some("not_applicable")
                && (row.task_id.is_none() || row.task_id == task)
                && (row.repository_id.is_none() || row.repository_id == repository)
                && (row.worktree_id.is_none() || row.worktree_id == worktree)
        });
        let ids = rows
            .iter()
            .filter_map(|row| row.candidate_id.clone())
            .collect::<Vec<_>>();
        let core = core_candidates(&snapshot, &ids).await?;
        drop(snapshot); // The exact source authorization needs its own reader lease.
        let mut shadowed = BTreeSet::new();
        let mut unresolved = BTreeSet::new();
        for row in rows {
            let id = row.candidate_id.as_deref()?;
            let key = row.source_ref.as_deref()?;
            let roots = targets.get(id)?;
            if roots.is_subset(&shadowed) {
                continue;
            }
            let state = if let Some(state) = states.get(id) {
                Some(state.state) // Already passed the exact read in this request.
            } else if budget.consume_candidate_text(row.text.len()).is_err() {
                unresolved.extend(roots.iter().cloned());
                continue;
            } else {
                match access.checked_current(key, id, "atom_revision").await {
                    Ok(checked) => read_rule_precondition(&checked, report, context)
                        .await
                        .map(|rule| rule.state),
                    Err(ErrorCode::Untrusted) => continue,
                    Err(_) => {
                        unresolved.extend(roots.iter().cloned());
                        continue;
                    }
                }
            };
            match state {
                Some(NormativeResolutionState::Active)
                    if !core.contains(id) || proved_core.contains(id) =>
                {
                    shadowed.extend(roots.iter().cloned());
                }
                Some(
                    NormativeResolutionState::Inapplicable | NormativeResolutionState::Shadowed,
                )
                | None => {}
                _ => unresolved.extend(roots.iter().cloned()),
            }
        }
        Some((shadowed, unresolved))
    };
    let verified = async {
        let proof = evaluated.await?;
        (access.writer.read_handle().state().await.ok()?.0 == access.frontier).then_some(proof)
    };
    let (shadowed, unresolved) = tokio::time::timeout_at(
        tokio::time::Instant::from_std(access.deadline),
        Box::pin(verified),
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| (BTreeSet::new(), roots.into_iter().collect()));
    for root in shadowed {
        if let Some(rule) = states.get_mut(&root) {
            rule.state = NormativeResolutionState::Shadowed;
        }
    }
    let mut incomplete = false;
    for root in unresolved {
        if let Some(rule) = states
            .get_mut(&root)
            .filter(|rule| rule.state == NormativeResolutionState::Active)
        {
            rule.state = NormativeResolutionState::SupportUnavailable;
            incomplete = true;
        }
    }
    incomplete
}
