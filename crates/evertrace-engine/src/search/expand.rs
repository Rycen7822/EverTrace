//! Bounded graph expansion and conflict detection over the 23 kept relation edges.

use std::collections::{BTreeMap, BTreeSet};

use evertrace_store::{SearchSnapshot, StoreError, search::RelationDirection};

/// Exact 23 production-queried relation kinds retained after Wave 3A-1.
pub(crate) const KEPT_RELATIONS: &[&str] = &[
    // D3: Procedure usage -> revision
    "procedure_usage_to_revision",
    // D4: Segmentation & work hierarchy (14 edges)
    "task_contains_workstream",
    "workstream_parent",
    "workstream_dependency",
    "episode_to_task",
    "episode_to_workstream",
    "episode_to_attempt",
    "attempt_to_task",
    "attempt_to_workstream",
    "attempt_to_episode",
    "binding_to_primary_task",
    "binding_to_primary_workstream",
    "binding_to_scope_effect",
    "operation_to_binding_revision",
    "operation_to_scope_effect",
    // Semantic, core support, and artifacts (8 edges)
    "atom_supersedes",
    "atom_supports",
    "atom_contradicts",
    "atom_from_source_observation",
    "core_membership_to_atom_revision",
    "support_contract_supports_revision",
    "artifact_produced_by_operation",
    "result_to_raw_artifact",
];

pub(crate) fn is_kept_relation(kind: &str) -> bool {
    KEPT_RELATIONS.contains(&kind)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RelationExpansion {
    pub(crate) neighbor_refs: BTreeSet<String>,
    pub(crate) incomplete: bool,
}

/// Bounded 1-2 hop traversal over ONLY the 23 kept `relation_kind` edges.
pub(crate) async fn expand_relations(
    snapshot: &SearchSnapshot,
    seed_refs: &[String],
    requested_kinds: &[String],
    max_hops: u8,
    limit: usize,
) -> Result<RelationExpansion, StoreError> {
    if seed_refs.is_empty() || max_hops == 0 || limit == 0 {
        return Ok(RelationExpansion::default());
    }
    let kinds = requested_kinds
        .iter()
        .filter(|kind| is_kept_relation(kind))
        .cloned()
        .collect::<Vec<_>>();
    if kinds.is_empty() {
        return Ok(RelationExpansion::default());
    }
    let mut visited = seed_refs.iter().cloned().collect::<BTreeSet<_>>();
    let mut frontier = seed_refs.to_vec();
    let mut discovered = BTreeSet::new();
    let mut incomplete = false;
    let hops = max_hops.min(2);
    for _ in 0..hops {
        if frontier.is_empty() || discovered.len() >= limit {
            break;
        }
        let budget = limit.saturating_sub(discovered.len()).max(1);
        let Some(neighbourhood) = snapshot
            .adjacent_relations(&frontier, &kinds, RelationDirection::Adjacent, budget)
            .await?
        else {
            incomplete = true;
            break;
        };
        if neighbourhood.incomplete {
            incomplete = true;
        }
        let mut next_frontier = Vec::new();
        for edge in neighbourhood.edges {
            for endpoint in [edge.source_id, edge.target_id].into_iter().flatten() {
                if discovered.len() >= limit {
                    incomplete = true;
                    break;
                }
                if visited.insert(endpoint.clone()) {
                    discovered.insert(endpoint.clone());
                    next_frontier.push(endpoint);
                }
            }
        }
        frontier = next_frontier;
    }
    Ok(RelationExpansion {
        neighbor_refs: discovered,
        incomplete,
    })
}

/// Detect explicit `atom_contradicts` edges among a bounded set of candidate IDs.
pub(crate) async fn detect_atom_conflicts(
    snapshot: &SearchSnapshot,
    candidate_ids: &[String],
) -> Result<BTreeSet<String>, StoreError> {
    if candidate_ids.len() < 2 {
        return Ok(BTreeSet::new());
    }
    let kinds = vec!["atom_contradicts".to_owned()];
    let Some(neighbourhood) = snapshot
        .adjacent_relations(
            candidate_ids,
            &kinds,
            RelationDirection::WithinSources,
            candidate_ids.len().saturating_mul(2).min(64),
        )
        .await?
    else {
        return Ok(BTreeSet::new());
    };
    let mut conflicted = BTreeSet::new();
    let id_set = candidate_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    for edge in neighbourhood.edges {
        if let (Some(source), Some(target)) = (edge.source_id, edge.target_id)
            && id_set.contains(source.as_str())
            && id_set.contains(target.as_str())
        {
            conflicted.insert(source);
            conflicted.insert(target);
        }
    }
    Ok(conflicted)
}

/// Group explicit `atom_supersedes` links among candidates (target -> superseding source).
#[allow(dead_code)]
pub(crate) async fn supersession_links(
    snapshot: &SearchSnapshot,
    candidate_ids: &[String],
) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
    if candidate_ids.len() < 2 {
        return Ok(BTreeMap::new());
    }
    let kinds = vec!["atom_supersedes".to_owned()];
    let Some(neighbourhood) = snapshot
        .adjacent_relations(
            candidate_ids,
            &kinds,
            RelationDirection::WithinSources,
            candidate_ids.len().saturating_mul(2).min(64),
        )
        .await?
    else {
        return Ok(BTreeMap::new());
    };
    let mut links = BTreeMap::<String, Vec<String>>::new();
    for edge in neighbourhood.edges {
        if let (Some(source), Some(target)) = (edge.source_id, edge.target_id) {
            links.entry(target).or_default().push(source);
        }
    }
    Ok(links)
}
