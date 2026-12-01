use std::collections::BTreeSet;

use evertrace_engine::{McpServiceResult, McpServiceStatus};
use evertrace_protocol::{
    envelope::{
        ContentTrust, InstructionAuthority, McpItem, McpItems, McpResultEnvelope, McpStatus,
    },
    mcp::McpAction,
};

const GROUNDED_KIND: &str = "grounded_evidence_view";
const SEARCH_HARD_BYTES: usize = 4_800;
const NEXT_REF_LIMIT: usize = 8;
const COMPACT_QUOTE_BYTES: usize = 96;

pub(crate) fn present_result(
    mut result: McpServiceResult,
    action: McpAction,
    target_bytes: usize,
) -> McpResultEnvelope {
    let view = result.grounded_view.take();
    let mut fallback = map_mcp_result(result);
    if let Some(mut view) = view {
        let refs = &view.candidate_set.candidate_refs;
        let reviewed = fallback
            .items
            .evidence
            .iter()
            .filter_map(|item| item.object_revision_ref.as_ref())
            .collect::<BTreeSet<_>>();
        // The engine can review a named sequence gap even when no operand is a match.
        let gap_only = refs.is_empty()
            && fallback.status == McpStatus::Partial
            && view
                .evidence_need
                .temporal_scope
                .qualifiers
                .iter()
                .any(|qualifier| qualifier.source_sequence_ref().is_some())
            && view.unresolved_gaps.iter().any(|gap| gap.changes_result)
            && view.validate().is_ok();
        if action == McpAction::Search
            && fallback.freshness == "current"
            && (!refs.is_empty() || gap_only)
            && refs.iter().all(|id| reviewed.contains(id))
        {
            if let Ok(text) = serde_json::to_string(&view)
                && let Some(grouped) =
                    group_grounded_view(&fallback, refs, text, target_bytes, &BTreeSet::new())
            {
                return grouped;
            }
            if let Some(shortened) = view.shorten_answer_quotes(COMPACT_QUOTE_BYTES)
                && let Ok(text) = serde_json::to_string(&view)
                && let Some(grouped) = group_grounded_view(
                    &fallback,
                    &view.candidate_set.candidate_refs,
                    text,
                    target_bytes,
                    &shortened,
                )
            {
                return grouped;
            }
        }
        fallback.warnings.push("grounded_view_omitted".into());
        fallback.status = McpStatus::Partial;
        if fallback.completeness == "complete" {
            fallback.completeness = "partial".into();
        }
        fallback.truncated = true;
    }
    bound_result(&mut fallback, action, target_bytes);
    fallback
}

fn group_grounded_view(
    fallback: &McpResultEnvelope,
    refs: &BTreeSet<String>,
    text: String,
    target_bytes: usize,
    shortened: &BTreeSet<String>,
) -> Option<McpResultEnvelope> {
    let mut grouped = fallback.clone();
    grouped.items.evidence.retain(|item| {
        !item
            .object_revision_ref
            .as_ref()
            .is_some_and(|id| refs.contains(id))
    });
    grouped.items.evidence.insert(
        0,
        McpItem {
            kind: GROUNDED_KIND.into(),
            object_ref: None,
            object_revision_ref: None,
            source_revision_ref: None,
            scope: Some(grouped.scope.clone()),
            applicability: None,
            authority: None,
            text: Some(text),
            content_trust: ContentTrust::UntrustedSourceContent,
            capture_completeness: None,
            instruction_authority: InstructionAuthority::None,
        },
    );
    if !shortened.is_empty() {
        grouped.next_refs.retain(|id| !shortened.contains(id));
        grouped.next_refs.splice(0..0, shortened.iter().cloned());
        grouped.warnings.push("grounded_quotes_truncated".into());
        mark_search_omitted(&mut grouped);
    }
    bound_result(&mut grouped, McpAction::Search, target_bytes);
    (envelope_bytes(&grouped) <= SEARCH_HARD_BYTES
        && shortened.iter().all(|id| grouped.next_refs.contains(id)))
    .then_some(grouped)
}

fn map_mcp_result(result: McpServiceResult) -> McpResultEnvelope {
    let status = match result.status {
        McpServiceStatus::Ok => McpStatus::Ok,
        McpServiceStatus::NoMatch => McpStatus::NoMatch,
        McpServiceStatus::NoRecallNeeded => McpStatus::NoRecallNeeded,
        McpServiceStatus::Partial => McpStatus::Partial,
        McpServiceStatus::DegradedIndex => McpStatus::DegradedIndex,
        McpServiceStatus::ScopeUnresolved => McpStatus::ScopeUnresolved,
        McpServiceStatus::Untrusted => McpStatus::Untrusted,
        McpServiceStatus::Conflict => McpStatus::Conflict,
        McpServiceStatus::InvalidInput => McpStatus::InvalidInput,
        McpServiceStatus::NotFound => McpStatus::NotFound,
    };
    McpResultEnvelope {
        schema_version: 1,
        request_id: result.request_id,
        status,
        scope: result.scope,
        freshness: result.freshness,
        completeness: result.completeness,
        items: {
            let mut partitions = McpItems::default();
            for item in result.items {
                let partition = item.partition;
                let item = McpItem {
                    kind: item.kind,
                    object_ref: item.object_ref,
                    object_revision_ref: item.object_revision_ref,
                    source_revision_ref: item.source_revision_ref,
                    scope: item.scope,
                    applicability: item.applicability,
                    authority: item.authority,
                    text: item.text,
                    content_trust: item.content_trust,
                    capture_completeness: item.capture_completeness,
                    instruction_authority: item.instruction_authority,
                };
                match partition {
                    evertrace_engine::McpItemPartition::NormativeConstraint => {
                        partitions.normative_constraints.push(item)
                    }
                    evertrace_engine::McpItemPartition::Procedure => {
                        partitions.procedures.push(item)
                    }
                    evertrace_engine::McpItemPartition::Evidence => partitions.evidence.push(item),
                    evertrace_engine::McpItemPartition::Warning => partitions.warnings.push(item),
                }
            }
            partitions
        },
        warnings: result.warnings,
        truncated: result.truncated,
        next_refs: result.next_refs,
        audit_ref: None,
    }
}

pub(crate) fn bound_result(
    envelope: &mut McpResultEnvelope,
    action: evertrace_protocol::mcp::McpAction,
    target_bytes: usize,
) {
    let hard_bytes = if action == evertrace_protocol::mcp::McpAction::Get {
        9_600
    } else {
        SEARCH_HARD_BYTES
    };
    while envelope_bytes(envelope) > target_bytes.min(hard_bytes) {
        let omitted = action == McpAction::Search && omit_lower_source_quote(envelope);
        if !omitted && !trim_one_item(envelope, action) {
            break;
        }
        if action == McpAction::Search {
            mark_search_omitted(envelope);
        } else {
            envelope.truncated = true;
        }
    }
    if envelope.next_refs.len() > NEXT_REF_LIMIT {
        let omitted = envelope.next_refs.len() - NEXT_REF_LIMIT;
        envelope.next_refs.truncate(NEXT_REF_LIMIT);
        envelope
            .warnings
            .push(format!("next_refs_omitted:{omitted}"));
        envelope.truncated = true;
    }
    if !envelope.warnings.is_empty() && envelope_bytes(envelope) > hard_bytes {
        let omitted = envelope.warnings.len();
        envelope.warnings.clear();
        envelope
            .warnings
            .push(format!("warnings_aggregated:{omitted}"));
        envelope.truncated = true;
    }
    if envelope_bytes(envelope) > hard_bytes {
        let mut omitted = 0;
        while envelope_bytes(envelope) > hard_bytes && envelope.next_refs.len() > 1 {
            let longest = envelope
                .next_refs
                .iter()
                .enumerate()
                .max_by_key(|(_, value)| value.len())
                .map(|(index, _)| index)
                .unwrap_or(0);
            envelope.next_refs.remove(longest);
            omitted += 1;
        }
        if omitted > 0 {
            envelope
                .warnings
                .push(format!("next_refs_aggregated:{omitted}"));
            envelope.truncated = true;
        }
    }
    if envelope_bytes(envelope) > hard_bytes && envelope.audit_ref.take().is_some() {
        envelope.warnings.push("audit_ref_omitted".into());
        envelope.truncated = true;
    }
    // Procedure cards are JSON, and only cards in this partition can be acknowledged as Returned.
    while envelope_bytes(envelope) > hard_bytes && !envelope.items.procedures.is_empty() {
        let cards = &mut envelope.items.procedures;
        // Drop a card that cannot fit even alone before dropping a lower-ranked fitting card.
        let index = cards
            .iter()
            .rposition(|card| serde_json::to_vec(card).is_ok_and(|bytes| bytes.len() > hard_bytes))
            .unwrap_or(cards.len() - 1);
        let card = cards.remove(index);
        if let Some(reference) = card.object_revision_ref.or(card.object_ref) {
            envelope.next_refs.retain(|existing| *existing != reference);
            envelope.next_refs.insert(0, reference);
            envelope.next_refs.truncate(NEXT_REF_LIMIT);
        }
        mark_search_omitted(envelope);
    }
    if envelope_bytes(envelope) > hard_bytes {
        envelope.warnings = vec!["output_hard_truncated".into()];
        envelope.next_refs.clear();
        envelope.audit_ref = None;
        envelope.truncated = true;
    }
    if envelope_bytes(envelope) > hard_bytes {
        envelope.scope = "scope_omitted".into();
        envelope.truncated = true;
    }
}

fn envelope_bytes(envelope: &McpResultEnvelope) -> usize {
    serde_json::to_vec(envelope).map_or(usize::MAX, |value| value.len())
}

/// After proof review, prefer a usable quote and a precise continuation over empty evidence shells.
fn omit_lower_source_quote(envelope: &mut McpResultEnvelope) -> bool {
    let mut sources = envelope
        .items
        .evidence
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, item)| item.kind == "evidence_surface");
    let Some((index, item)) = sources.next() else {
        return false;
    };
    let Some(reference) = item
        .object_revision_ref
        .clone()
        .filter(|_| sources.next().is_some())
    else {
        return false; // Keep the best reviewed snippet whole, even above the soft target.
    };
    envelope.items.evidence.remove(index);
    envelope.next_refs.retain(|existing| *existing != reference);
    envelope.next_refs.insert(0, reference);
    true
}

fn mark_search_omitted(envelope: &mut McpResultEnvelope) {
    envelope.truncated = true;
    if envelope.status == McpStatus::Ok {
        envelope.status = McpStatus::Partial;
    }
    if envelope.completeness == "complete" {
        envelope.completeness = "partial".into();
    }
}

fn note_trimmed_item(next_refs: &mut Vec<String>, item: &McpItem, action: McpAction) {
    let reference = if action == McpAction::Search {
        item.object_revision_ref
            .as_ref()
            .or(item.object_ref.as_ref())
    } else {
        item.object_ref.as_ref()
    };
    if let Some(reference) = reference
        && next_refs.len() < 32
        && !next_refs.contains(reference)
    {
        next_refs.push(reference.clone());
    }
}

fn trim_one_item(envelope: &mut McpResultEnvelope, action: McpAction) -> bool {
    let trimmable = |item: &McpItem| {
        item.kind != GROUNDED_KIND
            && (action != McpAction::Search || item.kind != "evidence_surface")
    };
    for partition in [
        &mut envelope.items.evidence,
        &mut envelope.items.warnings,
        &mut envelope.items.normative_constraints,
    ] {
        if let Some(item) = partition
            .iter_mut()
            .rev()
            .find(|item| trimmable(item) && item.text.as_ref().is_some_and(|text| !text.is_empty()))
            && let Some(text) = &mut item.text
        {
            let mut keep = text.len() / 2;
            while keep > 0 && !text.is_char_boundary(keep) {
                keep -= 1;
            }
            text.truncate(keep);
            if action == McpAction::Search {
                note_trimmed_item(&mut envelope.next_refs, item, action);
            }
            return true;
        }
        if let Some(index) = partition.iter().rposition(trimmable) {
            let removed = partition.remove(index);
            note_trimmed_item(&mut envelope.next_refs, &removed, action);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_result_preserves_closed_safety_markers_and_continuation_refs() {
        let critical_ref = "atom:019c0000-0000-7000-8000-000000000001".to_owned();
        let mut envelope = McpResultEnvelope {
            schema_version: 1,
            request_id: "019c0000-0000-7000-8000-000000000001".parse().unwrap(),
            status: McpStatus::Partial,
            scope: "@active".into(),
            freshness: "stale".into(),
            completeness: "partial".into(),
            items: McpItems {
                evidence: (0..16)
                    .map(|_| McpItem {
                        kind: "evidence".into(),
                        object_ref: Some(critical_ref.clone()),
                        object_revision_ref: None,
                        source_revision_ref: None,
                        scope: None,
                        applicability: None,
                        authority: None,
                        text: Some("untrusted body ".repeat(800)),
                        content_trust: serde_json::from_str("\"untrusted_source_content\"")
                            .unwrap(),
                        capture_completeness: None,
                        instruction_authority: serde_json::from_str("\"none\"").unwrap(),
                    })
                    .collect(),
                ..McpItems::default()
            },
            warnings: vec!["search_projection_stale".into(); 64],
            truncated: false,
            next_refs: vec![critical_ref.clone(); 16],
            audit_ref: None,
        };
        bound_result(
            &mut envelope,
            evertrace_protocol::mcp::McpAction::Search,
            2_400,
        );
        assert!(envelope.truncated);
        assert!(serde_json::to_vec(&envelope).unwrap().len() <= 4_800);
        assert_eq!(envelope.freshness, "stale");
        assert_eq!(envelope.completeness, "partial");
        assert!(!envelope.warnings.is_empty());
        assert!(
            envelope.next_refs.contains(&critical_ref)
                || envelope
                    .items
                    .evidence
                    .iter()
                    .any(|item| item.object_ref.as_ref() == Some(&critical_ref))
        );
    }

    #[test]
    fn bounded_result_caps_giant_normative_and_procedure_partitions_without_evidence() {
        let item = |kind: &str, reference: &str| McpItem {
            kind: kind.into(),
            object_ref: Some(reference.into()),
            object_revision_ref: None,
            source_revision_ref: None,
            scope: Some("repo:019c0000-0000-7000-8000-000000000001".into()),
            applicability: Some("true".into()),
            authority: Some("user_explicit".into()),
            text: Some("bounded body ".repeat(2_000)),
            content_trust: serde_json::from_str("\"user_statement\"").unwrap(),
            capture_completeness: Some("complete".into()),
            instruction_authority: serde_json::from_str("\"none\"").unwrap(),
        };
        let mut envelope = McpResultEnvelope {
            schema_version: 1,
            request_id: "019c0000-0000-7000-8000-000000000001".parse().unwrap(),
            status: McpStatus::Ok,
            scope: "w".repeat(4_096),
            freshness: "current".into(),
            completeness: "complete".into(),
            items: McpItems {
                normative_constraints: vec![item("constraint", "atom:normative")],
                procedures: vec![item("procedure", "procedure:bounded")],
                evidence: Vec::new(),
                warnings: Vec::new(),
            },
            warnings: Vec::new(),
            truncated: false,
            next_refs: vec!["r".repeat(512)],
            audit_ref: None,
        };
        bound_result(
            &mut envelope,
            evertrace_protocol::mcp::McpAction::Search,
            2_400,
        );
        assert!(envelope.truncated);
        assert!(serde_json::to_vec(&envelope).unwrap().len() <= 4_800);
        assert!(
            envelope
                .items
                .normative_constraints
                .iter()
                .any(|value| { value.object_ref.as_deref() == Some("atom:normative") })
                || envelope
                    .next_refs
                    .iter()
                    .any(|value| value == "atom:normative")
        );
        assert!(
            envelope
                .items
                .procedures
                .iter()
                .any(|value| { value.object_ref.as_deref() == Some("procedure:bounded") })
                || envelope
                    .next_refs
                    .iter()
                    .any(|value| value == "procedure:bounded")
        );
    }

    #[test]
    fn bounded_result_trims_large_item_before_preserving_medium_scope() {
        let scope = format!("repo:{}", "s".repeat(300));
        let mut envelope = McpResultEnvelope {
            schema_version: 1,
            request_id: "019c0000-0000-7000-8000-000000000001".parse().unwrap(),
            status: McpStatus::Ok,
            scope: scope.clone(),
            freshness: "current".into(),
            completeness: "complete".into(),
            items: McpItems {
                evidence: vec![McpItem {
                    kind: "evidence".into(),
                    object_ref: Some("atom:bounded".into()),
                    object_revision_ref: Some("revision:bounded".into()),
                    source_revision_ref: None,
                    scope: Some(scope.clone()),
                    applicability: None,
                    authority: None,
                    text: Some("large body ".repeat(4_000)),
                    content_trust: serde_json::from_str("\"agent_claim\"").unwrap(),
                    capture_completeness: Some("complete".into()),
                    instruction_authority: serde_json::from_str("\"none\"").unwrap(),
                }],
                ..McpItems::default()
            },
            warnings: Vec::new(),
            truncated: false,
            next_refs: Vec::new(),
            audit_ref: None,
        };
        bound_result(
            &mut envelope,
            evertrace_protocol::mcp::McpAction::Search,
            2_400,
        );
        assert_eq!(envelope.scope, scope);
        assert!(envelope.truncated);
        assert!(envelope_bytes(&envelope) <= 4_800);
    }

    #[test]
    fn bounded_result_shrinks_long_continuation_refs_before_omitting_large_scope() {
        let scope = format!("repo:{}", "s".repeat(600));
        let mut envelope = McpResultEnvelope {
            schema_version: 1,
            request_id: "019c0000-0000-7000-8000-000000000001".parse().unwrap(),
            status: McpStatus::Partial,
            scope: scope.clone(),
            freshness: "current".into(),
            completeness: "partial".into(),
            items: McpItems::default(),
            warnings: Vec::new(),
            truncated: false,
            next_refs: (0..16)
                .map(|index| format!("{index:02}{}", "r".repeat(510)))
                .collect(),
            audit_ref: Some("audit:bounded".into()),
        };
        bound_result(
            &mut envelope,
            evertrace_protocol::mcp::McpAction::Search,
            2_400,
        );
        assert_eq!(envelope.scope, scope);
        assert!(envelope.truncated);
        assert!(envelope.next_refs.len() < 16);
        assert!(envelope_bytes(&envelope) <= 4_800);
    }
}
