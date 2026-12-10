use evertrace_engine::{McpServiceResult, McpServiceStatus};
use evertrace_protocol::{
    envelope::{McpItem, McpItems, McpResultEnvelope, McpStatus},
    mcp::McpAction,
};

const SEARCH_HARD_BYTES: usize = 4_800;
const NEXT_REF_LIMIT: usize = 8;

pub(crate) fn present_result(
    result: McpServiceResult,
    action: McpAction,
    target_bytes: usize,
) -> McpResultEnvelope {
    let mut envelope = map_mcp_result(result);
    bound_result(&mut envelope, action, target_bytes);
    envelope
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
    // First compact secondary cards into snippet->get cards before dropping any card completely.
    let procedure_budget = target_bytes.min(hard_bytes);
    if envelope_bytes(envelope) > procedure_budget && !envelope.items.procedures.is_empty() {
        for index in (0..envelope.items.procedures.len()).rev() {
            if envelope_bytes(envelope) <= procedure_budget {
                break;
            }
            if compact_procedure_card(&mut envelope.items.procedures[index]) {
                if let Some(reference) = envelope.items.procedures[index]
                    .object_revision_ref
                    .clone()
                    .or_else(|| envelope.items.procedures[index].object_ref.clone())
                {
                    envelope.next_refs.retain(|existing| *existing != reference);
                    envelope.next_refs.insert(0, reference);
                    envelope.next_refs.truncate(NEXT_REF_LIMIT);
                }
                mark_search_omitted(envelope);
            }
        }
    }
    while envelope_bytes(envelope) > procedure_budget && !envelope.items.procedures.is_empty() {
        let cards = &mut envelope.items.procedures;
        let index = cards
            .iter()
            .rposition(|card| {
                serde_json::to_vec(card).is_ok_and(|bytes| bytes.len() > procedure_budget)
            })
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

fn compact_procedure_card(card: &mut McpItem) -> bool {
    let Some(raw) = card.text.as_deref() else {
        return false;
    };
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str::<serde_json::Value>(raw)
    else {
        return false;
    };
    if map.get("compacted").and_then(serde_json::Value::as_bool) == Some(true) {
        return false;
    }
    let mut compact = serde_json::Map::new();
    for key in [
        "title",
        "description",
        "kind",
        "updated_at",
        "when",
        "decision",
        "reason",
        "guardrail_only",
        "usage_tracked",
    ] {
        if let Some(val) = map.remove(key) {
            compact.insert(key.into(), val);
        }
    }
    if compact.is_empty() {
        return false;
    }
    compact.insert("compacted".into(), serde_json::Value::Bool(true));
    if let Ok(encoded) = serde_json::to_string(&serde_json::Value::Object(compact))
        && encoded.len() < raw.len()
    {
        card.text = Some(encoded);
        return true;
    }
    false
}

fn envelope_bytes(envelope: &McpResultEnvelope) -> usize {
    serde_json::to_vec(envelope).map_or(usize::MAX, |value| value.len())
}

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
        return false;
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
    let trimmable = |item: &McpItem| action != McpAction::Search || item.kind != "evidence_surface";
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

    #[test]
    fn bounded_result_compacts_procedure_card_to_snippet_before_dropping() {
        let large_proc = serde_json::json!({
            "title": "EverTrace local deploy",
            "description": "Use when releasing local evertraced binaries.",
            "kind": "workflow",
            "updated_at": "2026-12-11 07:00 UTC",
            "when": {"stage": "deliver", "excludes": ["dry-run"]},
            "decision": "APPLY",
            "reason": "scope_matched_untracked",
            "guardrail_only": false,
            "usage_tracked": false,
            "actions": {"stages": ["s".repeat(2_000)], "branches": [], "avoid": []},
            "done": {"success": ["ok"], "abort": ["fail"], "verify": ["doctor"]},
            "pitfalls": ["p".repeat(1_000)],
        })
        .to_string();
        let mut envelope = McpResultEnvelope {
            schema_version: 1,
            request_id: "019c0000-0000-7000-8000-000000000001".parse().unwrap(),
            status: McpStatus::Ok,
            scope: "repo:demo".into(),
            freshness: "current".into(),
            completeness: "complete".into(),
            items: McpItems {
                procedures: vec![McpItem {
                    kind: "procedure_revision".into(),
                    object_ref: Some("proc:1".into()),
                    object_revision_ref: Some("rev:proc1".into()),
                    source_revision_ref: None,
                    scope: Some("repo:demo".into()),
                    applicability: Some("apply".into()),
                    authority: Some("none".into()),
                    text: Some(large_proc),
                    content_trust: serde_json::from_str("\"untrusted_source_content\"").unwrap(),
                    capture_completeness: None,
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
        assert_eq!(envelope.items.procedures.len(), 1);
        let parsed: serde_json::Value =
            serde_json::from_str(envelope.items.procedures[0].text.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["title"], "EverTrace local deploy");
        assert_eq!(parsed["compacted"], true);
        assert!(parsed.get("actions").is_none());
        assert!(envelope.next_refs.iter().any(|r| r == "rev:proc1"));
        assert!(envelope_bytes(&envelope) <= 2_400);
    }
}
