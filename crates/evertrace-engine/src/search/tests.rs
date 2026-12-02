#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use evertrace_domain::query::{
        AnswerShape, FacetParseStatus, LifecycleBoundary, Polarity, QueryFacetSet,
        RetrievalBudget, RetrievalCompleteness, RetrievalLayer, SearchCandidate, SearchContext,
        SearchIntent, SearchResult, SourceBoundary, SuppressionSnapshot, TemporalMode,
        TemporalQualifier,
    };
    use evertrace_store::SearchProjectionRow;

    use super::production::{hard_compatible, temporal_is_partial};

    const BASE_REVISION: &str = "01890f47-6a4a-7cc1-98b9-01890f476a00";
    const BASE_ENTITY: &str = "01890f47-6a4a-7cc1-98b9-01890f476a01";

    fn context() -> SearchContext {
        SearchContext {
            query_anchor: evertrace_domain::query::QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::StageAssistance,
            raw_query: "needle".into(),
            protected_query: "needle".into(),
            protected_facets: Default::default(),
            query_facets: QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: None,
                parse_status: FacetParseStatus::Complete,
                target_anchors: Vec::new(),
                exact_identifiers: Vec::new(),
                condition_literals: Vec::new(),
                relation_requirements: Vec::new(),
                polarity: Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: TemporalMode::Any,
                temporal_qualifiers: Vec::new(),
                quantity_constraints: Vec::new(),
                scope_boundary: None,
                source_boundary: None,
                answer_shape: Some(AnswerShape::SourceSnippet),
                statement_role: evertrace_domain::query::StatementRole::Unknown,
                lifecycle_boundary: LifecycleBoundary::Active,
            },
            task_id: None,
            repository_id: None,
            worktree_id: None,
            suppression: SuppressionSnapshot::Current {
                generation: 0,
                ref_hashes: BTreeSet::new(),
            },
            budget: RetrievalBudget {
                candidates_remaining: 16,
                tokens_remaining: 1024,
                latency_us_remaining: 1_000_000,
                hops_remaining: 2,
                follow_ups_remaining: 1,
            },
        }
    }

    fn a_result(frontier: u64) -> SearchResult {
        SearchResult {
            layer: RetrievalLayer::A,
            projection_frontier: frontier,
            authoritative_frontier: frontier,
            candidates: vec![SearchCandidate {
                source_sequence: None,
                source_time: None,
                validity_interval: None,
                revision_order: None,
                candidate_id: BASE_REVISION.into(),
                source_ref: BASE_ENTITY.into(),
                row_variant: evertrace_domain::query::SearchCandidateVariant::Object,
                currentness: Some(evertrace_domain::query::SearchCurrentness::Current),
                object_kind: Some("atom_revision".into()),
                text: "needle base".into(),
                source_role: None,
                content_trust: None,
                capture_completeness: None,
                retrieval_origins: BTreeSet::from(["exact".into()]),
                instruction_authority: "none".into(),
                conflicted: false,
                semantic_resolution: None,
            }],
            completeness: RetrievalCompleteness::Complete,
            degraded_reasons: BTreeSet::new(),
            omitted_refs: BTreeSet::new(),
            budget: context().budget,
        }
    }

    fn object_row(
        candidate: &str,
        entity: &str,
        currentness: &str,
        text: &str,
    ) -> SearchProjectionRow {
        SearchProjectionRow {
            row_id: format!("search:object:{candidate}"),
            row_variant: "object".into(),
            candidate_id: Some(candidate.into()),
            source_ref: Some(entity.into()),
            source_kind: Some("object_projection".into()),
            text: text.into(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            instruction_authority: "none".into(),
            object_kind: Some("atom_revision".into()),
            currentness: Some(currentness.into()),
            lifecycle: Some("active".into()),
            epistemic: Some("unverified".into()),
            authority: Some("agent_inferred".into()),
            task_id: None,
            repository_id: None,
            worktree_id: None,
            event_time_us: 7,
            recorded_at_us: 0,
            source_sequence: 0,
            time_domain: "event_time".into(),
            retrieval_completeness: "complete".into(),
            suppression_ref_hash: None,
            source_event_seq: 1,
            projection_generation: evertrace_store::SEARCH_PROJECTION_GENERATION,
        }
    }

    fn evidence_row(frontier: u64, role: &str) -> SearchProjectionRow {
        let mut row = object_row(
            "01890f47-6a4a-7cc1-98b9-01890f476b00",
            "01890f47-6a4a-7cc1-98b9-01890f476b01",
            "current",
            "needle evidence",
        );
        let hash = "11".repeat(32);
        row.source_ref = Some(evertrace_domain::ids::SourceObservationId::from_digest([1; 32]).to_string());
        row.row_id = format!("search:evidence:{}:{hash}", row.source_ref.as_deref().unwrap());
        row.row_variant = "evidence_surface".into();
        row.candidate_id = Some(format!(
            "{}:1:{hash}",
            row.source_ref.as_deref().unwrap()
        ));
        row.source_kind = Some("evidence_surface".into());
        row.source_role = Some(role.into());
        row.content_trust = Some("user_statement".into());
        row.capture_completeness = Some("complete".into());
        row.object_kind = None;
        row.currentness = None;
        row.lifecycle = None;
        row.epistemic = None;
        row.authority = None;
        row.suppression_ref_hash = Some("22".repeat(32));
        row.source_event_seq = frontier;
        row
    }

    #[test]
    fn source_boundary_and_temporal_domains_remain_variant_aware() {
        let mut user = context();
        user.query_facets.source_boundary = Some(SourceBoundary::User);
        let mut object = object_row(BASE_REVISION, BASE_ENTITY, "current", "needle");
        object.authority = Some("user_explicit".into());
        assert!(hard_compatible(&object, &user, None).unwrap());
        object.authority = Some("agent_inferred".into());
        assert!(!hard_compatible(&object, &user, None).unwrap());
        let evidence = evidence_row(7, "user");
        assert!(hard_compatible(&evidence, &user, None).unwrap());

        let candidate = a_result(7).candidates.remove(0);
        let mut temporal = context();
        temporal.query_facets.temporal_mode = TemporalMode::AsOf;
        temporal.query_facets.temporal_qualifiers =
            vec![TemporalQualifier::EventTimeAsOf { at_us: 8 }];
        let mut reasons = BTreeSet::new();
        assert!(temporal_is_partial(
            &[((0, 0), candidate.clone(), &object)],
            &temporal,
            None,
            &mut reasons
        ));
        assert!(reasons.contains("event_clock_provenance_unverified"));
        object.time_domain = "none".into();
        assert!(temporal_is_partial(
            &[((0, 0), candidate, &object)],
            &temporal,
            None,
            &mut reasons
        ));
    }
}
