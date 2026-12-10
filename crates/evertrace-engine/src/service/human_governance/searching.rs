use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use evertrace_domain::{
    ids::{HostOccurrenceId, OperationId, WorkBindingRevisionId},
    query::{
        HumanSearchHit, HumanSearchHitPage, HumanSearchPage, HumanSearchQuery,
        MemoryScopeSelection, QueryAnchor, RetrievalBudget, RetrievalCompleteness, RetrievalLayer,
        SearchCandidate, SearchCandidateVariant, SearchContext, SearchIntent, SearchRecordStates,
        SearchResult, SuppressionSnapshot,
    },
    semantic::ConstraintTruth,
};
use evertrace_store::{JournalPayload, ObjectRow, SearchIndex};

use crate::search::{
    ProductionSearch,
    detail::{cursor_binding_hash, decode_search_cursor, encode_search_cursor},
    protection,
};

use super::{HumanGovernanceError, HumanGovernanceService};

const SEARCH_DEADLINE: Duration = Duration::from_secs(15);
const SEARCH_TOKEN_BUDGET: u32 = 8_192;
const CURSOR_DOMAIN: &str = "evertrace_web_search_cursor_v1";

impl HumanGovernanceService {
    pub async fn search(
        &self,
        query: HumanSearchQuery,
    ) -> Result<HumanSearchPage, HumanGovernanceError> {
        query
            .validate()
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if query.selection == MemoryScopeSelection::Unassigned {
            return Err(HumanGovernanceError::InvalidInput);
        }

        let deadline = Instant::now() + SEARCH_DEADLINE;
        let reader = self.writer.read_handle();
        let data_dir = reader.data_dir().to_path_buf();
        let key = evertrace_capture::DeviceKeyStore::new(data_dir.join("keys"))
            .load()
            .map_err(|_| HumanGovernanceError::Store)?;
        let protected = protection::prepare(&query.text, &query.facets, &key)
            .map_err(|_| HumanGovernanceError::Store)?;

        let (_, data_identity) = reader
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let (frontier, deletion_ledger) = reader
            .deletion_current_view()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;

        if let Some(reason) = crate::search::unresolved_negation(&protected.facets) {
            return Ok(empty_page(
                frontier,
                RetrievalCompleteness::Unknown,
                [reason],
                None,
                None,
            ));
        }

        let binding_bytes =
            serde_json::to_vec(&(&query.text, query.selection, &query.facets, query.limit))
                .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let binding_hash = cursor_binding_hash(CURSOR_DOMAIN, &binding_bytes);

        let page_offset =
            if let Some(after) = query.paging.as_ref().and_then(|p| p.after.as_deref()) {
                let Some((cursor_frontier, offset, prefix)) = decode_search_cursor(after) else {
                    return Err(HumanGovernanceError::InvalidInput);
                };
                if prefix != binding_hash[..16] {
                    return Err(HumanGovernanceError::InvalidInput);
                }
                if cursor_frontier != frontier {
                    return Ok(empty_page(
                        frontier,
                        RetrievalCompleteness::Unknown,
                        ["search_cursor_conflict"],
                        None,
                        None,
                    ));
                }
                offset as usize
            } else {
                0
            };

        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };

        if let MemoryScopeSelection::Repository { repository_id } = query.selection {
            let blocked = crate::repository::blocked_repositories_before(
                &self.writer,
                BTreeSet::from([repository_id]),
                report.as_ref(),
                self.effective_config_hash,
                deadline,
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
            if !blocked.is_empty() {
                return Ok(empty_page(
                    frontier,
                    RetrievalCompleteness::Unknown,
                    ["source_read_restricted"],
                    None,
                    None,
                ));
            }
        }

        let state_revisions = match protected.facets.record_states.as_ref() {
            Some(states) => {
                let (_, state_rows) = reader
                    .web_search_state_rows()
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?;
                Some(resolve_state_revisions(&state_rows, states)?)
            }
            None => None,
        };

        let mut facets = protected.facets;
        if facets.scope_boundary.is_none() {
            facets.scope_boundary = query.selection.boundary();
        }
        let max_hits = u32::from(query.limit.clamp(1, 32));
        let mut context = SearchContext {
            query_anchor: QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::StageAssistance,
            raw_query: query.text.clone(),
            protected_query: protected.text,
            protected_facets: protected.protected_facets,
            query_facets: facets,
            task_id: match query.selection {
                MemoryScopeSelection::Task { task_id } => Some(task_id),
                _ => None,
            },
            repository_id: match query.selection {
                MemoryScopeSelection::Repository { repository_id } => Some(repository_id),
                _ => None,
            },
            worktree_id: match query.selection {
                MemoryScopeSelection::Worktree { worktree_id } => Some(worktree_id),
                _ => None,
            },
            suppression: SuppressionSnapshot::Current {
                generation: deletion_ledger.generation,
                ref_hashes: deletion_ledger.suppression_ref_hashes(),
            },
            budget: RetrievalBudget {
                candidates_remaining: max_hits,
                tokens_remaining: SEARCH_TOKEN_BUDGET,
                latency_us_remaining: u64::try_from(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_micros(),
                )
                .unwrap_or(u64::MAX)
                .max(1),
                hops_remaining: 2,
                follow_ups_remaining: 0,
            },
        };

        let (embedding_cfg, rerank_cfg) = match self.operation_config.as_deref() {
            Some(effective) => (
                effective.config().embedding.clone(),
                effective.config().rerank.clone(),
            ),
            None => (
                evertrace_domain::config::EmbeddingConfig::default(),
                evertrace_domain::config::RerankConfig::default(),
            ),
        };
        let protected_query = context.protected_query.clone();
        let query_embedding =
            crate::search::query::embed_search_query(&embedding_cfg, &protected_query, deadline)
                .await;
        context.budget.latency_us_remaining = u64::try_from(
            deadline
                .saturating_duration_since(Instant::now())
                .as_micros(),
        )
        .unwrap_or(u64::MAX)
        .max(1);
        let index = SearchIndex::open_with_read_handle(&data_dir, reader)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut search = ProductionSearch::new(index)
            .with_raw_sources(true)
            .with_global_only(query.selection == MemoryScopeSelection::Global)
            .with_validated_frontier(frontier);
        if let Some(revisions) = state_revisions {
            search = search.with_state_revisions(revisions);
        }
        let mut result = search
            .search_with_embedding(
                context,
                query_embedding
                    .as_deref()
                    .map(|vec| (embedding_cfg.model.as_str(), vec)),
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?;

        if !result.candidates.is_empty() {
            let (mut authorized, any_restricted) = self
                .filter_authorized_candidates(&result.candidates, report.as_ref(), deadline)
                .await?;
            // Strictly post-authorization reranking over redacted projection text.
            crate::search::query::rerank_authorized_candidates(
                &rerank_cfg,
                &protected_query,
                &mut authorized,
                deadline,
            )
            .await;
            result.candidates = authorized;
            if any_restricted {
                result
                    .degraded_reasons
                    .insert("source_read_restricted".to_owned());
                if result.completeness == RetrievalCompleteness::Complete {
                    result.completeness = RetrievalCompleteness::Partial;
                }
            }
        }

        let all_hits = result
            .candidates
            .iter()
            .map(HumanSearchHit::from_candidate)
            .collect::<Vec<_>>();
        let page_size = query
            .paging
            .as_ref()
            .map(|p| usize::from(p.limit.clamp(1, 32)))
            .unwrap_or_else(|| usize::from(query.limit.clamp(1, 32)));
        let start = page_offset.min(all_hits.len());
        let end = start.saturating_add(page_size).min(all_hits.len());
        let hit_window = all_hits[start..end].to_vec();
        let next_cursor = (end < all_hits.len())
            .then(|| encode_search_cursor(frontier, end as u32, &binding_hash));

        let hit_page = Some(HumanSearchHitPage {
            selection: query.selection,
            data_identity,
            projection_version: result.projection_frontier.max(1),
            next_cursor,
        });

        Ok(HumanSearchPage {
            result,
            grounded_view: None,
            hit_window: Some(hit_window),
            hit_page,
        })
    }

    async fn filter_authorized_candidates(
        &self,
        candidates: &[SearchCandidate],
        report: Option<&evertrace_codex::CodexCapabilities>,
        deadline: Instant,
    ) -> Result<(Vec<SearchCandidate>, bool), HumanGovernanceError> {
        let mut refs = BTreeSet::new();
        for candidate in candidates {
            match candidate.row_variant {
                SearchCandidateVariant::EvidenceSurface => {
                    refs.insert(candidate.source_ref.clone());
                }
                SearchCandidateVariant::Object => {
                    refs.insert(candidate.candidate_id.clone());
                    refs.insert(candidate.source_ref.clone());
                }
            }
        }
        let ctx = self
            .writer
            .read_handle()
            .web_search_candidate_context(refs.into_iter().collect())
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let rows = ctx.rows;
        let episode_obs_auth = ctx.episode_obs_auth;
        let mut index = BTreeMap::<&str, Vec<&ObjectRow>>::new();
        for row in &rows {
            index.entry(row.row_id.as_str()).or_default().push(row);
            if let Some(id) = row.object_id.as_deref() {
                index.entry(id).or_default().push(row);
            }
            if let Some(rev) = row.current_revision_id.as_deref() {
                index.entry(rev).or_default().push(row);
            }
        }
        let authority = crate::repository::RepositoryReadAuthority::retained(report).with_policy(
            self.operation_config
                .as_deref()
                .map(|cfg| &cfg.config().session_import),
        );
        let mut authorized = Vec::with_capacity(candidates.len());
        let mut restricted = false;
        let mut per_candidate_rows = Vec::with_capacity(candidates.len());
        let mut unique_matched = BTreeMap::<&str, &ObjectRow>::new();
        for candidate in candidates {
            let target_ref = match candidate.row_variant {
                SearchCandidateVariant::EvidenceSurface => candidate.source_ref.as_str(),
                SearchCandidateVariant::Object => candidate.candidate_id.as_str(),
            };
            let mut matched_by_id = BTreeMap::<&str, &ObjectRow>::new();
            if let Some(found) = index.get(target_ref) {
                for row in found {
                    matched_by_id.insert(row.row_id.as_str(), row);
                }
            }
            if candidate.row_variant == SearchCandidateVariant::Object
                && let Some(found) = index.get(candidate.source_ref.as_str())
            {
                for row in found {
                    matched_by_id.insert(row.row_id.as_str(), row);
                }
            }
            for (&row_id, &row) in &matched_by_id {
                unique_matched.insert(row_id, row);
            }
            per_candidate_rows.push((candidate, matched_by_id.into_values().collect::<Vec<_>>()));
        }
        let union_rows = unique_matched.into_values().collect::<Vec<_>>();
        let batch = crate::search::detail::assess_source_access_batch(
            &self.writer,
            &authority,
            &rows,
            &union_rows,
            &index,
            (!episode_obs_auth.is_empty()).then_some(&episode_obs_auth),
            deadline,
        )
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        for (candidate, matched_rows) in per_candidate_rows {
            if matched_rows.is_empty() {
                restricted = true;
                continue;
            }
            let is_blocked = matched_rows.iter().any(|row| {
                batch.blocked_source_rows.contains(&row.row_id)
                    || batch
                        .row_scopes
                        .get(&row.row_id)
                        .is_some_and(|repos| !repos.is_disjoint(&batch.blocked_repositories))
            });
            if is_blocked {
                restricted = true;
            } else {
                authorized.push(candidate.clone());
            }
        }
        Ok((authorized, restricted))
    }
}

fn state_label(value: impl serde::Serialize) -> Result<String, HumanGovernanceError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(label)) => Ok(label),
        _ => Err(HumanGovernanceError::Store),
    }
}

fn decode_row_payload(row: &ObjectRow) -> Result<JournalPayload, HumanGovernanceError> {
    serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)
}

fn resolve_state_revisions(
    rows: &[ObjectRow],
    states: &SearchRecordStates,
) -> Result<BTreeSet<String>, HumanGovernanceError> {
    let publication = states.publication.map(state_label).transpose()?;
    let support = states.support.map(state_label).transpose()?;
    let authority = states.authority.map(|value| value.as_str());

    let needs_op = states.operation_pairing.is_some()
        || states.operation_correlation.is_some()
        || states.work_assignment.is_some();
    let mut correlations =
        BTreeMap::<HostOccurrenceId, evertrace_domain::evidence::CorrelationStrength>::new();
    let mut bindings_by_rev =
        BTreeMap::<WorkBindingRevisionId, evertrace_domain::work::AssignmentStatus>::new();
    let mut latest_binding_by_op =
        BTreeMap::<OperationId, (u64, evertrace_domain::work::AssignmentStatus)>::new();
    if states.operation_correlation.is_some() || states.work_assignment.is_some() {
        for row in rows {
            match row.object_kind.as_deref() {
                Some("host_occurrence") if states.operation_correlation.is_some() => {
                    if let Ok(JournalPayload::HostOccurrenceNormalized(occ)) =
                        decode_row_payload(row)
                    {
                        correlations.insert(occ.host_occurrence_id, occ.correlation_strength);
                    }
                }
                Some("work_binding") if states.work_assignment.is_some() => {
                    if let Ok(JournalPayload::WorkBindingRecorded(binding)) =
                        decode_row_payload(row)
                    {
                        bindings_by_rev
                            .insert(binding.work_binding_revision_id, binding.assignment_status);
                        latest_binding_by_op
                            .entry(binding.operation_id)
                            .and_modify(|(generation, status)| {
                                if binding.revision_generation >= *generation {
                                    *generation = binding.revision_generation;
                                    *status = binding.assignment_status;
                                }
                            })
                            .or_insert((binding.revision_generation, binding.assignment_status));
                    }
                }
                _ => {}
            }
        }
    }

    let mut matched = BTreeSet::new();
    for row in rows {
        let Some(revision) = row.current_revision_id.as_deref() else {
            continue;
        };
        if let Some(wanted) = publication.as_deref()
            && row.publication_state.as_deref() != Some(wanted)
        {
            continue;
        }
        if let Some(wanted) = support.as_deref()
            && row.support_state.as_deref() != Some(wanted)
        {
            continue;
        }
        if let Some(wanted) = authority
            && row.authority.as_deref() != Some(wanted)
        {
            continue;
        }
        if needs_op {
            if row.object_kind.as_deref() != Some("operation")
                || states.applicability_context.is_some()
            {
                continue;
            }
            let Ok(JournalPayload::OperationDerived(op)) = decode_row_payload(row) else {
                continue;
            };
            if states
                .operation_pairing
                .is_some_and(|pairing| op.pairing_state != pairing)
            {
                continue;
            }
            if states.operation_correlation.is_some_and(|wanted| {
                correlations.get(&op.host_occurrence_id).copied() != Some(wanted)
            }) {
                continue;
            }
            if let Some(assignment) = states.work_assignment {
                let actual = match assignment.revision {
                    Some(rev_id) => bindings_by_rev.get(&rev_id).copied(),
                    None => latest_binding_by_op
                        .get(&op.operation_id)
                        .map(|(_, status)| *status),
                };
                if actual != Some(assignment.status) {
                    continue;
                }
            }
        }
        if let Some(context) = &states.applicability_context {
            let kind = row.object_kind.as_deref();
            if !matches!(kind, Some("atom_revision" | "procedure_revision")) {
                continue;
            }
            let previous = context.previous.as_ref();
            let truth = match decode_row_payload(row)? {
                JournalPayload::AtomRecorded(atom) if kind == Some("atom_revision") => {
                    atom.applicability_expr.evaluate(&context.current, previous)
                }
                JournalPayload::ProcedureRevisionRecorded(procedure)
                    if kind == Some("procedure_revision") =>
                {
                    procedure
                        .draft
                        .applicability_expr
                        .evaluate(&context.current, previous)
                }
                _ => continue,
            };
            if truth != ConstraintTruth::True {
                continue;
            }
        }
        matched.insert(revision.to_owned());
    }
    Ok(matched)
}

fn empty_page<const N: usize>(
    frontier: u64,
    completeness: RetrievalCompleteness,
    reasons: [&str; N],
    hit_window: Option<Vec<HumanSearchHit>>,
    hit_page: Option<HumanSearchHitPage>,
) -> HumanSearchPage {
    HumanSearchPage {
        result: SearchResult {
            layer: RetrievalLayer::A,
            completeness,
            projection_frontier: frontier,
            authoritative_frontier: frontier,
            degraded_reasons: reasons.into_iter().map(str::to_owned).collect(),
            candidates: Vec::new(),
            omitted_refs: BTreeSet::new(),
            budget: RetrievalBudget {
                candidates_remaining: 32,
                tokens_remaining: SEARCH_TOKEN_BUDGET,
                latency_us_remaining: 1,
                hops_remaining: 0,
                follow_ups_remaining: 0,
            },
        },
        grounded_view: None,
        hit_window,
        hit_page,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EvidenceIngestor, HumanActionOutcome,
        semantic::{AtomAuthorityBasis, AtomMaterialization, materialize_atom},
    };
    use evertrace_capture::{
        CaptureRecordInput, CaptureRuntime, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode,
        RecoveryGateMode, RuntimeSnapshot,
    };
    use evertrace_domain::{
        evidence::{
            CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
            HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceInstanceId,
            SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
            source_observation_id,
        },
        ids::{AtomId, CommandId, RequestId, SourceObservationId},
        purge::ObjectDeletionTarget,
        query::{
            FacetParseStatus, LifecycleBoundary, Polarity, QueryFacetSet, SearchRecordStates,
            StatementRole, TemporalMode,
        },
        revision::RevisionId,
        semantic::{
            ApplicabilityExpr, Atom, AtomAuthority, AtomDraft, AtomKind, AtomProvenance, AtomScope,
            AtomValue, ConstraintExpr, ConstraintField, EpistemicStatus, ValidityInterval,
        },
    };
    use evertrace_store::{JournalCommand, JournalEventDraft, JournalPayload};
    use std::os::unix::fs::PermissionsExt;

    fn sample_atom(
        text: &str,
        basis: AtomAuthorityBasis,
        observation: SourceObservationId,
    ) -> Atom {
        materialize_atom(
            AtomMaterialization {
                draft: AtomDraft {
                    kind: AtomKind::Claim,
                    epistemic_status: EpistemicStatus::Unverified,
                    value: AtomValue {
                        text: text.into(),
                        subject: "web search guard".into(),
                        predicate: "verifies".into(),
                        object: None,
                        qualifiers: Vec::new(),
                        critical_revision_refs: Vec::new(),
                    },
                    scope: AtomScope::Global,
                    applicability_expr: ApplicabilityExpr::Constraint(ConstraintExpr::Exists {
                        field: ConstraintField::Phase,
                    }),
                    future_cue_lifecycle_exprs: None,
                    validity_interval: ValidityInterval {
                        valid_from_us: 1,
                        valid_until_us: None,
                    },
                    provenance: vec![AtomProvenance::AgentClaimed],
                    source_observation_refs: vec![observation],
                    evidence_refs: vec![observation.to_string()],
                    supersedes_revision_refs: Vec::new(),
                    supports_revision_refs: Vec::new(),
                    contradicts_revision_refs: Vec::new(),
                },
                authority_basis: basis,
                accepted_proposal_id: None,
                accepted_proposal_revision_id: None,
                created_at_us: 100,
            },
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn web_search_enforces_record_states_suppression_and_fail_closed_auth() {
        let root = std::env::temp_dir().join(format!(
            "evertrace-web-search-guard-{}",
            CommandId::new_v7()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        evertrace_capture::DeviceKeyStore::new(data.join("keys"))
            .load_or_create()
            .unwrap();

        let config_hash = [0x42; 32];
        let runtime_snap = RuntimeSnapshot {
            snapshot_version: RUNTIME_SNAPSHOT_VERSION,
            generation: 1,
            device_key_dir: data.join("keys"),
            cas_dir: data.join("cas"),
            spool_dir: data.join("spool"),
            main_high_watermark_bytes: 2 << 20,
            main_low_watermark_bytes: 64 << 10,
            max_main_files: 16,
            emergency_slots: 2,
            recovery_gate: RecoveryGateMode::Disabled,
            recovery_socket_path: data.join("runtime/evertraced-v1.sock"),
            recovery_preflight_timeout_ms: 250,
            effective_config_hash: config_hash,
            recovery_adapter_manifest_id: None,
            recovery_classifier_revision: 1,
            recovery_max_bundle_bytes: 4 << 20,
            recovery_max_untracked_file_bytes: 1 << 20,
            recovery_max_untracked_total_bytes: 2 << 20,
            recall_cue_gate: RecallCueGateMode::Disabled,
            recall_cue_adapter_manifest_id: None,
            recall_cues: Vec::new(),
        };
        let mut capture = CaptureRuntime::open(runtime_snap.clone()).unwrap();
        capture
            .capture(CaptureRecordInput {
                source_local_evidence: None,
                spool_record_id: Some("web-search-guard-obs-1".into()),
                source_observation_id_hint: None,
                source_instance_id: "source-web-guard".into(),
                source_revision: "rev-1".into(),
                source_record_identity: Some("rec-1".into()),
                identity_strength: Some(IdentityStrength::StableNative),
                source_kind: EvidenceSourceKind::CodexHook,
                identity_domain: "codex-hook-v1".into(),
                source_ref: "source-web-guard".into(),
                session_ref: "session-web-guard".into(),
                turn_ref: Some("turn-1".into()),
                tool_ref: None,
                source_sequence: 1,
                source_sequence_origin: Some(1),
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                source_byte_range: None,
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: None,
                observation_role: ObservationRole::Result,
                correlation: HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    pairing_role: ObservationRole::Result,
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "adapter-guard".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                scope_effect_claims: Vec::new(),
                lifecycle: None,
                unsupported_record_classification: None,
                source_role: SourceRole::Tool,
                content_trust: ContentTrust::Observed,
                capture_completeness: CaptureCompleteness::Complete,
                surface_eligible: true,
                adapter_revision: 1,
                adapter_manifest_ref: "adapter-guard".into(),
                eligible_event_manifest_ref: "eligible-guard".into(),
                parser_revision: 1,
                canonicalization_revision: 1,
                event_time_us: Some(50),
                event_time_provenance: None,
                raw_payload: b"baseline observation evidence".to_vec(),
            })
            .unwrap();

        let (writer, task) =
            crate::spawn_writer(crate::open_writer(&data).await.unwrap(), 16).unwrap();
        let ingestor =
            EvidenceIngestor::new(runtime_snap, writer.clone(), config_hash, "test-guard-v1")
                .unwrap();
        assert_eq!(ingestor.drain_once().await.unwrap().committed_frames, 1);

        let observation = source_observation_id(
            &SourceInstanceId::parse("source-web-guard").unwrap(),
            &SourceRevision::parse("rev-1").unwrap(),
            &SourceRecordIdentity::parse("rec-1").unwrap(),
        )
        .unwrap();
        let imported = sample_atom(
            "alpha_guard_token imported claim fact",
            AtomAuthorityBasis::ImportedClaim,
            observation,
        );
        let inferred = sample_atom(
            "alpha_guard_token inferred note",
            AtomAuthorityBasis::AgentInferred,
            observation,
        );
        for (idx, atom) in [&imported, &inferred].into_iter().enumerate() {
            let at = 100 + idx as i64;
            let cmd = JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    at,
                    config_hash,
                    "test-search-v1",
                    JournalPayload::AtomRecorded(Box::new(atom.clone())),
                )],
            )
            .unwrap();
            writer.commit(cmd, at).await.unwrap();
        }

        let service = HumanGovernanceService::new(writer.clone(), config_hash);

        let mut facets = QueryFacetSet {
            parse_status: FacetParseStatus::Complete,
            target_anchors: Vec::new(),
            exact_identifiers: Vec::new(),
            condition_literals: Vec::new(),
            relation_requirements: Vec::new(),
            polarity: Polarity::Positive,
            explicit_exclusions: Vec::new(),
            temporal_mode: TemporalMode::Current,
            temporal_qualifiers: Vec::new(),
            quantity_constraints: vec![evertrace_domain::query::QuantityConstraint::ResultLimit {
                limit: 10,
            }],
            scope_boundary: None,
            source_boundary: None,
            answer_shape: None,
            statement_role: StatementRole::Other,
            lifecycle_boundary: LifecycleBoundary::Active,
            object_kind: None,
            record_states: Some(SearchRecordStates {
                publication: None,
                support: None,
                authority: Some(AtomAuthority::ImportedClaim),
                applicability_context: None,
                operation_pairing: None,
                operation_correlation: None,
                work_assignment: None,
            }),
            capture_completeness: None,
        };
        let page = service
            .search(HumanSearchQuery {
                selection: MemoryScopeSelection::All,
                text: "alpha_guard_token".into(),
                facets: facets.clone(),
                limit: 10,
                paging: None,
            })
            .await
            .unwrap();
        assert_eq!(page.result.candidates.len(), 1);
        assert_eq!(
            page.result.candidates[0].candidate_id,
            imported.revision_id.to_string()
        );

        let forget_res = service
            .forget_object(
                RequestId::new_v7(),
                page.result.authoritative_frontier,
                ObjectDeletionTarget::Atom {
                    atom_id: imported.atom_id,
                },
                vec![imported.revision_id],
                1,
            )
            .await
            .unwrap();
        assert!(matches!(forget_res, HumanActionOutcome::Applied { .. }));
        facets.record_states = None;
        let after_forget = service
            .search(HumanSearchQuery {
                selection: MemoryScopeSelection::All,
                text: "alpha_guard_token".into(),
                facets,
                limit: 10,
                paging: None,
            })
            .await
            .unwrap();
        assert_eq!(after_forget.result.candidates.len(), 1);
        assert_eq!(
            after_forget.result.candidates[0].candidate_id,
            inferred.revision_id.to_string()
        );

        let orphan = SearchCandidate {
            candidate_id: RevisionId::new_v7().to_string(),
            source_sequence: None,
            source_time: None,
            validity_interval: None,
            revision_order: None,
            source_ref: AtomId::new_v7().to_string(),
            row_variant: SearchCandidateVariant::Object,
            currentness: None,
            object_kind: Some("atom_revision".into()),
            text: "orphan".into(),
            source_role: None,
            content_trust: None,
            capture_completeness: None,
            retrieval_origins: BTreeSet::new(),
            instruction_authority: "none".into(),
            conflicted: false,
            semantic_resolution: None,
        };
        let (authorized, restricted) = service
            .filter_authorized_candidates(&[orphan], None, Instant::now() + SEARCH_DEADLINE)
            .await
            .unwrap();
        assert!(authorized.is_empty());
        assert!(restricted);

        writer.shutdown().await.unwrap();
        task.shutdown_and_join().await.unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
