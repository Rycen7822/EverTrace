//! Thin WebUI search surface adapter over the unified `crate::search` pipeline.

use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use evertrace_domain::query::{
    HumanSearchHit, HumanSearchHitPage, HumanSearchPage, HumanSearchQuery, MemoryScopeSelection,
    QueryAnchor, RetrievalBudget, RetrievalCompleteness, RetrievalLayer, SearchCandidate,
    SearchCandidateVariant, SearchContext, SearchIntent, SearchResult, SuppressionSnapshot,
};
use evertrace_store::SearchIndex;

use crate::search::{
    ProductionSearch,
    detail::{
        check_source_access, cursor_binding_hash, decode_search_cursor, encode_search_cursor,
    },
    protection,
};

use super::{HumanGovernanceError, HumanGovernanceService};

const SEARCH_DEADLINE: Duration = Duration::from_secs(5);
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

        let (frontier, data_identity) = reader
            .state()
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

        // Compute deterministic query binding hash for lightweight hex pagination cursors.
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

        // Fail-closed repository scope check when an explicit repository is selected.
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

        let mut facets = protected.facets;
        if facets.scope_boundary.is_none() {
            facets.scope_boundary = query.selection.boundary();
        }
        let max_hits = u32::from(query.limit.clamp(1, 32));
        let context = SearchContext {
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
                generation: frontier,
                ref_hashes: BTreeSet::new(),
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

        let index = SearchIndex::open_with_read_handle(&data_dir, reader)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let search = ProductionSearch::new(index)
            .with_raw_sources(true)
            .with_global_only(query.selection == MemoryScopeSelection::Global)
            .with_validated_frontier(frontier);
        let mut result = search
            .search(context)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;

        // Lazy access gate over only the returned candidate slice (no whole-store scan).
        if !result.candidates.is_empty() {
            let (authorized, any_restricted) = self
                .filter_authorized_candidates(&result.candidates, report.as_ref(), deadline)
                .await?;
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
        let authority = crate::repository::RepositoryReadAuthority::retained(report);
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut authorized = Vec::with_capacity(candidates.len());
        let mut restricted = false;
        for candidate in candidates {
            let target_ref = match candidate.row_variant {
                SearchCandidateVariant::EvidenceSurface => candidate.source_ref.as_str(),
                SearchCandidateVariant::Object => candidate.candidate_id.as_str(),
            };
            let matched_rows = snapshot
                .rows
                .iter()
                .filter(|row| {
                    row.current_revision_id.as_deref() == Some(target_ref)
                        || row.object_id.as_deref() == Some(target_ref)
                })
                .collect::<Vec<_>>();
            if matched_rows.is_empty() {
                authorized.push(candidate.clone());
                continue;
            }
            match check_source_access(
                &self.writer,
                &authority,
                &snapshot.rows,
                &matched_rows,
                deadline,
            )
            .await
            {
                Ok(()) => authorized.push(candidate.clone()),
                Err(evertrace_domain::error::ErrorCode::Untrusted) => {
                    restricted = true;
                }
                Err(_) => {
                    restricted = true;
                }
            }
        }
        Ok((authorized, restricted))
    }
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
