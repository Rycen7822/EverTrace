use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use evertrace_capture::RuntimeSnapshot;
use evertrace_codex::CodexCapabilities;
use evertrace_domain::config::EmbeddingConfig;
use evertrace_store::{SearchProjectionRow, vector_index::VectorUpsertEntry};
use tokio::sync::RwLock;

use crate::{
    jobs::{WriterActorError, WriterHandle, llm_budget::UTC_DAY_US},
    maintenance::{BackgroundProgress, BackgroundSchedulerError, map_writer},
};

struct CachedEmbeddingAuth {
    frontier: u64,
    snapshot: Arc<evertrace_store::ProjectionSnapshot>,
    row_index: BTreeMap<String, usize>,
    suppressed_hashes: BTreeSet<String>,
    deleted_objects: BTreeSet<String>,
    deleted_revisions: BTreeSet<String>,
    purged_repos: BTreeSet<String>,
}

#[derive(Clone, Eq, PartialEq)]
struct EmbeddingSweepKey {
    frontier: u64,
    model: String,
    dimensions: u32,
    report: Option<CodexCapabilities>,
}

#[derive(Default)]
struct EmbeddingBackfillState {
    daily_calls: (i64, u32),
    cursor: Option<String>,
    active_sweep: Option<EmbeddingSweepKey>,
    completed_sweep: Option<EmbeddingSweepKey>,
    auth_cache: Option<Arc<CachedEmbeddingAuth>>,
}

impl EmbeddingBackfillState {
    fn is_daily_budget_exhausted(&self, utc_day: i64, budget: u32) -> bool {
        self.daily_calls.0 == utc_day && self.daily_calls.1 >= budget
    }

    fn consume_daily_call(&mut self, utc_day: i64, budget: u32) -> Option<u32> {
        if self.daily_calls.0 != utc_day {
            self.daily_calls = (utc_day, 0);
        }
        if self.daily_calls.1 >= budget {
            self.auth_cache = None;
            return None;
        }
        self.daily_calls.1 = self.daily_calls.1.saturating_add(1);
        Some(budget.saturating_sub(self.daily_calls.1))
    }

    /// Returns `None` when `sweep_key` is already complete; otherwise returns `Some(cursor)` to resume.
    fn begin_sweep(&mut self, sweep_key: &EmbeddingSweepKey) -> Option<Option<String>> {
        if self.completed_sweep.as_ref() == Some(sweep_key) {
            self.auth_cache = None;
            return None;
        }
        let model_changed = self.active_sweep.as_ref().is_some_and(|active| {
            active.model != sweep_key.model || active.dimensions != sweep_key.dimensions
        });
        if model_changed {
            // Model/dimension changed mid-sweep: restart from the beginning immediately.
            self.cursor = None;
            self.completed_sweep = None;
            self.active_sweep = Some(sweep_key.clone());
            self.auth_cache = None;
        } else {
            // Preserve forward cursor progress across ordinary capture frontier advances so
            // late-sorting rows are never starved; track the sweep start generation so any
            // mid-sweep frontier/report change triggers a bounded catch-up pass after the tail.
            self.completed_sweep = None;
            if self.active_sweep.is_none() {
                self.active_sweep = Some(sweep_key.clone());
            }
            if self
                .auth_cache
                .as_ref()
                .is_some_and(|cached| cached.frontier != sweep_key.frontier)
            {
                self.auth_cache = None;
            }
        }
        Some(self.cursor.clone())
    }

    fn finish_page(
        &mut self,
        next_cursor: Option<String>,
        sweep_key: &EmbeddingSweepKey,
        catchup_key: EmbeddingSweepKey,
        generation_unchanged: bool,
        allow_retry: bool,
    ) -> bool {
        if let Some(cursor) = next_cursor {
            self.cursor = Some(cursor);
            if !generation_unchanged || !allow_retry {
                self.auth_cache = None;
            }
            return allow_retry;
        }
        self.cursor = None;
        self.auth_cache = None;
        if generation_unchanged && self.active_sweep.as_ref() == Some(sweep_key) {
            self.active_sweep = None;
            self.completed_sweep = Some(sweep_key.clone());
            false
        } else {
            // Frontier or report changed while sweeping: start a bounded catch-up pass
            // from the beginning on the next tick instead of starving the tail earlier.
            self.active_sweep = Some(catchup_key);
            self.completed_sweep = None;
            allow_retry
        }
    }

    fn reset_on_stale(&mut self) {
        self.auth_cache = None;
        self.active_sweep = None;
        self.completed_sweep = None;
    }
}

struct AuthorizedEmbeddingCandidate {
    row_id: String,
    content_hash: String,
    object_kind: String,
    repository_id: String,
    worktree_id: String,
    task_id: String,
    text: String,
}

impl AuthorizedEmbeddingCandidate {
    fn to_upsert_entry(&self, vector: Vec<f32>) -> VectorUpsertEntry {
        VectorUpsertEntry {
            row_id: self.row_id.clone(),
            content_hash: self.content_hash.clone(),
            object_kind: self.object_kind.clone(),
            repository_id: self.repository_id.clone(),
            worktree_id: self.worktree_id.clone(),
            task_id: self.task_id.clone(),
            vector,
        }
    }

    fn into_upsert_entry(self, vector: Vec<f32>) -> VectorUpsertEntry {
        VectorUpsertEntry {
            row_id: self.row_id,
            content_hash: self.content_hash,
            object_kind: self.object_kind,
            repository_id: self.repository_id,
            worktree_id: self.worktree_id,
            task_id: self.task_id,
            vector,
        }
    }
}

fn is_eligible_embedding_row(row: &SearchProjectionRow) -> bool {
    matches!(
        row.object_kind.as_deref(),
        Some("work_episode" | "semantic_digest" | "atom_revision" | "procedure_revision")
    ) && row.currentness.as_deref() == Some("current")
        && !row.text.trim().is_empty()
}

fn embedding_content_hash(
    model: &str,
    dimensions: u32,
    text: &str,
) -> Result<String, BackgroundSchedulerError> {
    let dim_str = dimensions.to_string();
    let mut bytes = Vec::with_capacity(model.len() + dim_str.len() + text.len() + 2);
    bytes.extend_from_slice(model.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(dim_str.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(text.as_bytes());
    evertrace_capture::copy_exact_sha256_hex(
        &mut std::io::Cursor::new(&bytes),
        &mut std::io::sink(),
        bytes.len() as u64,
    )
    .map_err(|_| BackgroundSchedulerError::Store)
}

#[derive(Clone, Default)]
pub(crate) struct EmbeddingBackfillCoordinator {
    state: Arc<std::sync::Mutex<EmbeddingBackfillState>>,
}

impl EmbeddingBackfillCoordinator {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, EmbeddingBackfillState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn cached_auth(
        &self,
        writer: &WriterHandle,
        expected_frontier: u64,
    ) -> Result<Arc<CachedEmbeddingAuth>, BackgroundSchedulerError> {
        if let Some(cached) = self
            .lock_state()
            .auth_cache
            .as_ref()
            .filter(|cached| cached.frontier == expected_frontier)
            .cloned()
        {
            return Ok(cached);
        }
        let full_snap = Arc::new(writer.project().await.map_err(map_writer)?);
        let deletions = evertrace_store::ObjectDeletionCurrentView::from_snapshot(&full_snap)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let suppressed_hashes = deletions.suppression_ref_hashes();
        let mut deleted_objects = BTreeSet::new();
        let mut deleted_revisions = BTreeSet::new();
        for event in deletions.events.values() {
            deleted_objects.insert(event.target.object_ref());
            for rev in &event.exact_revision_ids {
                deleted_revisions.insert(rev.to_string());
            }
        }
        let scope_purges = evertrace_store::ScopePurgeCurrentView::from_snapshot(&full_snap)
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let purged_repos = scope_purges
            .events
            .keys()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        let row_index = full_snap
            .rows
            .iter()
            .enumerate()
            .map(|(idx, row)| (row.row_id.clone(), idx))
            .collect::<BTreeMap<_, _>>();
        let cached = Arc::new(CachedEmbeddingAuth {
            frontier: full_snap.frontier,
            snapshot: full_snap,
            row_index,
            suppressed_hashes,
            deleted_objects,
            deleted_revisions,
            purged_repos,
        });
        self.lock_state().auth_cache = Some(Arc::clone(&cached));
        Ok(cached)
    }

    async fn authorize_rows(
        writer: &WriterHandle,
        effective_config_hash: [u8; 32],
        search_rows: Vec<SearchProjectionRow>,
        auth: &CachedEmbeddingAuth,
        report: Option<&CodexCapabilities>,
        model: &str,
        dimensions: u32,
    ) -> Result<Vec<AuthorizedEmbeddingCandidate>, BackgroundSchedulerError> {
        let eligible = search_rows
            .into_iter()
            .filter(is_eligible_embedding_row)
            .collect::<Vec<_>>();
        if eligible.is_empty() {
            return Ok(Vec::new());
        }
        let mut pairs = Vec::new();
        for search_row in eligible {
            if search_row
                .suppression_ref_hash
                .as_deref()
                .is_some_and(|hash| auth.suppressed_hashes.contains(hash))
                || search_row
                    .repository_id
                    .as_deref()
                    .is_some_and(|repo| auth.purged_repos.contains(repo))
            {
                continue;
            }
            let Some(obj_row_id) = search_row.row_id.strip_prefix("search:object:") else {
                continue;
            };
            let Some(&idx) = auth.row_index.get(obj_row_id) else {
                continue;
            };
            let obj_row = &auth.snapshot.rows[idx];
            if obj_row
                .object_id
                .as_deref()
                .is_some_and(|id| auth.deleted_objects.contains(id))
                || obj_row
                    .current_revision_id
                    .as_deref()
                    .is_some_and(|rev| auth.deleted_revisions.contains(rev))
            {
                continue;
            }
            pairs.push((search_row, obj_row));
        }
        if pairs.is_empty() {
            return Ok(Vec::new());
        }
        let obj_rows = pairs.iter().map(|(_, row)| *row).collect::<Vec<_>>();
        let source_blocked = crate::session_import::blocked_source_rows_from_rows_before(
            writer,
            report,
            &auth.snapshot.rows,
            &obj_rows,
            effective_config_hash,
            None,
            None,
        )
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let scopes = crate::repository::row_repository_contexts_from_scopes(
            auth.snapshot.rows.iter(),
            &obj_rows,
        )
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let repo_ids = scopes.values().flatten().copied().collect::<BTreeSet<_>>();
        let blocked_repos = crate::repository::blocked_repositories(
            writer,
            repo_ids,
            report,
            effective_config_hash,
        )
        .await
        .map_err(|_| BackgroundSchedulerError::Store)?;
        let mut out = Vec::new();
        for (search_row, obj_row) in pairs {
            if source_blocked.contains(&obj_row.row_id) {
                continue;
            }
            if scopes
                .get(obj_row.row_id.as_str())
                .is_some_and(|ids| !ids.is_disjoint(&blocked_repos))
            {
                continue;
            }
            let content_hash = embedding_content_hash(model, dimensions, &search_row.text)?;
            out.push(AuthorizedEmbeddingCandidate {
                row_id: search_row.row_id,
                content_hash,
                object_kind: search_row.object_kind.unwrap_or_default(),
                repository_id: search_row.repository_id.unwrap_or_default(),
                worktree_id: search_row.worktree_id.unwrap_or_default(),
                task_id: search_row.task_id.unwrap_or_default(),
                text: search_row.text,
            });
        }
        out.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        Ok(out)
    }

    pub(crate) async fn run_once(
        &self,
        embedding: &EmbeddingConfig,
        writer: &WriterHandle,
        runtime: &RuntimeSnapshot,
        report: &RwLock<Option<CodexCapabilities>>,
        now_us: i64,
    ) -> Result<BackgroundProgress, BackgroundSchedulerError> {
        if !embedding.enabled {
            return Ok(BackgroundProgress::default());
        }
        let utc_day = now_us.div_euclid(UTC_DAY_US);
        let budget = embedding.daily_call_budget;
        if self.lock_state().is_daily_budget_exhausted(utc_day, budget) {
            return Ok(BackgroundProgress::default());
        }
        let Ok(provider) = crate::provider::EmbeddingProvider::new(embedding) else {
            return Ok(BackgroundProgress::default());
        };
        let model = provider.model().to_owned();
        let dimensions = provider.dimensions();
        let current_frontier = writer.sync_frontier().await.map_err(map_writer)?;
        let report_before = report.read().await.clone();
        let sweep_key = EmbeddingSweepKey {
            frontier: current_frontier,
            model: model.clone(),
            dimensions,
            report: report_before.clone(),
        };
        let Some(cursor) = self.lock_state().begin_sweep(&sweep_key) else {
            return Ok(BackgroundProgress::default());
        };
        let data_dir = runtime
            .data_dir()
            .map_err(|_| BackgroundSchedulerError::Store)?;
        let index =
            evertrace_store::SearchIndex::open_with_read_handle(data_dir, writer.read_handle())
                .await
                .map_err(|_| BackgroundSchedulerError::Store)?;
        let batch_limit = usize::from(provider.batch_size()).max(1);
        let page_limit = batch_limit.saturating_mul(4).clamp(64, 256);
        let page = index
            .embedding_candidate_page(cursor, page_limit)
            .await
            .map_err(|_| BackgroundSchedulerError::Store)?;
        if page.is_empty() {
            let retryable =
                self.lock_state()
                    .finish_page(None, &sweep_key, sweep_key.clone(), true, true);
            return Ok(BackgroundProgress {
                completed: 0,
                retryable,
            });
        }
        let page_full = page.len() == page_limit;
        let page_last_row_id = page.last().map(|row| row.row_id.clone());

        // Check Zvec hashes BEFORE loading the authorization snapshot so already-indexed clean
        // pages incur zero `writer.project()` calls even when ordinary capture advances frontier.
        let mut eligible_with_hashes = Vec::with_capacity(page.len());
        for row in page {
            if is_eligible_embedding_row(&row) {
                let hash = embedding_content_hash(&model, dimensions, &row.text)?;
                eligible_with_hashes.push((row, hash));
            }
        }
        let page_row_ids = eligible_with_hashes
            .iter()
            .map(|(row, _)| row.row_id.clone())
            .collect::<Vec<_>>();
        let existing = if page_row_ids.is_empty() {
            BTreeMap::new()
        } else {
            writer
                .existing_vector_hashes_for_model(model.clone(), dimensions, page_row_ids)
                .await
                .map_err(map_writer)?
        };
        let stale_rows = eligible_with_hashes
            .into_iter()
            .filter(|(row, hash)| existing.get(&row.row_id) != Some(hash))
            .map(|(row, _)| row)
            .collect::<Vec<_>>();
        if stale_rows.is_empty() {
            let retryable = self.lock_state().finish_page(
                page_full.then_some(page_last_row_id).flatten(),
                &sweep_key,
                sweep_key.clone(),
                true,
                true,
            );
            return Ok(BackgroundProgress {
                completed: 0,
                retryable,
            });
        }

        let auth_view = self.cached_auth(writer, current_frontier).await?;
        let auth_frontier = auth_view.frontier;
        let stale = Self::authorize_rows(
            writer,
            runtime.effective_config_hash,
            stale_rows,
            &auth_view,
            report_before.as_ref(),
            &model,
            dimensions,
        )
        .await?;
        if stale.is_empty() {
            let retryable = self.lock_state().finish_page(
                page_full.then_some(page_last_row_id).flatten(),
                &sweep_key,
                EmbeddingSweepKey {
                    frontier: auth_frontier,
                    model,
                    dimensions,
                    report: report_before,
                },
                auth_frontier == current_frontier,
                true,
            );
            return Ok(BackgroundProgress {
                completed: 0,
                retryable,
            });
        }

        let max_batch_bytes = crate::provider::EMBEDDING_REQUEST_MAX_BYTES.saturating_sub(4_096);
        let total_stale = stale.len();
        let mut batch = Vec::with_capacity(batch_limit.min(total_stale));
        let mut used_bytes = 256_usize;
        for entry in stale {
            if batch.len() >= batch_limit {
                break;
            }
            let item_bytes = serde_json::to_vec(&entry.text)
                .map(|bytes| bytes.len().saturating_add(2))
                .unwrap_or(entry.text.len().saturating_add(16));
            if !batch.is_empty() && used_bytes.saturating_add(item_bytes) > max_batch_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(item_bytes);
            batch.push(entry);
        }
        let has_more_in_page = batch.len() < total_stale;
        let batch_last_row_id = batch.last().map(|c| c.row_id.clone());
        let Some(remaining_budget) = self.lock_state().consume_daily_call(utc_day, budget) else {
            return Ok(BackgroundProgress::default());
        };
        let texts = batch.iter().map(|c| c.text.clone()).collect::<Vec<_>>();
        // Transient provider failures or timeouts silently skip this tick without failing maintenance.
        let Ok(vectors) = provider.embed(&texts).await else {
            self.lock_state().auth_cache = None;
            return Ok(BackgroundProgress::default());
        };
        if vectors.len() != batch.len() {
            self.lock_state().auth_cache = None;
            return Ok(BackgroundProgress::default());
        }
        // Re-verify after HTTP without reloading the full corpus when frontier and report are unchanged;
        // atomic frontier checking inside `upsert_vectors` still prevents resurrecting concurrent purges.
        let fresh_frontier = writer.sync_frontier().await.map_err(map_writer)?;
        let report_after = report.read().await.clone();
        let (commit_frontier, entries) =
            if fresh_frontier == auth_frontier && report_after == report_before {
                let entries = batch
                    .into_iter()
                    .zip(vectors)
                    .map(|(candidate, vector)| candidate.into_upsert_entry(vector))
                    .collect::<Vec<_>>();
                (fresh_frontier, entries)
            } else {
                let fresh_auth = self.cached_auth(writer, fresh_frontier).await?;
                let fresh_auth_frontier = fresh_auth.frontier;
                let selected_ids = batch.iter().map(|c| c.row_id.clone()).collect::<Vec<_>>();
                let fresh_rows = match index
                    .search_rows_by_ids_at_frontier(fresh_auth_frontier, selected_ids)
                    .await
                {
                    Ok(rows) => rows,
                    Err(evertrace_store::StoreError::StaleFrontier) => {
                        self.lock_state().reset_on_stale();
                        return Ok(BackgroundProgress {
                            completed: 0,
                            retryable: remaining_budget > 0,
                        });
                    }
                    Err(_) => return Err(BackgroundSchedulerError::Store),
                };
                let still_authorized: BTreeMap<String, AuthorizedEmbeddingCandidate> =
                    Self::authorize_rows(
                        writer,
                        runtime.effective_config_hash,
                        fresh_rows,
                        &fresh_auth,
                        report_after.as_ref(),
                        &model,
                        dimensions,
                    )
                    .await?
                    .into_iter()
                    .map(|c| (c.row_id.clone(), c))
                    .collect();
                let entries = batch
                    .into_iter()
                    .zip(vectors)
                    .filter_map(|(candidate, vector)| {
                        let current = still_authorized.get(&candidate.row_id)?;
                        (current.content_hash == candidate.content_hash)
                            .then(|| current.to_upsert_entry(vector))
                    })
                    .collect::<Vec<_>>();
                (fresh_auth_frontier, entries)
            };
        let written = if entries.is_empty() {
            0
        } else {
            match writer
                .upsert_vectors(commit_frontier, model.clone(), dimensions, entries)
                .await
            {
                Ok(written) => written,
                Err(WriterActorError::StaleFrontier) => {
                    self.lock_state().reset_on_stale();
                    return Ok(BackgroundProgress {
                        completed: 0,
                        retryable: remaining_budget > 0,
                    });
                }
                Err(error) => return Err(map_writer(error)),
            }
        };
        let same_generation = commit_frontier == current_frontier
            && auth_frontier == current_frontier
            && report_after == report_before;
        let next_cursor = if has_more_in_page {
            batch_last_row_id
        } else if page_full {
            page_last_row_id
        } else {
            None
        };
        let retryable = self.lock_state().finish_page(
            next_cursor,
            &sweep_key,
            EmbeddingSweepKey {
                frontier: commit_frontier,
                model,
                dimensions,
                report: report_after,
            },
            same_generation,
            remaining_budget > 0,
        );
        Ok(BackgroundProgress {
            completed: usize::from(written > 0),
            retryable,
        })
    }
}
