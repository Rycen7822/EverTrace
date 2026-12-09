use super::*;
use evertrace_domain::{
    evidence::ObservationRole,
    ids::SemanticDigestId,
    query::{
        HumanContentState, METADATA_REPLY_BYTES, MetadataReadOutcome as O, SessionDigestCard,
        SessionEpisodeTimelineItem, SessionEpisodesCursor, SessionEpisodesPage,
    },
    semantic::{SemanticDigest, SemanticDigestStatus, SemanticDigestTrigger},
    source::{SessionAccessDecision, SessionBodyState},
    work::EpisodeLifecycle,
};

// Strictly below METADATA_REPLY_BYTES (256 KiB) with envelope headroom so
// ObjectReadMetadataBatch::validate() never rejects a budgeted page as TooLarge.
const SESSION_EPISODES_PAGE_BYTES: usize = METADATA_REPLY_BYTES - 32 * 1024;

/// Native-only authorization inputs for a session episode timeline read.
#[derive(Debug)]
pub struct SessionEpisodesReadContext {
    pub page: SessionEpisodesPage,
    pub source_instances: BTreeSet<String>,
    pub repository_ids: BTreeSet<RepositoryId>,
    pub scope_rows: Vec<ObjectRow>,
    pub references: Vec<ObjectRow>,
    pub legacy_blocked: bool,
}

impl StoreState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn session_episodes_metadata(
        &self,
        session_id: &str,
        source_instance_id: Option<&str>,
        after: Option<&str>,
        limit: u16,
        descending: bool,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<O<SessionEpisodesReadContext>, StoreError> {
        if session_id.is_empty()
            || session_id.len() > 512
            || session_id.chars().any(char::is_control)
            || source_instance_id.is_some_and(|value| {
                value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control)
            })
            || !(1..=32).contains(&limit)
        {
            return Err(StoreError::InvalidInput);
        }
        let parsed_cursor = match after {
            Some(raw) => Some(SessionEpisodesCursor::parse(raw).ok_or(StoreError::InvalidInput)?),
            None => None,
        };
        let mut context = SessionEpisodesReadContext {
            page: SessionEpisodesPage {
                session_id: session_id.to_owned(),
                source_instance_id: source_instance_id.map(str::to_owned),
                state: HumanContentState::Missing,
                episodes: Vec::new(),
                legacy_digests: Vec::new(),
                pending_uncut_count: 0,
                matching_count: None,
                next: None,
            },
            source_instances: BTreeSet::new(),
            repository_ids: BTreeSet::new(),
            scope_rows: Vec::new(),
            references: Vec::new(),
            legacy_blocked: false,
        };

        let check = || {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                Err(StoreError::Io)
            } else {
                Ok(())
            }
        };
        check()?;
        if std::time::Instant::now() >= deadline {
            return Ok(O::TooLarge);
        }

        let deletions = product_deletion_ids(&self.deletions, &self.scenario_core);
        let has_source_suppressions = self.has_source_suppressions();
        let has_scope_purges = !self.has_no_scope_purges();
        let lookup = CandidateSourceLookup::Current {
            observations: &self.source_observations,
            receipts: &self.source_receipts,
            surfaces: &self.evidence_surfaces,
        };
        let obs_suppressed_cache =
            std::cell::RefCell::new(std::collections::HashMap::<SourceObservationId, bool>::new());
        let obs_suppressed = |obs_id: SourceObservationId| -> Result<bool, StoreError> {
            if !has_source_suppressions {
                return Ok(false);
            }
            if let Some(&cached) = obs_suppressed_cache.borrow().get(&obs_id) {
                return Ok(cached);
            }
            let suppressed = source_suppressed(
                self.deletions.events(),
                lookup.suppression_refs(obs_id)?.as_ref(),
            );
            obs_suppressed_cache.borrow_mut().insert(obs_id, suppressed);
            Ok(suppressed)
        };
        let row_visible = |row: ObjectRow| -> Result<bool, StoreError> {
            if !has_scope_purges {
                return Ok(true);
            }
            Ok(!filter_product_rows(
                vec![row],
                &deletions,
                &self.scope_purges,
                self.repository_closures.values(),
            )?
            .is_empty())
        };

        let mut has_session_presence = false;
        let mut known_session_sources = BTreeSet::new();
        let mut scope_tasks = BTreeSet::new();
        let mut scope_worktrees = BTreeSet::new();
        let mut ref_rows = BTreeMap::new();

        if let Some(sid) = source_instance_id {
            if let Some((_, current)) = self.source_catalog_entry(sid) {
                if current.session_id != session_id
                    || !self.source_catalog_visible(current, &deletions)?
                {
                    return Ok(O::Page(Box::new(context)));
                }
                has_session_presence = true;
                context.source_instances.insert(sid.to_owned());
                known_session_sources.insert(sid.to_owned());
                if let Some((repo_id, wt_id)) = self.source_origin_scope(current)? {
                    context.repository_ids.insert(repo_id);
                    scope_worktrees.insert(wt_id);
                }
            } else if crate::is_session_import_source(sid) {
                return Ok(O::Page(Box::new(context)));
            }
        } else {
            let prefix = format!("session-rollout:{session_id}:");
            let agy_entry = self
                .session_imports
                .get(&format!("session-agy:{session_id}"));
            let pi_entry = self
                .session_imports
                .get(&format!("session-pi:{session_id}"));
            let legacy = self
                .session_imports
                .get(session_id)
                .filter(|current| current.source_instance_id.is_none());
            let rollouts = self
                .session_imports
                .range(prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&prefix))
                .map(|(_, current)| current);
            for current in legacy
                .into_iter()
                .chain(agy_entry)
                .chain(pi_entry)
                .chain(rollouts)
            {
                check()?;
                if std::time::Instant::now() >= deadline {
                    return Ok(O::TooLarge);
                }
                if !self.source_catalog_visible(current, &deletions)? {
                    continue;
                }
                has_session_presence = true;
                if let Some(sid) = &current.source_instance_id {
                    context.source_instances.insert(sid.clone());
                    known_session_sources.insert(sid.clone());
                } else if matches!(
                    current.body_state,
                    SessionBodyState::BlockedUntrusted
                        | SessionBodyState::BlockedUnapproved
                        | SessionBodyState::BlockedScopeUnresolved
                ) || current.access_decision == Some(SessionAccessDecision::Revoked)
                {
                    context.legacy_blocked = true;
                }
                if let Some((repo_id, wt_id)) = self.source_origin_scope(current)? {
                    context.repository_ids.insert(repo_id);
                    scope_worktrees.insert(wt_id);
                }
            }
        }

        let mut record_receipt_scope = |sid_str: &str,
                                        repo_id: Option<RepositoryId>,
                                        task_id: Option<TaskId>,
                                        wt_id: Option<WorktreeId>,
                                        receipt_id: SourceReceiptId,
                                        session_ref: &str,
                                        seq: u64| {
            has_session_presence = true;
            if !context.source_instances.contains(sid_str) {
                context.source_instances.insert(sid_str.to_owned());
            }
            if let Some(repo_id) = repo_id {
                context.repository_ids.insert(repo_id);
            }
            if let Some(task_id) = task_id {
                scope_tasks.insert(task_id);
            }
            if let Some(wt_id) = wt_id {
                scope_worktrees.insert(wt_id);
            }
            let scope_key = ("source_receipt", repo_id, task_id, wt_id);
            ref_rows.entry(scope_key).or_insert_with(|| {
                source_receipt_reference_row(
                    receipt_id,
                    repo_id,
                    wt_id,
                    task_id,
                    Some(session_ref.to_owned()),
                    seq,
                )
            });
        };
        let mut cached_entry: Option<std::sync::Arc<crate::cold_facts::SessionEpisodesCacheEntry>> =
            None;
        let mut purge_receipts: Vec<crate::cold_facts::SessionReceiptSummary> = Vec::new();
        let mut purge_by_obs: std::collections::HashMap<SourceObservationId, usize> =
            std::collections::HashMap::new();
        let mut purge_by_id: std::collections::HashMap<SourceReceiptId, usize> =
            std::collections::HashMap::new();
        let mut purge_visible: Vec<usize> = Vec::new();
        if !has_scope_purges {
            let cache_slot = if self.source_receipts.has_empty_overlay()
                && self.source_observations.has_empty_overlay()
            {
                self.source_receipts.backing().map(|backing| {
                    (
                        backing,
                        (
                            session_id.to_owned(),
                            self.source_receipts.version(),
                            self.source_observations.version(),
                        ),
                    )
                })
            } else {
                None
            };
            let entry = match cache_slot
                .as_ref()
                .and_then(|(backing, key)| backing.get_cached_session_episodes(key))
            {
                Some(hit) => hit,
                None => {
                    let Some(mut receipts) = self
                        .source_receipts
                        .for_session_episode_summary(session_id, cancelled, deadline)?
                    else {
                        return Ok(O::TooLarge);
                    };
                    receipts.retain(|r| r.source_session_ref.as_ref() == session_id);
                    let Some(existing_obs) = self.source_observations.existing_keys(
                        receipts.iter().map(|r| r.source_observation_id),
                        cancelled,
                        deadline,
                    )?
                    else {
                        return Ok(O::TooLarge);
                    };
                    receipts.retain(|r| existing_obs.contains(&r.source_observation_id));
                    let built = std::sync::Arc::new(
                        crate::cold_facts::SessionEpisodesCacheEntry::from_receipts(receipts),
                    );
                    if let Some((backing, key)) = cache_slot {
                        backing.put_cached_session_episodes(
                            key,
                            built.receipts.len(),
                            std::sync::Arc::clone(&built),
                        );
                    }
                    built
                }
            };
            for sid in &entry.known_sources {
                if !known_session_sources.contains(sid.as_str()) {
                    known_session_sources.insert(sid.as_str().to_owned());
                }
            }
            for scope in &entry.scopes {
                let sid_str = scope.source_instance_id.as_str();
                if source_instance_id.is_some_and(|sid| sid_str != sid) {
                    continue;
                }
                record_receipt_scope(
                    sid_str,
                    scope.repository_instance_id,
                    scope.task_id,
                    scope.worktree_instance_id,
                    scope.first_receipt_id,
                    scope.first_source_session_ref.as_ref(),
                    scope.first_seq,
                );
            }
            cached_entry = Some(entry);
        } else {
            let Some(receipts) = self
                .source_receipts
                .for_session_episode_summary(session_id, cancelled, deadline)?
            else {
                return Ok(O::TooLarge);
            };
            purge_receipts = receipts;
            purge_by_obs.reserve(purge_receipts.len());
            purge_by_id.reserve(purge_receipts.len());
            for (idx, receipt) in purge_receipts.iter().enumerate() {
                if idx % 256 == 0 {
                    check()?;
                    if std::time::Instant::now() >= deadline {
                        return Ok(O::TooLarge);
                    }
                }
                if receipt.source_session_ref.as_ref() != session_id {
                    continue;
                }
                let sid_str = receipt.source_instance_id.as_str();
                if !known_session_sources.contains(sid_str) {
                    known_session_sources.insert(sid_str.to_owned());
                }
                let Some((observation, obs_seq)) =
                    self.source_observations.get(&receipt.source_observation_id)
                else {
                    continue;
                };
                purge_by_obs.insert(receipt.source_observation_id, idx);
                purge_by_id.insert(receipt.source_receipt_id, idx);
                if source_instance_id.is_some_and(|sid| sid_str != sid) {
                    continue;
                }
                if !row_visible(source_observation_row(&observation, obs_seq)?)? {
                    continue;
                }
                record_receipt_scope(
                    sid_str,
                    receipt.repository_instance_id,
                    receipt.task_id,
                    receipt.worktree_instance_id,
                    receipt.source_receipt_id,
                    receipt.source_session_ref.as_ref(),
                    receipt.seq,
                );
                purge_visible.push(idx);
            }
        }

        let resolve_obs_receipt = |obs_id: SourceObservationId| -> Option<
            std::borrow::Cow<'_, crate::cold_facts::SessionReceiptSummary>,
        > {
            if let Some(entry) = cached_entry.as_deref() {
                if let Some(found) = entry.find_by_obs(obs_id) {
                    return Some(std::borrow::Cow::Borrowed(found));
                }
            } else if let Some(&idx) = purge_by_obs.get(&obs_id) {
                return Some(std::borrow::Cow::Borrowed(&purge_receipts[idx]));
            }
            let (obs, _) = self.source_observations.get(&obs_id)?;
            self.source_receipts
                .get(&obs.source_receipt_ref)
                .filter(|(r, _)| r.source_observation_id == obs_id)
                .map(|(r, seq)| {
                    std::borrow::Cow::Owned(crate::cold_facts::SessionReceiptSummary::from_receipt(
                        r.as_ref(),
                        seq,
                    ))
                })
        };

        let mut matching_episodes: Vec<&WorkEpisode> = Vec::new();
        let mut session_episodes_all: Vec<&WorkEpisode> = Vec::new();
        let mut matched_episode_ids: BTreeSet<WorkEpisodeId> = BTreeSet::new();
        let mut episode_digest_links: BTreeMap<String, WorkEpisodeId> = BTreeMap::new();
        let mut episode_times: BTreeMap<WorkEpisodeId, (Option<i64>, Option<i64>)> =
            BTreeMap::new();
        let mut hwm_by_source: Vec<(
            std::sync::Arc<SourceInstanceId>,
            std::sync::Arc<SourceRevision>,
            u64,
        )> = Vec::new();
        let mut has_any_session_episode = false;

        for (episode, seq) in self.episodes.values() {
            check()?;
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if episode.lifecycle_status == EpisodeLifecycle::Superseded
                || !episode.session_ids.iter().any(|id| id == session_id)
            {
                continue;
            }
            let ep_scope_key = (
                "work_episode",
                episode.repository_instance_id,
                Some(episode.task_id),
                episode.worktree_instance_id,
            );
            let mut ep_row = None;
            if has_scope_purges {
                let row = inbox_work_row(
                    &JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone())),
                    *seq,
                )?;
                if !row_visible(row.clone())? {
                    continue;
                }
                ep_row = Some(row);
            }
            session_episodes_all.push(episode);
            let burst_obs: Vec<SourceObservationId>;
            let ep_obs_ids: &[SourceObservationId] = if !episode.source_observation_refs.is_empty()
            {
                &episode.source_observation_refs
            } else if !episode.operation_burst_refs.is_empty() {
                let mut collected = Vec::new();
                for burst_id in &episode.operation_burst_refs {
                    if let Some((burst, _)) = self.operation_bursts.get(burst_id) {
                        for member in &burst.members {
                            collected.extend(member.source_observation_refs.iter().copied());
                        }
                    }
                }
                burst_obs = collected;
                &burst_obs
            } else {
                &[]
            };
            let mut ep_source_instances: BTreeSet<String> = BTreeSet::new();
            let mut ep_blocked_or_missing = false;
            let mut ep_started_us: Option<i64> = None;
            let mut ep_ended_us: Option<i64> = None;
            for &obs_id in ep_obs_ids {
                let Some(receipt) = resolve_obs_receipt(obs_id) else {
                    ep_blocked_or_missing = true;
                    continue;
                };
                let sid_str = receipt.source_instance_id.as_str();
                if !ep_source_instances.contains(sid_str) {
                    ep_source_instances.insert(sid_str.to_owned());
                }
                let ts = if receipt.event_time_us > 0 {
                    receipt.event_time_us
                } else {
                    receipt.recorded_at_us
                };
                if ts > 0 {
                    ep_started_us = Some(ep_started_us.map_or(ts, |cur| cur.min(ts)));
                    ep_ended_us = Some(ep_ended_us.map_or(ts, |cur| cur.max(ts)));
                }
                let rev_str = receipt.source_revision.as_str();
                if let Some((_, _, max_seq)) = hwm_by_source
                    .iter_mut()
                    .find(|(s, r, _)| s.as_str() == sid_str && r.as_str() == rev_str)
                {
                    *max_seq = (*max_seq).max(receipt.source_sequence);
                } else {
                    hwm_by_source.push((
                        std::sync::Arc::clone(&receipt.source_instance_id),
                        std::sync::Arc::clone(&receipt.source_revision),
                        receipt.source_sequence,
                    ));
                }
                if obs_suppressed(obs_id)? {
                    ep_blocked_or_missing = true;
                }
            }
            if let Some(sid) = source_instance_id
                && !ep_obs_ids.is_empty()
                && !ep_source_instances.contains(sid)
            {
                continue;
            }
            has_any_session_episode = true;
            if ep_blocked_or_missing {
                continue;
            }
            has_session_presence = true;
            for sid_str in ep_source_instances {
                if !context.source_instances.contains(&sid_str) {
                    context.source_instances.insert(sid_str);
                }
            }
            if let Some(repo_id) = episode.repository_instance_id {
                context.repository_ids.insert(repo_id);
            }
            scope_tasks.insert(episode.task_id);
            if let Some(wt_id) = episode.worktree_instance_id {
                scope_worktrees.insert(wt_id);
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = ref_rows.entry(ep_scope_key) {
                let row = match ep_row {
                    Some(row) => row,
                    None => inbox_work_row(
                        &JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone())),
                        *seq,
                    )?,
                };
                slot.insert(row);
            }
            for digest_ref in &episode.semantic_digest_refs {
                episode_digest_links.insert(digest_ref.clone(), episode.episode_id);
            }
            episode_times.insert(episode.episode_id, (ep_started_us, ep_ended_us));
            matched_episode_ids.insert(episode.episode_id);
            matching_episodes.push(episode);
        }
        matching_episodes.sort_by(|left, right| {
            let ord = left
                .source_watermark
                .cmp(&right.source_watermark)
                .then_with(|| left.episode_id.cmp(&right.episode_id));
            if descending { ord.reverse() } else { ord }
        });

        let digest_sources_if_allowed =
            |digest: &SemanticDigest| -> Result<Option<BTreeSet<String>>, StoreError> {
                let mut sources = BTreeSet::new();
                for reference in &digest.selected_direct_refs {
                    if let Ok(obs_id) = reference.parse::<SourceObservationId>() {
                        let Some(receipt) = resolve_obs_receipt(obs_id) else {
                            return Ok(None);
                        };
                        if obs_suppressed(obs_id)? {
                            return Ok(None);
                        }
                        sources.insert(receipt.source_instance_id.as_str().to_owned());
                    } else if let Ok(rec_id) = reference.parse::<SourceReceiptId>() {
                        let cached_rec = if let Some(entry) = cached_entry.as_deref() {
                            entry.find_by_id(rec_id)
                        } else {
                            purge_by_id.get(&rec_id).map(|&idx| &purge_receipts[idx])
                        };
                        if let Some(receipt) = cached_rec {
                            if obs_suppressed(receipt.source_observation_id)? {
                                return Ok(None);
                            }
                            sources.insert(receipt.source_instance_id.as_str().to_owned());
                        } else {
                            let Some((receipt, _)) = self.source_receipts.get(&rec_id) else {
                                return Ok(None);
                            };
                            if !self
                                .source_observations
                                .contains_key(&receipt.source_observation_id)
                                || obs_suppressed(receipt.source_observation_id)?
                            {
                                return Ok(None);
                            }
                            sources.insert(receipt.source_instance_id.as_str().to_owned());
                        }
                    }
                }
                Ok(Some(sources))
            };

        let mut digests_by_episode: BTreeMap<
            WorkEpisodeId,
            BTreeMap<SemanticDigestId, &SemanticDigest>,
        > = BTreeMap::new();
        let mut legacy_digests: Vec<&SemanticDigest> = Vec::new();
        for (digest_id, (digest, digest_seq)) in self.synthesis.digests() {
            check()?;
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if digest.status == SemanticDigestStatus::RejectedInvalid {
                continue;
            }
            let linked_ep = digest
                .episode_id
                .filter(|id| matched_episode_ids.contains(id))
                .or_else(|| episode_digest_links.get(&digest_id.to_string()).copied());
            if let Some(ep_id) = linked_ep {
                let digest_scope_key = (
                    "semantic_digest",
                    digest.repository_id,
                    digest.task_id,
                    digest.worktree_id,
                );
                let mut d_row = None;
                if has_scope_purges {
                    let row = synthesis::digest_row(*digest_id, digest.clone(), *digest_seq)?;
                    if !row_visible(row.clone())? {
                        continue;
                    }
                    d_row = Some(row);
                }
                let Some(digest_sources) = digest_sources_if_allowed(digest)? else {
                    continue;
                };
                context.source_instances.extend(digest_sources);
                if let Some(repo_id) = digest.repository_id {
                    context.repository_ids.insert(repo_id);
                }
                if let Some(task_id) = digest.task_id {
                    scope_tasks.insert(task_id);
                }
                if let Some(wt_id) = digest.worktree_id {
                    scope_worktrees.insert(wt_id);
                }
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    ref_rows.entry(digest_scope_key)
                {
                    let row = match d_row {
                        Some(row) => row,
                        None => synthesis::digest_row(*digest_id, digest.clone(), *digest_seq)?,
                    };
                    slot.insert(row);
                }
                digests_by_episode
                    .entry(ep_id)
                    .or_default()
                    .insert(*digest_id, digest);
                continue;
            }
            if !has_any_session_episode
                && digest.trigger == SemanticDigestTrigger::SourceMessages
                && let Some(target) = &digest.source_target
            {
                let source_matches = match source_instance_id {
                    Some(sid) => target.source_instance_id.as_str() == sid,
                    None => known_session_sources.contains(target.source_instance_id.as_str()),
                };
                if !source_matches {
                    continue;
                }
                let digest_scope_key = (
                    "semantic_digest",
                    digest.repository_id,
                    digest.task_id,
                    digest.worktree_id,
                );
                let mut d_row = None;
                if has_scope_purges {
                    let row = synthesis::digest_row(*digest_id, digest.clone(), *digest_seq)?;
                    if !row_visible(row.clone())? {
                        continue;
                    }
                    d_row = Some(row);
                }
                let Some(digest_sources) = digest_sources_if_allowed(digest)? else {
                    continue;
                };
                has_session_presence = true;
                context.source_instances.extend(digest_sources);
                context
                    .source_instances
                    .insert(target.source_instance_id.as_str().to_owned());
                context.repository_ids.insert(target.repository_id);
                scope_worktrees.insert(target.worktree_id);
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    ref_rows.entry(digest_scope_key)
                {
                    let row = match d_row {
                        Some(row) => row,
                        None => synthesis::digest_row(*digest_id, digest.clone(), *digest_seq)?,
                    };
                    slot.insert(row);
                }
                legacy_digests.push(digest);
            }
        }

        if !has_session_presence {
            return Ok(O::Page(Box::new(context)));
        }

        let hwm_for = |sid: &str, rev: &str| -> Option<u64> {
            hwm_by_source
                .iter()
                .find(|(s, r, _)| s.as_str() == sid && r.as_str() == rev)
                .map(|(_, _, seq)| *seq)
        };
        let build_committed_obs = || -> std::collections::HashSet<SourceObservationId> {
            let mut set = std::collections::HashSet::new();
            for episode in &session_episodes_all {
                if !episode.source_observation_refs.is_empty() {
                    set.extend(episode.source_observation_refs.iter().copied());
                } else if !episode.operation_burst_refs.is_empty() {
                    for burst_id in &episode.operation_burst_refs {
                        if let Some((burst, _)) = self.operation_bursts.get(burst_id) {
                            for member in &burst.members {
                                set.extend(member.source_observation_refs.iter().copied());
                            }
                        }
                    }
                }
            }
            set
        };
        let mut pending_uncut_count = 0_u32;
        let mut other_uncut_obs = Vec::new();
        let mut record_uncut =
            |receipt: &crate::cold_facts::SessionReceiptSummary| match receipt.observation_role {
                ObservationRole::Message
                | ObservationRole::Intent
                | ObservationRole::Result
                | ObservationRole::Artifact => {
                    pending_uncut_count = pending_uncut_count.saturating_add(1);
                }
                ObservationRole::Other => {
                    other_uncut_obs.push(receipt.source_observation_id);
                }
                ObservationRole::StateProbe | ObservationRole::Lifecycle => {}
            };
        if let Some(entry) = cached_entry.as_deref() {
            let mut committed_obs_lazy: Option<std::collections::HashSet<SourceObservationId>> =
                None;
            for ((sid, rev), indices) in &entry.eligible_by_stream {
                if source_instance_id.is_some_and(|want| sid.as_str() != want) {
                    continue;
                }
                let start = match hwm_for(sid.as_str(), rev.as_str()) {
                    Some(hwm) => indices.partition_point(|&idx| {
                        entry.receipts[idx as usize].source_sequence <= hwm
                    }),
                    None => 0,
                };
                let tail = &indices[start..];
                if tail.is_empty() {
                    continue;
                }
                let committed_obs = committed_obs_lazy.get_or_insert_with(build_committed_obs);
                for &idx in tail {
                    let receipt = &entry.receipts[idx as usize];
                    if !committed_obs.contains(&receipt.source_observation_id)
                        && !obs_suppressed(receipt.source_observation_id)?
                    {
                        record_uncut(receipt);
                    }
                }
            }
        } else {
            let committed_obs = build_committed_obs();
            for &idx in &purge_visible {
                let receipt = &purge_receipts[idx];
                if receipt.task_id.is_some()
                    || receipt.has_unsupported_classification
                    || receipt.repository_instance_id.is_none()
                    || receipt.worktree_instance_id.is_none()
                    || committed_obs.contains(&receipt.source_observation_id)
                    || hwm_for(
                        receipt.source_instance_id.as_str(),
                        receipt.source_revision.as_str(),
                    )
                    .is_some_and(|hwm| receipt.source_sequence <= hwm)
                    || obs_suppressed(receipt.source_observation_id)?
                {
                    continue;
                }
                record_uncut(receipt);
            }
        }
        if !other_uncut_obs.is_empty() {
            let Some(surfaces) = self.evidence_surfaces.existing_keys(
                other_uncut_obs.iter().copied(),
                cancelled,
                deadline,
            )?
            else {
                return Ok(O::TooLarge);
            };
            for obs_id in other_uncut_obs {
                if surfaces.contains(&obs_id) {
                    pending_uncut_count = pending_uncut_count.saturating_add(1);
                }
            }
        }

        if !matching_episodes.is_empty() {
            let after_key = match parsed_cursor {
                Some(SessionEpisodesCursor::Episode {
                    source_watermark,
                    episode_id,
                }) => Some((source_watermark, episode_id)),
                Some(SessionEpisodesCursor::LegacyDigest { .. }) => {
                    return Err(StoreError::InvalidInput);
                }
                None => None,
            };
            context.page.matching_count = Some(matching_episodes.len() as u64);
            let Some((items, has_more)) = paginate_bounded_items(
                matching_episodes,
                after_key,
                usize::from(limit),
                descending,
                cancelled,
                deadline,
                |episode| (episode.source_watermark, episode.episode_id),
                |episode| {
                    let mut ep_digests = digests_by_episode
                        .get(&episode.episode_id)
                        .map(|map| map.values().copied().collect::<Vec<_>>())
                        .unwrap_or_default();
                    ep_digests.sort_by(|left, right| {
                        left.from_watermark
                            .cmp(&right.from_watermark)
                            .then_with(|| left.to_watermark.cmp(&right.to_watermark))
                            .then_with(|| left.semantic_digest_id.cmp(&right.semantic_digest_id))
                    });
                    let observation_count = if !episode.source_observation_refs.is_empty() {
                        u32::try_from(episode.source_observation_refs.len()).unwrap_or(u32::MAX)
                    } else {
                        let burst_obs = episode
                            .operation_burst_refs
                            .iter()
                            .filter_map(|id| self.operation_bursts.get(id))
                            .flat_map(|(burst, _)| &burst.members)
                            .flat_map(|member| member.source_observation_refs.iter().copied())
                            .collect::<BTreeSet<_>>();
                        u32::try_from(burst_obs.len()).unwrap_or(u32::MAX)
                    };
                    let (started_at_us, ended_at_us) = episode_times
                        .get(&episode.episode_id)
                        .copied()
                        .unwrap_or((None, None));
                    SessionEpisodeTimelineItem {
                        episode_id: episode.episode_id,
                        episode_revision_id: episode.revision_id,
                        phase_kind: episode.phase_contract.phase_kind,
                        phase_label: episode.phase_contract.phase_label.clone(),
                        local_goal: episode.phase_contract.local_goal.clone(),
                        lifecycle_status: episode.lifecycle_status,
                        boundary_status: episode.boundary_status,
                        source_watermark: episode.source_watermark,
                        observation_count,
                        started_at_us,
                        ended_at_us,
                        digests: ep_digests.into_iter().map(session_digest_card).collect(),
                    }
                },
            )?
            else {
                return Ok(O::TooLarge);
            };
            if has_more {
                context.page.next = items.last().map(|last| {
                    SessionEpisodesCursor::Episode {
                        source_watermark: last.source_watermark,
                        episode_id: last.episode_id,
                    }
                    .encode()
                });
            }
            context.page.episodes = items;
        } else {
            let after_key = match parsed_cursor {
                Some(SessionEpisodesCursor::LegacyDigest {
                    from_watermark,
                    semantic_digest_id,
                }) => Some((from_watermark, semantic_digest_id)),
                Some(SessionEpisodesCursor::Episode { .. }) => {
                    return Err(StoreError::InvalidInput);
                }
                None => None,
            };
            legacy_digests.sort_by(|left, right| {
                let ord = left
                    .from_watermark
                    .cmp(&right.from_watermark)
                    .then_with(|| left.semantic_digest_id.cmp(&right.semantic_digest_id));
                if descending { ord.reverse() } else { ord }
            });
            context.page.matching_count = Some(legacy_digests.len() as u64);
            let Some((cards, has_more)) = paginate_bounded_items(
                legacy_digests,
                after_key,
                usize::from(limit),
                descending,
                cancelled,
                deadline,
                |digest| (digest.from_watermark, digest.semantic_digest_id),
                session_digest_card,
            )?
            else {
                return Ok(O::TooLarge);
            };
            if has_more {
                context.page.next = cards.last().map(|last| {
                    SessionEpisodesCursor::LegacyDigest {
                        from_watermark: last.from_watermark,
                        semantic_digest_id: last.semantic_digest_id,
                    }
                    .encode()
                });
            }
            context.page.legacy_digests = cards;
        }

        let mut scope_rows = BTreeMap::new();
        let mut scope_bytes = 0_u64;
        let mut insert_scope = |row: ObjectRow| {
            if scope_rows.contains_key(&row.row_id) {
                return true;
            }
            scope_bytes += row.payload_json.as_ref().map_or(0, |value| value.len()) as u64;
            if scope_bytes > READ_DEPENDENCY_BYTES {
                return false;
            }
            scope_rows.insert(row.row_id.clone(), row);
            true
        };
        for task_id in scope_tasks {
            check()?;
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if let Some((task, seq)) = self.tasks.get(&task_id) {
                let row = self
                    .scope_fact_row(&JournalPayload::TaskRecorded(Box::new(task.clone())), *seq)?
                    .ok_or(StoreError::StoreCorrupt)?;
                if !insert_scope(row) {
                    return Ok(O::TooLarge);
                }
            }
        }
        for wt_id in scope_worktrees {
            check()?;
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if let Some((tree, seq)) = self.worktrees.get(&wt_id) {
                let row = self
                    .scope_fact_row(
                        &JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone())),
                        *seq,
                    )?
                    .ok_or(StoreError::StoreCorrupt)?;
                if !insert_scope(row) {
                    return Ok(O::TooLarge);
                }
            }
        }

        context.scope_rows = scope_rows.into_values().collect();
        context.references = ref_rows.into_values().collect();
        context.page.pending_uncut_count = pending_uncut_count;
        context.page.state = HumanContentState::Ready;
        Ok(O::Page(Box::new(context)))
    }
}

#[allow(clippy::too_many_arguments)]
fn paginate_bounded_items<T, K: Ord, Out: serde::Serialize>(
    source: Vec<T>,
    after_key: Option<K>,
    limit: usize,
    descending: bool,
    cancelled: &std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
    key_fn: impl Fn(&T) -> K,
    build_fn: impl Fn(T) -> Out,
) -> Result<Option<(Vec<Out>, bool)>, StoreError> {
    let mut items = Vec::new();
    let mut used_bytes = 0_usize;
    let mut has_more = false;
    for entry in source {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        if after_key.as_ref().is_some_and(|key| {
            let item_key = key_fn(&entry);
            if descending {
                item_key >= *key
            } else {
                item_key <= *key
            }
        }) {
            continue;
        }
        if items.len() >= limit {
            has_more = true;
            break;
        }
        let item = build_fn(entry);
        let item_bytes = serde_json::to_vec(&item)
            .map_err(|_| StoreError::StoreCorrupt)?
            .len();
        if items.is_empty() && item_bytes > SESSION_EPISODES_PAGE_BYTES {
            return Ok(None);
        }
        if !items.is_empty() && used_bytes.saturating_add(item_bytes) > SESSION_EPISODES_PAGE_BYTES
        {
            has_more = true;
            break;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        items.push(item);
    }
    Ok(Some((items, has_more)))
}

fn session_digest_card(digest: &SemanticDigest) -> SessionDigestCard {
    SessionDigestCard {
        semantic_digest_id: digest.semantic_digest_id,
        status: digest.status,
        completeness: digest.application.completeness,
        trigger: digest.trigger,
        created_at_us: digest.created_at_us,
        from_watermark: digest.from_watermark,
        to_watermark: digest.to_watermark,
        decision_delta: digest.application.decision_delta.clone(),
        failed_routes: digest.application.failed_routes.clone(),
        outcome_delta: digest.application.outcome_delta.clone(),
        open_loops: digest.application.open_loops.clone(),
        resolved_items: digest.application.resolved_items.clone(),
        progress_delta: digest.application.progress_delta.clone(),
        omissions: digest.application.omissions.clone(),
        selected_direct_refs: digest.selected_direct_refs.clone(),
        // Full narrative approach is fetched on demand via semantic_digest detail;
        // omit it from timeline cards to keep multi-episode pages well inside byte budgets.
        approach: None,
        key_insight: digest.application.key_insight.clone(),
        outcome_score: digest.application.outcome_score,
    }
}
