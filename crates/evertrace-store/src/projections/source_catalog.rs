use super::*;
use evertrace_domain::{
    query::{ExactRecordRef, HumanContentState as State, MemoryScopeSelection as Selection},
    source::{
        SourceCatalogEntry, SourceCatalogQuery, SourceMetadataPage, SourceSelectionBasis as Basis,
    },
};

impl StoreState {
    pub(super) fn source_catalog_entry(
        &self,
        source: &str,
    ) -> Option<(&String, &crate::SessionImportCurrent)> {
        self.session_imports
            .get_key_value(source)
            .filter(|(_, current)| current.source_instance_id.as_deref() == Some(source))
    }

    pub(super) fn source_catalog_current(
        &self,
        source: &str,
    ) -> Result<Option<&crate::SessionImportCurrent>, StoreError> {
        let Some((_, current)) = self.source_catalog_entry(source) else {
            return Ok(None);
        };
        let deletions = product_deletion_ids(&self.deletions, &self.scenario_core);
        Ok(self
            .source_catalog_visible(current, &deletions)?
            .then_some(current))
    }

    fn source_catalog_candidates(
        &self,
        query: &SourceCatalogQuery,
    ) -> impl Iterator<Item = (&String, &crate::SessionImportCurrent)> {
        let exact = query.source_instance_id.as_deref();
        let session = query.session_id.as_deref().filter(|_| exact.is_none());
        let prefix_search = session.is_some_and(|id| id.len() >= 4);
        let range_with_prefix = |pfx: String| {
            self.session_imports
                .range(pfx.clone()..)
                .take_while(move |(key, _)| key.starts_with(&pfx))
        };
        let mut matched = Vec::new();
        if let Some(id) = exact {
            if let Some(entry) = self.source_catalog_entry(id) {
                matched.push(entry);
            }
        } else if let Some(id) = session {
            if prefix_search {
                matched.extend(range_with_prefix(format!("session-agy:{id}")));
                matched.extend(range_with_prefix(format!("session-pi:{id}")));
                matched.extend(range_with_prefix(format!("session-rollout:{id}")));
                matched.extend(
                    range_with_prefix(id.to_owned())
                        .filter(|(_, current)| current.source_instance_id.is_none()),
                );
            } else {
                if let Some(entry) = self.source_catalog_entry(&format!("session-agy:{id}")) {
                    matched.push(entry);
                }
                if let Some(entry) = self.source_catalog_entry(&format!("session-pi:{id}")) {
                    matched.push(entry);
                }
                if let Some(entry) = self
                    .session_imports
                    .get_key_value(id)
                    .filter(|(_, current)| current.source_instance_id.is_none())
                {
                    matched.push(entry);
                }
                matched.extend(range_with_prefix(format!("session-rollout:{id}:")));
            }
            matched.sort_by_key(|(key, _)| key.as_str());
        }
        let scan_all = exact.is_none() && session.is_none();
        matched
            .into_iter()
            .chain(
                self.session_imports
                    .iter()
                    .take(if scan_all { usize::MAX } else { 0 }),
            )
    }

    pub(super) fn source_catalog_visible(
        &self,
        current: &crate::SessionImportCurrent,
        deletions: &ProductDeletionIds,
    ) -> Result<bool, StoreError> {
        self.source_product_visible(
            crate::session_import::current_row(current, PROJECTION_GENERATION)?,
            deletions,
        )
    }

    fn source_product_visible(
        &self,
        row: ObjectRow,
        deletions: &ProductDeletionIds,
    ) -> Result<bool, StoreError> {
        Ok(!filter_product_rows(
            vec![row],
            deletions,
            &self.scope_purges,
            self.repository_closures.values(),
        )?
        .is_empty())
    }

    pub(super) fn source_origin_scope(
        &self,
        current: &crate::SessionImportCurrent,
    ) -> Result<Option<(RepositoryId, WorktreeId)>, StoreError> {
        let Some(snapshot_ref) = current
            .metadata
            .prospective_origin
            .as_ref()
            .and_then(|origin| origin.snapshot_ref)
        else {
            return Ok(None);
        };
        let snapshot = &self
            .worktree_snapshots
            .get(&snapshot_ref)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        let tree = &self
            .worktrees
            .get(&snapshot.worktree_instance_id)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        Ok(Some((
            tree.repository_instance_id,
            tree.worktree_instance_id,
        )))
    }

    fn source_selection(
        &self,
        selection: Selection,
    ) -> Result<(State, Option<ExactRecordRef>), StoreError> {
        let fact = match selection {
            Selection::Repository { repository_id } => {
                self.repositories.get(&repository_id).map(|(value, seq)| {
                    (
                        JournalPayload::RepositoryInstanceRecorded(Box::new(value.clone())),
                        *seq,
                    )
                })
            }
            Selection::Worktree { worktree_id } => {
                self.worktrees.get(&worktree_id).map(|(value, seq)| {
                    (
                        JournalPayload::WorktreeInstanceRecorded(Box::new(value.clone())),
                        *seq,
                    )
                })
            }
            Selection::Task { task_id } => self
                .tasks
                .get(&task_id)
                .map(|(value, seq)| (JournalPayload::TaskRecorded(Box::new(value.clone())), *seq)),
            _ => return Ok((State::Ready, None)),
        };
        let Some((fact, seq)) = fact else {
            return Ok((State::Missing, None));
        };
        if !self.scope_fact_visible(&fact, seq)? {
            return Ok((State::Missing, None));
        }
        let reference = if let JournalPayload::TaskRecorded(task) = fact {
            Some(ExactRecordRef {
                stable_key: task.task_id.to_string(),
                revision_ref: Some(task.revision_id.to_string()),
            })
        } else {
            None
        };
        Ok((State::Ready, reference))
    }

    fn source_catalog_basis(
        &self,
        current: &crate::SessionImportCurrent,
        selection: Selection,
        task_sources: &BTreeSet<String>,
    ) -> Result<Option<Basis>, StoreError> {
        let metadata = &current.metadata;
        let origin = self.source_origin_scope(current)?;
        Ok(match selection {
            Selection::All => Some(Basis::Catalogue),
            Selection::Global => None,
            Selection::Unassigned
                if metadata.resolved_repository_instance_id.is_none()
                    && metadata.resolved_worktree_instance_id.is_none()
                    && origin.is_none() =>
            {
                Some(Basis::Unassigned)
            }
            Selection::Repository { repository_id }
                if metadata.resolved_repository_instance_id == Some(repository_id) =>
            {
                Some(Basis::HistoricalMetadata)
            }
            Selection::Worktree { worktree_id }
                if metadata.resolved_worktree_instance_id == Some(worktree_id) =>
            {
                Some(Basis::HistoricalMetadata)
            }
            Selection::Repository { repository_id }
                if origin.is_some_and(|scope| scope.0 == repository_id) =>
            {
                Some(Basis::ProspectiveOrigin)
            }
            Selection::Worktree { worktree_id }
                if origin.is_some_and(|scope| scope.1 == worktree_id) =>
            {
                Some(Basis::ProspectiveOrigin)
            }
            Selection::Task { .. } if task_sources.contains(&current.source_instance()) => {
                Some(Basis::TaskRequest)
            }
            _ => None,
        })
    }

    fn source_metadata_record(
        &self,
        key: &str,
        current: &crate::SessionImportCurrent,
        selection_basis: Basis,
    ) -> Result<SourceCatalogEntry, StoreError> {
        let job = match self.import_jobs.get(key) {
            Some(ids) if ids.len() > 1 => return Err(StoreError::StoreCorrupt),
            Some(ids) => ids
                .first()
                .map(|id| {
                    self.jobs
                        .get(id)
                        .map(|(job, _)| job)
                        .ok_or(StoreError::StoreCorrupt)
                })
                .transpose()?,
            None => None,
        };
        let instance = current.source_instance();
        let watermark = self
            .source_watermarks
            .get(&instance)
            .and_then(|state| state.revisions.get(&current.metadata.source_revision));
        let metadata = &current.metadata;
        let origin = metadata.prospective_origin.as_ref();
        let origin_scope = self.source_origin_scope(current)?;
        let entry = SourceCatalogEntry {
            key: key.to_owned(),
            session_id: current.session_id.clone(),
            source_instance_id: instance,
            catalog_revision: current.revision,
            source_revision: metadata.source_revision.clone(),
            metadata_state: metadata.metadata_state,
            body_state: current.body_state,
            access_decision: current.access_decision,
            workspace_resolution_kind: metadata.workspace_resolution_kind,
            resolved_repository_id: metadata.resolved_repository_instance_id,
            resolved_worktree_id: metadata.resolved_worktree_instance_id,
            prospective_repository_id: origin_scope.map(|scope| scope.0),
            prospective_worktree_id: origin_scope.map(|scope| scope.1),
            selection_basis,
            repository_read_restrictions: metadata.repository_read_restrictions.clone(),
            workspace_hint: metadata.workspace_hint.clone(),
            title: metadata.title.clone(),
            is_subagent: metadata.is_subagent,
            source_format: metadata.source_format.clone(),
            started_at_us: metadata.started_at_us,
            ended_at_us: metadata.ended_at_us,
            file_size: metadata.file_size,
            file_mtime_us: (metadata.file_mtime_us > 0).then_some(metadata.file_mtime_us),
            observed_end: origin.map(|v| v.observed_end),
            record_start: origin.and_then(|v| v.record_start),
            origin_closed: origin.map(|v| v.closed),
            archived_through: watermark.map(|v| v.source_sequence),
            earlier_through: watermark
                .and_then(|v| v.earlier_prefix.as_ref().map(|p| p.through_byte)),
            job_id: job.map(|v| v.job_id),
            job_state: job.map(|v| format!("{:?}", v.state)),
        };
        if !entry.validate() {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(entry)
    }

    pub(crate) fn source_metadata(
        &self,
        query: &SourceCatalogQuery,
        after: Option<&str>,
        limit: u16,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<SourceMetadataPage>, StoreError> {
        use evertrace_domain::query::MetadataReadOutcome as O;
        query.validate().map_err(|_| StoreError::InvalidInput)?;
        if !(1..=64).contains(&limit) {
            return Err(StoreError::InvalidInput);
        }
        let check = || -> Result<bool, StoreError> {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            Ok(std::time::Instant::now() < deadline)
        };
        let (state, selection_ref) = self.source_selection(query.selection)?;
        let mut page = SourceMetadataPage {
            query: query.clone(),
            records: Vec::new(),
            state,
            selection_ref,
            matching_count: None,
            next: None,
        };
        if page.state != State::Ready {
            return Ok(O::Page(Box::new(page)));
        }
        let mut task_sources = BTreeSet::new();
        if let Selection::Task { task_id } = query.selection {
            let mut bytes = 0;
            for reference in &self
                .tasks
                .get(&task_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0
                .request_root_refs
            {
                if !check()? {
                    return Ok(O::TooLarge);
                }
                let Some((row, id)) = self.directory_source_root(reference)? else {
                    page.clear(State::Unavailable);
                    return Ok(O::Page(Box::new(page)));
                };
                bytes += row.payload_json.as_ref().map_or(0, |value| value.len()) as u64;
                if bytes > READ_DEPENDENCY_BYTES {
                    return Ok(O::TooLarge);
                }
                let observation = &self
                    .source_observations
                    .get(&id)
                    .ok_or(StoreError::StoreCorrupt)?
                    .0;
                task_sources.insert(observation.source_instance_id.as_str().to_owned());
            }
        }
        let hide_subagents = !query.include_subagents
            && query.session_id.is_none()
            && query.source_instance_id.is_none();
        let filter_imported =
            query.imported_only && query.session_id.is_none() && query.source_instance_id.is_none();
        let parsed_after = after
            .map(|cursor| {
                let (ts, key) = cursor.split_once(':').ok_or(StoreError::InvalidInput)?;
                let updated_at_us = ts.parse::<i64>().map_err(|_| StoreError::InvalidInput)?;
                if key.is_empty() {
                    return Err(StoreError::InvalidInput);
                }
                Ok((updated_at_us, key))
            })
            .transpose()?;
        let is_imported_or_tracking = |current: &crate::SessionImportCurrent| {
            matches!(
                current.body_state,
                crate::SessionBodyState::Imported
                    | crate::SessionBodyState::Partial
                    | crate::SessionBodyState::Queued
                    | crate::SessionBodyState::Importing
                    | crate::SessionBodyState::SourceReplaced
            ) || current
                .metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| !origin.closed)
        };
        let catalogue_matches = |current: &crate::SessionImportCurrent| {
            !current.metadata.source_missing
                && (!hide_subagents || !current.metadata.is_subagent)
                && (!filter_imported || is_imported_or_tracking(current))
                && query.session_id.as_ref().is_none_or(|id| {
                    current.session_id == *id
                        || (id.len() >= 4 && current.session_id.starts_with(id.as_str()))
                })
                && query
                    .source_instance_id
                    .as_ref()
                    .is_none_or(|id| id == &current.source_instance())
                && (!query.unassigned_only
                    || (current.metadata.resolved_repository_instance_id.is_none()
                        && current.metadata.resolved_worktree_instance_id.is_none()))
        };
        let deletions = product_deletion_ids(&self.deletions, &self.scenario_core);
        let unassigned = query.selection == Selection::Unassigned;
        let mut retained_matches = 0;
        let mut matched_entries = Vec::new();
        for (key, current) in self.source_catalog_candidates(query) {
            if !check()? {
                return Ok(O::TooLarge);
            }
            if !catalogue_matches(current) {
                continue;
            }
            let direct = self.source_catalog_basis(current, query.selection, &task_sources)?;
            let needs_retained = match query.selection {
                Selection::All | Selection::Global => false,
                Selection::Unassigned => direct.is_some(),
                _ => direct.is_none(),
            };
            let mut retained = false;
            if needs_retained {
                let source = current.source_instance();
                let prefix = format!("{source}@");
                'source_records: for (_, ranges) in self
                    .source_ranges_ref()
                    .range(prefix.clone()..)
                    .take_while(|(key, _)| key.starts_with(&prefix))
                {
                    let all_ids = ranges
                        .receipt_ids
                        .values()
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>();
                    for chunk in all_ids.chunks(256) {
                        if !check()? {
                            return Ok(O::TooLarge);
                        }
                        let receipts = self.source_receipts.get_many(chunk)?;
                        let mut matched_obs = Vec::new();
                        for id in chunk {
                            let receipt = &receipts.get(id).ok_or(StoreError::StoreCorrupt)?.0;
                            if receipt.source_instance_id.as_str() != source {
                                continue;
                            }
                            let matches = match query.selection {
                                Selection::Task { task_id } => receipt.task_id == Some(task_id),
                                Selection::Repository { repository_id } => {
                                    receipt.repository_instance_id == Some(repository_id)
                                }
                                Selection::Worktree { worktree_id } => {
                                    receipt.worktree_instance_id == Some(worktree_id)
                                }
                                Selection::Unassigned => {
                                    receipt.repository_instance_id.is_some()
                                        || receipt.worktree_instance_id.is_some()
                                }
                                _ => false,
                            };
                            if matches {
                                matched_obs.push(receipt.source_observation_id);
                            }
                        }
                        if matched_obs.is_empty() {
                            continue;
                        }
                        let observations = self.source_observations.get_many(&matched_obs)?;
                        for obs_id in matched_obs {
                            let (observation, seq) =
                                observations.get(&obs_id).ok_or(StoreError::StoreCorrupt)?;
                            if self.source_product_visible(
                                source_observation_row(observation, *seq)?,
                                &deletions,
                            )? {
                                retained = true;
                                retained_matches += 1;
                                if retained_matches > READ_DEPENDENCY_LIMIT {
                                    return Ok(O::TooLarge);
                                }
                                break 'source_records;
                            }
                        }
                    }
                }
            }
            let basis = if unassigned {
                if retained { None } else { direct }
            } else {
                direct.or_else(|| retained.then_some(Basis::RetainedRecord))
            };
            let Some(basis) = basis else { continue };
            if !self.source_catalog_visible(current, &deletions)? {
                continue;
            }
            let updated_at_us = current
                .metadata
                .ended_at_us
                .into_iter()
                .chain(
                    (current.metadata.file_mtime_us > 0).then_some(current.metadata.file_mtime_us),
                )
                .max()
                .or(current.metadata.started_at_us)
                .unwrap_or(0);
            matched_entries.push((updated_at_us, key, current, basis));
        }
        matched_entries
            .sort_unstable_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
        let matching_count =
            u64::try_from(matched_entries.len()).map_err(|_| StoreError::StoreCorrupt)?;
        let mut cursor_visible = parsed_after.is_none();
        let mut selected = Vec::with_capacity(usize::from(limit) + 1);
        for (updated_at_us, key, current, basis) in matched_entries {
            if let Some((after_ts, after_key)) = parsed_after {
                if updated_at_us == after_ts && key.as_str() == after_key {
                    cursor_visible = true;
                    continue;
                }
                if updated_at_us > after_ts
                    || (updated_at_us == after_ts && key.as_str() <= after_key)
                {
                    continue;
                }
            }
            selected.push((updated_at_us, key, current, basis));
            if cursor_visible && selected.len() > usize::from(limit) {
                break;
            }
        }
        if !cursor_visible {
            return Err(StoreError::InvalidInput);
        }
        if selected.len() > usize::from(limit) {
            selected.truncate(usize::from(limit));
            page.next = selected
                .last()
                .map(|(updated_at_us, key, _, _)| format!("{updated_at_us}:{key}"));
        }
        for (_, key, current, basis) in selected {
            if !check()? {
                return Ok(O::TooLarge);
            }
            page.records
                .push(self.source_metadata_record(key, current, basis)?);
        }
        page.matching_count = Some(matching_count);
        Ok(O::Page(Box::new(page)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MetadataState, SessionBodyState, SessionImportCurrent, SessionMetadata,
        WorkspaceResolutionKind,
    };
    use evertrace_domain::evidence::SourceRevision;
    use std::sync::atomic::AtomicBool;

    fn sample_session(
        session_id: &str,
        source_instance: &str,
        title: Option<&str>,
        is_subagent: bool,
    ) -> SessionImportCurrent {
        SessionImportCurrent {
            session_id: session_id.into(),
            source_instance_id: Some(source_instance.into()),
            revision: 1,
            metadata: SessionMetadata {
                source_path: format!("{session_id}/transcript.jsonl"),
                source_format: "agy_transcript_jsonl_v1".into(),
                started_at_us: Some(1_000),
                ended_at_us: None,
                host: Some("agy".into()),
                model_profile: None,
                title: title.map(ToOwned::to_owned),
                is_subagent,
                source_missing: false,
                workspace_hint: Some("/work/EverTrace".into()),
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: WorkspaceResolutionKind::NonRepository,
                resolved_repository_instance_id: None,
                resolved_worktree_instance_id: None,
                repository_read_restrictions: None,
                prospective_origin: None,
                file_size: 128,
                file_mtime_us: 1_000,
                source_fingerprint: evertrace_capture::CasDigest::for_protected_bytes(
                    source_instance.as_bytes(),
                )
                .to_string(),
                source_revision: SourceRevision::parse("rev-1").unwrap(),
                parser_version: crate::SESSION_METADATA_PARSER_VERSION,
                metadata_state: MetadataState::Indexed,
            },
            access_decision: None,
            body_state: SessionBodyState::NotImported,
            source_event_seq: 1,
        }
    }

    #[test]
    fn source_metadata_hides_subagents_by_default_and_allows_toggle_or_exact_lookup() {
        let mut state = StoreState::default();
        let main = sample_session(
            "sess-main",
            "session-agy:sess-main",
            Some("Main Title"),
            false,
        );
        let sub = sample_session(
            "sess-sub",
            "session-agy:sess-sub",
            Some("Main Title · browser"),
            true,
        );
        state.session_imports.insert(main.source_instance(), main);
        state.session_imports.insert(sub.source_instance(), sub);

        let cancel = AtomicBool::new(false);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        let default_query = SourceCatalogQuery::default();
        let evertrace_domain::query::MetadataReadOutcome::Page(default_page) = state
            .source_metadata(&default_query, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected page");
        };
        assert_eq!(default_page.matching_count, Some(1));
        assert_eq!(default_page.records.len(), 1);
        assert_eq!(default_page.records[0].session_id, "sess-main");
        assert_eq!(default_page.records[0].title.as_deref(), Some("Main Title"));
        assert_eq!(default_page.records[0].file_mtime_us, Some(1_000));
        assert!(!default_page.records[0].is_subagent);

        let with_sub_query = SourceCatalogQuery {
            include_subagents: true,
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(all_page) = state
            .source_metadata(&with_sub_query, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected page");
        };
        assert_eq!(all_page.matching_count, Some(2));
        assert_eq!(all_page.records.len(), 2);
        assert!(
            all_page
                .records
                .iter()
                .any(|r| r.is_subagent && r.title.as_deref() == Some("Main Title · browser"))
        );

        let exact_sub_query = SourceCatalogQuery {
            session_id: Some("sess-sub".into()),
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(exact_page) = state
            .source_metadata(&exact_sub_query, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected page");
        };
        assert_eq!(exact_page.matching_count, Some(1));
        assert_eq!(exact_page.records.len(), 1);
        assert_eq!(exact_page.records[0].session_id, "sess-sub");
    }

    #[test]
    fn source_metadata_sorts_by_updated_desc_paginates_and_filters_imported_only() {
        let mut state = StoreState::default();
        let mut oldest = sample_session("sess-a", "session-agy:sess-a", Some("Oldest"), false);
        oldest.metadata.file_mtime_us = 1_000;
        let mut middle = sample_session("sess-b", "session-agy:sess-b", Some("Middle"), false);
        middle.metadata.file_mtime_us = 2_000;
        middle.access_decision = Some(crate::SessionAccessDecision::Approved);
        middle.body_state = SessionBodyState::Imported;
        let mut newest = sample_session("sess-c", "session-agy:sess-c", Some("Newest"), false);
        newest.metadata.file_mtime_us = 3_000;
        for item in [oldest, middle, newest] {
            state.session_imports.insert(item.source_instance(), item);
        }

        let cancel = AtomicBool::new(false);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let evertrace_domain::query::MetadataReadOutcome::Page(page1) = state
            .source_metadata(&SourceCatalogQuery::default(), None, 2, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected page1");
        };
        assert!(page1.validate());
        assert_eq!(page1.matching_count, Some(3));
        assert_eq!(
            page1
                .records
                .iter()
                .map(|r| r.session_id.as_str())
                .collect::<Vec<_>>(),
            vec!["sess-c", "sess-b"]
        );
        let cursor = page1.next.as_deref().expect("next cursor");
        let evertrace_domain::query::MetadataReadOutcome::Page(page2) = state
            .source_metadata(
                &SourceCatalogQuery::default(),
                Some(cursor),
                2,
                &cancel,
                deadline,
            )
            .unwrap()
        else {
            panic!("expected page2");
        };
        assert!(page2.validate());
        assert_eq!(
            page2
                .records
                .iter()
                .map(|r| r.session_id.as_str())
                .collect::<Vec<_>>(),
            vec!["sess-a"]
        );
        assert!(page2.next.is_none());

        let imported_query = SourceCatalogQuery {
            imported_only: true,
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(imported_page) = state
            .source_metadata(&imported_query, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected imported page");
        };
        assert!(imported_page.validate());
        assert_eq!(imported_page.matching_count, Some(1));
        assert_eq!(imported_page.records[0].session_id, "sess-b");

        // 4+ char prefix matches session IDs across hosts; shorter prefixes require exact match.
        let prefix_query = SourceCatalogQuery {
            session_id: Some("sess-".into()),
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(prefix_page) = state
            .source_metadata(&prefix_query, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected prefix page");
        };
        assert!(prefix_page.validate());
        assert_eq!(prefix_page.matching_count, Some(3));

        let short_prefix = SourceCatalogQuery {
            session_id: Some("ses".into()),
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(short_page) = state
            .source_metadata(&short_prefix, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected short prefix page");
        };
        assert_eq!(short_page.matching_count, Some(0));

        // Sources whose backing file was deleted are hidden from listing, counts, and exact lookup
        // regardless of import state, while remaining readable via source_catalog_visible.
        state
            .session_imports
            .get_mut("session-agy:sess-b")
            .unwrap()
            .metadata
            .source_missing = true;
        let evertrace_domain::query::MetadataReadOutcome::Page(after_delete) = state
            .source_metadata(&SourceCatalogQuery::default(), None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected page after delete");
        };
        assert_eq!(after_delete.matching_count, Some(2));
        assert!(
            after_delete
                .records
                .iter()
                .all(|r| r.session_id != "sess-b")
        );
        let exact_deleted = SourceCatalogQuery {
            session_id: Some("sess-b".into()),
            ..SourceCatalogQuery::default()
        };
        let evertrace_domain::query::MetadataReadOutcome::Page(exact_deleted_page) = state
            .source_metadata(&exact_deleted, None, 16, &cancel, deadline)
            .unwrap()
        else {
            panic!("expected exact deleted page");
        };
        assert_eq!(exact_deleted_page.matching_count, Some(0));
        assert!(exact_deleted_page.records.is_empty());
        assert!(
            state
                .source_catalog_current("session-agy:sess-b")
                .unwrap()
                .is_some()
        );
    }
}
