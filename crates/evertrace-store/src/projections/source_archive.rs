use super::*;
use evertrace_domain::{query::HumanContentState, source::*};
use std::ops::Bound::{Excluded, Included, Unbounded};

const ARCHIVE_GAP_LOOKAHEAD: usize = 32;

/// Native-only authorization inputs; source receipt text/payloads never enter a metadata batch.
#[derive(Debug)]
pub struct SourceArchiveMetadataContext {
    pub page: SourceArchiveMetadataPage,
    pub scope_rows: Vec<ObjectRow>,
    pub references: Vec<ObjectRow>,
}

impl StoreState {
    fn source_archive_progress(
        &self,
        current: &crate::SessionImportCurrent,
        instance: &SourceInstanceId,
        revision: &SourceRevision,
    ) -> SourceArchiveProgress {
        let metadata = &current.metadata;
        let selected_current = &metadata.source_revision == revision;
        let watermark = self
            .source_watermarks
            .get(instance.as_str())
            .and_then(|state| state.revisions.get(revision));
        let earlier = watermark.and_then(|value| value.earlier_prefix.as_ref());
        let origin = metadata
            .prospective_origin
            .as_ref()
            .filter(|_| selected_current);
        SourceArchiveProgress {
            catalog_source_revision: metadata.source_revision.clone(),
            observed_file_bytes: selected_current.then_some(metadata.file_size),
            metadata_state: selected_current.then_some(metadata.metadata_state),
            body_state: selected_current.then_some(current.body_state),
            observed_end: origin.map(|value| value.observed_end),
            record_start: origin.and_then(|value| value.record_start),
            origin_closed: origin.map(|value| value.closed),
            confirmed_through: watermark.map(|value| value.source_sequence),
            earlier_fence: earlier.map(|value| value.fence_byte),
            earlier_through: earlier.map(|value| value.through_byte),
            forward_commitment: watermark
                .is_some_and(|value| value.confirmed_prefix_digest.is_some()),
            earlier_commitment: earlier.is_some_and(|value| value.digest.is_some()),
            replacement_recorded: self
                .source_watermarks
                .get(instance.as_str())
                .is_some_and(|state| state.revision_admissions.contains_key(revision)),
            capture_gaps: None,
        }
    }

    pub(crate) fn source_archive_metadata(
        &self,
        query: &SourceArchiveQuery,
        after: Option<&SourceArchivePosition>,
        limit: u16,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<SourceArchiveMetadataContext>,
        StoreError,
    > {
        use evertrace_domain::query::MetadataReadOutcome as O;
        query.validate().map_err(|_| StoreError::InvalidInput)?;
        if !(1..=32).contains(&limit) || after.is_some_and(|v| !v.validate_for(query)) {
            return Err(StoreError::InvalidInput);
        }
        let entries = match query {
            SourceArchiveQuery::Revisions { .. } => SourceArchiveMetadataEntries::Revisions {
                revisions: Vec::new(),
            },
            SourceArchiveQuery::Records { .. } => SourceArchiveMetadataEntries::Records {
                records: Vec::new(),
            },
        };
        let mut context = SourceArchiveMetadataContext {
            page: SourceArchiveMetadataPage {
                query: query.clone(),
                state: HumanContentState::Missing,
                entries,
                progress: None,
                matching_count: None,
                next: None,
            },
            scope_rows: Vec::new(),
            references: Vec::new(),
        };
        let check = || {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                Err(StoreError::Io)
            } else {
                Ok(())
            }
        };
        check()?;
        let Some(current) = self.source_catalog_current(query.source())? else {
            return Ok(O::Page(Box::new(context)));
        };
        match query {
            SourceArchiveQuery::Revisions { source_instance_id } => {
                let Some(source) = self.source_watermarks.get(source_instance_id) else {
                    return Ok(O::Page(Box::new(context)));
                };
                let after_rev = match after {
                    None => None,
                    Some(SourceArchivePosition::Revision { revision })
                        if source.revisions.contains_key(revision) =>
                    {
                        Some(revision)
                    }
                    Some(_) => return Err(StoreError::InvalidInput),
                };
                let mut ordered = source
                    .revisions
                    .iter()
                    .map(|(revision, watermark)| {
                        (
                            *revision == current.metadata.source_revision,
                            source
                                .revision_admissions
                                .get(revision)
                                .copied()
                                .unwrap_or(0),
                            watermark.source_sequence,
                            revision,
                        )
                    })
                    .collect::<Vec<_>>();
                ordered.sort_unstable_by(|left, right| {
                    right
                        .0
                        .cmp(&left.0)
                        .then_with(|| right.1.cmp(&left.1))
                        .then_with(|| right.2.cmp(&left.2))
                        .then_with(|| right.3.cmp(left.3))
                });
                let start = after_rev.map_or(0, |target| {
                    ordered
                        .iter()
                        .position(|(_, _, _, item)| *item == target)
                        .map_or(ordered.len(), |idx| idx + 1)
                });
                let mut selected = Vec::new();
                for (_, _, _, revision) in
                    ordered.into_iter().skip(start).take(usize::from(limit) + 1)
                {
                    check()?;
                    if std::time::Instant::now() >= deadline {
                        return Ok(O::TooLarge);
                    }
                    selected.push(revision.clone());
                }
                if selected.len() > usize::from(limit) {
                    selected.truncate(usize::from(limit));
                    context.page.next = selected
                        .last()
                        .cloned()
                        .map(|revision| SourceArchivePosition::Revision { revision });
                }
                context.page.state = HumanContentState::Ready;
                context.page.matching_count = Some(source.revisions.len() as u64);
                context.page.entries = SourceArchiveMetadataEntries::Revisions {
                    revisions: selected,
                };
            }
            SourceArchiveQuery::Records {
                source_instance_id,
                source_revision,
                from_sequence,
                until_sequence,
            } => {
                let instance = SourceInstanceId::parse(source_instance_id.clone())
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let Some(known) = self
                    .source_ranges_ref()
                    .get(&source_revision_ref(&instance, source_revision))
                else {
                    return Ok(O::Page(Box::new(context)));
                };
                context.page.progress =
                    Some(self.source_archive_progress(current, &instance, source_revision));
                if let Some(SourceArchivePosition::Record { sequence, receipt }) = after
                    && !known
                        .receipt_ids
                        .get(sequence)
                        .is_some_and(|ids| ids.contains(receipt))
                {
                    return Err(StoreError::InvalidInput);
                }
                let mut records = Vec::new();
                let mut count = 0_u64;
                let mut scopes = BTreeMap::new();
                let lookup = CandidateSourceLookup::Current {
                    observations: &self.source_observations,
                    receipts: &self.source_receipts,
                    surfaces: &self.evidence_surfaces,
                };
                let bounds = (
                    from_sequence.map_or(Unbounded, Included),
                    until_sequence.map_or(Unbounded, Excluded),
                );
                let deletions = product_deletion_ids(&self.deletions, &self.scenario_core);
                let has_source_suppressions = self.has_source_suppressions();
                let has_scope_purges = !self.has_no_scope_purges();
                let visible = |observation: &SourceObservation, seq| {
                    if !has_scope_purges {
                        return Ok(true);
                    }
                    filter_product_rows(
                        vec![source_observation_row(observation, seq)?],
                        &deletions,
                        &self.scope_purges,
                        self.repository_closures.values(),
                    )
                    .map(|rows| !rows.is_empty())
                };
                let load_verified_pair = |sequence: u64,
                                          id: &SourceReceiptId|
                 -> Result<
                    (
                        std::sync::Arc<SourceReceipt>,
                        u64,
                        std::sync::Arc<SourceObservation>,
                        u64,
                    ),
                    StoreError,
                > {
                    let (receipt, receipt_seq) = self
                        .source_receipts
                        .get(id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    let (observation, obs_seq) = self
                        .source_observations
                        .get(&receipt.source_observation_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if receipt.source_instance_id.as_str() != source_instance_id
                        || &receipt.source_revision != source_revision
                        || receipt.source_sequence != sequence
                        || observation.source_receipt_ref != *id
                        || observation.source_instance_id != receipt.source_instance_id
                        || observation.source_revision != receipt.source_revision
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    Ok((receipt, receipt_seq, observation, obs_seq))
                };
                let build_metadata = |receipt: &SourceReceipt,
                                      observation: &SourceObservation|
                 -> Result<SourceRecordMetadata, StoreError> {
                    let suppressed = if has_source_suppressions {
                        source_suppressed(
                            self.deletions.events(),
                            lookup
                                .suppression_refs(receipt.source_observation_id)?
                                .as_ref(),
                        )
                    } else {
                        false
                    };
                    SourceRecordMetadata::from_records(receipt, observation, suppressed)
                        .ok_or(StoreError::StoreCorrupt)
                };
                if !has_scope_purges {
                    let cache_key = (
                        source_revision_ref(&instance, source_revision),
                        *from_sequence,
                        *until_sequence,
                        self.source_receipts.version(),
                    );
                    let cached_scopes = if self.source_receipts.has_empty_overlay() {
                        self.source_receipts
                            .backing()
                            .and_then(|backing| backing.get_cached_archive_scopes(&cache_key))
                    } else {
                        None
                    };
                    let (matched_count, found_scopes) = if let Some(hit) = cached_scopes {
                        hit
                    } else {
                        let mut range_ids = Vec::new();
                        for (step, (_, ids)) in known.receipt_ids.range(bounds).enumerate() {
                            if step % 4096 == 0 {
                                check()?;
                                if std::time::Instant::now() >= deadline {
                                    return Ok(O::TooLarge);
                                }
                            }
                            range_ids.extend(ids.iter().copied());
                        }
                        match self.source_receipts.distinct_scopes_for_ids(
                            &range_ids,
                            READ_DEPENDENCY_LIMIT,
                            cancelled,
                            deadline,
                        )? {
                            crate::cold_facts::DistinctReceiptScopes::TooLarge => {
                                return Ok(O::TooLarge);
                            }
                            crate::cold_facts::DistinctReceiptScopes::Ready {
                                matched_count,
                                scopes: found_scopes,
                            } => {
                                if matched_count != range_ids.len() as u64 {
                                    return Err(StoreError::StoreCorrupt);
                                }
                                if self.source_receipts.has_empty_overlay()
                                    && let Some(backing) = self.source_receipts.backing()
                                {
                                    backing.put_cached_archive_scopes(
                                        cache_key,
                                        (matched_count, found_scopes.clone()),
                                    );
                                }
                                (matched_count, found_scopes)
                            }
                        }
                    };
                    count = matched_count;
                    for entry in found_scopes {
                        let scope_key = (entry.repository_id, entry.task_id, entry.worktree_id);
                        scopes.insert(
                            scope_key,
                            source_receipt_reference_row(
                                entry.receipt_id,
                                entry.repository_id,
                                entry.worktree_id,
                                entry.task_id,
                                entry.session_id,
                                entry.seq,
                            ),
                        );
                    }
                    let page_start = match (from_sequence, after) {
                        (
                            Some(from),
                            Some(SourceArchivePosition::Record { sequence: prev, .. }),
                        ) => Included((*from).max(*prev)),
                        (None, Some(SourceArchivePosition::Record { sequence: prev, .. })) => {
                            Included(*prev)
                        }
                        (Some(from), _) => Included(*from),
                        (None, _) => Unbounded,
                    };
                    let page_end = until_sequence.map_or(Unbounded, Excluded);
                    let range_valid = match (page_start, page_end) {
                        (Included(s), Excluded(u)) => s < u,
                        _ => true,
                    };
                    if range_valid {
                        'page: for (sequence, ids) in
                            known.receipt_ids.range((page_start, page_end))
                        {
                            for id in ids {
                                check()?;
                                if std::time::Instant::now() >= deadline {
                                    return Ok(O::TooLarge);
                                }
                                let is_after = match after {
                                    Some(SourceArchivePosition::Record {
                                        sequence: previous,
                                        receipt,
                                    }) => (sequence, id) > (previous, receipt),
                                    _ => true,
                                };
                                if !is_after {
                                    continue;
                                }
                                let (receipt, _, observation, _) =
                                    load_verified_pair(*sequence, id)?;
                                records
                                    .push(build_metadata(receipt.as_ref(), observation.as_ref())?);
                                if records.len() > usize::from(limit) {
                                    break 'page;
                                }
                            }
                        }
                    }
                } else {
                    let mut scanned = 0_usize;
                    for (sequence, ids) in known.receipt_ids.range(bounds) {
                        for id in ids {
                            if scanned % 256 == 0 {
                                check()?;
                                if std::time::Instant::now() >= deadline {
                                    return Ok(O::TooLarge);
                                }
                            }
                            scanned += 1;
                            let (receipt, receipt_seq, observation, seq) =
                                load_verified_pair(*sequence, id)?;
                            if !visible(&observation, seq)? {
                                continue;
                            }
                            count = count.checked_add(1).ok_or(StoreError::StoreCorrupt)?;
                            let scope_key = (
                                receipt.repository_instance_id,
                                receipt.task_id,
                                receipt.worktree_instance_id,
                            );
                            if let std::collections::btree_map::Entry::Vacant(slot) =
                                scopes.entry(scope_key)
                            {
                                let reference = evidence_object_row_fields(
                                    source_receipt_parts(receipt.as_ref()).0,
                                    receipt_seq,
                                );
                                slot.insert(reference);
                                if scopes.len() >= READ_DEPENDENCY_LIMIT {
                                    return Ok(O::TooLarge);
                                }
                            }
                            let is_after = match after {
                                Some(SourceArchivePosition::Record {
                                    sequence: previous,
                                    receipt,
                                }) => (sequence, id) > (previous, receipt),
                                _ => true,
                            };
                            if !is_after || records.len() > usize::from(limit) {
                                continue;
                            }
                            records.push(build_metadata(receipt.as_ref(), observation.as_ref())?);
                        }
                    }
                }
                if records.len() > usize::from(limit) {
                    records.truncate(usize::from(limit));
                    context.page.next =
                        records.last().map(|record| SourceArchivePosition::Record {
                            sequence: record.sequence,
                            receipt: record.receipt_id,
                        });
                }
                if scopes.is_empty() {
                    let Some(id) = known.receipt_ids.values().find_map(|ids| ids.first()) else {
                        return Ok(O::Page(Box::new(context)));
                    };
                    let (receipt, receipt_seq) = self
                        .source_receipts
                        .get(id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    let (observation, seq) = self
                        .source_observations
                        .get(&receipt.source_observation_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if has_scope_purges && !visible(&observation, seq)? {
                        return Ok(O::Page(Box::new(context)));
                    }
                    let scope_key = (
                        receipt.repository_instance_id,
                        receipt.task_id,
                        receipt.worktree_instance_id,
                    );
                    let reference = evidence_object_row_fields(
                        source_receipt_parts(receipt.as_ref()).0,
                        receipt_seq,
                    );
                    scopes.insert(scope_key, reference);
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
                for reference in scopes.values() {
                    check()?;
                    if std::time::Instant::now() >= deadline {
                        return Ok(O::TooLarge);
                    }
                    if let Some(id) = &reference.task_id {
                        let (task, seq) = self
                            .tasks
                            .get(&id.parse().map_err(|_| StoreError::StoreCorrupt)?)
                            .ok_or(StoreError::StoreCorrupt)?;
                        let row = self
                            .scope_fact_row(
                                &JournalPayload::TaskRecorded(Box::new(task.clone())),
                                *seq,
                            )?
                            .ok_or(StoreError::StoreCorrupt)?;
                        if !insert_scope(row) {
                            return Ok(O::TooLarge);
                        }
                    }
                    if let Some(id) = &reference.worktree_id {
                        let (tree, seq) = self
                            .worktrees
                            .get(&id.parse().map_err(|_| StoreError::StoreCorrupt)?)
                            .ok_or(StoreError::StoreCorrupt)?;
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
                if from_sequence.is_none()
                    && until_sequence.is_none()
                    && source_revision == &current.metadata.source_revision
                    && current.source_instance_id.is_some()
                {
                    let prefix = format!(
                        "gap:session-import-{source_instance_id}-{}-",
                        source_revision.as_str()
                    );
                    let session_source = format!("session:{}", current.session_id);
                    let mut observed = [false; 2];
                    for (id, (gap, _)) in self
                        .capture_gaps
                        .range(prefix.clone()..)
                        .take_while(|(key, _)| key.starts_with(&prefix))
                        .take(ARCHIVE_GAP_LOOKAHEAD)
                    {
                        check()?;
                        if std::time::Instant::now() >= deadline {
                            return Ok(O::TooLarge);
                        }
                        let Some((start, end)) = id
                            .strip_prefix(&prefix)
                            .and_then(|suffix| suffix.split_once('-'))
                        else {
                            continue;
                        };
                        let (Some(start), Some(end)) =
                            (canonical_coordinate(start), canonical_coordinate(end))
                        else {
                            continue;
                        };
                        if gap.source_ref == session_source
                            && gap.session_ref == current.session_id
                            && gap.provenance == evertrace_domain::evidence::ReconciliationProvenance::EmergencyMarker
                            && end <= current.metadata.file_size
                            && end.checked_sub(start).and_then(|length| length.checked_sub(1)) == Some(gap.attempted_bytes)
                        {
                            observed[usize::from(gap.reconciled)] = true;
                            if observed == [true, true] {
                                break;
                            }
                        }
                    }
                    if let Some(progress) = context.page.progress.as_mut() {
                        progress.capture_gaps = match observed {
                            [true, true] => Some(SourceArchiveCaptureGaps::Both),
                            [true, false] => Some(SourceArchiveCaptureGaps::Unresolved),
                            [false, true] => Some(SourceArchiveCaptureGaps::Reconciled),
                            [false, false] => None,
                        };
                    }
                }
                context.scope_rows = scope_rows.into_values().collect();
                context.references = scopes.into_values().collect();
                context.page.state = HumanContentState::Ready;
                context.page.matching_count = Some(count);
                context.page.entries = SourceArchiveMetadataEntries::Records { records };
            }
        }
        Ok(O::Page(Box::new(context)))
    }
}

fn canonical_coordinate(value: &str) -> Option<u64> {
    let number = value.parse::<u64>().ok()?;
    (number.to_string() == value).then_some(number)
}
