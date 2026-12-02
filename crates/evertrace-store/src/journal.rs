use std::collections::BTreeMap;

use evertrace_domain::ids::CommandId;

use crate::command::{
    EventScope, JournalCommand, JournalEventDraft, JournalPayload, ObjectFamily, PreparedCommand,
    PreparedEvent, RecordClass, SourceKind, StoreError, prepare_command,
    recall_retirement_body_len,
};

pub const JOURNAL_TABLE: &str = "evertrace_journal";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalRow {
    pub event_id: String,
    pub command_id: CommandId,
    pub command_hash: [u8; 32],
    pub ordinal: u16,
    pub command_event_count: u16,
    pub seq: u64,
    pub event_type: String,
    pub record_class: RecordClass,
    pub object_family: Option<ObjectFamily>,
    pub object_id: Option<String>,
    pub revision_id: Option<String>,
    pub scope: EventScope,
    pub occurred_at_us: i64,
    pub ingested_at_us: i64,
    pub source_kind: SourceKind,
    pub source_ref_json: Option<String>,
    pub payload_schema: u16,
    pub payload_json: String,
    pub content_hash: [u8; 32],
    pub causation_id: Option<String>,
    pub correlation_id: Option<String>,
    pub effective_config_hash: [u8; 32],
    pub algorithm_revision: String,
}

impl JournalRow {
    pub fn payload(&self) -> Result<JournalPayload, StoreError> {
        let payload: JournalPayload =
            serde_json::from_str(&self.payload_json).map_err(|_| StoreError::StoreCorrupt)?;
        if self.payload_schema != payload.payload_schema() {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(payload)
    }

    pub(crate) fn draft(&self) -> Result<JournalEventDraft, StoreError> {
        if self.object_family.is_some()
            || self.object_id.is_some()
            || self.revision_id.is_some()
            || self.source_ref_json.is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(JournalEventDraft {
            occurred_at_us: self.occurred_at_us,
            source_kind: self.source_kind,
            scope: self.scope.clone(),
            causation_id: self.causation_id.clone(),
            correlation_id: self.correlation_id.clone(),
            effective_config_hash: self.effective_config_hash,
            algorithm_revision: self.algorithm_revision.clone(),
            payload: self.payload()?,
        })
    }
}

pub(crate) fn validate_journal_rows(rows: &[JournalRow]) -> Result<(), StoreError> {
    let mut ordered = rows.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|row| row.seq);
    for pair in ordered.windows(2) {
        if pair[0].seq >= pair[1].seq {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let mut commands: BTreeMap<CommandId, Vec<&JournalRow>> = BTreeMap::new();
    for row in rows {
        commands.entry(row.command_id).or_default().push(row);
    }
    for command_rows in commands.into_values() {
        validate_complete_command_refs(command_rows)?;
    }
    Ok(())
}

pub(crate) fn validate_complete_command(rows: &[JournalRow]) -> Result<(), StoreError> {
    validate_complete_command_refs(rows.iter().collect()).map(|_| ())
}

fn validate_complete_command_refs(
    mut ordered: Vec<&JournalRow>,
) -> Result<Vec<&JournalRow>, StoreError> {
    if ordered.is_empty() {
        return Err(StoreError::StoreCorrupt);
    }
    let expected_count = ordered[0].command_event_count;
    if expected_count == 0 || ordered.len() != usize::from(expected_count) {
        return Err(StoreError::StoreCorrupt);
    }
    let command_id = ordered[0].command_id;
    ordered.sort_by_key(|row| row.ordinal);
    for (index, row) in ordered.iter().enumerate() {
        if row.command_id != command_id
            || row.command_event_count != expected_count
            || usize::from(row.ordinal) != index
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let command = JournalCommand::new(
        command_id,
        ordered
            .iter()
            .map(|row| (*row).draft())
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let prepared = prepare_command(&command)?;
    if ordered
        .iter()
        .any(|row| row.command_hash != prepared.command_hash)
    {
        return Err(StoreError::StoreCorrupt);
    }
    for (row, expected) in ordered.iter().zip(&prepared.events) {
        if row.event_id != expected.event_id
            || row.event_type != expected.event_type
            || row.record_class != expected.record_class
            || row.payload_json != expected.payload_json
            || row.content_hash != expected.content_hash
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    Ok(ordered)
}

pub(crate) fn replay_outcome(
    rows: &[JournalRow],
    prepared: &PreparedCommand,
) -> Result<Option<crate::command::CommitOutcome>, StoreError> {
    if rows.is_empty() {
        return Ok(None);
    }
    let ordered = validate_complete_command_refs(rows.iter().collect())?;
    let body_len =
        recall_retirement_body_len(ordered.iter().map(|row| row.algorithm_revision.as_str()))
            .map_err(|_| StoreError::StoreCorrupt)?;
    if body_len != usize::from(prepared.event_count) || ordered[0].command_id != prepared.command_id
    {
        return Err(StoreError::IdempotencyConflict);
    }
    if body_len == ordered.len() {
        if ordered[0].command_hash != prepared.command_hash {
            return Err(StoreError::IdempotencyConflict);
        }
    } else {
        // Recheck the original input, not effects recomputed against a later frontier.
        for (row, expected) in ordered[..body_len].iter().zip(&prepared.events) {
            if row.draft()? != expected.draft {
                return Err(StoreError::IdempotencyConflict);
            }
        }
    }
    Ok(Some(crate::command::CommitOutcome {
        command_id: prepared.command_id,
        first_seq: ordered.first().ok_or(StoreError::StoreCorrupt)?.seq,
        last_seq: ordered.last().ok_or(StoreError::StoreCorrupt)?.seq,
        event_ids: ordered
            .into_iter()
            .map(|row| row.event_id.clone())
            .collect(),
        replayed: true,
    }))
}

pub(crate) fn rows_for_append(
    prepared: &PreparedCommand,
    first_seq: u64,
    ingested_at_us: i64,
) -> Result<Vec<JournalRow>, StoreError> {
    if ingested_at_us < 0 {
        return Err(StoreError::InvalidInput);
    }
    prepared
        .events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let offset = u64::try_from(index).map_err(|_| StoreError::InvalidInput)?;
            let seq = first_seq
                .checked_add(offset)
                .ok_or(StoreError::InvalidInput)?;
            Ok(row_from_prepared(prepared, event, seq, ingested_at_us))
        })
        .collect()
}

fn row_from_prepared(
    command: &PreparedCommand,
    event: &PreparedEvent,
    seq: u64,
    ingested_at_us: i64,
) -> JournalRow {
    JournalRow {
        event_id: event.event_id.clone(),
        command_id: command.command_id,
        command_hash: command.command_hash,
        ordinal: event.ordinal,
        command_event_count: command.event_count,
        seq,
        event_type: event.event_type.into(),
        record_class: event.record_class,
        object_family: None,
        object_id: None,
        revision_id: None,
        scope: event.draft.scope.clone(),
        occurred_at_us: event.draft.occurred_at_us,
        ingested_at_us,
        source_kind: event.draft.source_kind,
        source_ref_json: None,
        payload_schema: event.payload_schema,
        payload_json: event.payload_json.clone(),
        content_hash: event.content_hash,
        causation_id: event.draft.causation_id.clone(),
        correlation_id: event.draft.correlation_id.clone(),
        effective_config_hash: event.draft.effective_config_hash,
        algorithm_revision: event.draft.algorithm_revision.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{JournalPayload, MigrationApplied};

    const COMMAND: &str = "01890f47-6a4a-7cc1-98b9-01890f476a4a";

    fn valid_rows() -> Vec<JournalRow> {
        let command = JournalCommand::new(
            COMMAND.parse().unwrap(),
            vec![JournalEventDraft::runtime(
                0,
                [0; 32],
                "l0001",
                JournalPayload::MigrationApplied(MigrationApplied {
                    migration_id: "L0001".into(),
                }),
            )],
        )
        .unwrap();
        let prepared = prepare_command(&command).unwrap();
        rows_for_append(&prepared, 1, 0).unwrap()
    }

    #[test]
    fn partial_duplicate_and_mismatched_command_rows_fail_closed() {
        let partial = {
            let mut rows = valid_rows();
            rows[0].command_event_count = 2;
            rows
        };
        assert_eq!(
            validate_complete_command(&partial),
            Err(StoreError::StoreCorrupt)
        );

        let duplicate = {
            let mut rows = valid_rows();
            rows.push(rows[0].clone());
            rows[0].command_event_count = 2;
            rows[1].command_event_count = 2;
            rows
        };
        assert_eq!(
            validate_complete_command(&duplicate),
            Err(StoreError::StoreCorrupt)
        );

        for mutate in [
            |row: &mut JournalRow| row.event_id.push('0'),
            |row: &mut JournalRow| row.command_hash[0] ^= 1,
            |row: &mut JournalRow| row.content_hash[0] ^= 1,
        ] {
            let mut rows = valid_rows();
            mutate(&mut rows[0]);
            assert_eq!(
                validate_complete_command(&rows),
                Err(StoreError::StoreCorrupt)
            );
        }
    }
}
