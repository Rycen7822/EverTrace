use std::str::FromStr;

use evertrace_domain::ids::CommandId;

use crate::{
    JournalCommand, JournalEventDraft, JournalPayload, MigrationApplied, StoreError,
    journal::{rows_for_append, validate_complete_command},
    migrations::{L0001, MigrationOutcome},
    projections::ProjectionWorker,
    query::L0002ProjectionWorker,
    relations::RelationProjectionRow,
    search::SearchProjectionRow,
    sqlite_state::SqliteHandle,
};

const MIGRATION_ID: &str = "L0002";
const MIGRATION_COMMAND_ID: &str = "01890f47-6a4a-7cc1-98b9-01890f476a41";

pub struct L0002;

impl L0002 {
    #[cfg(test)]
    pub(crate) async fn apply(sqlite: &SqliteHandle) -> Result<MigrationOutcome, StoreError> {
        Self::apply_inner(sqlite, false, None)
            .await
            .map(|(outcome, _)| outcome)
    }

    pub(crate) async fn apply_for_writer(
        sqlite: &SqliteHandle,
        startup: &mut crate::sqlite_state::StartupSqliteState,
    ) -> Result<(MigrationOutcome, Option<u64>), StoreError> {
        Self::apply_inner(sqlite, false, Some(startup)).await
    }

    #[cfg(test)]
    async fn apply_crash_before_marker(
        sqlite: &SqliteHandle,
    ) -> Result<MigrationOutcome, StoreError> {
        Self::apply_inner(sqlite, true, None)
            .await
            .map(|(outcome, _)| outcome)
    }

    async fn apply_inner(
        sqlite: &SqliteHandle,
        crash_before_marker: bool,
        mut startup: Option<&mut crate::sqlite_state::StartupSqliteState>,
    ) -> Result<(MigrationOutcome, Option<u64>), StoreError> {
        let (has_relation, has_search, compiler_upgrade) = {
            let state = sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            if !state.search_fts_present()? {
                return Err(StoreError::StoreCorrupt);
            }
            let has_relation = state.relation_checkpoint_row()?.is_some();
            let search_checkpoint = state.search_checkpoint_row()?;
            let has_search = search_checkpoint.is_some();
            let compiler_upgrade = search_checkpoint
                .is_some_and(|(_, generation)| generation != crate::SEARCH_PROJECTION_GENERATION);
            (has_relation, has_search, compiler_upgrade)
        };
        let base_outcome =
            L0001::apply_with_startup(sqlite, has_relation || has_search, startup.as_deref_mut())
                .await?;
        let mut objects_snapshot = ProjectionWorker::new(std::sync::Arc::clone(sqlite))
            .catch_up()
            .await?;
        let created_relation = !has_relation;
        if created_relation {
            let checkpoint = RelationProjectionRow::checkpoint(0);
            sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .commit_relation_rows(std::slice::from_ref(&checkpoint), &[], &checkpoint)?;
            if let Some(base) = startup.as_deref_mut() {
                base.relation_rows = None;
            }
        }
        let created_search = !has_search;
        if created_search {
            let checkpoint = SearchProjectionRow::checkpoint(0);
            sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .commit_search_rows(std::slice::from_ref(&checkpoint), &[], &checkpoint)?;
            if let Some(base) = startup.as_deref_mut() {
                base.search_rows = None;
            }
        }

        let (appended, last_seq) = {
            let mut state = sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let stamp = state.stamp()?;
            let reused_rows = startup
                .as_deref()
                .filter(|base| {
                    base.stamp.incarnation == stamp.incarnation
                        && base.stamp.data_version == stamp.data_version
                        && base.stamp.journal_epoch == stamp.journal_epoch
                })
                .and_then(|base| base.journal_rows.as_deref());
            let loaded_rows = if reused_rows.is_some() {
                None
            } else {
                Some(state.rows()?)
            };
            drop(state);
            let rows = reused_rows
                .or(loaded_rows.as_deref())
                .ok_or(StoreError::StoreCorrupt)?;
            let appended = !validate_l0002_migration_marker(rows, false)?;
            let last_seq = rows.last().map(|row| row.seq).unwrap_or(0);
            (appended, last_seq)
        };
        let mut startup_l0002 = crate::query::StartupL0002Base {
            stamp: startup.as_deref().map(|base| base.stamp),
            relation_rows: startup
                .as_deref_mut()
                .and_then(|base| base.relation_rows.take()),
            search_rows: startup
                .as_deref_mut()
                .and_then(|base| base.search_rows.take()),
        };
        let worker = L0002ProjectionWorker::new(std::sync::Arc::clone(sqlite));
        if appended {
            // L0002 is not durable until every derived family is usable at the
            // exact pre-marker frontier. A crash here leaves no completion marker.
            worker
                .catch_up_with_startup(&objects_snapshot, Some(&mut startup_l0002))
                .await?;
            if crash_before_marker {
                return Err(StoreError::Migration);
            }
            append_migration(sqlite, last_seq).await?;
            if let Some(base) = startup {
                base.journal_rows = None;
            }
            // The marker itself advances the authoritative frontier.
            objects_snapshot = ProjectionWorker::new(std::sync::Arc::clone(sqlite))
                .catch_up()
                .await?;
        }

        // Independently committed projections converge to the validated
        // frontier on this run or the next reopen.
        let (_, search_epoch_after) = worker
            .catch_up_with_startup(&objects_snapshot, Some(&mut startup_l0002))
            .await?;
        let validated_search_epoch = {
            let mut state = sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            if !state.search_fts_present()? {
                return Err(StoreError::StoreCorrupt);
            }
            (state.stamp()?.search_epoch == search_epoch_after).then_some(search_epoch_after)
        };

        let outcome = if base_outcome == MigrationOutcome::Applied {
            MigrationOutcome::Applied
        } else if base_outcome == MigrationOutcome::RebuiltObjects {
            MigrationOutcome::RebuiltObjects
        } else if appended || created_relation || created_search || compiler_upgrade {
            MigrationOutcome::Reconciled
        } else {
            MigrationOutcome::Noop
        };
        Ok((outcome, validated_search_epoch))
    }
}

async fn append_migration(
    sqlite: &SqliteHandle,
    committed_frontier: u64,
) -> Result<(), StoreError> {
    let command = migration_command()?;
    let prepared = crate::prepare_command(&command)?;
    let first_seq = committed_frontier
        .checked_add(1)
        .ok_or(StoreError::Migration)?;
    let rows = rows_for_append(&prepared, first_seq, 0)?;
    validate_complete_command(&rows)?;
    sqlite
        .lock()
        .map_err(|_| StoreError::StoreCorrupt)?
        .append_command_rows(&rows)
}

/// Whether the canonical L0002 command is present in the given history, or
/// whether its ID was forged under another payload. The offline converter
/// reuses this exact validation instead of trusting a profile string.
pub(crate) fn validate_l0002_migration_marker(
    rows: &[crate::journal::JournalRow],
    require_present: bool,
) -> Result<bool, StoreError> {
    let expected = crate::prepare_command(&migration_command()?)?;
    let matches = rows
        .iter()
        .filter_map(|row| match row.payload() {
            Ok(JournalPayload::MigrationApplied(value)) if value.migration_id == MIGRATION_ID => {
                Some(Ok(row))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    if matches.len() > 1
        || matches.first().is_some_and(|row| {
            row.command_id != expected.command_id
                || row.command_hash != expected.command_hash
                || row.command_event_count != 1
                || row.ordinal != 0
                || row.event_id != expected.events[0].event_id
        })
        || (matches.is_empty() && rows.iter().any(|row| row.command_id == expected.command_id))
        || (require_present && matches.is_empty())
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(!matches.is_empty())
}

fn migration_command() -> Result<JournalCommand, StoreError> {
    JournalCommand::new(
        CommandId::from_str(MIGRATION_COMMAND_ID).map_err(|_| StoreError::Migration)?,
        vec![JournalEventDraft::runtime(
            0,
            [0; 32],
            "l0002",
            JournalPayload::MigrationApplied(MigrationApplied {
                migration_id: MIGRATION_ID.into(),
            }),
        )],
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::sqlite_state::SqliteState;

    fn fixture() -> (tempfile::TempDir, SqliteHandle) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sqlite = SqliteState::open(&root).unwrap().handle();
        (temp, sqlite)
    }

    fn journal_row_count(sqlite: &SqliteHandle) -> usize {
        sqlite.lock().unwrap().rows().unwrap().len()
    }

    #[tokio::test]
    async fn fresh_store_applies_both_markers_then_noop() {
        let (_temp, sqlite) = fixture();
        assert_eq!(L0002::apply(&sqlite).await, Ok(MigrationOutcome::Applied));
        assert_eq!(journal_row_count(&sqlite), 2);
        assert_eq!(L0002::apply(&sqlite).await, Ok(MigrationOutcome::Noop));
        // Relations, objects and search all carry committed checkpoints and FTS5.
        sqlite.lock().unwrap().object_rows().unwrap();
        assert!(
            sqlite
                .lock()
                .unwrap()
                .relation_checkpoint_row()
                .unwrap()
                .is_some()
        );
        assert!(
            sqlite
                .lock()
                .unwrap()
                .search_checkpoint_row()
                .unwrap()
                .is_some()
        );
        assert!(sqlite.lock().unwrap().search_fts_present().unwrap());
    }

    #[tokio::test]
    async fn crash_before_marker_is_completed_on_the_next_run() {
        let (_temp, sqlite) = fixture();
        assert_eq!(
            L0002::apply_crash_before_marker(&sqlite).await,
            Err(StoreError::Migration)
        );
        assert_eq!(journal_row_count(&sqlite), 1);
        assert_eq!(
            L0002::apply(&sqlite).await,
            Ok(MigrationOutcome::Reconciled)
        );
        assert_eq!(journal_row_count(&sqlite), 2);
    }

    #[tokio::test]
    async fn partial_relation_history_without_journal_fails_closed() {
        let (_temp, sqlite) = fixture();
        let checkpoint = RelationProjectionRow::checkpoint(0);
        sqlite
            .lock()
            .unwrap()
            .commit_relation_rows(std::slice::from_ref(&checkpoint), &[], &checkpoint)
            .unwrap();
        assert_eq!(L0002::apply(&sqlite).await, Err(StoreError::StoreCorrupt));
    }
}
