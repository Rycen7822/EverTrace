//! Existing qualification fixtures and fault injection, excluded from normal builds.
use std::path::Path;

use evertrace_domain::canonical::{CanonicalValue, sha256};

/// Remove the persisted objects family so a reopen must rebuild it from the
/// authoritative journal.
pub fn clear_objects(data_dir: &Path) -> Result<(), crate::StoreError> {
    crate::sqlite_state::SqliteState::open(data_dir)?
        .handle()
        .lock()
        .map_err(|_| crate::StoreError::StoreCorrupt)?
        .clear_object_rows_for_test()
}

/// Advance the persisted objects checkpoint without any projection, so a
/// consumer must detect the logical gap.
pub fn advance_object_checkpoint(data_dir: &Path) -> Result<(), crate::StoreError> {
    crate::sqlite_state::SqliteState::open(data_dir)?
        .handle()
        .lock()
        .map_err(|_| crate::StoreError::StoreCorrupt)?
        .advance_object_checkpoint_for_test()
}

/// Materialize one valid pre-upgrade v3 layout (`store/evertrace.sqlite` with
/// `USER_VERSION = 2` + opaque `store/evertrace_search.lance/` directory) from
/// already-persisted logical journal rows so cross-crate package and
/// maintenance tests can exercise the zero-Lance offline v3 -> v4 converter.
pub fn write_v3_conversion_fixture(
    data_dir: &Path,
    rows: &[crate::JournalRow],
) -> Result<(), crate::StoreError> {
    crate::sqlite_state::write_v3_sqlite_fixture(data_dir, rows)
}

pub const PROBE_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeRow<'a> {
    pub id: i64,
    pub command_id: &'a str,
    pub text: &'a str,
    pub generation: i64,
}

/// Deterministic schema fingerprint for the SQLite FTS5 + lazy Zvec store profile probe.
pub fn probe_schema_fingerprint(
    fields: &[(&str, &str, bool)],
) -> Result<String, crate::StoreError> {
    let encoded = fields
        .iter()
        .map(|(name, data_type, nullable)| {
            CanonicalValue::Map(vec![
                ("name".into(), CanonicalValue::String((*name).into())),
                (
                    "data_type".into(),
                    CanonicalValue::String((*data_type).into()),
                ),
                ("nullable".into(), CanonicalValue::Bool(*nullable)),
            ])
        })
        .collect();
    let digest = sha256(
        "evertrace.search.probe_schema",
        PROBE_SCHEMA_VERSION,
        &CanonicalValue::Sequence(encoded),
    )
    .map_err(|_| crate::StoreError::StoreCorrupt)?;
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}
