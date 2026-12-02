use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use evertrace_store::{
    JournalWriter, SearchHardFilter, SearchIndex, StoreError,
    fts::{build_match_query, normalize_index_text},
    restore::{NativeUpgradeOutcome, upgrade_native},
    test_support::{ProbeRow, probe_schema_fingerprint},
    vector_index::ZvecVectorIndex,
};
use tempfile::TempDir;

const CRASH_CHILD_ENV: &str = "EVERTRACE_ZVEC_CRASH_CHILD_DIR";
const CORRUPT_CHILD_ENV: &str = "EVERTRACE_ZVEC_CORRUPT_CHILD_DIR";

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[test]
fn probe_schema_fingerprint_is_deterministic_and_sensitive_to_changes() {
    let base = [
        ("id", "Int64", false),
        ("command_id", "Utf8", false),
        ("text", "Utf8", false),
        ("generation", "Int64", false),
    ];
    let changed = [
        ("id", "Int64", false),
        ("command_id", "Utf8", false),
        ("text", "Utf8", true),
        ("generation", "Int64", false),
    ];
    let first = probe_schema_fingerprint(&base).unwrap();
    let second = probe_schema_fingerprint(&base).unwrap();
    let altered = probe_schema_fingerprint(&changed).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
    assert_ne!(first, altered);
    let _sample = ProbeRow {
        id: 1,
        command_id: "cmd-1",
        text: "mixed 检索",
        generation: 1,
    };
}

#[test]
fn sqlite_fts5_normalizer_handles_mixed_cjk_english_and_operators() {
    let indexed = normalize_index_text("记忆检索系统 Rust Café snake_case_42");
    assert!(indexed.contains("记忆"));
    assert!(indexed.contains("检索"));
    assert!(indexed.contains("rust"));
    assert!(indexed.contains("cafe"));
    assert!(indexed.contains("snake"));
    assert!(indexed.contains("42"));

    let query = build_match_query("NOT (检索 OR \"cafe\") *").unwrap();
    assert!(query.contains("\"not\""));
    assert!(query.contains("\"检索\""));
    assert!(query.contains("\"cafe\""));
    assert_eq!(build_match_query("() * : ---"), None);
}

#[test]
fn zvec_vector_index_supports_snapshot_reopen_delete_and_optimize() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source.zvec");
    let snapshot = temp.path().join("snapshot.zvec");

    let index = ZvecVectorIndex::create_or_open(&source, 8).unwrap();
    index
        .upsert(&[
            ("row:alpha", &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            ("row:beta", &[0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        ])
        .unwrap();
    index.flush().unwrap();
    index.try_close().unwrap();

    // Closed-handle directory snapshot copies cleanly and reopens independently.
    copy_dir_recursive(&source, &snapshot);

    let live = ZvecVectorIndex::create_or_open(&source, 8).unwrap();
    live.delete(&["row:alpha"]).unwrap();
    live.optimize().unwrap();
    let live_hits = live
        .search(&[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], 4)
        .unwrap();
    assert!(live_hits.iter().all(|hit| hit.row_id != "row:alpha"));
    live.try_close().unwrap();

    // Snapshot still contains the deleted row and opens read-only.
    let snap = ZvecVectorIndex::open_read_only(&snapshot).unwrap();
    let snap_hits = snap
        .search(&[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], 4)
        .unwrap();
    assert_eq!(snap_hits[0].row_id, "row:alpha");
    snap.try_close().unwrap();
}

#[test]
fn zvec_crash_wal_reopen_recovers_after_child_abort() {
    if let Ok(dir) = std::env::var(CRASH_CHILD_ENV) {
        let index = ZvecVectorIndex::create_or_open(Path::new(&dir), 8).unwrap();
        index
            .upsert(&[(
                "row:wal-survived",
                &[0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            )])
            .unwrap();
        // Deliberately exit immediately without flush/close to exercise Zvec WAL recovery.
        std::process::abort();
    }

    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("crash.zvec");
    let exe = std::env::current_exe().unwrap();
    let status = Command::new(exe)
        .arg("--exact")
        .arg("zvec_crash_wal_reopen_recovers_after_child_abort")
        .env(CRASH_CHILD_ENV, &dir)
        .status()
        .unwrap();
    assert!(!status.success(), "child must terminate via abort");

    let reopened = ZvecVectorIndex::create_or_open(&dir, 8).unwrap();
    let hits = reopened
        .search(&[0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0], 4)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].row_id, "row:wal-survived");
    reopened.try_close().unwrap();
}

#[test]
fn zvec_corrupt_manifest_returns_typed_error_in_isolated_child() {
    if let Ok(dir) = std::env::var(CORRUPT_CHILD_ENV) {
        let result = ZvecVectorIndex::open_read_only(Path::new(&dir));
        assert!(matches!(result, Err(StoreError::SearchEngine)));
        return;
    }

    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("corrupt.zvec");
    let index = ZvecVectorIndex::create_or_open(&dir, 8).unwrap();
    index
        .upsert(&[("row:ok", &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])])
        .unwrap();
    index.flush().unwrap();
    index.try_close().unwrap();

    // Corrupt manifest bytes inside the collection directory.
    let mut corrupted = false;
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file()
            && path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().contains("manifest"))
        {
            fs::write(&path, b"not-a-valid-manifest").unwrap();
            corrupted = true;
        }
    }
    assert!(corrupted, "expected at least one Zvec manifest file");

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .arg("--exact")
        .arg("zvec_corrupt_manifest_returns_typed_error_in_isolated_child")
        .env(CORRUPT_CHILD_ENV, &dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "corrupt manifest must return Err(SearchEngine), not abort: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn v4_store_upgrade_noop_concurrent_snapshots_and_lazy_zvec() {
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();

    // Empty root returns Empty; current v4 store returns Noop after strict verification.
    assert!(matches!(
        upgrade_native(&data).await.unwrap(),
        NativeUpgradeOutcome::Empty
    ));
    let writer = JournalWriter::open(&data).await.unwrap();
    let rows = writer.journal_rows().await.unwrap();
    drop(writer);

    assert!(matches!(
        upgrade_native(&data).await.unwrap(),
        NativeUpgradeOutcome::Noop
    ));
    assert!(data.join("store/evertrace.sqlite").is_file());

    // Open concurrent SearchSnapshots and verify quiesce drains cleanly.
    let mut live = JournalWriter::open(&data).await.unwrap();
    assert_eq!(live.journal_rows().await.unwrap(), rows);
    let index = SearchIndex::open_with_read_handle(&data, live.read_handle())
        .await
        .unwrap();
    let snap_a = index.snapshot().await.unwrap();
    let snap_b = index.snapshot().await.unwrap();
    assert_eq!(snap_a.frontier(), snap_b.frontier());
    let _ = snap_a
        .fts("(", &SearchHardFilter::default(), 4)
        .await
        .unwrap();
    drop((snap_a, snap_b));

    let guard = live
        .quiesce_for_backup()
        .await
        .unwrap()
        .expect("quiesce completes after snapshots drop");
    drop(live.close_for_backup(guard).unwrap());

    // Confirm no `.zvec` directory was eagerly created on a lexical-only store.
    assert!(
        !PathBuf::from(&data)
            .join("store/evertrace_search.zvec")
            .exists()
    );
}
