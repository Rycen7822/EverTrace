use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use evertrace_store::{
    StoreError,
    fts::{build_match_query, normalize_index_text},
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

fn vec_entry(row_id: &str, vec: &[f32]) -> evertrace_store::vector_index::VectorUpsertEntry {
    evertrace_store::vector_index::VectorUpsertEntry {
        row_id: row_id.to_owned(),
        content_hash: format!("hash:{row_id}"),
        object_kind: "work_episode".to_owned(),
        repository_id: String::new(),
        worktree_id: String::new(),
        task_id: String::new(),
        vector: vec.to_vec(),
    }
}

#[test]
fn zvec_vector_index_supports_snapshot_reopen_delete_and_optimize() {
    let temp = TempDir::new().unwrap();
    let source = temp.path().join("source.zvec");
    let snapshot = temp.path().join("snapshot.zvec");

    let index = ZvecVectorIndex::create_or_open(&source, "compat-embed", 8).unwrap();
    index
        .upsert_entries(&[
            vec_entry("row:alpha", &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            vec_entry("row:beta", &[0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        ])
        .unwrap();
    index.flush().unwrap();
    index.try_close().unwrap();

    copy_dir_recursive(&source, &snapshot);

    let live = ZvecVectorIndex::create_or_open(&source, "compat-embed", 8).unwrap();
    live.delete(&["row:alpha"]).unwrap();
    live.optimize().unwrap();
    let live_hits = live
        .search(
            "compat-embed",
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            None,
            4,
        )
        .unwrap();
    assert!(live_hits.iter().all(|hit| hit.row_id != "row:alpha"));
    live.try_close().unwrap();

    let snap = ZvecVectorIndex::open_read_only(&snapshot).unwrap();
    let snap_hits = snap
        .search(
            "compat-embed",
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            None,
            4,
        )
        .unwrap();
    assert_eq!(snap_hits[0].row_id, "row:alpha");
    snap.try_close().unwrap();
}

#[test]
fn zvec_crash_wal_reopen_recovers_after_child_abort() {
    if let Ok(dir) = std::env::var(CRASH_CHILD_ENV) {
        let index = ZvecVectorIndex::create_or_open(Path::new(&dir), "compat-embed", 8).unwrap();
        index
            .upsert_entries(&[vec_entry(
                "row:wal-survived",
                &[0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            )])
            .unwrap();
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

    let reopened = ZvecVectorIndex::create_or_open(&dir, "compat-embed", 8).unwrap();
    let hits = reopened
        .search(
            "compat-embed",
            &[0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
            None,
            4,
        )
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
    let index = ZvecVectorIndex::create_or_open(&dir, "compat-embed", 8).unwrap();
    index
        .upsert_entries(&[vec_entry(
            "row:ok",
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        )])
        .unwrap();
    index.flush().unwrap();
    index.try_close().unwrap();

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
