use std::{fs, path::PathBuf};

use evertrace_store::vector_index::ZvecVectorIndex;
use tempfile::TempDir;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn published_profile_matches_sqlite_fts5_and_zvec_identity() {
    let text = fs::read_to_string(root().join("program/store-profile.toml")).unwrap();
    let profile: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(profile["profile_version"].as_integer(), Some(2));
    assert_eq!(profile["status"].as_str(), Some("passed"));
    assert_eq!(profile["rust_release"].as_str(), Some("1.97.1"));
    assert_eq!(
        profile["database_kind"].as_str(),
        Some("local_sqlite_fts5_and_zvec")
    );
    assert_eq!(profile["sqlite_user_version"].as_integer(), Some(3));
    assert_eq!(profile["zvec_version"].as_str(), Some("0.8.1"));
    assert_eq!(profile["dependencies"]["rusqlite"].as_str(), Some("0.40.1"));
    assert_eq!(profile["dependencies"]["zvec_rust"].as_str(), Some("0.8.1"));
    assert!(!text.contains("lancedb"));
    assert!(!text.contains("datafusion"));
    assert!(!text.contains("evertrace_journal"));
    assert!(!text.contains("L0001"));
    assert!(!text.contains("L0002"));
}

#[test]
fn profile_freezes_fts5_vector_concurrency_and_negative_results() {
    let text = fs::read_to_string(root().join("program/store-profile.toml")).unwrap();
    let profile: toml::Value = toml::from_str(&text).unwrap();
    for key in [
        "sqlite_fts5_enabled",
        "sqlite_fts5_mixed_language",
        "sqlite_fts5_transactional_visibility",
        "sqlite_exact_substring_no_wildcard",
        "sqlite_wal_concurrent_readers",
        "zvec_vec_only_create_open_upsert_query",
        "zvec_vec_only_hnsw_int8_mmap",
        "zvec_delete_and_optimize",
        "zvec_handles_closed_directory_snapshot",
        "zvec_snapshot_independent_reopen",
        "zvec_crash_wal_reopen",
        "zvec_corrupt_manifest_typed_error",
        "zvec_in_process_concurrent_reads_one_writer",
    ] {
        assert_eq!(profile["verified"][key].as_bool(), Some(true), "{key}");
    }
    assert_eq!(profile["fts"]["index_kind"].as_str(), Some("sqlite_fts5"));
    assert_eq!(
        profile["fts"]["normalizer"].as_str(),
        Some("cjk_bigram_ascii_folding_v1")
    );
    assert_eq!(
        profile["fts"]["delta_fallback_required"].as_bool(),
        Some(false)
    );
    assert_eq!(
        profile["vector"]["index_kind"].as_str(),
        Some("zvec_vec_only")
    );
    assert_eq!(profile["vector"]["lazy_open"].as_bool(), Some(true));
    assert_eq!(profile["vector"]["enable_mmap"].as_bool(), Some(true));
    assert_eq!(
        profile["concurrency"]["sqlite_wal_multi_process_read"].as_bool(),
        Some(true)
    );
    assert_eq!(
        profile["concurrency"]["evertrace_sibling_writer_lock_required"].as_bool(),
        Some(true)
    );
    assert_eq!(
        profile["characterization"]["fixed_cross_machine_threshold"].as_bool(),
        Some(false)
    );
    let unsupported = profile["unsupported_behavior"].as_array().unwrap();
    for expected in [
        "cross_store_atomic_commit",
        "zvec_fts_jieba_in_daemon",
        "zvec_cross_process_read_only_while_rw_open",
    ] {
        assert!(
            unsupported
                .iter()
                .any(|item| item["key"].as_str() == Some(expected)),
            "missing unsupported_behavior entry: {expected}"
        );
    }
}

#[test]
fn profile_helpers_and_search_compat_fixture_cover_both_engines() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("probe.zvec");
    let index = ZvecVectorIndex::create_or_open(&dir, 4).unwrap();
    index.upsert(&[("probe:1", &[1.0, 0.0, 0.0, 0.0])]).unwrap();
    let hits = index.search(&[1.0, 0.0, 0.0, 0.0], 2).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].row_id, "probe:1");
    index.try_close().unwrap();

    let fixture =
        fs::read_to_string(root().join("fixtures/store/search_compat/cases.toml")).unwrap();
    let fixture: toml::Value = toml::from_str(&fixture).unwrap();
    assert_eq!(fixture["fixture_version"].as_integer(), Some(2));
    assert_eq!(fixture["profile_version"].as_integer(), Some(2));
    assert!(fixture["cases"].as_array().unwrap().len() >= 10);
}
