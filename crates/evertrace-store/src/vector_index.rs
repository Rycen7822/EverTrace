//! Lazy embedded Zvec (`vec_only`) vector index for high-throughput, low-RAM
//! dense embedding search.
//!
//! Lexical BM25 and scalar filtering live inside `store/evertrace.sqlite`
//! (SQLite FTS5) so idle processes incur zero Zvec buffer/thread overhead when
//! no vector embeddings are present. This module initializes Zvec lazily on the
//! first explicit open/create of `<data_dir>/store/evertrace_search.zvec/` and
//! configures memory-mapped HNSW-Int8 storage.

use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};
use zvec_rust::{
    Collection, CollectionOptions, CollectionSchema, ConfigBuilder, DataType, Doc, FieldSchema,
    IndexParams, MetricType, QuantizeType, SearchQuery,
};

use crate::StoreError;

pub const VECTOR_INDEX_DIR: &str = "evertrace_search.zvec";
const COLLECTION_NAME: &str = "evertrace_search_vectors";
const META_FILE_NAME: &str = "evertrace_vector_meta.json";
const VECTOR_SCHEMA_VERSION: u32 = 2;
const FIELD_ROW_ID: &str = "row_id";
const FIELD_CONTENT_HASH: &str = "content_hash";
const FIELD_OBJECT_KIND: &str = "object_kind";
const FIELD_REPOSITORY_ID: &str = "repository_id";
const FIELD_WORKTREE_ID: &str = "worktree_id";
const FIELD_TASK_ID: &str = "task_id";
const FIELD_EMBEDDING: &str = "embedding";
const FETCH_CHUNK_SIZE: usize = 256;
const MAX_PENDING_DELETE_IDS: usize = 1024;
/// Zvec enforces memory_limit > 104,857,600 bytes (100 MiB).
const ZVEC_MEMORY_LIMIT_BYTES: u64 = 128 * 1024 * 1024;
const ZVEC_WRITE_BUFFER_BYTES: u64 = 4 * 1024 * 1024;
const ZVEC_THREADS: u32 = 2;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct VectorIndexMeta {
    schema_version: u32,
    model: String,
    dimension: u32,
    #[serde(default)]
    pending_cleanup: bool,
    #[serde(default)]
    pending_hard_purge: bool,
    #[serde(default)]
    pending_delete_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VectorUpsertEntry {
    pub row_id: String,
    pub content_hash: String,
    pub object_kind: String,
    pub repository_id: String,
    pub worktree_id: String,
    pub task_id: String,
    pub vector: Vec<f32>,
}

static ZVEC_INIT: OnceLock<Result<(), ()>> = OnceLock::new();

fn ensure_zvec_initialized() -> Result<(), StoreError> {
    ZVEC_INIT
        .get_or_init(|| {
            if zvec_rust::is_initialized() {
                return Ok(());
            }
            let cfg = ConfigBuilder::new()
                .memory_limit(ZVEC_MEMORY_LIMIT_BYTES)
                .num_threads(ZVEC_THREADS)
                .build();
            zvec_rust::initialize(Some(&cfg)).map_err(|_| ())
        })
        .map_err(|()| StoreError::SearchEngine)
}

pub fn vector_index_path(native_dir: &Path) -> PathBuf {
    native_dir.join(VECTOR_INDEX_DIR)
}

#[derive(Clone, Debug, PartialEq)]
pub struct VectorSearchHit {
    pub row_id: String,
    pub score: f32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VectorIndexStats {
    pub doc_count: u64,
    pub model: Option<String>,
    pub dimension: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VectorCleanupOutcome {
    Kept,
    ResidualDeletedIds,
    OrphanRows,
}

pub struct ZvecVectorIndex {
    collection: Collection,
    model: Option<String>,
    dimension: Option<u32>,
}

impl ZvecVectorIndex {
    pub fn create_or_open(dir: &Path, model: &str, dimension: u32) -> Result<Self, StoreError> {
        let model = model.trim();
        if model.is_empty() || dimension == 0 {
            return Err(StoreError::InvalidInput);
        }
        ensure_zvec_initialized()?;
        let path_str = dir.to_str().ok_or(StoreError::InvalidPath)?;
        let opts = collection_options(false)?;
        let collection = match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(StoreError::StoreCorrupt);
                }
                let meta_matches = read_meta(dir).is_some_and(|meta| {
                    meta.schema_version == VECTOR_SCHEMA_VERSION
                        && meta.model == model
                        && meta.dimension == dimension
                        && !meta.pending_cleanup
                });
                let reusable = if meta_matches {
                    match Collection::open(path_str, Some(&opts)) {
                        Ok(existing) => {
                            let compatible = validate_current_schema(&existing).is_ok()
                                && matches_dimension(&existing, dimension);
                            if compatible {
                                Some(existing)
                            } else {
                                let _ = existing.try_close();
                                None
                            }
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                if let Some(existing) = reusable {
                    existing
                } else {
                    // Derived vector index is 100% rebuildable; wipe and recreate on schema/model/dim drift.
                    fs::remove_dir_all(dir).map_err(|_| StoreError::Io)?;
                    create_private_collection(dir, path_str, model, dimension, &opts)?
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_collection(dir, path_str, model, dimension, &opts)?
            }
            Err(_) => return Err(StoreError::Io),
        };
        Ok(Self {
            collection,
            model: Some(model.to_owned()),
            dimension: Some(dimension),
        })
    }

    /// Open an existing `vec_only` Zvec collection in writable mode without
    /// requiring a configured dimension (for deletes, hard-purge, or lazy shared reads).
    pub fn open_writable_existing(dir: &Path) -> Result<Self, StoreError> {
        ensure_zvec_initialized()?;
        let path_str = dir.to_str().ok_or(StoreError::InvalidPath)?;
        let opts = collection_options(false)?;
        let collection =
            Collection::open(path_str, Some(&opts)).map_err(|_| StoreError::SearchEngine)?;
        validate_schema(&collection)?;
        let meta = read_meta(dir).filter(|m| m.schema_version == VECTOR_SCHEMA_VERSION);
        let (model, dimension) = match meta {
            Some(m) if validate_current_schema(&collection).is_ok() => {
                (Some(m.model), Some(m.dimension))
            }
            _ => (None, None),
        };
        Ok(Self {
            collection,
            model,
            dimension,
        })
    }

    /// Open an existing `vec_only` Zvec collection in read-only mode (for offline
    /// backup verification or standalone inspection when no writer holds `LOCK`).
    pub fn open_read_only(dir: &Path) -> Result<Self, StoreError> {
        ensure_zvec_initialized()?;
        let path_str = dir.to_str().ok_or(StoreError::InvalidPath)?;
        let opts = collection_options(true)?;
        let collection =
            Collection::open(path_str, Some(&opts)).map_err(|_| StoreError::SearchEngine)?;
        validate_schema(&collection)?;
        let meta = read_meta(dir).filter(|m| m.schema_version == VECTOR_SCHEMA_VERSION);
        let (model, dimension) = match meta {
            Some(m) if validate_current_schema(&collection).is_ok() => {
                (Some(m.model), Some(m.dimension))
            }
            _ => (None, None),
        };
        Ok(Self {
            collection,
            model,
            dimension,
        })
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub const fn dimension(&self) -> Option<u32> {
        self.dimension
    }

    pub fn stats(&self) -> Result<VectorIndexStats, StoreError> {
        let stats = self
            .collection
            .stats()
            .map_err(|_| StoreError::SearchEngine)?;
        Ok(VectorIndexStats {
            doc_count: stats.doc_count,
            model: self.model.clone(),
            dimension: self.dimension,
        })
    }

    pub fn upsert_entries(&self, entries: &[VectorUpsertEntry]) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let expected_dim = self.dimension.ok_or(StoreError::SearchEngine)? as usize;
        let mut docs = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.row_id.is_empty()
                || entry.vector.len() != expected_dim
                || entry.vector.iter().any(|v| !v.is_finite())
            {
                return Err(StoreError::InvalidInput);
            }
            let mut doc = Doc::new().map_err(|_| StoreError::SearchEngine)?;
            doc.try_set_pk(&entry.row_id)
                .map_err(|_| StoreError::InvalidInput)?;
            doc.add_string(FIELD_ROW_ID, &entry.row_id)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_CONTENT_HASH, &entry.content_hash)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_OBJECT_KIND, &entry.object_kind)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_REPOSITORY_ID, &entry.repository_id)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_WORKTREE_ID, &entry.worktree_id)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_TASK_ID, &entry.task_id)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_vector_f32(FIELD_EMBEDDING, &entry.vector)
                .map_err(|_| StoreError::SearchEngine)?;
            docs.push(doc);
        }
        let refs: Vec<&Doc> = docs.iter().collect();
        let result = self
            .collection
            .upsert(&refs)
            .map_err(|_| StoreError::SearchEngine)?;
        if result.error_count != 0 {
            return Err(StoreError::SearchEngine);
        }
        Ok(())
    }

    pub fn existing_hashes_for_model(
        &self,
        expected_model: &str,
        expected_dimension: u32,
        row_ids: &[&str],
    ) -> Result<BTreeMap<String, String>, StoreError> {
        if self.model.as_deref() != Some(expected_model)
            || self.dimension != Some(expected_dimension)
        {
            return Ok(BTreeMap::new());
        }
        self.existing_hashes(row_ids)
    }

    pub fn existing_hashes(
        &self,
        row_ids: &[&str],
    ) -> Result<BTreeMap<String, String>, StoreError> {
        if row_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let has_hash = self
            .collection
            .schema()
            .map_err(|_| StoreError::StoreCorrupt)?
            .has_field(FIELD_CONTENT_HASH);
        let output_fields: &[&str] = if has_hash {
            &[FIELD_CONTENT_HASH]
        } else {
            &[FIELD_ROW_ID]
        };
        let mut hashes = BTreeMap::new();
        for chunk in row_ids.chunks(FETCH_CHUNK_SIZE) {
            let docs = self
                .collection
                .fetch_with_options(chunk, Some(output_fields), false)
                .map_err(|_| StoreError::SearchEngine)?;
            for doc in docs {
                let Some(pk) = doc.get_pk().filter(|pk| !pk.is_empty()) else {
                    continue;
                };
                let hash = if has_hash {
                    doc.get_string(FIELD_CONTENT_HASH)
                        .map_err(|_| StoreError::SearchEngine)?
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                hashes.insert(pk.to_owned(), hash);
            }
        }
        Ok(hashes)
    }

    pub fn delete(&self, row_ids: &[&str]) -> Result<(), StoreError> {
        if row_ids.is_empty() {
            return Ok(());
        }
        let existing = self.existing_hashes(row_ids)?;
        if existing.is_empty() {
            return Ok(());
        }
        let present = existing.keys().map(String::as_str).collect::<Vec<_>>();
        let result = self
            .collection
            .delete(&present)
            .map_err(|_| StoreError::SearchEngine)?;
        if result.error_count != 0 {
            return Err(StoreError::SearchEngine);
        }
        Ok(())
    }

    /// Approximate nearest-neighbor search returning finite scores in descending
    /// score / ascending `row_id` tie-break order. Returns empty when the open
    /// collection's embedding model or dimension does not match `expected_model`.
    pub fn search(
        &self,
        expected_model: &str,
        vector: &[f32],
        filter: Option<&str>,
        topk: usize,
    ) -> Result<Vec<VectorSearchHit>, StoreError> {
        if topk == 0 || expected_model.trim().is_empty() {
            return Ok(Vec::new());
        }
        if vector.is_empty() || vector.iter().any(|v| !v.is_finite()) {
            return Err(StoreError::InvalidInput);
        }
        if self.model.as_deref() != Some(expected_model.trim())
            || self
                .dimension
                .is_some_and(|dim| vector.len() != dim as usize)
        {
            return Ok(Vec::new());
        }
        let topk_i32 = i32::try_from(topk).map_err(|_| StoreError::InvalidInput)?;
        let mut query = SearchQuery::new(FIELD_EMBEDDING, vector, topk_i32)
            .map_err(|_| StoreError::SearchEngine)?;
        if let Some(expr) = filter.map(str::trim).filter(|s| !s.is_empty()) {
            query
                .set_filter(expr)
                .map_err(|_| StoreError::SearchEngine)?;
        }
        query
            .set_include_vector(false)
            .map_err(|_| StoreError::SearchEngine)?;
        query
            .set_output_fields(&[FIELD_ROW_ID])
            .map_err(|_| StoreError::SearchEngine)?;
        let docs = self
            .collection
            .query(&query)
            .map_err(|_| StoreError::SearchEngine)?;
        let mut hits = Vec::with_capacity(docs.len());
        for doc in docs {
            let row_id = doc
                .get_pk()
                .filter(|pk| !pk.is_empty())
                .ok_or(StoreError::StoreCorrupt)?
                .to_owned();
            let raw_distance = doc.get_score();
            if !raw_distance.is_finite() {
                return Err(StoreError::StoreCorrupt);
            }
            // Zvec `MetricType::Cosine` returns cosine distance (0.0 = exact match);
            // convert to similarity so higher scores consistently mean closer hits.
            let score = 1.0_f32 - raw_distance;
            hits.push(VectorSearchHit { row_id, score });
        }
        hits.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.row_id.cmp(&right.row_id))
        });
        Ok(hits)
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        self.collection
            .flush()
            .map_err(|_| StoreError::SearchEngine)
    }

    pub fn optimize(&self) -> Result<(), StoreError> {
        self.collection
            .optimize()
            .map_err(|_| StoreError::SearchEngine)
    }

    /// Explicitly flush and release the collection handle and its `LOCK`.
    pub fn try_close(self) -> Result<(), StoreError> {
        let _ = self.collection.flush();
        self.collection
            .try_close()
            .map_err(|_| StoreError::SearchEngine)
    }

    pub(crate) fn apply_cleanup(
        &self,
        delete_refs: &[&str],
        live_row_ids: &[&str],
        hard_purge: bool,
        check_orphans: bool,
    ) -> Result<VectorCleanupOutcome, StoreError> {
        if !delete_refs.is_empty() {
            self.delete(delete_refs)?;
        }
        if hard_purge {
            self.optimize()?;
            if !delete_refs.is_empty() && !self.existing_hashes(delete_refs)?.is_empty() {
                return Ok(VectorCleanupOutcome::ResidualDeletedIds);
            }
        } else if !delete_refs.is_empty() {
            self.flush()?;
        }
        if hard_purge || check_orphans {
            let live_in_zvec = self.existing_hashes(live_row_ids)?.len() as u64;
            if self.stats()?.doc_count > live_in_zvec {
                return Ok(VectorCleanupOutcome::OrphanRows);
            }
        }
        Ok(VectorCleanupOutcome::Kept)
    }
}

fn collection_options(read_only: bool) -> Result<CollectionOptions, StoreError> {
    let mut opts = CollectionOptions::new().map_err(|_| StoreError::SearchEngine)?;
    opts.set_enable_mmap(true)
        .map_err(|_| StoreError::SearchEngine)?;
    opts.set_max_buffer_size(ZVEC_WRITE_BUFFER_BYTES)
        .map_err(|_| StoreError::SearchEngine)?;
    opts.set_read_only(read_only)
        .map_err(|_| StoreError::SearchEngine)?;
    Ok(opts)
}

fn create_private_collection(
    dir: &Path,
    path_str: &str,
    model: &str,
    dimension: u32,
    opts: &CollectionOptions,
) -> Result<Collection, StoreError> {
    let schema = build_schema(dimension)?;
    let collection = Collection::create_and_open(path_str, &schema, Some(opts))
        .map_err(|_| StoreError::SearchEngine)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|_| StoreError::Io)?;
    write_meta(
        dir,
        &VectorIndexMeta {
            schema_version: VECTOR_SCHEMA_VERSION,
            model: model.to_owned(),
            dimension,
            pending_cleanup: false,
            pending_hard_purge: false,
            pending_delete_ids: Vec::new(),
        },
    )?;
    validate_current_schema(&collection)?;
    Ok(collection)
}

pub(crate) fn has_pending_cleanup(dir: &Path) -> bool {
    read_meta(dir).is_none_or(|meta| meta.pending_cleanup)
}

fn existing_private_dir(dir: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(StoreError::StoreCorrupt),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StoreError::Io),
    }
}

pub(crate) fn mark_pending_cleanup_if_needed(
    dir: &Path,
    deleted_search_rows: &[String],
    purged_targets: &[String],
    hard_purge: bool,
) -> Result<(), StoreError> {
    if !hard_purge && deleted_search_rows.is_empty() && purged_targets.is_empty() {
        return Ok(());
    }
    mark_pending_cleanup(dir, deleted_search_rows, purged_targets, hard_purge)
}

pub(crate) fn mark_pending_cleanup(
    dir: &Path,
    deleted_search_rows: &[String],
    purged_targets: &[String],
    hard_purge: bool,
) -> Result<(), StoreError> {
    if !existing_private_dir(dir)? {
        return Ok(());
    }
    let Some(mut meta) = read_meta(dir) else {
        return Ok(());
    };
    let overflowed =
        meta.pending_cleanup && meta.pending_hard_purge && meta.pending_delete_ids.is_empty();
    meta.pending_cleanup = true;
    meta.pending_hard_purge |= hard_purge;
    if !overflowed {
        let mut ids = std::collections::BTreeSet::new();
        ids.extend(meta.pending_delete_ids.iter().cloned());
        ids.extend(deleted_search_rows.iter().cloned());
        ids.extend(purged_targets.iter().cloned());
        if ids.len() > MAX_PENDING_DELETE_IDS {
            meta.pending_delete_ids.clear();
            meta.pending_hard_purge = true;
        } else {
            meta.pending_delete_ids = ids.into_iter().collect();
        }
    }
    write_meta(dir, &meta)
}

pub(crate) fn clear_pending_cleanup(dir: &Path) -> Result<(), StoreError> {
    if !existing_private_dir(dir)? {
        return Ok(());
    }
    let Some(mut meta) = read_meta(dir) else {
        return Ok(());
    };
    if !meta.pending_cleanup && !meta.pending_hard_purge && meta.pending_delete_ids.is_empty() {
        return Ok(());
    }
    meta.pending_cleanup = false;
    meta.pending_hard_purge = false;
    meta.pending_delete_ids.clear();
    write_meta(dir, &meta)
}

pub(crate) fn reconcile_pending_cleanup(
    dir: &Path,
    live_row_ids: &[&str],
    force_hard_purge: bool,
) -> Result<(), StoreError> {
    let Some(meta) = read_meta(dir) else {
        fs::remove_dir_all(dir).map_err(|_| StoreError::Io)?;
        return Ok(());
    };
    if !force_hard_purge && !meta.pending_cleanup {
        return Ok(());
    }
    let index = match ZvecVectorIndex::open_writable_existing(dir) {
        Ok(index) => index,
        Err(_) => {
            fs::remove_dir_all(dir).map_err(|_| StoreError::Io)?;
            return Ok(());
        }
    };
    let delete_refs = meta
        .pending_delete_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let hard = meta.pending_hard_purge || force_hard_purge;
    let outcome = index.apply_cleanup(&delete_refs, live_row_ids, hard, true)?;
    index.try_close()?;
    if outcome != VectorCleanupOutcome::Kept {
        fs::remove_dir_all(dir).map_err(|_| StoreError::Io)?;
        return Ok(());
    }
    clear_pending_cleanup(dir)
}

fn read_meta(dir: &Path) -> Option<VectorIndexMeta> {
    let path = dir.join(META_FILE_NAME);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_meta(dir: &Path, meta: &VectorIndexMeta) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec(meta).map_err(|_| StoreError::StoreCorrupt)?;
    let path = dir.join(META_FILE_NAME);
    if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(StoreError::StoreCorrupt);
    }
    let tmp_path = dir.join(format!(".{META_FILE_NAME}.tmp"));
    let write_res = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        });
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io);
    }
    if fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).is_err()
        || fs::rename(&tmp_path, &path).is_err()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io);
    }
    if let Ok(dir_file) = fs::File::open(dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn matches_dimension(collection: &Collection, dimension: u32) -> bool {
    let probe = vec![0.0_f32; dimension as usize];
    let Ok(mut query) = SearchQuery::new(FIELD_EMBEDDING, &probe, 1) else {
        return false;
    };
    if query.set_include_vector(false).is_err() {
        return false;
    }
    collection.query(&query).is_ok()
}

fn build_schema(dimension: u32) -> Result<CollectionSchema, StoreError> {
    let hnsw = IndexParams::hnsw_with_quantize(MetricType::Cosine, 16, 100, QuantizeType::Int8)
        .map_err(|_| StoreError::SearchEngine)?;
    let row_id = FieldSchema::new(FIELD_ROW_ID, DataType::String, false, 0)
        .map_err(|_| StoreError::SearchEngine)?;
    let content_hash = FieldSchema::new(FIELD_CONTENT_HASH, DataType::String, false, 0)
        .map_err(|_| StoreError::SearchEngine)?;
    let invert = || IndexParams::invert(false, false).map_err(|_| StoreError::SearchEngine);
    CollectionSchema::builder(COLLECTION_NAME)
        .add_field(row_id)
        .add_field(content_hash)
        .add_indexed_field(FIELD_OBJECT_KIND, DataType::String, invert()?)
        .add_indexed_field(FIELD_REPOSITORY_ID, DataType::String, invert()?)
        .add_indexed_field(FIELD_WORKTREE_ID, DataType::String, invert()?)
        .add_indexed_field(FIELD_TASK_ID, DataType::String, invert()?)
        .add_vector_field(FIELD_EMBEDDING, DataType::VectorFp32, dimension, hnsw)
        .build()
        .map_err(|_| StoreError::SearchEngine)
}

fn validate_schema(collection: &Collection) -> Result<(), StoreError> {
    let schema = collection.schema().map_err(|_| StoreError::StoreCorrupt)?;
    if schema.name() != COLLECTION_NAME
        || !schema.has_field(FIELD_ROW_ID)
        || !schema.has_field(FIELD_EMBEDDING)
        || !schema.has_index(FIELD_EMBEDDING)
    {
        return Err(StoreError::StoreCorrupt);
    }
    let _ = collection.stats().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(())
}

fn validate_current_schema(collection: &Collection) -> Result<(), StoreError> {
    validate_schema(collection)?;
    let schema = collection.schema().map_err(|_| StoreError::StoreCorrupt)?;
    if !schema.has_field(FIELD_CONTENT_HASH)
        || !schema.has_field(FIELD_OBJECT_KIND)
        || !schema.has_field(FIELD_REPOSITORY_ID)
        || !schema.has_field(FIELD_WORKTREE_ID)
        || !schema.has_field(FIELD_TASK_ID)
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(row_id: &str, hash: &str, repo: &str, vec: &[f32]) -> VectorUpsertEntry {
        VectorUpsertEntry {
            row_id: row_id.to_owned(),
            content_hash: hash.to_owned(),
            object_kind: "work_episode".to_owned(),
            repository_id: repo.to_owned(),
            worktree_id: String::new(),
            task_id: String::new(),
            vector: vec.to_vec(),
        }
    }

    #[test]
    fn zvec_vector_index_upsert_search_delete_optimize_and_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, "embed-a", 4).unwrap();
        index
            .upsert_entries(&[
                entry("row:a", "h1", "repo:1", &[1.0, 0.0, 0.0, 0.0]),
                entry("row:b", "h2", "repo:2", &[0.0, 1.0, 0.0, 0.0]),
                entry("row:c", "h3", "repo:1", &[0.9, 0.1, 0.0, 0.0]),
            ])
            .unwrap();
        index.flush().unwrap();
        assert_eq!(index.stats().unwrap().doc_count, 3);

        let hits = index
            .search("embed-a", &[1.0, 0.0, 0.0, 0.0], None, 2)
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].row_id, "row:a");
        assert_eq!(hits[1].row_id, "row:c");

        // Model mismatch silently returns empty rather than mixing embedding spaces.
        assert!(
            index
                .search("embed-b", &[1.0, 0.0, 0.0, 0.0], None, 2)
                .unwrap()
                .is_empty()
        );

        // Scoped pre-filter returns in-scope hit even when 25 out-of-scope rows score higher globally.
        let mut crowd = Vec::with_capacity(26);
        for idx in 0..25_usize {
            crowd.push(entry(
                &format!("row:crowd:{idx:02}"),
                &format!("hc{idx}"),
                "repo:crowd",
                &[0.99, 0.01, 0.0, 0.0],
            ));
        }
        crowd.push(entry(
            "row:target",
            "ht",
            "repo:target",
            &[0.6, 0.8, 0.0, 0.0],
        ));
        index.upsert_entries(&crowd).unwrap();
        index.flush().unwrap();

        // Unfiltered top-4 is completely saturated by out-of-scope rows.
        let global_top4 = index
            .search("embed-a", &[1.0, 0.0, 0.0, 0.0], None, 4)
            .unwrap();
        assert_eq!(global_top4.len(), 4);
        assert!(global_top4.iter().all(|h| h.row_id != "row:target"));

        // Scoped top-4 pre-filters inside Zvec and returns the in-scope match.
        let scoped = index
            .search(
                "embed-a",
                &[1.0, 0.0, 0.0, 0.0],
                Some("repository_id = 'repo:target'"),
                4,
            )
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].row_id, "row:target");

        index.delete(&["row:a"]).unwrap();
        index.optimize().unwrap();
        assert_eq!(index.stats().unwrap().doc_count, 28);
        index.try_close().unwrap();

        let reopened = ZvecVectorIndex::open_read_only(&dir).unwrap();
        assert_eq!(reopened.model(), Some("embed-a"));
        assert_eq!(reopened.dimension(), Some(4));
        assert_eq!(reopened.stats().unwrap().doc_count, 28);
        reopened.try_close().unwrap();
    }

    #[test]
    fn zvec_vector_index_rejects_bad_dimension_and_non_finite_vectors() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, "embed-a", 4).unwrap();
        assert_eq!(
            index.upsert_entries(&[entry("row:bad", "h", "", &[1.0, 2.0])]),
            Err(StoreError::InvalidInput)
        );
        assert_eq!(
            index.upsert_entries(&[entry("row:nan", "h", "", &[f32::NAN, 0.0, 0.0, 0.0])]),
            Err(StoreError::InvalidInput)
        );
        index.try_close().unwrap();
    }

    #[test]
    fn zvec_vector_index_tracks_content_hash_and_rebuilds_on_model_or_dimension_drift() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, "embed-v1", 4).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        index
            .upsert_entries(&[
                entry("row:a", "hash-a1", "repo:1", &[1.0, 0.0, 0.0, 0.0]),
                entry("row:b", "hash-b1", "repo:1", &[0.0, 1.0, 0.0, 0.0]),
            ])
            .unwrap();
        index.flush().unwrap();

        let hashes = index
            .existing_hashes_for_model("embed-v1", 4, &["row:a", "row:b", "row:missing"])
            .unwrap();
        assert_eq!(hashes.len(), 2);
        assert_eq!(hashes.get("row:a").map(String::as_str), Some("hash-a1"));
        assert_eq!(hashes.get("row:b").map(String::as_str), Some("hash-b1"));
        assert!(
            index
                .existing_hashes_for_model("embed-v2", 4, &["row:a", "row:b"])
                .unwrap()
                .is_empty()
        );

        // Deleting a mix of present and absent PKs succeeds cleanly and leaves zero residuals.
        index.delete(&["row:a", "row:missing"]).unwrap();
        index.optimize().unwrap();
        assert!(index.existing_hashes(&["row:a"]).unwrap().is_empty());
        assert_eq!(index.stats().unwrap().doc_count, 1);
        index.try_close().unwrap();

        // Reopening with a DIFFERENT model of the SAME dimension wipes and recreates cleanly.
        let model_rebuilt = ZvecVectorIndex::create_or_open(&dir, "embed-v2", 4).unwrap();
        assert_eq!(model_rebuilt.model(), Some("embed-v2"));
        assert_eq!(model_rebuilt.dimension(), Some(4));
        assert_eq!(model_rebuilt.stats().unwrap().doc_count, 0);
        model_rebuilt
            .upsert_entries(&[entry("row:m2", "hash-m2", "repo:1", &[1.0, 0.0, 0.0, 0.0])])
            .unwrap();
        model_rebuilt.flush().unwrap();
        assert_eq!(model_rebuilt.stats().unwrap().doc_count, 1);
        model_rebuilt.try_close().unwrap();

        // Reopening with a different dimension wipes and recreates cleanly.
        let rebuilt = ZvecVectorIndex::create_or_open(&dir, "embed-v2", 8).unwrap();
        assert_eq!(rebuilt.dimension(), Some(8));
        assert_eq!(rebuilt.stats().unwrap().doc_count, 0);
        rebuilt
            .upsert_entries(&[entry("row:c", "hash-c", "repo:1", &[1.0; 8])])
            .unwrap();
        rebuilt.flush().unwrap();
        assert_eq!(
            rebuilt
                .existing_hashes_for_model("embed-v2", 8, &["row:c"])
                .unwrap()
                .get("row:c")
                .map(String::as_str),
            Some("hash-c")
        );
        rebuilt.try_close().unwrap();
    }
}
