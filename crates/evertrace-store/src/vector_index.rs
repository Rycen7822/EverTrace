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
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use zvec_rust::{
    Collection, CollectionOptions, CollectionSchema, ConfigBuilder, DataType, Doc, FieldSchema,
    IndexParams, MetricType, QuantizeType, SearchQuery,
};

use crate::StoreError;

pub const VECTOR_INDEX_DIR: &str = "evertrace_search.zvec";
const COLLECTION_NAME: &str = "evertrace_search_vectors";
const FIELD_ROW_ID: &str = "row_id";
const FIELD_CONTENT_HASH: &str = "content_hash";
const FIELD_EMBEDDING: &str = "embedding";
const FETCH_CHUNK_SIZE: usize = 256;
/// Zvec enforces memory_limit > 104,857,600 bytes (100 MiB).
const ZVEC_MEMORY_LIMIT_BYTES: u64 = 128 * 1024 * 1024;
const ZVEC_WRITE_BUFFER_BYTES: u64 = 4 * 1024 * 1024;
const ZVEC_THREADS: u32 = 2;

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
    pub dimension: Option<u32>,
}

pub struct ZvecVectorIndex {
    collection: Collection,
    dimension: Option<u32>,
}

impl ZvecVectorIndex {
    pub fn create_or_open(dir: &Path, dimension: u32) -> Result<Self, StoreError> {
        if dimension == 0 {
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
                let reusable = match Collection::open(path_str, Some(&opts)) {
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
                };
                if let Some(existing) = reusable {
                    existing
                } else {
                    // Derived vector index is 100% rebuildable; wipe and recreate on schema/dim drift.
                    fs::remove_dir_all(dir).map_err(|_| StoreError::Io)?;
                    create_private_collection(dir, path_str, dimension, &opts)?
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_collection(dir, path_str, dimension, &opts)?
            }
            Err(_) => return Err(StoreError::Io),
        };
        Ok(Self {
            collection,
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
        Ok(Self {
            collection,
            dimension: None,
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
        Ok(Self {
            collection,
            dimension: None,
        })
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
            dimension: self.dimension,
        })
    }

    pub fn upsert(&self, entries: &[(&str, &[f32])]) -> Result<(), StoreError> {
        let with_hashes = entries
            .iter()
            .map(|&(row_id, vector)| (row_id, "", vector))
            .collect::<Vec<_>>();
        self.upsert_with_hashes(&with_hashes)
    }

    pub fn upsert_with_hashes(&self, entries: &[(&str, &str, &[f32])]) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let expected_dim = self.dimension.ok_or(StoreError::SearchEngine)? as usize;
        let mut docs = Vec::with_capacity(entries.len());
        for &(row_id, content_hash, vector) in entries {
            if row_id.is_empty()
                || vector.len() != expected_dim
                || vector.iter().any(|v| !v.is_finite())
            {
                return Err(StoreError::InvalidInput);
            }
            let mut doc = Doc::new().map_err(|_| StoreError::SearchEngine)?;
            doc.try_set_pk(row_id)
                .map_err(|_| StoreError::InvalidInput)?;
            doc.add_string(FIELD_ROW_ID, row_id)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_string(FIELD_CONTENT_HASH, content_hash)
                .map_err(|_| StoreError::SearchEngine)?;
            doc.add_vector_f32(FIELD_EMBEDDING, vector)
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
    /// score / ascending `row_id` tie-break order.
    pub fn search(&self, vector: &[f32], topk: usize) -> Result<Vec<VectorSearchHit>, StoreError> {
        if topk == 0 {
            return Ok(Vec::new());
        }
        if vector.is_empty()
            || self
                .dimension
                .is_some_and(|dim| vector.len() != dim as usize)
            || vector.iter().any(|v| !v.is_finite())
        {
            return Err(StoreError::InvalidInput);
        }
        let topk_i32 = i32::try_from(topk).map_err(|_| StoreError::InvalidInput)?;
        let mut query = SearchQuery::new(FIELD_EMBEDDING, vector, topk_i32)
            .map_err(|_| StoreError::SearchEngine)?;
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
    dimension: u32,
    opts: &CollectionOptions,
) -> Result<Collection, StoreError> {
    let schema = build_schema(dimension)?;
    let collection = Collection::create_and_open(path_str, &schema, Some(opts))
        .map_err(|_| StoreError::SearchEngine)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|_| StoreError::Io)?;
    validate_current_schema(&collection)?;
    Ok(collection)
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
    CollectionSchema::builder(COLLECTION_NAME)
        .add_field(row_id)
        .add_field(content_hash)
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
    if !schema.has_field(FIELD_CONTENT_HASH) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zvec_vector_index_upsert_search_delete_optimize_and_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, 4).unwrap();
        index
            .upsert(&[
                ("row:a", &[1.0, 0.0, 0.0, 0.0]),
                ("row:b", &[0.0, 1.0, 0.0, 0.0]),
                ("row:c", &[0.9, 0.1, 0.0, 0.0]),
            ])
            .unwrap();
        index.flush().unwrap();
        assert_eq!(index.stats().unwrap().doc_count, 3);

        let hits = index.search(&[1.0, 0.0, 0.0, 0.0], 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].row_id, "row:a");
        assert_eq!(hits[1].row_id, "row:c");

        index.delete(&["row:a"]).unwrap();
        index.optimize().unwrap();
        assert_eq!(index.stats().unwrap().doc_count, 2);
        index.try_close().unwrap();

        let reopened = ZvecVectorIndex::open_read_only(&dir).unwrap();
        assert_eq!(reopened.stats().unwrap().doc_count, 2);
        reopened.try_close().unwrap();
    }

    #[test]
    fn zvec_vector_index_rejects_bad_dimension_and_non_finite_vectors() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, 4).unwrap();
        assert_eq!(
            index.upsert(&[("row:bad", &[1.0, 2.0])]),
            Err(StoreError::InvalidInput)
        );
        assert_eq!(
            index.upsert(&[("row:nan", &[f32::NAN, 0.0, 0.0, 0.0])]),
            Err(StoreError::InvalidInput)
        );
        index.try_close().unwrap();
    }

    #[test]
    fn zvec_vector_index_tracks_content_hash_and_rebuilds_on_dimension_drift() {
        let temp = tempfile::tempdir().unwrap();
        let dir = vector_index_path(temp.path());
        let index = ZvecVectorIndex::create_or_open(&dir, 4).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        index
            .upsert_with_hashes(&[
                ("row:a", "hash-a1", &[1.0, 0.0, 0.0, 0.0]),
                ("row:b", "hash-b1", &[0.0, 1.0, 0.0, 0.0]),
            ])
            .unwrap();
        index.flush().unwrap();

        let hashes = index
            .existing_hashes(&["row:a", "row:b", "row:missing"])
            .unwrap();
        assert_eq!(hashes.len(), 2);
        assert_eq!(hashes.get("row:a").map(String::as_str), Some("hash-a1"));
        assert_eq!(hashes.get("row:b").map(String::as_str), Some("hash-b1"));

        // Deleting a mix of present and absent PKs succeeds cleanly and leaves zero residuals.
        index.delete(&["row:a", "row:missing"]).unwrap();
        index.optimize().unwrap();
        assert!(index.existing_hashes(&["row:a"]).unwrap().is_empty());
        assert_eq!(index.stats().unwrap().doc_count, 1);
        index.try_close().unwrap();

        // Reopening with a different dimension wipes and recreates cleanly.
        let rebuilt = ZvecVectorIndex::create_or_open(&dir, 8).unwrap();
        assert_eq!(rebuilt.dimension(), Some(8));
        assert_eq!(rebuilt.stats().unwrap().doc_count, 0);
        rebuilt
            .upsert_with_hashes(&[("row:c", "hash-c", &[1.0; 8])])
            .unwrap();
        rebuilt.flush().unwrap();
        assert_eq!(
            rebuilt
                .existing_hashes(&["row:c"])
                .unwrap()
                .get("row:c")
                .map(String::as_str),
            Some("hash-c")
        );
        rebuilt.try_close().unwrap();
    }
}
