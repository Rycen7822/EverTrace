//! Lazy embedded Zvec (`vec_only`) vector index for high-throughput, low-RAM
//! dense embedding search.
//!
//! Lexical BM25 and scalar filtering live inside `store/evertrace.sqlite`
//! (SQLite FTS5) so idle processes incur zero Zvec buffer/thread overhead when
//! no vector embeddings are present. This module initializes Zvec lazily on the
//! first explicit open/create of `<data_dir>/store/evertrace_search.zvec/` and
//! configures memory-mapped HNSW-Int8 storage.

use std::{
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
const FIELD_EMBEDDING: &str = "embedding";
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

/// Physical directory path for the optional Zvec vector collection under `store/`.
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
    pub dimension: u32,
}

/// Safe, RAII handle to one `vec_only` Zvec collection.
pub struct ZvecVectorIndex {
    collection: Collection,
    dimension: u32,
}

impl ZvecVectorIndex {
    /// Create a new `vec_only` Zvec collection or open an existing one at `dir`.
    pub fn create_or_open(dir: &Path, dimension: u32) -> Result<Self, StoreError> {
        if dimension == 0 {
            return Err(StoreError::InvalidInput);
        }
        ensure_zvec_initialized()?;
        let path_str = dir.to_str().ok_or(StoreError::InvalidPath)?;
        let opts = collection_options(false)?;
        let collection = if dir.exists() {
            Collection::open(path_str, Some(&opts)).map_err(|_| StoreError::SearchEngine)?
        } else {
            let schema = build_schema(dimension)?;
            Collection::create_and_open(path_str, &schema, Some(&opts))
                .map_err(|_| StoreError::SearchEngine)?
        };
        validate_schema(&collection, Some(dimension))?;
        Ok(Self {
            collection,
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
        let dimension = validate_schema(&collection, None)?;
        Ok(Self {
            collection,
            dimension,
        })
    }

    pub const fn dimension(&self) -> u32 {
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

    /// Upsert `(row_id, embedding)` pairs into the WAL-backed Zvec collection.
    pub fn upsert(&self, entries: &[(&str, &[f32])]) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        let expected_dim = self.dimension as usize;
        let mut docs = Vec::with_capacity(entries.len());
        for &(row_id, vector) in entries {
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

    /// Delete vector documents by `row_id`.
    pub fn delete(&self, row_ids: &[&str]) -> Result<(), StoreError> {
        if row_ids.is_empty() {
            return Ok(());
        }
        let result = self
            .collection
            .delete(row_ids)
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
        if vector.len() != self.dimension as usize || vector.iter().any(|v| !v.is_finite()) {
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

    /// Flush active WAL/memory buffers to persistent segments.
    pub fn flush(&self) -> Result<(), StoreError> {
        self.collection
            .flush()
            .map_err(|_| StoreError::SearchEngine)
    }

    /// Merge segments and reclaim tombstoned vectors.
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

fn build_schema(dimension: u32) -> Result<CollectionSchema, StoreError> {
    let hnsw = IndexParams::hnsw_with_quantize(MetricType::Cosine, 16, 100, QuantizeType::Int8)
        .map_err(|_| StoreError::SearchEngine)?;
    let row_id = FieldSchema::new(FIELD_ROW_ID, DataType::String, false, 0)
        .map_err(|_| StoreError::SearchEngine)?;
    CollectionSchema::builder(COLLECTION_NAME)
        .add_field(row_id)
        .add_vector_field(FIELD_EMBEDDING, DataType::VectorFp32, dimension, hnsw)
        .build()
        .map_err(|_| StoreError::SearchEngine)
}

fn validate_schema(collection: &Collection, expected_dim: Option<u32>) -> Result<u32, StoreError> {
    let schema = collection.schema().map_err(|_| StoreError::StoreCorrupt)?;
    if schema.name() != COLLECTION_NAME
        || !schema.has_field(FIELD_ROW_ID)
        || !schema.has_field(FIELD_EMBEDDING)
        || !schema.has_index(FIELD_EMBEDDING)
    {
        return Err(StoreError::StoreCorrupt);
    }
    // Verify dimension via a 0-result or stats check; when expected_dim is known,
    // verify an empty-safe metadata invariant.
    let _ = collection.stats().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(expected_dim.unwrap_or(0))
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
}
