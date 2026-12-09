mod derive;
mod projection;
mod relation_assembly;

pub use derive::{
    DefaultRetrievalSuppressionGeneration, canonical_lineage_source, canonical_physical_source,
    canonical_procedure_negative_source, canonical_procedure_usage_source,
    canonical_support_contract_source, canonical_work_binding_source,
    canonical_work_episode_source, default_retrieval_suppression_ref_hash,
    scoped_procedure_usage_root, scoped_research_source,
};
pub(crate) use derive::{
    closed_episode_search_row, exact_identifier_row_with_payload, should_index_surface_for_search,
    surface_row, wiki_search_row_from_atoms,
};
pub(crate) use projection::derive_l0002_from_store_state;
pub use projection::{L0002ProjectionSnapshot, derive_l0002_projections, object_projection_hash};
pub(crate) use relation_assembly::{add_semantic, index_typed_ids, is_typed_id_str};
