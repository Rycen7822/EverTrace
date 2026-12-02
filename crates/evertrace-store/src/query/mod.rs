//! L0002 relation and search projections.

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
pub use projection::{
    L0002ProjectionSnapshot, L0002ProjectionWorker, derive_l0002_projections,
    object_projection_hash,
};
pub(crate) use projection::{StartupL0002Base, derive_l0002_projections_at_search_generation};
