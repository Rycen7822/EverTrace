pub(crate) mod asset_extraction;
pub mod deep_dream;
mod deterministic;
pub(crate) mod embedding_backfill;
mod executor;
mod import;
mod inventory;
pub(crate) mod llm_budget;
pub mod mechanical_forgetting;
pub(crate) mod procedure_distillation;
pub(crate) mod synthesis;

pub(crate) fn review_budget(
    planner: &SynthesisPlanner,
    wall: std::time::Duration,
) -> Result<evertrace_store::JobBudget, crate::semantic::SemanticServiceError> {
    let mut budget = planner.durable_budget(wall)?;
    budget.max_items = 16;
    budget.max_bytes = Some(16 * 1024);
    budget.max_input_tokens = Some(budget.max_input_tokens.unwrap().min(8192));
    budget.max_output_tokens = Some(budget.max_output_tokens.unwrap().min(4096));
    Ok(budget)
}

pub use deterministic::{
    JobResultDisposition, RecoveryAction, SupportClosureAction, classify_job_result,
    expired_leases, support_closure_result,
};
pub(crate) use executor::reconcile_repository_scope_purge_batch;
pub use executor::{
    SourceObservationCommit, WriterActorError, WriterHandle, WriterTask, open_writer,
    open_writer_with_options, spawn_writer,
};
pub use import::{
    SessionImportBudget, SessionImportError, SessionImportProgress, SessionImportWorker,
};
pub use inventory::{InventoryProgress, InventoryWorker, InventoryWorkerError};
pub(crate) use inventory::{inventory_budget, inventory_snapshot_current};
pub use synthesis::{SynthesisPlanner, SynthesisRequest, SynthesisResolution, SynthesisTarget};
