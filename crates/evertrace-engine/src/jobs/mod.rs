pub(crate) mod asset_extraction;
mod deterministic;
pub(crate) mod embedding_backfill;
mod executor;
mod import;
mod inventory;
pub(crate) mod llm_budget;
pub(crate) mod procedure;
pub(crate) mod procedure_distillation;
pub(crate) mod synthesis;

pub use deterministic::{
    JobResultDisposition, RecoveryAction, SupportClosureAction, classify_job_result,
    expired_leases, support_closure_result,
};
pub(crate) use executor::reconcile_repository_scope_purge_batch;
pub use executor::{WriterActorError, WriterHandle, WriterTask, open_writer, spawn_writer};
pub use import::{
    SessionImportBudget, SessionImportError, SessionImportProgress, SessionImportWorker,
};
pub use inventory::{InventoryProgress, InventoryWorker, InventoryWorkerError};
pub(crate) use inventory::{inventory_budget, inventory_snapshot_current};
pub use synthesis::{SynthesisPlanner, SynthesisRequest, SynthesisResolution, SynthesisTarget};
