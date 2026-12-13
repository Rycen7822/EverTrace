#![forbid(unsafe_code)]
#![deny(warnings)]

//! Authoritative journal storage and the native derived search projection.

pub mod backup;
pub(crate) mod cold_facts;
pub mod command;
pub mod compact;
pub mod connection;
pub mod fts;
pub mod journal;
pub mod objects;
pub mod optimize;
pub(crate) mod payload_codec;
pub mod projections;
pub mod purge;
pub mod query;
mod read_ops;
pub mod relations;
pub mod repository;
pub mod restore;
pub mod search;
pub mod session_import;
pub(crate) mod sqlite_state;
pub mod vector_index;
pub mod vitality;

pub mod writer;

pub use backup::{
    BackupError, BackupManifest, BackupSummary, BackupTableState, BackupTableStates,
    QUIESCED_BACKUP_ALGORITHM_REVISION, QUIESCED_BACKUP_CREATE_JOB_KIND,
    QUIESCED_BACKUP_VERIFY_JOB_KIND, verify_backup,
};
pub use cold_facts::{EpisodeObsAuth, SessionReceiptSummary, SourceReceiptIdleSummary};
pub use command::*;
pub use compact::{CompactSummary, compact_externalized_sessions};
pub use connection::StoreReadHandle;
pub use journal::{JOURNAL_TABLE, JournalRow};
pub use objects::{OBJECTS_TABLE, ObjectRow, ObjectRowClass};
pub use projections::{
    ArtifactCurrentView, AttemptCurrentView, CaptureCurrentContext, CaptureCurrentItem,
    CurrentFacts, EpisodeCurrentView, InventoryCurrentContext, MemoriesCurrentContext,
    MemoryBrowseContext, NamedCurrentDependency, ObjectDeletionCandidateAdmissionView,
    OperationBurstCurrentView, PassiveSourceCurrentContext, PassiveSourceCurrentItem,
    PassiveSourceSelection, ProjectionSnapshot, RecallCurrentContext, RecallCurrentCue,
    ReconciliationArtifactContext, ReconciliationArtifactDescriptor,
    ReconciliationArtifactFrontier, ReconciliationArtifactKind, ReconciliationArtifactOwnership,
    ReconciliationFrontier, ReconciliationWorkItem, RecoveryEvidenceCurrentView,
    RepositoryReadContext, RuntimeSchedulerView, ScopeCurrentContext, ScopeCurrentRequest,
    SegmentationCurrentState, SegmentationCurrentView, SegmentationReadContext,
    SemanticCurrentView, SessionCatalogCurrentContext, StoreObjectForgetLookup,
    StoreObjectForgetOutcome, WakeMemoryLookup, WorkBindingCurrentView, WorkIdentityCurrentView,
    object_deletion_preview, reduce_journal, repository_scope_purge_preview,
};
pub use purge::{
    OBJECT_DELETION_ALGORITHM_REVISION, ObjectDeletionCandidateAdmission,
    ObjectDeletionCurrentView, ObjectDeletionPreview, ObjectDeletionProcedureImpact,
    ObjectDeletionSupportImpact, REPOSITORY_SCOPE_PURGE_ALGORITHM_REVISION,
    REPOSITORY_SCOPE_PURGE_BATCH_SIZE, REPOSITORY_SCOPE_PURGE_JOB_KIND,
    RepositoryScopePurgePreview, ScopePurgeCurrentView, advance_repository_scope_purge,
    bind_deletion_procedure_holds, pending_object_deletion, pending_repository_scope_purge,
    purged_object_deletion, terminal_repository_scope_purge_job,
};
pub use query::{
    DefaultRetrievalSuppressionGeneration, L0002ProjectionSnapshot,
    default_retrieval_suppression_ref_hash, derive_l0002_projections, object_projection_hash,
};
pub use read_ops::WebSearchCandidateContext;
pub use relations::{RELATIONS_TABLE, RelationProjectionRow};
pub use search::{
    SEARCH_PROJECTION_GENERATION, SEARCH_TABLE, SearchHardFilter, SearchIndex, SearchProjectionRow,
    SearchSnapshot,
};
pub use session_import::*;
pub use vitality::{
    DormantReason, NegativePairEntry, ProposalAuditInfo, VitalityEntry, VitalityKey,
    VitalityObjectKind, VitalityOverlay, VitalityStore, VitalitySweepStats, store_file_identity,
    vitality_db_path,
};
pub use writer::{
    ClosedJournalWriter, CommittedCommand, JournalWriter, MAX_COMMITTED_COMMAND_READ,
    NativeDiagnosticSummary, NativeDiagnosticTable, NativeDiagnostics,
    NormalSearchCandidateRequest, NormalSearchReadContext, SiblingWriterLock, StoreOpenOptions,
};
