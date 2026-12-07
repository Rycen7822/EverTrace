use std::sync::Arc;

use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    config::LlmConfig,
    inventory::CapabilityCoverageSummary,
    query::{
        MemoryBrowseOrder, MemoryBrowseQuery, MemoryMetadataPage, MemoryReadingKind,
        MemoryScopeSelection, MetadataBatchQuery, MetadataReadOutcome, MetadataReadPage,
        MetadataReadQuery,
    },
};
use evertrace_engine::{EngineService, WriterHandle};
use tokio::sync::RwLock;

pub async fn read_memories_batch(
    writer: &WriterHandle,
    expected_frontier: Option<u64>,
    config_hash: [u8; 32],
    report: &Arc<RwLock<Option<CodexCapabilities>>>,
) -> MemoryMetadataPage {
    read_memories_batch_kind(
        writer,
        expected_frontier,
        config_hash,
        report,
        MemoryReadingKind::All,
    )
    .await
}

pub async fn read_memories_batch_kind(
    writer: &WriterHandle,
    expected_frontier: Option<u64>,
    config_hash: [u8; 32],
    report: &Arc<RwLock<Option<CodexCapabilities>>>,
    kind: MemoryReadingKind,
) -> MemoryMetadataPage {
    let outcome = EngineService::read_metadata_batch(
        writer.clone(),
        Box::new(MetadataBatchQuery {
            expected_frontier,
            expected_data_identity: None,
            items: vec![MetadataReadQuery::Memories {
                query: Box::new(MemoryBrowseQuery {
                    selection: MemoryScopeSelection::All,
                    include_global: false,
                    kind,
                    order: MemoryBrowseOrder::RecordedNewest,
                    epistemic_status: None,
                    authority: None,
                    atom_lifecycle: None,
                    vitality: None,
                    time_range: None,
                }),
                after: None,
                limit: 32,
            }],
        }),
        config_hash,
        &LlmConfig::default(),
        Arc::clone(report),
    )
    .await
    .expect("read_metadata_batch");
    match outcome {
        MetadataReadOutcome::Page(batch) => match batch.items.into_iter().next().unwrap() {
            MetadataReadPage::Memories { page } => *page,
            _ => panic!("expected memories page"),
        },
        other => panic!("expected memories page, got {other:?}"),
    }
}

pub fn empty_capability_coverage() -> CapabilityCoverageSummary {
    CapabilityCoverageSummary {
        inventory_refs: Vec::new(),
        present_assets: 0,
        unobserved_sources: 0,
        unknown_contracts: 0,
        equivalent_assets: Vec::new(),
        incremental_base_revision: None,
        omissions: Vec::new(),
        likely_redundant: false,
    }
}
