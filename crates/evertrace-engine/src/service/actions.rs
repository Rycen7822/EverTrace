use std::{collections::BTreeSet, path::Path};

use evertrace_capture::{CaptureOutcome, CaptureRecordInput, CaptureRuntime, RuntimeSnapshot};
use evertrace_codex::binding::{CanonicalBindingCall, PublicWorkspace};
use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, IdentityStrength, InstructionAuthority, ObservationRole,
        SourceInstanceId, SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
        source_observation_id,
    },
    ids::{AtomId, CommandId, CoreMembershipId, ProcedureId, RequestId},
    query::{
        CountUnit, FacetParseStatus, LifecycleBoundary, Polarity, QuantityConstraint,
        QueryFacetSet, RetrievalBudget, RetrievalCompleteness, SearchContext, SearchIntent,
        SuppressionSnapshot, TemporalMode,
    },
    recall::{
        RecallAgentResponse, RecallLedgerEvent, RecallObligationState, RetrievalOutcomeState,
    },
};
use evertrace_domain::{
    revision::RevisionId,
    semantic::{
        AtomProposalPayload, CoreMembershipProposalPayload, ProposalCreatedBy, ProposalEligibility,
        ProposalOperation, ProposalPayload, ProposalTargetId, ProposalTargetKind,
    },
};
use evertrace_store::{
    JournalCommand, JournalEventDraft, JournalPayload, ObjectDeletionCurrentView, ObjectRow,
    ProjectionSnapshot, SearchIndex, SemanticCurrentView,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    EvidenceIngestor, WriterActorError, WriterHandle,
    search::{ExplicitTemporalQuery, ProductionSearch},
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
};

use super::{
    McpBindingAuthority, McpBindingError, McpQueryAnchor, McpResolvedScope, McpScopeMechanism,
    scope::resolve_query_anchor,
};

mod read;
mod work;
mod write;

struct McpRequestScope {
    binding: McpResolvedScope,
    anchor: McpQueryAnchor,
    snapshot: ProjectionSnapshot,
}

struct NormalSearchScope {
    binding: McpResolvedScope,
    anchor: McpQueryAnchor,
    deadline: std::time::Instant,
    context: evertrace_store::NormalSearchReadContext,
    target_anchors: Vec<String>,
    work_relation: Option<crate::search::WorkRelation>,
    temporal: Option<ExplicitTemporalQuery>,
    count_unit: Option<CountUnit>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpServiceAction {
    Search,
    Get,
    Add,
    Organize,
}

impl McpServiceAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Get => "get",
            Self::Add => "add",
            Self::Organize => "organize",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpServiceStatus {
    Ok,
    NoMatch,
    NoRecallNeeded,
    Partial,
    DegradedIndex,
    ScopeUnresolved,
    Untrusted,
    Conflict,
    InvalidInput,
    NotFound,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpServiceItem {
    pub partition: McpItemPartition,
    pub kind: String,
    pub object_ref: Option<String>,
    pub object_revision_ref: Option<String>,
    pub source_revision_ref: Option<String>,
    pub scope: Option<String>,
    pub applicability: Option<String>,
    pub authority: Option<String>,
    pub content_trust: ContentTrust,
    pub capture_completeness: Option<String>,
    pub instruction_authority: InstructionAuthority,
    pub text: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpItemPartition {
    NormativeConstraint,
    Procedure,
    Evidence,
    Warning,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpServiceResult {
    pub request_id: RequestId,
    pub status: McpServiceStatus,
    pub scope: String,
    pub freshness: String,
    pub completeness: String,
    pub items: Vec<McpServiceItem>,
    pub warnings: Vec<String>,
    pub truncated: bool,
    pub next_refs: Vec<String>,
}

pub struct McpServiceRequest {
    pub request_id: RequestId,
    pub action: McpServiceAction,
    pub workspace: String,
    pub input: String,
    pub refs: Vec<String>,
    pub client_cwd: String,
}

#[derive(Debug, Error)]
pub enum McpServiceError {
    #[error("MCP service store failed")]
    Store,
}

#[derive(Clone)]
pub struct McpActionService {
    bindings: McpBindingAuthority,
    search_index: SearchIndex,
    writer: WriterHandle,
    runtime_snapshot: RuntimeSnapshot,
    operation_config: Option<std::sync::Arc<evertrace_domain::config::EffectiveConfig>>,
    native_peer: Option<(crate::repository::NativeHostPeer, std::sync::Weak<()>)>,
    session_report:
        Option<std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>>,
    vitality: Option<std::sync::Arc<evertrace_store::VitalityStore>>,
}

impl McpActionService {
    /// Server-only kernel carrier; no request field or caller identity assertion.
    pub fn for_native_peer(
        &self,
        peer: Option<crate::repository::NativeHostPeer>,
        connection: std::sync::Weak<()>,
    ) -> Self {
        let mut operation = self.clone();
        operation.native_peer = peer.map(|peer| (peer, connection));
        operation
    }

    pub fn with_session_report(
        mut self,
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    ) -> Self {
        self.session_report = Some(report);
        self
    }

    pub fn with_vitality(
        mut self,
        vitality: std::sync::Arc<evertrace_store::VitalityStore>,
    ) -> Self {
        self.vitality = Some(vitality);
        self
    }
    /// Called only with the final response revision set retained by the UDS connection.
    pub async fn confirm_procedure_return(
        &self,
        original_request: RequestId,
        acknowledgement: RequestId,
        returned: &[RevisionId],
    ) -> Result<(), McpServiceError> {
        self.writer
            .confirm_procedure_return(
                original_request,
                acknowledgement,
                returned.to_vec(),
                self.runtime_snapshot.effective_config_hash,
                self.operation_config
                    .as_ref()
                    .ok_or(McpServiceError::Store)?
                    .config()
                    .procedure
                    .stable_min_outcome_supported,
            )
            .await
            .map_err(|_| McpServiceError::Store)
    }

    pub fn for_config(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
    ) -> Result<Self, McpServiceError> {
        let mut operation = self.clone();
        operation.runtime_snapshot =
            crate::config_reload::operation_runtime(&self.runtime_snapshot, config)
                .map_err(|_| McpServiceError::Store)?;
        operation.operation_config = Some(std::sync::Arc::new(config.clone()));
        Ok(operation)
    }

    pub async fn open(
        bindings: McpBindingAuthority,
        data_dir: &Path,
        writer: WriterHandle,
        runtime_snapshot: RuntimeSnapshot,
    ) -> Result<Self, McpServiceError> {
        let search_index = SearchIndex::open_with_read_handle(data_dir, writer.read_handle())
            .await
            .map_err(|_| McpServiceError::Store)?;
        Ok(Self::new(bindings, search_index, writer, runtime_snapshot))
    }

    pub fn new(
        bindings: McpBindingAuthority,
        search_index: SearchIndex,
        writer: WriterHandle,
        runtime_snapshot: RuntimeSnapshot,
    ) -> Self {
        Self {
            bindings,
            search_index,
            writer,
            runtime_snapshot,
            operation_config: None,
            native_peer: None,
            session_report: None,
            vitality: None,
        }
    }

    pub async fn handle(
        &self,
        connection_id: &str,
        request: McpServiceRequest,
    ) -> Result<McpServiceResult, McpServiceError> {
        let McpServiceRequest {
            request_id,
            action,
            workspace,
            input,
            refs,
            client_cwd,
        } = request;
        let call = CanonicalBindingCall {
            action: action.as_str().into(),
            workspace,
            input: input.clone(),
            refs: refs.clone(),
        };
        if call.validate_transport().is_err() {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                "unresolved",
                "unknown",
                ["invalid_call"],
            ));
        }
        if self
            .bindings
            .pin_client_cwd(connection_id, &client_cwd)
            .is_err()
        {
            return Ok(scope_unresolved(request_id));
        }
        let mut binding = match self.bindings.resolve(&call) {
            Ok(scope) => scope,
            Err(McpBindingError::ScopeUnresolved) => return Ok(scope_unresolved(request_id)),
        };
        let effective_cwd = binding.effective_cwd(&client_cwd).to_owned();
        if binding.mechanism == McpScopeMechanism::ExactClaim
            && let Some((peer, connection)) = &self.native_peer
            && let Ok(data_root) = self.runtime_snapshot.data_dir()
        {
            binding.inventory_host = self.bindings.observe_inventory_host(
                connection_id,
                *peer,
                connection.clone(),
                data_root,
                std::path::Path::new(&effective_cwd),
            );
            if let Some(host) = binding
                .inventory_host
                .as_ref()
                .filter(|host| host.cwd == std::path::Path::new(&effective_cwd))
                && let Some(report) = binding.repository_report.as_ref()
            {
                let observation = evertrace_codex::inventory::InventoryHostObservation {
                    host_kind: host.host_kind,
                    home: host.home.clone(),
                    config_root: host.config_root.clone(),
                    cwd: host.cwd.clone(),
                    profile: host.profile.clone(),
                    selections_observed: host.selections_observed,
                };
                if let Ok(report) = report.as_ref().clone().with_inventory_host(observation) {
                    binding.repository_report = Some(std::sync::Arc::new(report));
                }
            }
            self.bindings
                .retain_inventory_report(connection_id, &effective_cwd, &binding);
        }
        let filtered_search =
            action == McpServiceAction::Search && crate::search::has_search_filter(&input);
        let (declared_mode, work_relation, temporal, count_unit, grounded_search) = if action
            == McpServiceAction::Search
            && let Ok((text, filters)) = crate::search::explicit_search_filters(&input)
        {
            let invalid = |warning| {
                empty_result(
                    request_id,
                    McpServiceStatus::InvalidInput,
                    &scope_label_for_binding(&binding, None),
                    "unknown",
                    [warning],
                )
            };
            let Ok(temporal) = crate::search::explicit_temporal_query(text, &refs) else {
                return Ok(invalid("invalid_temporal_query"));
            };
            let Ok(count_unit) = crate::search::explicit_count_unit(text, &refs) else {
                return Ok(invalid("invalid_count_query"));
            };
            let Ok(work_relation) = crate::search::WorkRelation::parse(text, &refs) else {
                return Ok(invalid("invalid_relation_query"));
            };
            let grounded = crate::search::explicit_exact_slots(text, &refs).is_some()
                || crate::search::explicit_atom_relation(text, &refs).is_some()
                || crate::search::explicit_global_support(text, &refs).is_some()
                || crate::search::entity_list_topic(text).is_some();
            (
                filters.and_then(|f| f.mode),
                work_relation,
                temporal,
                count_unit,
                grounded,
            )
        } else {
            (None, None, None, None, false)
        };
        let exact_operator = temporal.is_some() || count_unit.is_some();
        let work_search = work_relation.is_none()
            && !exact_operator
            && work::has_work_refs(action, &input, &refs);
        if filtered_search && work_search {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::InvalidInput,
                "unresolved",
                "unknown",
                ["unsupported_filtered_work_search"],
            ));
        }
        if action == McpServiceAction::Search && input != "@due" && !work_search {
            let request = normal_search_scope_request(&binding, &effective_cwd);
            let context = self
                .writer
                .normal_search_current_context(request)
                .await
                .map_err(|_| McpServiceError::Store)?;
            let deadline_budget = self.normal_search_deadline_budget(declared_mode);
            let deadline = std::time::Instant::now() + deadline_budget;
            let anchor =
                super::scope::resolve_search_anchor(&context.scope, &binding, &effective_cwd);
            let structured_search =
                filtered_search || exact_operator || work_relation.is_some() || grounded_search;
            let passive_source = !structured_search
                && !refs.is_empty()
                && anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.task_id.is_none() && anchor.session_id.is_some());
            if anchor.is_none() || passive_source {
                if structured_search {
                    return Ok(scope_unresolved(request_id));
                }
                if let Some(rejected) = Box::pin(self.rejected_passive_search_scope(
                    request_id,
                    &binding,
                    anchor.as_ref(),
                    deadline,
                ))
                .await?
                {
                    return Ok(rejected);
                }
                return Box::pin(
                    self.passive_source_read(request_id, action, binding, input, refs),
                )
                .await;
            }
            let mut seen = BTreeSet::new();
            let target_anchors = refs
                .into_iter()
                .filter(|reference| {
                    evertrace_domain::query::valid_target_reference(reference)
                        && seen.insert(reference.clone())
                })
                .collect();
            let scope = NormalSearchScope {
                binding,
                anchor: anchor.expect("checked above"),
                deadline,
                context,
                target_anchors,
                work_relation,
                temporal,
                count_unit,
            };
            return self.normal_search(request_id, scope, input).await;
        }
        if action == McpServiceAction::Get
            && input != "@due"
            && !work::has_work_refs(action, &input, &refs)
        {
            let request = normal_search_scope_request(&binding, &effective_cwd);
            let facts = self
                .writer
                .scope_current_context(request)
                .await
                .map_err(|_| McpServiceError::Store)?;
            let anchor = super::scope::resolve_current_anchor(&facts, &binding, &effective_cwd);
            if anchor.is_none()
                || (anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.task_id.is_none())
                    && binding.anchor.is_some()
                    && !refs.is_empty())
            {
                return Box::pin(
                    self.passive_source_read(request_id, action, binding, input, refs),
                )
                .await;
            }
        }
        Box::pin(self.handle_snapshot_action(
            request_id,
            action,
            binding,
            &effective_cwd,
            input,
            refs,
        ))
        .await
    }

    async fn handle_snapshot_action(
        &self,
        request_id: RequestId,
        action: McpServiceAction,
        binding: McpResolvedScope,
        client_cwd: &str,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| McpServiceError::Store)?;
        if action == McpServiceAction::Add && work::is_work_annotation(&input) {
            return self
                .work_annotation(request_id, binding, snapshot, input, refs)
                .await;
        }
        let anchor = resolve_query_anchor(&snapshot, &binding, client_cwd);
        if work::has_work_refs(action, &input, &refs) {
            if action == McpServiceAction::Search && input != "@due" {
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(750);
                if let Some(rejected) = Box::pin(self.rejected_passive_search_scope(
                    request_id,
                    &binding,
                    anchor.as_ref(),
                    deadline,
                ))
                .await?
                {
                    return Ok(rejected);
                }
            }
            return self
                .passive_work_read(request_id, action, binding, snapshot, input, refs)
                .await;
        }
        let Some(anchor) = anchor else {
            drop(snapshot);
            return Box::pin(self.passive_source_read(request_id, action, binding, input, refs))
                .await;
        };
        if anchor.task_id.is_none()
            && binding.anchor.is_some()
            && !(action == McpServiceAction::Add && anchor.repository_id.is_some())
            && (!refs.is_empty()
                || !matches!(action, McpServiceAction::Search | McpServiceAction::Get)
                || input == "@due")
        {
            drop(snapshot);
            return Box::pin(self.passive_source_read(request_id, action, binding, input, refs))
                .await;
        }
        let scope = McpRequestScope {
            binding,
            anchor,
            snapshot,
        };
        match action {
            McpServiceAction::Search if input == "@due" => self.search_due(request_id, scope).await,
            McpServiceAction::Search => Ok(scope_unresolved(request_id)),
            McpServiceAction::Get => self.get(request_id, scope, input).await,
            McpServiceAction::Add => self.add(request_id, scope, input, refs).await,
            McpServiceAction::Organize => self.organize(request_id, scope, input, refs).await,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OrganizeInput {
    v: u32,
    op: String,
    target: String,
    expected_revision: Option<String>,
    patch: Value,
    reason: String,
}

#[derive(Serialize)]
struct AddResultDetails {
    authorization_status: &'static str,
    proposal_created: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    proposal_ref: Option<String>,
}

#[derive(Serialize)]
struct OrganizeResultDetails<'a> {
    target: &'a str,
    operation: &'static str,
    status: &'static str,
}

fn organize_target(
    target: &str,
    operation: ProposalOperation,
    patch: &Value,
) -> Option<(ProposalTargetKind, Option<ProposalTargetId>)> {
    if target == "new" && operation == ProposalOperation::Create {
        let kind = if patch.get("action").is_some() {
            ProposalTargetKind::CoreMembership
        } else {
            ProposalTargetKind::Atom
        };
        return Some((kind, None));
    }
    if operation == ProposalOperation::Create {
        return None;
    }
    target
        .parse::<AtomId>()
        .map(|id| (ProposalTargetKind::Atom, Some(ProposalTargetId::Atom(id))))
        .or_else(|_| {
            target.parse::<ProcedureId>().map(|id| {
                (
                    ProposalTargetKind::Procedure,
                    Some(ProposalTargetId::Procedure(id)),
                )
            })
        })
        .or_else(|_| {
            target.parse::<CoreMembershipId>().map(|id| {
                (
                    ProposalTargetKind::CoreMembership,
                    Some(ProposalTargetId::CoreMembership(id)),
                )
            })
        })
        .ok()
}

fn proposal_payload(
    target: ProposalTargetKind,
    operation: ProposalOperation,
    mut patch: Value,
    reason: String,
) -> Option<ProposalPayload> {
    if reason.is_empty() || reason.len() > 4_096 || reason.chars().any(char::is_control) {
        return None;
    }
    if target == ProposalTargetKind::CoreMembership {
        if matches!(
            operation,
            ProposalOperation::Deprecate | ProposalOperation::Replace
        ) && patch
            .as_object_mut()?
            .insert("reason".into(), Value::String(reason))
            .is_some()
        {
            return None;
        }
        let mut core: CoreMembershipProposalPayload = serde_json::from_value(patch).ok()?;
        if core.operation() != operation {
            return None;
        }
        if let CoreMembershipProposalPayload::ResolveConflict {
            left_atom_revision_id,
            right_atom_revision_id,
            ..
        }
        | CoreMembershipProposalPayload::DeclareConflict {
            left_atom_revision_id,
            right_atom_revision_id,
            ..
        } = &mut core
        {
            if left_atom_revision_id == right_atom_revision_id {
                return None;
            }
            if left_atom_revision_id > right_atom_revision_id {
                std::mem::swap(left_atom_revision_id, right_atom_revision_id);
            }
        }
        return Some(ProposalPayload::CoreMembership(Box::new(core)));
    }
    if target != ProposalTargetKind::Atom {
        let summary = serde_json::to_string(&serde_json::json!({
            "patch": patch,
            "reason": reason
        }))
        .ok()?;
        if summary.len() > 2_048 {
            return None;
        }
        return Some(ProposalPayload::ReservedTarget {
            schema_version: 1,
            summary,
        });
    }
    if operation == ProposalOperation::Deprecate {
        return Some(ProposalPayload::Atom(Box::new(
            AtomProposalPayload::Deprecate { reason },
        )));
    }
    let object = patch.as_object_mut()?;
    object.insert("operation".into(), Value::String(operation.as_str().into()));
    serde_json::from_value::<AtomProposalPayload>(patch)
        .ok()
        .map(Box::new)
        .map(ProposalPayload::Atom)
}

fn contains_protected_patch_key(value: &Value) -> bool {
    const PROTECTED: &[&str] = &[
        "authority",
        "user_authorization_provenance",
        "policy_authority_provenance",
        "trust",
        "authorized_scope_ceiling",
        "acceptance",
        "acceptance_event",
        "reviewer",
        "reviewer_identity",
    ];
    match value {
        Value::Object(values) => values.iter().any(|(key, value)| {
            PROTECTED.contains(&key.as_str()) || contains_protected_patch_key(value)
        }),
        Value::Array(values) => values.iter().any(contains_protected_patch_key),
        _ => false,
    }
}

pub(super) fn select_object_row<'a>(
    snapshot: &'a ProjectionSnapshot,
    identifier: &str,
) -> Result<Option<(&'a ObjectRow, bool)>, evertrace_store::StoreError> {
    select_object_row_rows(&snapshot.rows, identifier)
}

pub(super) use evertrace_store::projections::select_object_row_rows;

pub(super) const MCP_DIGEST_GET_MAX_BYTES: usize = 24_576;

pub(super) fn format_semantic_digest_for_mcp(
    digest: &evertrace_domain::semantic::SemanticDigest,
    max_bytes: usize,
) -> (String, bool) {
    let mut out = String::new();
    let app = &digest.application;
    let high_priority_sections: [(&str, &[evertrace_domain::semantic::SemanticStructuredDelta]);
        5] = [
        ("decisions", &app.decision_delta),
        ("failed_routes", &app.failed_routes),
        ("outcomes", &app.outcome_delta),
        ("open_loops", &app.open_loops),
        ("resolved", &app.resolved_items),
    ];
    let mut truncated = false;
    let push_bounded = |buf: &mut String, chunk: &str, trunc: &mut bool| {
        if buf.len().saturating_add(chunk.len()) <= max_bytes {
            buf.push_str(chunk);
            return;
        }
        *trunc = true;
        let remain = max_bytes.saturating_sub(buf.len());
        if remain > 0 {
            let mut end = remain.min(chunk.len());
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            buf.push_str(&chunk[..end]);
        }
    };
    let push_delta_section =
        |buf: &mut String,
         trunc: &mut bool,
         name: &str,
         items: &[evertrace_domain::semantic::SemanticStructuredDelta]| {
            if items.is_empty() || *trunc {
                return;
            }
            push_bounded(buf, &format!("\n[{name}]\n"), trunc);
            for item in items {
                if *trunc {
                    break;
                }
                let line = if item.direct_refs.is_empty() {
                    format!("- {}: {}\n", item.label, item.value)
                } else {
                    let refs = item.direct_refs.join(", ");
                    format!("- {}: {} [refs: {}]\n", item.label, item.value, refs)
                };
                push_bounded(buf, &line, trunc);
            }
        };
    let score_tag = app
        .outcome_score
        .map(|s| format!(", outcome_score={s}/100"))
        .unwrap_or_default();
    push_bounded(
        &mut out,
        &format!(
            "{} (completeness={:?}{score_tag})\n",
            digest.semantic_digest_id, app.completeness
        ),
        &mut truncated,
    );
    if let Some(insight) = app.key_insight.as_deref()
        && !truncated
    {
        push_bounded(
            &mut out,
            &format!("\n[key_insight]\n{insight}\n"),
            &mut truncated,
        );
    }
    for (name, items) in high_priority_sections {
        push_delta_section(&mut out, &mut truncated, name, items);
    }
    if let Some(approach) = app.approach.as_deref()
        && !truncated
    {
        push_bounded(
            &mut out,
            &format!("\n[approach]\n{approach}\n"),
            &mut truncated,
        );
    }
    if !app.omissions.is_empty() && !truncated {
        push_bounded(&mut out, "\n[omissions]\n", &mut truncated);
        for item in &app.omissions {
            if truncated {
                break;
            }
            let refs = item.direct_refs.join(", ");
            let line = format!("- {}: {} [refs: {}]\n", item.category, item.reason, refs);
            push_bounded(&mut out, &line, &mut truncated);
        }
    }
    push_delta_section(&mut out, &mut truncated, "progress", &app.progress_delta);
    (out, truncated)
}

fn classify_object_row(
    row: &ObjectRow,
    text: Option<String>,
    is_current: bool,
    now: i64,
) -> McpServiceItem {
    let payload = row
        .payload_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok());
    let (partition, content_trust, applicability, authority) = match payload.as_ref() {
        Some(JournalPayload::AtomRecorded(atom)) => {
            let interval_current = atom.validity_interval.contains(now);
            let applicability = if atom.authority
                == evertrace_domain::semantic::AtomAuthority::ProjectPolicy
            {
                "support_unavailable"
            } else {
                match atom.applicability_expr {
                    evertrace_domain::semantic::ApplicabilityExpr::Always if interval_current => {
                        "true"
                    }
                    evertrace_domain::semantic::ApplicabilityExpr::Always => "false",
                    _ => "unknown",
                }
            };
            let normative = is_current && normative_eligible(atom, now);
            let trust = match atom.authority {
                evertrace_domain::semantic::AtomAuthority::UserExplicit => {
                    ContentTrust::UserStatement
                }
                evertrace_domain::semantic::AtomAuthority::ProjectPolicy
                | evertrace_domain::semantic::AtomAuthority::ObjectiveEvidence => {
                    ContentTrust::Observed
                }
                evertrace_domain::semantic::AtomAuthority::AgentInferred => {
                    ContentTrust::AgentClaim
                }
                evertrace_domain::semantic::AtomAuthority::ImportedClaim => {
                    ContentTrust::ImportedClaim
                }
            };
            (
                if normative {
                    McpItemPartition::NormativeConstraint
                } else {
                    McpItemPartition::Evidence
                },
                trust,
                Some(applicability.into()),
                Some(atom.authority.as_str().to_owned()),
            )
        }
        Some(JournalPayload::SourceObservationRecorded(observation)) => (
            McpItemPartition::Evidence,
            observation.content_trust,
            None,
            None,
        ),
        Some(JournalPayload::EvidenceSurfaceRecorded(surface)) => (
            McpItemPartition::Evidence,
            surface.content_trust,
            None,
            None,
        ),
        Some(JournalPayload::SourceReceiptRecorded(_)) => (
            McpItemPartition::Evidence,
            ContentTrust::Observed,
            None,
            None,
        ),
        Some(JournalPayload::RevisionProposalRecorded(_)) => (
            McpItemPartition::Evidence,
            ContentTrust::AgentClaim,
            Some("unaccepted; effectiveness unverified".into()),
            Some("agent_inferred".into()),
        ),
        Some(JournalPayload::SemanticDigestRecorded(_)) => (
            McpItemPartition::Evidence,
            ContentTrust::AgentClaim,
            None,
            Some("agent_inferred".into()),
        ),
        _ => (
            McpItemPartition::Evidence,
            ContentTrust::Observed,
            None,
            row.authority.clone(),
        ),
    };
    let scope = row
        .task_id
        .clone()
        .or_else(|| row.worktree_id.clone())
        .or_else(|| row.repository_id.clone())
        .or_else(|| match &payload {
            Some(JournalPayload::RevisionProposalRecorded(proposal)) => match &proposal.payload {
                ProposalPayload::Procedure(value) => {
                    value.draft().and_then(|draft| match draft.scope {
                        evertrace_domain::procedure::ProcedureScope::Repository {
                            repository_id,
                        } => Some(repository_id.to_string()),
                        evertrace_domain::procedure::ProcedureScope::Worktree {
                            worktree_id,
                            ..
                        } => Some(worktree_id.to_string()),
                        evertrace_domain::procedure::ProcedureScope::Global => None,
                    })
                }
                _ => None,
            },
            _ => None,
        });
    McpServiceItem {
        partition,
        kind: row.object_kind.clone().unwrap_or_else(|| "object".into()),
        object_ref: row.object_id.clone(),
        object_revision_ref: row.current_revision_id.clone(),
        source_revision_ref: match payload.as_ref() {
            Some(JournalPayload::SourceObservationRecorded(value)) => {
                Some(value.source_revision.as_str().to_owned())
            }
            Some(JournalPayload::SourceReceiptRecorded(value)) => {
                Some(value.source_revision.as_str().to_owned())
            }
            Some(JournalPayload::EvidenceSurfaceRecorded(value)) => {
                Some(value.source_observation_revision_ref.to_string())
            }
            _ => None,
        },
        scope,
        applicability,
        authority,
        content_trust,
        capture_completeness: match payload.as_ref() {
            Some(JournalPayload::SourceObservationRecorded(value)) => {
                Some(capture_completeness(value.capture_completeness))
            }
            Some(JournalPayload::SourceReceiptRecorded(value)) => {
                Some(capture_completeness(value.capture_completeness))
            }
            Some(JournalPayload::EvidenceSurfaceRecorded(value)) => {
                Some(capture_completeness(value.capture_completeness))
            }
            _ => None,
        },
        instruction_authority: InstructionAuthority::None,
        text,
    }
}

fn capture_completeness(value: CaptureCompleteness) -> String {
    match value {
        CaptureCompleteness::Complete => "complete",
        CaptureCompleteness::Partial => "partial",
        CaptureCompleteness::Opaque => "opaque",
    }
    .into()
}

fn task_membership_matches(
    memberships: &[evertrace_domain::work::TaskScopeMembership],
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    worktree_id: Option<evertrace_domain::ids::WorktreeId>,
) -> bool {
    if repository_id.is_none() && worktree_id.is_none() {
        return true;
    }
    memberships.iter().any(|membership| {
        repository_id.is_none_or(|id| {
            membership.repository_instance_id == Some(id)
                && worktree_id
                    .is_none_or(|worktree| membership.worktree_instance_ids.contains(&worktree))
        })
    })
}

fn normative_eligible(atom: &evertrace_domain::semantic::Atom, now: i64) -> bool {
    atom.validate().is_ok()
        && atom.kind.is_normative()
        && atom.lifecycle_status == evertrace_domain::semantic::AtomLifecycleStatus::Active
        && atom.authority == evertrace_domain::semantic::AtomAuthority::UserExplicit
        && matches!(
            atom.applicability_expr,
            evertrace_domain::semantic::ApplicabilityExpr::Always
        )
        && atom.validity_interval.contains(now)
}

fn invalid_organize(
    request_id: RequestId,
    scope: &McpRequestScope,
    reason: &'static str,
) -> McpServiceResult {
    empty_result(
        request_id,
        McpServiceStatus::InvalidInput,
        &scope_label(scope),
        "unknown",
        [reason],
    )
}

fn unresolved_add(request_id: RequestId, scope: &McpRequestScope) -> McpServiceResult {
    empty_result(
        request_id,
        McpServiceStatus::ScopeUnresolved,
        &scope_label(scope),
        "unknown",
        ["exact_task_binding_required"],
    )
}

fn unix_time_us_for_mcp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_micros()).ok())
        .unwrap_or(0)
}

fn empty_result<const N: usize>(
    request_id: RequestId,
    status: McpServiceStatus,
    scope: &str,
    completeness: &str,
    warnings: [&str; N],
) -> McpServiceResult {
    McpServiceResult {
        request_id,
        status,
        scope: scope.into(),
        freshness: "unknown".into(),
        completeness: completeness.into(),
        items: Vec::new(),
        warnings: warnings.into_iter().map(str::to_owned).collect(),
        truncated: false,
        next_refs: Vec::new(),
    }
}

fn scope_label(scope: &McpRequestScope) -> String {
    scope_label_for_binding(&scope.binding, Some(&scope.anchor))
}

fn scope_label_for_binding(binding: &McpResolvedScope, anchor: Option<&McpQueryAnchor>) -> String {
    if !matches!(binding.workspace, PublicWorkspace::PathHint(_)) {
        return binding.workspace.canonical();
    }
    if let Some(worktree) = anchor.and_then(|anchor| anchor.worktree_id) {
        worktree.to_string()
    } else if let Some(repository) = anchor.and_then(|anchor| anchor.repository_id) {
        repository.to_string()
    } else {
        "unresolved".into()
    }
}

fn normal_search_scope_request(
    binding: &McpResolvedScope,
    client_cwd: &str,
) -> evertrace_store::ScopeCurrentRequest {
    let mut request = evertrace_store::ScopeCurrentRequest {
        session: binding
            .anchor
            .as_ref()
            .map(|anchor| anchor.session_id.clone()),
        agent: binding
            .anchor
            .as_ref()
            .and_then(|anchor| anchor.agent_id.clone()),
        paths: vec![client_cwd.into()],
        ..Default::default()
    };
    match &binding.workspace {
        evertrace_codex::binding::PublicWorkspace::Repository(id) => request.repository = Some(*id),
        evertrace_codex::binding::PublicWorkspace::Worktree(id) => request.worktree = Some(*id),
        evertrace_codex::binding::PublicWorkspace::PathHint(path) => {
            request.paths.push(path.clone())
        }
        evertrace_codex::binding::PublicWorkspace::Active => {}
    }
    request
}

fn scope_unresolved(request_id: RequestId) -> McpServiceResult {
    empty_result(
        request_id,
        McpServiceStatus::ScopeUnresolved,
        "unresolved",
        "unknown",
        ["scope_unresolved"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_constraint_atom() -> evertrace_domain::semantic::Atom {
        use evertrace_domain::semantic::{
            Atom, AtomAuthority, AtomKind, AtomLifecycleStatus, AtomProvenance, AtomScope,
            AtomValue, EpistemicStatus, UserAuthorizationMode, UserAuthorizationProvenance,
            ValidityInterval,
        };

        let observation = evertrace_domain::evidence::source_observation_id(
            &SourceInstanceId::parse("source-actions-test").unwrap(),
            &SourceRevision::parse("revision-actions-test").unwrap(),
            &SourceRecordIdentity::parse("record-actions-test").unwrap(),
        )
        .unwrap();
        let scope = AtomScope::Task {
            task_id: evertrace_domain::ids::TaskId::new_v7(),
        };
        let value = AtomValue {
            text: "current user constraint".into(),
            subject: "workspace".into(),
            predicate: "requires".into(),
            object: Some("review".into()),
            qualifiers: Vec::new(),
            critical_revision_refs: Vec::new(),
        };
        let exact_value_hash = value.exact_hash().unwrap();
        Atom {
            atom_id: AtomId::new_v7(),
            revision_id: RevisionId::new_v7(),
            parent_revision_id: None,
            kind: AtomKind::Constraint,
            epistemic_status: EpistemicStatus::NotApplicable,
            lifecycle_status: AtomLifecycleStatus::Active,
            authority: AtomAuthority::UserExplicit,
            value,
            scope: scope.clone(),
            condition_ir_version: 1,
            applicability_expr: evertrace_domain::semantic::ApplicabilityExpr::Always,
            future_cue_lifecycle_exprs: None,
            validity_interval: ValidityInterval {
                valid_from_us: 0,
                valid_until_us: Some(i64::MAX),
            },
            provenance: vec![AtomProvenance::UserAsserted],
            user_authorization_provenance: Some(UserAuthorizationProvenance {
                mode: UserAuthorizationMode::CurrentTaskExactMessage,
                user_source_observation_ref: observation,
                source_message_hash: [7; 32],
                exact_value_hash,
                authorized_scope_ceiling: scope,
                acceptance_event_ref: None,
            }),
            policy_authority_provenance: None,
            source_observation_refs: vec![observation],
            evidence_refs: vec![observation.to_string()],
            supersedes_revision_refs: Vec::new(),
            supports_revision_refs: Vec::new(),
            contradicts_revision_refs: Vec::new(),
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: 1,
        }
    }

    fn atom_row(atom: &evertrace_domain::semantic::Atom, sequence: u64) -> ObjectRow {
        ObjectRow {
            row_id: format!("atom:{}", atom.revision_id),
            row_class: Some(evertrace_store::ObjectRowClass::Object),
            object_family: Some(evertrace_store::ObjectFamily::Atom),
            object_kind: Some("atom_revision".into()),
            object_id: Some(atom.atom_id.to_string()),
            current_revision_id: Some(atom.revision_id.to_string()),
            lifecycle: Some(atom.lifecycle_status.as_str().into()),
            epistemic: Some(atom.epistemic_status.as_str().into()),
            authority: Some(atom.authority.as_str().into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: atom.scope.task_id().map(|id| id.to_string()),
            workstream_id: None,
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::AtomRecorded(Box::new(atom.clone())))
                    .unwrap()
                    .into(),
            ),
            source_event_seq: sequence,
            projection_generation: 0,
        }
    }

    #[test]
    fn reserved_organize_payload_preserves_the_complete_canonical_patch() {
        let patch = serde_json::json!({"steps":["one","two"],"title":"procedure"});
        let payload = proposal_payload(
            ProposalTargetKind::Procedure,
            ProposalOperation::Replace,
            patch.clone(),
            "reason".into(),
        )
        .unwrap();
        let ProposalPayload::ReservedTarget { summary, .. } = payload else {
            panic!("reserved target expected")
        };
        let decoded: Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(decoded["patch"], patch);
        assert_eq!(decoded["reason"], "reason");
        assert!(contains_protected_patch_key(&serde_json::json!({
            "nested": {"authority": "project_policy"}
        })));
    }

    #[test]
    fn non_repository_task_requires_no_synthetic_membership_for_add() {
        assert!(task_membership_matches(&[], None, None));
        assert!(!task_membership_matches(
            &[],
            Some(evertrace_domain::ids::RepositoryId::new_v7()),
            None
        ));
    }

    #[test]
    fn normative_validity_uses_the_domain_half_open_interval_boundary() {
        let interval = evertrace_domain::semantic::ValidityInterval {
            valid_from_us: 10,
            valid_until_us: Some(20),
        };
        assert!(interval.contains(10));
        assert!(interval.contains(19));
        assert!(!interval.contains(20));
    }

    #[test]
    fn stable_object_selection_and_classifier_distinguish_current_from_history() {
        let current = user_constraint_atom();
        assert!(current.validate().is_ok());
        let mut historical = current.clone();
        historical.revision_id = RevisionId::new_v7();
        historical.created_at_us = 0;
        let historical_row = atom_row(&historical, 10);
        let current_row = atom_row(&current, 20);
        let snapshot = ProjectionSnapshot {
            frontier: 20,
            rows: vec![historical_row.clone(), current_row.clone()],
        };

        let (stable, stable_is_current) =
            select_object_row(&snapshot, &current.atom_id.to_string())
                .unwrap()
                .unwrap();
        assert_eq!(stable.current_revision_id, current_row.current_revision_id);
        assert!(stable_is_current);
        let (old, old_is_current) =
            select_object_row(&snapshot, &historical.revision_id.to_string())
                .unwrap()
                .unwrap();
        assert_eq!(old.current_revision_id, historical_row.current_revision_id);
        assert!(!old_is_current);
        assert_eq!(
            classify_object_row(stable, None, true, unix_time_us_for_mcp()).partition,
            McpItemPartition::NormativeConstraint
        );
        assert_eq!(
            classify_object_row(old, None, false, unix_time_us_for_mcp()).partition,
            McpItemPartition::Evidence
        );

        let mut tied = current_row;
        tied.current_revision_id = Some(RevisionId::new_v7().to_string());
        tied.row_id.push_str(":tie");
        let ambiguous = ProjectionSnapshot {
            frontier: 20,
            rows: vec![historical_row, tied.clone(), atom_row(&current, 20)],
        };
        assert!(select_object_row(&ambiguous, &current.atom_id.to_string()).is_err());
    }

    #[test]
    fn normative_classifier_fails_closed_for_every_unproved_axis() {
        let current = user_constraint_atom();
        let row = atom_row(&current, 1);
        let now = unix_time_us_for_mcp();
        assert_eq!(
            classify_object_row(&row, None, true, now).partition,
            McpItemPartition::NormativeConstraint
        );

        let mut cases = Vec::new();
        let mut policy = current.clone();
        policy.authority = evertrace_domain::semantic::AtomAuthority::ProjectPolicy;
        cases.push(policy);
        let mut conditional = current.clone();
        conditional.applicability_expr = evertrace_domain::semantic::ApplicabilityExpr::Constraint(
            evertrace_domain::semantic::ConstraintExpr::Exists {
                field: evertrace_domain::semantic::ConstraintField::Phase,
            },
        );
        cases.push(conditional);
        let mut expired = current.clone();
        expired.validity_interval.valid_until_us = Some(1);
        cases.push(expired);
        let mut invalid = current.clone();
        invalid
            .user_authorization_provenance
            .as_mut()
            .unwrap()
            .exact_value_hash = [0; 32];
        cases.push(invalid);
        for atom in cases {
            assert_eq!(
                classify_object_row(&atom_row(&atom, 1), None, true, now).partition,
                McpItemPartition::Evidence
            );
        }
        assert_eq!(
            classify_object_row(&row, None, false, now).partition,
            McpItemPartition::Evidence
        );
    }

    #[test]
    fn format_semantic_digest_for_mcp_renders_large_digest_non_empty() {
        let digest = evertrace_domain::semantic::SemanticDigest {
            semantic_digest_id: evertrace_domain::ids::SemanticDigestId::new_v7(),
            episode_id: None,
            episode_revision_id: None,
            task_id: None,
            repository_id: None,
            worktree_id: None,
            from_watermark: 1,
            to_watermark: 10,
            episode_source_watermark: None,
            episode_confirmation_watermark: None,
            trigger: evertrace_domain::semantic::SemanticDigestTrigger::SourceMessages,
            selected_direct_refs: vec!["obs:aaa".into()],
            application: evertrace_domain::semantic::SemanticDigestApplication {
                progress_delta: vec![evertrace_domain::semantic::SemanticStructuredDelta {
                    label: "summary".into(),
                    value: "x".repeat(12_000),
                    direct_refs: vec!["obs:aaa".into()],
                }],
                decision_delta: Vec::new(),
                failed_routes: Vec::new(),
                resolved_items: Vec::new(),
                open_loops: Vec::new(),
                outcome_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: evertrace_domain::semantic::SemanticCompleteness::Complete,
                approach: None,
                key_insight: None,
                outcome_score: None,
                has_exploration: None,
                has_user_correction: None,
            },
            model_id: "m".into(),
            prompt_hash: [0; 32],
            schema_version: 1,
            algorithm_revision: "v1".into(),
            effective_config_hash: [0; 32],
            job_fingerprint: [0; 32],
            status: evertrace_domain::semantic::SemanticDigestStatus::LlmEnriched,
            created_at_us: 1,
            source_target: None,
        };
        let (text, truncated) = format_semantic_digest_for_mcp(&digest, MCP_DIGEST_GET_MAX_BYTES);
        assert!(!truncated);
        assert!(text.contains("[progress]"));
        assert!(text.contains("obs:aaa"));
        let (short, cut) = format_semantic_digest_for_mcp(&digest, 512);
        assert!(cut);
        assert!(short.len() <= 512);
    }

    #[test]
    fn format_semantic_digest_for_mcp_prioritizes_decisions_failures_and_outcomes_over_progress() {
        use evertrace_domain::semantic::{
            SemanticCompleteness, SemanticDigest, SemanticDigestApplication, SemanticDigestStatus,
            SemanticDigestTrigger, SemanticOmission, SemanticStructuredDelta,
        };

        let delta = |label: &str, value: String| SemanticStructuredDelta {
            label: label.into(),
            value,
            direct_refs: vec!["obs:aaa".into()],
        };
        let digest = SemanticDigest {
            semantic_digest_id: evertrace_domain::ids::SemanticDigestId::new_v7(),
            episode_id: None,
            episode_revision_id: None,
            task_id: None,
            repository_id: None,
            worktree_id: None,
            from_watermark: 1,
            to_watermark: 10,
            episode_source_watermark: None,
            episode_confirmation_watermark: None,
            trigger: SemanticDigestTrigger::SourceMessages,
            selected_direct_refs: vec!["obs:aaa".into()],
            application: SemanticDigestApplication {
                progress_delta: (0..8)
                    .map(|idx| delta(&format!("step-{idx}"), "p".repeat(3_600)))
                    .collect(),
                decision_delta: vec![delta("decision", "keep cosine warmup schedule".into())],
                failed_routes: vec![delta("failed", "lr=1e-2 hit CUDA OOM at step 12".into())],
                outcome_delta: vec![delta("metric", "val_bpb=1.184 vs baseline 1.210".into())],
                open_loops: vec![delta("todo", "verify checkpoint resume on rank 0".into())],
                resolved_items: vec![delta("fixed", "eliminated dataloader deadlock".into())],
                omissions: vec![SemanticOmission {
                    category: "truncated_log".into(),
                    reason: "stdout clipped to 4 KiB head+tail".into(),
                    direct_refs: vec!["obs:aaa".into()],
                }],
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Partial,
                approach: None,
                key_insight: None,
                outcome_score: None,
                has_exploration: None,
                has_user_correction: None,
            },
            model_id: "m".into(),
            prompt_hash: [0; 32],
            schema_version: 1,
            algorithm_revision: "v1".into(),
            effective_config_hash: [0; 32],
            job_fingerprint: [0; 32],
            status: SemanticDigestStatus::LlmEnriched,
            created_at_us: 1,
            source_target: None,
        };
        let (text, truncated) = format_semantic_digest_for_mcp(&digest, MCP_DIGEST_GET_MAX_BYTES);
        assert!(truncated);
        assert!(text.len() <= MCP_DIGEST_GET_MAX_BYTES);
        let positions: Vec<usize> = [
            "keep cosine warmup schedule",
            "lr=1e-2 hit CUDA OOM at step 12",
            "val_bpb=1.184 vs baseline 1.210",
            "verify checkpoint resume on rank 0",
            "eliminated dataloader deadlock",
            "stdout clipped to 4 KiB head+tail",
            "[progress]",
        ]
        .into_iter()
        .map(|needle| {
            text.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}"))
        })
        .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }
}
