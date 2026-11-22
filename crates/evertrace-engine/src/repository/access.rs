//! Orthogonal durable repository gates shared by live reads and background work.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use evertrace_domain::{
    ids::{CommandId, RepositoryId},
    repository::RepositoryInstance,
};
use evertrace_store::{JournalCommand, JournalEventDraft, JournalPayload};

/// Request-local authority for trust assessment, never a Host capability report.
/// Retained human reads may use the daemon's native user configuration without
/// observing a Host/session. A verified root goal uses its publisher's configuration
/// pin; other ingest/execution callers retain report-only gating.
pub(crate) enum RepositoryReadAuthority<'a> {
    Observed(&'a evertrace_codex::HostProbeReport),
    CurrentConfig(std::path::PathBuf),
    Source(&'a super::SourcePolicy),
    Unavailable,
}

impl<'a> RepositoryReadAuthority<'a> {
    pub(crate) fn observed(report: Option<&'a evertrace_codex::HostProbeReport>) -> Self {
        report.map_or(Self::Unavailable, Self::Observed)
    }

    pub(crate) fn retained(report: Option<&'a evertrace_codex::HostProbeReport>) -> Self {
        if let Some(report) = report {
            return Self::Observed(report);
        }
        let root = std::env::var_os("CODEX_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".codex"))
            });
        match root {
            Some(root)
                if root
                    .to_str()
                    .is_some_and(evertrace_codex::binding::valid_lexical_absolute_path) =>
            {
                Self::CurrentConfig(root)
            }
            _ => Self::Unavailable,
        }
    }

    pub(crate) fn available(&self) -> bool {
        !matches!(self, Self::Unavailable)
    }

    fn report(&self) -> Option<&evertrace_codex::HostProbeReport> {
        match self {
            Self::Observed(report) => Some(report),
            _ => None,
        }
    }

    pub(crate) fn trust(
        &self,
        path: Option<&str>,
        deadline: Instant,
    ) -> evertrace_codex::policy::RepositoryTrustResult {
        match self {
            Self::Observed(report) => super::read_report_path_trust_before(report, path, deadline),
            Self::Source(policy) => policy.trust(path, deadline),
            Self::CurrentConfig(root) => {
                super::session_catalog::read_repository_trust_at(root, path, deadline)
            }
            Self::Unavailable => evertrace_codex::policy::RepositoryTrustResult {
                state: evertrace_codex::policy::RepositoryTrustState::Unknown,
                canonical_repository_path: None,
                evidence_refs: Vec::new(),
            },
        }
    }
}

/// Inventory freshness is deliberately absent: pending asset discovery must
/// not invalidate independently authorized source-only L0 or archived CAS.
pub(crate) fn repository_read_gate(repository: &RepositoryInstance, purged: bool) -> bool {
    !purged
        && !repository.user_disabled
        && !repository
            .capability_state
            .as_ref()
            .is_some_and(|state| state.trust_revoked)
}

/// Physical Task/Worktree-scoped rows need not duplicate a repository column.
/// Resolve only the selected rows' direct typed scope references, once per
/// request, from the same current projection; never infer scope from a path.
pub(crate) fn row_repository_contexts<'a>(
    snapshot: &evertrace_store::ProjectionSnapshot,
    rows: &[&'a evertrace_store::ObjectRow],
) -> Result<std::collections::BTreeMap<&'a str, BTreeSet<RepositoryId>>, crate::WriterActorError> {
    row_repository_contexts_from_scopes(snapshot.data_rows(), rows)
}

pub(crate) fn row_repository_contexts_from_scopes<'a, 'b>(
    scope_rows: impl Iterator<Item = &'b evertrace_store::ObjectRow>,
    rows: &[&'a evertrace_store::ObjectRow],
) -> Result<std::collections::BTreeMap<&'a str, BTreeSet<RepositoryId>>, crate::WriterActorError> {
    let scope_refs = |row: &'a evertrace_store::ObjectRow| {
        // An admitted source's physical coordinate scopes that leaf. The Task
        // associates it with work; it does not make it depend on sibling shards.
        let physical_source = matches!(
            row.object_kind.as_deref(),
            Some("source_receipt" | "evidence_surface")
        ) && (row.repository_id.is_some() || row.worktree_id.is_some());
        [
            row.task_id.as_deref().filter(|_| !physical_source),
            row.worktree_id.as_deref(),
        ]
    };
    let requested = rows
        .iter()
        .flat_map(|row| scope_refs(row).into_iter().flatten())
        .collect::<BTreeSet<_>>();
    let mut scopes = std::collections::BTreeMap::<&str, BTreeSet<RepositoryId>>::new();
    for row in scope_rows.filter(|row| {
        matches!(row.object_kind.as_deref(), Some("task" | "worktree"))
            && row
                .object_id
                .as_deref()
                .is_some_and(|id| requested.contains(id))
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(crate::WriterActorError::StoreCorrupt)?,
        )
        .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
        let ids = match payload {
            JournalPayload::TaskRecorded(task) => task
                .scope_memberships
                .iter()
                .filter_map(|scope| scope.repository_instance_id)
                .collect(),
            JournalPayload::WorktreeInstanceRecorded(worktree) => {
                [worktree.repository_instance_id].into_iter().collect()
            }
            _ => return Err(crate::WriterActorError::StoreCorrupt),
        };
        if scopes
            .insert(row.object_id.as_deref().unwrap(), ids)
            .is_some()
        {
            return Err(crate::WriterActorError::StoreCorrupt);
        }
    }
    let mut result = std::collections::BTreeMap::new();
    for row in rows {
        let mut ids = BTreeSet::new();
        if let Some(id) = &row.repository_id {
            ids.insert(
                id.parse()
                    .map_err(|_| crate::WriterActorError::StoreCorrupt)?,
            );
        }
        for reference in scope_refs(row).into_iter().flatten() {
            ids.extend(
                scopes
                    .get(reference)
                    .ok_or(crate::WriterActorError::StoreCorrupt)?,
            );
        }
        result.insert(row.row_id.as_str(), ids);
    }
    Ok(result)
}

/// Persist an actual Untrusted observation against the exact repository facts
/// used to resolve its trust locator. Concurrent identity/permission changes
/// require a new observation; a stale result cannot revoke a different instance.
pub(crate) async fn record_trust_revocations(
    writer: &crate::WriterHandle,
    observed: Vec<RepositoryInstance>,
    config_hash: [u8; 32],
) -> Result<bool, crate::WriterActorError> {
    if observed.is_empty() {
        return Ok(false);
    }
    let ids = observed
        .iter()
        .map(|repository| repository.repository_id)
        .collect();
    let context = writer.repository_read_context(ids).await?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_micros()).ok())
        .ok_or(crate::WriterActorError::InvalidInput)?;
    let mut payloads = std::collections::BTreeMap::new();
    for repository in observed {
        let Some(current) = context.repositories.get(&repository.repository_id) else {
            return Err(crate::WriterActorError::InvalidInput);
        };
        if context.purged.contains(&repository.repository_id)
            || current
                .capability_state
                .as_ref()
                .is_some_and(|state| state.trust_revoked)
        {
            continue;
        }
        if current != &repository {
            return Err(crate::WriterActorError::InvalidInput);
        }
        let mut successor = repository;
        successor.predecessor_revision = Some(successor.repository_revision);
        successor.repository_revision = successor
            .repository_revision
            .checked_add(1)
            .ok_or(crate::WriterActorError::InvalidInput)?;
        successor.recorded_at_us = at;
        successor
            .capability_state
            .get_or_insert(evertrace_domain::repository::RepositoryCapabilityState {
                trust_revoked: false,
                revalidated_inventory_ref: None,
            })
            .trust_revoked = true;
        payloads.insert(
            successor.repository_id,
            JournalPayload::RepositoryInstanceRecorded(Box::new(successor)),
        );
    }
    if payloads.is_empty() {
        return Ok(false);
    }
    let command = JournalCommand::new(
        CommandId::new_v7(),
        payloads
            .into_values()
            .map(|payload| {
                JournalEventDraft::runtime(at, config_hash, "repository-read-v1", payload)
            })
            .collect(),
    )
    .map_err(|_| crate::WriterActorError::InvalidInput)?;
    let id = command.command_id();
    let expected = command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    if let Err(error) = writer
        .commit_if_frontier(command, at, context.frontier)
        .await
        && !writer
            .committed_command(id)
            .await?
            .is_some_and(|done| done.payloads == expected)
    {
        return Err(error);
    }
    Ok(true)
}

/// One current actor read and one bounded decision per referenced repository,
/// shared by candidate consumers. It never reads an inventory or source JSONL.
pub(crate) async fn blocked_repositories(
    writer: &crate::WriterHandle,
    ids: BTreeSet<RepositoryId>,
    report: Option<&evertrace_codex::probe::HostProbeReport>,
    config_hash: [u8; 32],
) -> Result<BTreeSet<RepositoryId>, crate::WriterActorError> {
    blocked_repositories_before(
        writer,
        ids,
        report,
        config_hash,
        Instant::now() + Duration::from_millis(250),
    )
    .await
}

pub(crate) async fn blocked_repositories_before(
    writer: &crate::WriterHandle,
    ids: BTreeSet<RepositoryId>,
    report: Option<&evertrace_codex::probe::HostProbeReport>,
    config_hash: [u8; 32],
    deadline: Instant,
) -> Result<BTreeSet<RepositoryId>, crate::WriterActorError> {
    let (blocked, revoked) = repository_read_assessment(
        writer,
        ids,
        &RepositoryReadAuthority::observed(report),
        deadline,
    )
    .await?;
    record_trust_revocations(writer, revoked, config_hash).await?;
    Ok(blocked)
}

pub(crate) async fn repository_read_assessment(
    writer: &crate::WriterHandle,
    ids: BTreeSet<RepositoryId>,
    authority: &RepositoryReadAuthority<'_>,
    deadline: Instant,
) -> Result<(BTreeSet<RepositoryId>, Vec<RepositoryInstance>), crate::WriterActorError> {
    if ids.is_empty() {
        return Ok((BTreeSet::new(), Vec::new()));
    }
    let context = writer.repository_read_context(ids.clone()).await?;
    let observed_location = authority
        .report()
        .and_then(|report| report.inventory_host())
        .and_then(|host| {
            super::workspace_git_location(&host.cwd, deadline)
                .ok()
                .flatten()
        });
    let mut blocked = BTreeSet::new();
    let mut revoked = Vec::new();
    for id in ids {
        let Some(repository) = context.repositories.get(&id) else {
            blocked.insert(id);
            continue;
        };
        let locator = observed_location
            .as_ref()
            .filter(|location| {
                repository.common_dir_filesystem == Some(location.common_dir_filesystem)
            })
            .and_then(|location| location.worktree_path.to_str())
            .unwrap_or(&repository.current_path);
        let trust = authority.trust(Some(locator), deadline).state;
        if !repository_read_gate(repository, context.purged.contains(&id))
            || trust != evertrace_codex::policy::RepositoryTrustState::Trusted
        {
            blocked.insert(id);
        }
        if !context.purged.contains(&id)
            && trust == evertrace_codex::policy::RepositoryTrustState::Untrusted
            && !repository
                .capability_state
                .as_ref()
                .is_some_and(|state| state.trust_revoked)
        {
            revoked.push(repository.clone());
        }
    }
    Ok((blocked, revoked))
}

/// Current finite assets are read from protected CAS only after matching the
/// original verified context and the repository's current restoration boundary.
pub(crate) async fn read_inventory_before(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
    deadline: Instant,
) -> Result<Option<evertrace_domain::inventory::CapabilityInventorySnapshot>, crate::WriterActorError>
{
    let assessment = assess_inventory_before(writer, bindings, runtime, fact, deadline).await?;
    record_trust_revocations(writer, assessment.revoked, runtime.effective_config_hash).await?;
    if assessment.stale {
        bindings.inventory_context_stale(&fact.context);
    }
    Ok(assessment.snapshot)
}

/// Management reads enforce current authorization but do not observe or schedule.
pub(crate) async fn inventory_read_assessment(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
    deadline: Instant,
) -> Result<Option<evertrace_domain::inventory::CapabilityInventorySnapshot>, crate::WriterActorError>
{
    Ok(
        assess_inventory_before(writer, bindings, runtime, fact, deadline)
            .await?
            .snapshot,
    )
}

#[derive(Default)]
struct InventoryReadAssessment {
    snapshot: Option<evertrace_domain::inventory::CapabilityInventorySnapshot>,
    revoked: Vec<evertrace_domain::repository::RepositoryInstance>,
    stale: bool,
}

async fn assess_inventory_before(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
    deadline: Instant,
) -> Result<InventoryReadAssessment, crate::WriterActorError> {
    let mut assessment = InventoryReadAssessment::default();
    let context = writer.inventory_context(&fact.context, None).await?;
    let completion = context.post_restoration_completion();
    if completion.is_none_or(|current| current.job_id != fact.job_id) {
        // A historical fact must not rescan a newer completion. Closed user or
        // revocation gates still wait for the explicit enable operation.
        assessment.stale = completion.is_none()
            && context.repository.as_ref().is_some_and(|repository| {
                repository_read_gate(repository, context.purge_pending_or_purged)
            });
        return Ok(assessment);
    }
    let (host, revoked) =
        inventory_read_assessment_gate(writer, bindings, &fact.context, deadline).await?;
    assessment.revoked = revoked;
    let Some(host) = host else {
        return Ok(assessment);
    };
    let snapshot = read_inventory_snapshot(&runtime.cas_dir, fact)?;
    if !host.current_before(deadline)
        || !crate::jobs::inventory_snapshot_current(&snapshot, deadline)
    {
        assessment.stale = true;
        return Ok(assessment);
    }
    let (host_after, revoked) =
        inventory_read_assessment_gate(writer, bindings, &fact.context, deadline).await?;
    assessment.revoked.extend(revoked);
    if host_after.is_none() {
        return Ok(assessment);
    }
    let final_context = writer.inventory_context(&fact.context, None).await?;
    if final_context.post_restoration_completion() != Some(fact) || !host.current_before(deadline) {
        return Ok(assessment);
    }
    assessment.snapshot = Some(snapshot);
    Ok(assessment)
}

// Live authorization only: old CAS must not trigger a second scan of current
// assets. Both readers retain the same Host, trust and restoration gates.
async fn inventory_read_gate(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    context: &evertrace_domain::inventory::InventoryContext,
    deadline: Instant,
) -> Result<Option<std::sync::Arc<super::NativeHostContext>>, crate::WriterActorError> {
    let (host, revoked) =
        inventory_read_assessment_gate(writer, bindings, context, deadline).await?;
    record_trust_revocations(writer, revoked, runtime.effective_config_hash).await?;
    Ok(host)
}

async fn inventory_read_assessment_gate(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    context: &evertrace_domain::inventory::InventoryContext,
    deadline: Instant,
) -> Result<
    (
        Option<std::sync::Arc<super::NativeHostContext>>,
        Vec<evertrace_domain::repository::RepositoryInstance>,
    ),
    crate::WriterActorError,
> {
    if Instant::now() >= deadline
        || writer
            .inventory_context(context, None)
            .await?
            .post_restoration_completion()
            .is_none()
    {
        return Ok((None, Vec::new()));
    }
    let observed = bindings
        .active_inventory_contexts()
        .into_iter()
        .find(|(host, report)| {
            Instant::now() < deadline
                && host.cwd.to_str() == Some(context.cwd.as_str())
                && host.home.to_str() == Some(context.host_home.as_str())
                && host.config_root.to_str() == Some(context.host_config_root.as_str())
                && host.profile == context.host_profile
                && report.manifest().adapter_manifest_id == context.adapter_manifest_id
                && host.selections_observed
                && host.current_before(deadline)
        });
    let Some((host, report)) = observed else {
        return Ok((None, Vec::new()));
    };
    let (blocked, revoked) = repository_read_assessment(
        writer,
        [context.repository_id].into_iter().collect(),
        &RepositoryReadAuthority::observed(Some(&report)),
        deadline,
    )
    .await?;
    let host = (blocked.is_empty() && Instant::now() < deadline).then_some(host);
    Ok((host, revoked))
}

/// Read an already committed session-time completion. Current authorization
/// and a restored current completion remain necessary, but current asset bytes
/// cannot rewrite the capabilities observed before the source boundary.
pub(crate) async fn read_procedure_historical_inventory(
    writer: &crate::WriterHandle,
    bindings: &crate::McpBindingAuthority,
    runtime: &evertrace_capture::RuntimeSnapshot,
    rows: &[evertrace_store::ObjectRow],
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
    source: (&str, (u64, i64)),
    deadline: Instant,
) -> Result<Option<evertrace_domain::inventory::CapabilityInventorySnapshot>, crate::WriterActorError>
{
    let (session, boundary) = source;
    if fact.recorded_at_us > boundary.1
        || !fact
            .evidence_refs
            .iter()
            .any(|reference| reference == session)
    {
        return Ok(None);
    }
    let fact_id = fact.job_id.to_string();
    let Some(row) = rows
        .iter()
        .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        .take_while(|_| Instant::now() < deadline)
        .find(|row| {
            row.object_kind.as_deref() == Some("capability_inventory")
                && row.object_id.as_deref() == Some(fact_id.as_str())
                && row.source_event_seq <= boundary.0
        })
    else {
        return Ok(None);
    };
    let committed: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(crate::WriterActorError::StoreCorrupt)?,
    )
    .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
    if !matches!(committed, JournalPayload::CapabilityInventoryRecorded(ref value) if value.as_ref() == fact)
    {
        return Err(crate::WriterActorError::StoreCorrupt);
    }
    let current = writer.inventory_context(&fact.context, None).await?;
    let Some(completion) = current.post_restoration_completion() else {
        return Ok(None);
    };
    let Some(host) =
        inventory_read_gate(writer, bindings, runtime, &fact.context, deadline).await?
    else {
        return Ok(None);
    };
    let snapshot = read_inventory_snapshot(&runtime.cas_dir, fact)?;
    if inventory_read_gate(writer, bindings, runtime, &fact.context, deadline)
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let after = writer.inventory_context(&fact.context, None).await?;
    if after.post_restoration_completion() != Some(completion)
        || after.repository != current.repository
        || !host.current_before(deadline)
    {
        return Ok(None);
    }
    Ok(Some(snapshot))
}

pub(crate) fn read_inventory_snapshot(
    cas_dir: &std::path::Path,
    fact: &evertrace_domain::inventory::CapabilityInventoryRecorded,
) -> Result<evertrace_domain::inventory::CapabilityInventorySnapshot, crate::WriterActorError> {
    let cas = evertrace_capture::CasStore::open_existing(cas_dir)
        .map_err(|_| crate::WriterActorError::Store)?;
    let digest = fact
        .snapshot_cas_ref
        .parse()
        .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
    let (bytes, _) = cas
        .read_bounded(&digest, 8 * 1024 * 1024, 8 * 1024 * 1024)
        .map_err(|_| crate::WriterActorError::Store)?;
    let snapshot: evertrace_domain::inventory::CapabilityInventorySnapshot =
        serde_json::from_slice(&bytes).map_err(|_| crate::WriterActorError::StoreCorrupt)?;
    snapshot
        .validate()
        .map_err(|_| crate::WriterActorError::StoreCorrupt)?;
    let refs = snapshot
        .signatures
        .iter()
        .map(|signature| signature.content_cas_ref.as_str())
        .collect::<BTreeSet<_>>();
    if refs
        != fact
            .dependency_cas_refs
            .iter()
            .map(String::as_str)
            .collect()
    {
        return Err(crate::WriterActorError::StoreCorrupt);
    }
    Ok(snapshot)
}
