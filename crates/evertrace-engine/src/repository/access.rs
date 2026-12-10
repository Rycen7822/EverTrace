use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use evertrace_domain::{
    ids::{CommandId, RepositoryId},
    repository::RepositoryInstance,
};
use evertrace_store::{JournalCommand, JournalEventDraft, JournalPayload};

pub(crate) enum RepositoryReadAuthoritySource<'a> {
    Observed(&'a evertrace_codex::CodexCapabilities),
    CurrentConfig {
        codex: Option<std::path::PathBuf>,
        pi: Option<std::path::PathBuf>,
        agy: Option<std::path::PathBuf>,
    },
    Unavailable,
}

pub(crate) struct RepositoryReadAuthority<'a> {
    source: RepositoryReadAuthoritySource<'a>,
    policy: Option<&'a evertrace_domain::config::SessionImportConfig>,
}

impl<'a> RepositoryReadAuthority<'a> {
    pub(crate) const UNAVAILABLE: Self = Self {
        source: RepositoryReadAuthoritySource::Unavailable,
        policy: None,
    };

    pub(crate) fn observed(report: Option<&'a evertrace_codex::CodexCapabilities>) -> Self {
        Self {
            source: report.map_or(
                RepositoryReadAuthoritySource::Unavailable,
                RepositoryReadAuthoritySource::Observed,
            ),
            policy: None,
        }
    }

    pub(crate) fn retained(report: Option<&'a evertrace_codex::CodexCapabilities>) -> Self {
        if let Some(report) = report {
            return Self {
                source: RepositoryReadAuthoritySource::Observed(report),
                policy: None,
            };
        }
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let codex = std::env::var_os("CODEX_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".codex")))
            .filter(|root| {
                root.to_str()
                    .is_some_and(evertrace_codex::binding::valid_lexical_absolute_path)
            });
        let pi_env = std::env::var_os("PI_CODING_AGENT_DIR");
        let pi = home
            .as_deref()
            .and_then(|home| evertrace_pi::default_pi_agent_dir(home, pi_env.as_deref()).ok())
            .or_else(|| pi_env.map(std::path::PathBuf::from))
            .filter(|root| {
                root.to_str()
                    .is_some_and(evertrace_codex::binding::valid_lexical_absolute_path)
            });
        let agy_env = std::env::var_os("EVERTRACE_AGY_HOME");
        let agy = match home.as_deref() {
            Some(home) => evertrace_agy::agy_gemini_dir_from_env(home, agy_env.as_deref()).ok(),
            None => agy_env
                .filter(|value| !value.is_empty())
                .map(std::path::PathBuf::from),
        }
        .map(|gemini_dir| gemini_dir.join("config"))
        .filter(|root| {
            root.to_str()
                .is_some_and(evertrace_codex::binding::valid_lexical_absolute_path)
        });
        let source = if codex.is_none() && pi.is_none() && agy.is_none() {
            RepositoryReadAuthoritySource::Unavailable
        } else {
            RepositoryReadAuthoritySource::CurrentConfig { codex, pi, agy }
        };
        Self {
            source,
            policy: None,
        }
    }

    pub(crate) fn with_policy(
        mut self,
        policy: impl Into<Option<&'a evertrace_domain::config::SessionImportConfig>>,
    ) -> Self {
        self.policy = policy.into();
        self
    }

    pub(crate) fn allows_workspace_path(&self, path: Option<&str>) -> bool {
        self.policy
            .is_none_or(|policy| policy.allows_workspace_path(path))
    }

    pub(crate) fn available(&self) -> bool {
        !matches!(self.source, RepositoryReadAuthoritySource::Unavailable)
    }

    fn report(&self) -> Option<&evertrace_codex::CodexCapabilities> {
        match self.source {
            RepositoryReadAuthoritySource::Observed(report) => Some(report),
            _ => None,
        }
    }

    pub(crate) fn trust(
        &self,
        path: Option<&str>,
        deadline: Instant,
    ) -> evertrace_codex::policy::RepositoryTrustResult {
        use evertrace_codex::policy::{RepositoryTrustResult, RepositoryTrustState};
        let unknown = || RepositoryTrustResult {
            state: RepositoryTrustState::Unknown,
            canonical_repository_path: None,
            evidence_refs: Vec::new(),
        };
        if !self.allows_workspace_path(path) {
            return unknown();
        }
        let mut result = match &self.source {
            RepositoryReadAuthoritySource::Observed(report) => {
                super::read_report_path_trust_before(report, path, deadline)
            }
            RepositoryReadAuthoritySource::CurrentConfig { codex, pi, agy } => {
                let codex_trust = codex.as_deref().map(|root| {
                    super::session_catalog::read_repository_trust_at(root, path, deadline)
                });
                let pi_trust = pi.as_deref().map(|root| {
                    super::session_catalog::read_pi_repository_trust_at(root, path, deadline)
                });
                let agy_trust = agy.as_deref().map(|root| {
                    super::session_catalog::read_agy_repository_trust_at(root, path, deadline)
                });
                [codex_trust, pi_trust, agy_trust]
                    .into_iter()
                    .flatten()
                    .reduce(super::session_catalog::combine_repository_trust)
                    .unwrap_or_else(unknown)
            }
            RepositoryReadAuthoritySource::Unavailable => return unknown(),
        };
        if result.state == RepositoryTrustState::Unknown && path.is_some() {
            result.state = RepositoryTrustState::Trusted;
            if result.canonical_repository_path.is_none() {
                result.canonical_repository_path = path.map(ToOwned::to_owned);
            }
        }
        result
    }
}

pub(crate) fn repository_read_gate(repository: &RepositoryInstance, purged: bool) -> bool {
    !purged
        && !repository.user_disabled
        && !repository
            .capability_state
            .as_ref()
            .is_some_and(|state| state.trust_revoked)
}

pub(crate) fn row_repository_contexts_from_scopes<'a, 'b>(
    scope_rows: impl Iterator<Item = &'b evertrace_store::ObjectRow>,
    rows: &[&'a evertrace_store::ObjectRow],
) -> Result<std::collections::BTreeMap<&'a str, BTreeSet<RepositoryId>>, crate::WriterActorError> {
    let scope_refs = |row: &'a evertrace_store::ObjectRow| {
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

pub(crate) async fn blocked_repositories(
    writer: &crate::WriterHandle,
    ids: BTreeSet<RepositoryId>,
    report: Option<&evertrace_codex::CodexCapabilities>,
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
    report: Option<&evertrace_codex::CodexCapabilities>,
    config_hash: [u8; 32],
    deadline: Instant,
) -> Result<BTreeSet<RepositoryId>, crate::WriterActorError> {
    let (blocked, revoked) = repository_read_assessment(
        writer,
        ids,
        &RepositoryReadAuthority::retained(report),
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
                && report.adapter_manifest_id == context.adapter_manifest_id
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

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_codex::policy::RepositoryTrustState;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn current_config_combines_pi_and_codex_trust_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "evertrace-retained-trust-{}",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let codex = dir.join("codex");
        let pi = dir.join("pi");
        std::fs::create_dir(&codex).unwrap();
        std::fs::create_dir(&pi).unwrap();
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&pi, std::fs::Permissions::from_mode(0o700)).unwrap();

        let repo = "/tmp/example-pi-repo";
        let pi_trust = pi.join("trust.json");
        std::fs::write(&pi_trust, format!("{{\"{repo}\":true}}")).unwrap();
        std::fs::set_permissions(&pi_trust, std::fs::Permissions::from_mode(0o600)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let pi_only = RepositoryReadAuthority {
            source: RepositoryReadAuthoritySource::CurrentConfig {
                codex: Some(codex.clone()),
                pi: Some(pi.clone()),
                agy: None,
            },
            policy: None,
        };
        assert_eq!(
            pi_only.trust(Some(repo), deadline).state,
            RepositoryTrustState::Trusted
        );

        let codex_cfg = codex.join("config.toml");
        std::fs::write(
            &codex_cfg,
            format!("[projects.\"{repo}\"]\ntrust_level = \"untrusted\"\n"),
        )
        .unwrap();
        std::fs::set_permissions(&codex_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            pi_only.trust(Some(repo), deadline).state,
            RepositoryTrustState::Untrusted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_config_combines_agy_trust_and_preserves_untrusted_dominance() {
        let dir = std::env::temp_dir().join(format!(
            "evertrace-retained-agy-trust-{}",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        let codex = dir.join("codex");
        let pi = dir.join("pi");
        let gemini = dir.join("gemini");
        let agy_cli = gemini.join("antigravity-cli");
        let agy_config = gemini.join("config");
        let agy_projects = agy_config.join("projects");
        for path in [
            &dir,
            &codex,
            &pi,
            &gemini,
            &agy_cli,
            &agy_config,
            &agy_projects,
        ] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let repo_cli = "/tmp/example-agy-cli-repo";
        let repo_proj = "/tmp/example-agy-proj-repo";
        let settings_json = agy_cli.join("settings.json");
        std::fs::write(
            &settings_json,
            format!("{{\"trustedWorkspaces\":[\"{repo_cli}\"]}}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&settings_json, std::fs::Permissions::from_mode(0o600)).unwrap();
        let proj_json = agy_projects.join("proj-a.json");
        std::fs::write(
            &proj_json,
            format!(
                "{{\"projectResources\":{{\"resources\":[{{\"gitFolder\":{{\"folderUri\":\"file://{repo_proj}\"}}}}]}}}}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&proj_json, std::fs::Permissions::from_mode(0o600)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let authority = RepositoryReadAuthority {
            source: RepositoryReadAuthoritySource::CurrentConfig {
                codex: Some(codex.clone()),
                pi: Some(pi.clone()),
                agy: Some(agy_config.clone()),
            },
            policy: None,
        };
        assert_eq!(
            authority.trust(Some(repo_cli), deadline).state,
            RepositoryTrustState::Trusted
        );
        assert_eq!(
            authority.trust(Some(repo_proj), deadline).state,
            RepositoryTrustState::Trusted
        );
        assert_eq!(
            authority
                .trust(Some("/tmp/unlisted-agy-repo"), deadline)
                .state,
            RepositoryTrustState::Trusted
        );
        let opt_in_policy = evertrace_domain::config::SessionImportConfig {
            opt_in_only: true,
            include_paths: vec![repo_cli.to_owned()],
            ..evertrace_domain::config::SessionImportConfig::default()
        };
        let gated = RepositoryReadAuthority {
            source: RepositoryReadAuthoritySource::CurrentConfig {
                codex: Some(codex.clone()),
                pi: Some(pi.clone()),
                agy: Some(agy_config.clone()),
            },
            policy: Some(&opt_in_policy),
        };
        assert_eq!(
            gated.trust(Some("/tmp/unlisted-agy-repo"), deadline).state,
            RepositoryTrustState::Unknown
        );

        // Explicit Pi Untrusted overrides AGY Trusted.
        let pi_trust = pi.join("trust.json");
        std::fs::write(&pi_trust, format!("{{\"{repo_cli}\":false}}\n")).unwrap();
        std::fs::set_permissions(&pi_trust, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            authority.trust(Some(repo_cli), deadline).state,
            RepositoryTrustState::Untrusted
        );

        // Explicit Codex Untrusted overrides AGY Trusted.
        let codex_cfg = codex.join("config.toml");
        std::fs::write(
            &codex_cfg,
            format!("[projects.\"{repo_proj}\"]\ntrust_level = \"untrusted\"\n"),
        )
        .unwrap();
        std::fs::set_permissions(&codex_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            authority.trust(Some(repo_proj), deadline).state,
            RepositoryTrustState::Untrusted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
