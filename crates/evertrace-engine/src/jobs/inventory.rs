mod scan;
#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{
    CasStore, DeviceKey, DeviceKeyStore, MaintenanceFence, ProtectedPayload, RuntimeSnapshot,
    protect,
};
use evertrace_codex::{CodexCapabilities, policy::RepositoryTrustState};
use evertrace_domain::{
    ids::{CommandId, JobId, RepositoryId},
    inventory::{CapabilityInventoryRecorded, CapabilityInventorySnapshot, InventoryContext},
    repository::{
        RepositoryCapabilityState, RepositoryInstance, WorktreeInstance, WorktreeLifecycle,
    },
};
use evertrace_store::{
    DurableJob, JobBudget, JobLease, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    projections::{
        CurrentFacts, INVENTORY_JOB_KIND, InventoryCurrentContext, inventory_job_context_ref,
        inventory_job_worktree, inventory_repository_target,
    },
};

use self::scan::{InventoryScan, InventoryScanError};

pub(crate) use self::scan::inventory_snapshot_current;

const QUANTUM: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub struct InventoryWorker {
    writer: super::WriterHandle,
    runtime: RuntimeSnapshot,
    bindings: crate::service::McpBindingAuthority,
    state: Arc<tokio::sync::Mutex<InventoryWorkerState>>,
}

#[derive(Default)]
struct InventoryWorkerState {
    slots: BTreeMap<JobId, InventorySlot>,
    after: Option<(String, String)>,
}

struct InventorySlot {
    context: InventoryContext,
    session_ref: String,
    host: Arc<crate::repository::NativeHostContext>,
    report: Arc<CodexCapabilities>,
    worktree_root: PathBuf,
    repository: RepositoryInstance,
    scan: Option<InventoryScan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryProgress {
    pub completed: bool,
    pub retryable: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum InventoryWorkerError {
    #[error("inventory operation could not reach a known durable state")]
    Store,
    #[error("inventory current facts changed before admission")]
    StaleFrontier,
}

fn load_snapshot_repositories(
    snapshot: &CurrentFacts,
) -> Result<
    (
        BTreeMap<RepositoryId, RepositoryInstance>,
        Vec<WorktreeInstance>,
    ),
    InventoryWorkerError,
> {
    let mut repositories = BTreeMap::new();
    let mut worktrees = Vec::new();
    for row in snapshot
        .other_data_rows()
        .filter(|row| matches!(row.object_kind.as_deref(), Some("repository" | "worktree")))
    {
        match serde_json::from_str::<JournalPayload>(
            row.payload_json
                .as_deref()
                .ok_or(InventoryWorkerError::Store)?,
        )
        .map_err(|_| InventoryWorkerError::Store)?
        {
            JournalPayload::RepositoryInstanceRecorded(repository) => {
                repositories.insert(repository.repository_id, *repository);
            }
            JournalPayload::WorktreeInstanceRecorded(worktree) => worktrees.push(*worktree),
            _ => return Err(InventoryWorkerError::Store),
        }
    }
    Ok((repositories, worktrees))
}

fn slot_precommit_valid(
    slot: &InventorySlot,
    current: &InventoryCurrentContext,
    repository: &RepositoryInstance,
    leased: &DurableJob,
    now_us: i64,
) -> bool {
    repository == &slot.repository
        && !current.purge_pending_or_purged
        && current.worktree.as_ref().is_some_and(|worktree| {
            worktree.repository_instance_id == slot.context.repository_id
                && worktree.lifecycle == WorktreeLifecycle::Active
                && worktree.current_path.as_deref() == slot.worktree_root.to_str()
        })
        && slot.host.current()
        && leased.state == JobStatus::Leased
        && leased.lease_until_us.is_some_and(|until| until > now_us)
        && crate::repository::read_report_path_trust_before(
            &slot.report,
            Some(&slot.worktree_root.to_string_lossy()),
            Instant::now() + QUANTUM,
        )
        .state
            == RepositoryTrustState::Trusted
}

impl InventoryWorker {
    pub fn new(
        writer: super::WriterHandle,
        runtime: RuntimeSnapshot,
        bindings: crate::service::McpBindingAuthority,
    ) -> Self {
        Self {
            writer,
            runtime,
            bindings,
            state: Arc::new(tokio::sync::Mutex::new(InventoryWorkerState::default())),
        }
    }

    pub(crate) fn for_runtime(&self, runtime: RuntimeSnapshot) -> Self {
        Self {
            runtime,
            ..self.clone()
        }
    }

    pub(crate) async fn procedure_coverage(
        &self,
        snapshot: &CurrentFacts,
        draft: &evertrace_domain::procedure::ProcedureDraft,
        source_refs: &[String],
    ) -> Result<crate::procedure::VerifiedProcedureCoverage, crate::semantic::SemanticServiceError>
    {
        crate::procedure::resolve_procedure_coverage_current(
            &self.writer,
            &self.bindings,
            &self.runtime,
            snapshot,
            draft,
            source_refs,
        )
        .await
    }

    pub(crate) async fn enqueue_observed(
        &self,
        snapshot: &CurrentFacts,
    ) -> Result<bool, InventoryWorkerError> {
        let after = self.state.lock().await.after.clone();
        let inputs = self
            .bindings
            .pending_inventory_contexts(after.as_ref(), crate::maintenance::PER_LANE_LIMIT);
        if inputs.is_empty() {
            self.state.lock().await.after = None;
            return Ok(false);
        }
        let mut changed = false;
        let mut repo_cache = None;
        for (key, token, host, report) in inputs {
            self.state.lock().await.after = Some(key.clone());
            if !host.current() || !host.selections_observed {
                self.bindings.inventory_context_admitted(&key, token);
                continue;
            }
            let deadline = Instant::now() + QUANTUM;
            let Some(location) = crate::repository::workspace_git_location(&host.cwd, deadline)
                .ok()
                .flatten()
            else {
                continue;
            };
            let (repositories, worktrees) = match &repo_cache {
                Some(cached) => cached,
                None => repo_cache.insert(load_snapshot_repositories(snapshot)?),
            };
            let mut candidates = worktrees.iter().filter(|worktree| {
                !worktree.lifecycle.is_terminal()
                    && worktree.current_path.as_deref().map(Path::new)
                        == Some(location.worktree_path.as_path())
                    && worktree
                        .git_admin_path_history
                        .last()
                        .is_some_and(|path| Path::new(&path.path) == location.git_dir)
                    && repositories
                        .get(&worktree.repository_instance_id)
                        .is_some_and(|repository| {
                            repository.common_dir_filesystem == Some(location.common_dir_filesystem)
                        })
            });
            let Some(worktree) = candidates.next() else {
                continue;
            };
            if candidates.next().is_some() {
                continue;
            }
            let repository = repositories
                .get(&worktree.repository_instance_id)
                .ok_or(InventoryWorkerError::Store)?;
            let Some(profile) = report.capability_inventory_profile else {
                continue;
            };
            let context = InventoryContext {
                repository_id: repository.repository_id,
                worktree_id: worktree.worktree_instance_id,
                cwd: host.cwd.to_string_lossy().into_owned(),
                adapter_manifest_id: report.adapter_manifest_id.clone(),
                profile,
                host_home: host.home.to_string_lossy().into_owned(),
                host_config_root: host.config_root.to_string_lossy().into_owned(),
                host_profile: host.profile.clone(),
            };
            let Some(session_ref) = self.bindings.inventory_session_ref(&host) else {
                continue;
            };
            let current = self
                .writer
                .inventory_context(&context, None)
                .await
                .map_err(|_| InventoryWorkerError::Store)?;
            let Some(repository) = current.repository else {
                continue;
            };
            let trust = crate::repository::read_report_path_trust_before(
                &report,
                worktree.current_path.as_deref(),
                deadline,
            )
            .state;
            if trust == RepositoryTrustState::Untrusted {
                self.record_revocation(&repository, current.frontier)
                    .await?;
                self.bindings.inventory_context_admitted(&key, token);
                changed = true;
                continue;
            }
            if trust != RepositoryTrustState::Trusted
                || !crate::repository::repository_read_gate(
                    &repository,
                    current.purge_pending_or_purged,
                )
            {
                self.bindings.inventory_context_admitted(&key, token);
                continue;
            }
            let state = self.state.lock().await;
            if state.slots.values().any(|slot| slot.context == context) {
                self.bindings.inventory_context_admitted(&key, token);
                continue;
            }
            if state.slots.len() >= crate::maintenance::PER_LANE_LIMIT {
                break;
            }
            drop(state);
            let job_id = JobId::new_v7();
            let reference = current
                .latest_completion
                .as_ref()
                .map_or_else(|| "new".into(), |fact| fact.job_id.to_string());
            let job = DurableJob {
                job_id,
                idempotency_key: format!(
                    "capability_inventory:scan:{job_id}|{}|{reference}",
                    context.worktree_id
                ),
                target_revision: inventory_repository_target(
                    repository.repository_id,
                    repository.repository_revision,
                ),
                target_watermark: 0,
                target_generation: u64::from(repository.repository_revision),
                kind: INVENTORY_JOB_KIND.into(),
                algorithm_revision: INVENTORY_JOB_KIND.into(),
                model_id: None,
                priority: 0,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: self.runtime.effective_config_hash,
                budget: inventory_budget(),
                terminal: None,
                lease_until_us: None,
            };
            let now = inventory_now()?;
            let command = inventory_command(
                vec![JournalPayload::JobState(job)],
                now,
                self.runtime.effective_config_hash,
            )?;
            commit_known(&self.writer, command, now, current.frontier).await?;
            self.state.lock().await.slots.insert(
                job_id,
                InventorySlot {
                    context,
                    session_ref,
                    host,
                    report,
                    worktree_root: location.worktree_path,
                    repository,
                    scan: None,
                },
            );
            self.bindings.inventory_context_admitted(&key, token);
            changed = true;
        }
        Ok(changed)
    }

    async fn record_revocation(
        &self,
        repository: &RepositoryInstance,
        frontier: u64,
    ) -> Result<(), InventoryWorkerError> {
        if repository
            .capability_state
            .as_ref()
            .is_some_and(|state| state.trust_revoked)
        {
            return Ok(());
        }
        let now = inventory_now()?;
        let mut successor = repository.clone();
        successor.repository_revision = successor
            .repository_revision
            .checked_add(1)
            .ok_or(InventoryWorkerError::Store)?;
        successor.predecessor_revision = Some(repository.repository_revision);
        successor.recorded_at_us = now;
        successor
            .capability_state
            .get_or_insert(RepositoryCapabilityState {
                trust_revoked: false,
                revalidated_inventory_ref: None,
            })
            .trust_revoked = true;
        commit_known(
            &self.writer,
            inventory_command(
                vec![JournalPayload::RepositoryInstanceRecorded(Box::new(
                    successor,
                ))],
                now,
                self.runtime.effective_config_hash,
            )?,
            now,
            frontier,
        )
        .await
    }

    async fn recover_slot(
        &self,
        job: &DurableJob,
    ) -> Result<Option<InventorySlot>, InventoryWorkerError> {
        let Some(worktree_id) = inventory_job_worktree(job) else {
            return Err(InventoryWorkerError::Store);
        };
        let snapshot = self
            .writer
            .project_current(true)
            .await
            .map_err(|_| InventoryWorkerError::Store)?;
        let mut repository = None;
        let mut worktree = None;
        let mut previous = None;
        let reference = inventory_job_context_ref(job).ok_or(InventoryWorkerError::Store)?;
        for row in snapshot.other_data_rows().filter(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("repository" | "worktree" | "capability_inventory")
            )
        }) {
            match serde_json::from_str::<JournalPayload>(
                row.payload_json
                    .as_deref()
                    .ok_or(InventoryWorkerError::Store)?,
            )
            .map_err(|_| InventoryWorkerError::Store)?
            {
                JournalPayload::WorktreeInstanceRecorded(value)
                    if value.worktree_instance_id == worktree_id =>
                {
                    worktree = Some(*value)
                }
                JournalPayload::RepositoryInstanceRecorded(value)
                    if job
                        .target_revision
                        .starts_with(&format!("{}@", value.repository_id)) =>
                {
                    repository = Some(*value)
                }
                JournalPayload::CapabilityInventoryRecorded(value)
                    if value.job_id.to_string() == reference =>
                {
                    previous = Some(value.context)
                }
                _ => {}
            }
        }
        let Some(repository) = repository else {
            return Ok(None);
        };
        let Some(worktree) = worktree.filter(|worktree| {
            !worktree.lifecycle.is_terminal()
                && worktree.repository_instance_id == repository.repository_id
        }) else {
            return Ok(None);
        };
        let Some(root) = worktree.current_path.as_ref().map(PathBuf::from) else {
            return Ok(None);
        };
        let deadline = Instant::now() + QUANTUM;
        for (host, report) in self.bindings.active_inventory_contexts() {
            if Instant::now() >= deadline {
                break;
            }
            if !host.cwd.starts_with(&root)
                || !host.current_before(deadline)
                || !host.selections_observed
            {
                continue;
            }
            let Some(profile) = report.capability_inventory_profile else {
                continue;
            };
            let context = InventoryContext {
                repository_id: repository.repository_id,
                worktree_id,
                cwd: host.cwd.to_string_lossy().into_owned(),
                adapter_manifest_id: report.adapter_manifest_id.clone(),
                profile,
                host_home: host.home.to_string_lossy().into_owned(),
                host_config_root: host.config_root.to_string_lossy().into_owned(),
                host_profile: host.profile.clone(),
            };
            if let Some(previous) = &previous {
                if previous != &context {
                    continue;
                }
            } else if reference == "root" && host.cwd != root {
                continue;
            }
            let Some(session_ref) = self.bindings.inventory_session_ref(&host) else {
                continue;
            };
            return Ok(Some(InventorySlot {
                context,
                session_ref,
                host,
                report,
                worktree_root: root,
                repository,
                scan: None,
            }));
        }
        Ok(None)
    }

    pub(crate) async fn run_job(
        &self,
        selected: &DurableJob,
    ) -> Result<InventoryProgress, InventoryWorkerError> {
        let retained = self.state.lock().await.slots.remove(&selected.job_id);
        let slot = match retained {
            Some(slot) => Some(slot),
            None => self.recover_slot(selected).await?,
        };
        let Some(mut slot) = slot else {
            return Ok(InventoryProgress {
                completed: false,
                retryable: false,
            });
        };
        let current = self
            .writer
            .inventory_context(&slot.context, Some(selected.job_id))
            .await
            .map_err(|_| InventoryWorkerError::Store)?;
        let Some(job) = current
            .job
            .as_ref()
            .filter(|job| job.state == JobStatus::Queued)
        else {
            return Ok(InventoryProgress {
                completed: false,
                retryable: false,
            });
        };
        let Some(repository) = current.repository.as_ref() else {
            return self
                .fail_job(
                    job,
                    JobTerminalReason::SourceUnavailable,
                    Some(current.frontier),
                )
                .await;
        };
        let enable = job
            .idempotency_key
            .starts_with("capability_inventory:enable:");
        let trust = crate::repository::read_report_path_trust_before(
            &slot.report,
            current
                .worktree
                .as_ref()
                .and_then(|worktree| worktree.current_path.as_deref()),
            Instant::now() + QUANTUM,
        )
        .state;
        let location =
            crate::repository::workspace_git_location(&slot.host.cwd, Instant::now() + QUANTUM)
                .ok()
                .flatten();
        let identity_current = current.worktree.as_ref().is_some_and(|worktree| {
            !worktree.lifecycle.is_terminal()
                && worktree.current_path.as_deref().map(Path::new)
                    == Some(slot.worktree_root.as_path())
                && location.as_ref().is_some_and(|location| {
                    location.worktree_path == slot.worktree_root
                        && repository.common_dir_filesystem == Some(location.common_dir_filesystem)
                        && worktree
                            .git_admin_path_history
                            .last()
                            .is_some_and(|path| Path::new(&path.path) == location.git_dir)
                })
        });
        if trust == RepositoryTrustState::Untrusted {
            self.record_revocation(repository, current.frontier).await?;
            return self.fail_job(job, JobTerminalReason::Revoked, None).await;
        }
        if !enable
            && slot.host.current()
            && trust == RepositoryTrustState::Trusted
            && crate::repository::repository_read_gate(repository, current.purge_pending_or_purged)
            && job.config_hash == self.runtime.effective_config_hash
            && identity_current
            && job.target_revision
                != inventory_repository_target(
                    repository.repository_id,
                    repository.repository_revision,
                )
            && current.worktree.as_ref().is_some_and(|worktree| {
                !worktree.lifecycle.is_terminal()
                    && worktree.current_path.as_deref().map(Path::new)
                        == Some(slot.worktree_root.as_path())
            })
        {
            let mut retired = job.clone();
            retired.state = JobStatus::Failed;
            retired.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason: JobTerminalReason::StaleGeneration,
                result_ref: None,
            }));
            let mut next = job.clone();
            next.job_id = JobId::new_v7();
            let reference = current
                .latest_completion
                .as_ref()
                .map_or_else(|| "new".into(), |fact| fact.job_id.to_string());
            next.idempotency_key = format!(
                "capability_inventory:scan:{}|{}|{reference}",
                next.job_id, slot.context.worktree_id
            );
            next.target_revision = inventory_repository_target(
                repository.repository_id,
                repository.repository_revision,
            );
            next.target_generation = u64::from(repository.repository_revision);
            next.attempt = 1;
            let at = inventory_now()?;
            commit_known(
                &self.writer,
                inventory_command(
                    vec![
                        JournalPayload::JobState(retired),
                        JournalPayload::JobState(next.clone()),
                    ],
                    at,
                    next.config_hash,
                )?,
                at,
                current.frontier,
            )
            .await?;
            slot.repository = repository.clone();
            slot.scan = None;
            self.state.lock().await.slots.insert(next.job_id, slot);
            return Ok(InventoryProgress {
                completed: false,
                retryable: true,
            });
        }
        if !slot.host.current()
            || !identity_current
            || trust != RepositoryTrustState::Trusted
            || current.purge_pending_or_purged
            || (!enable && !crate::repository::repository_read_gate(repository, false))
            || job.config_hash != self.runtime.effective_config_hash
            || job.target_revision
                != inventory_repository_target(
                    repository.repository_id,
                    repository.repository_revision,
                )
            || inventory_job_worktree(job) != Some(slot.context.worktree_id)
        {
            return self
                .fail_job(
                    job,
                    JobTerminalReason::StaleGeneration,
                    Some(current.frontier),
                )
                .await;
        }
        if slot.scan.is_none() {
            match InventoryScan::new(
                slot.context.clone(),
                Arc::clone(&slot.host),
                Arc::clone(&slot.report),
                &slot.worktree_root,
                &job.budget,
            ) {
                Ok(scan) => slot.scan = Some(scan),
                Err(error) => {
                    return self
                        .fail_job(job, scan_reason(error), Some(current.frontier))
                        .await;
                }
            }
        }
        let key = DeviceKeyStore::new(self.runtime.device_key_dir.clone())
            .load()
            .map_err(|_| InventoryWorkerError::Store)?;
        let advance = slot
            .scan
            .as_mut()
            .ok_or(InventoryWorkerError::Store)?
            .advance(&key);
        match advance {
            Ok(false) => {
                self.state.lock().await.slots.insert(job.job_id, slot);
                Ok(InventoryProgress {
                    completed: false,
                    retryable: true,
                })
            }
            Err(error) => {
                self.fail_job(job, scan_reason(error), Some(current.frontier))
                    .await
            }
            Ok(true) => {
                let verified = slot
                    .scan
                    .as_mut()
                    .ok_or(InventoryWorkerError::Store)?
                    .verify_complete(Instant::now() + QUANTUM);
                match verified {
                    Ok(false) => {
                        self.state.lock().await.slots.insert(job.job_id, slot);
                        return Ok(InventoryProgress {
                            completed: false,
                            retryable: true,
                        });
                    }
                    Err(error) => {
                        return self
                            .fail_job(job, scan_reason(error), Some(current.frontier))
                            .await;
                    }
                    Ok(true) => {}
                }
                let scan = slot.scan.take().ok_or(InventoryWorkerError::Store)?;
                let now = inventory_now()?;
                let lease = inventory_lease(job, now)?;
                commit_known(
                    &self.writer,
                    inventory_command(vec![JournalPayload::JobLease(lease)], now, job.config_hash)?,
                    now,
                    current.frontier,
                )
                .await?;
                let current = self
                    .writer
                    .inventory_context(&slot.context, Some(job.job_id))
                    .await
                    .map_err(|_| InventoryWorkerError::Store)?;
                let leased = current.job.as_ref().ok_or(InventoryWorkerError::Store)?;
                let repository = current
                    .repository
                    .as_ref()
                    .ok_or(InventoryWorkerError::Store)?;
                if !slot_precommit_valid(
                    &slot,
                    &current,
                    repository,
                    leased,
                    inventory_now().unwrap_or(i64::MAX),
                ) {
                    return self
                        .fail_job(
                            leased,
                            JobTerminalReason::StaleGeneration,
                            Some(current.frontier),
                        )
                        .await;
                }
                let data = self
                    .runtime
                    .data_dir()
                    .map_err(|_| InventoryWorkerError::Store)?;
                let _fence = MaintenanceFence::open(data)
                    .map_err(|_| InventoryWorkerError::Store)?
                    .shared()
                    .map_err(|_| InventoryWorkerError::Store)?;
                let cas = CasStore::open_existing(&self.runtime.cas_dir)
                    .map_err(|_| InventoryWorkerError::Store)?;
                let snapshot_ref =
                    publish_inventory_cas(&cas, &scan.snapshot, &scan.protected, &key)?;
                let current = self
                    .writer
                    .inventory_context(&slot.context, Some(job.job_id))
                    .await
                    .map_err(|_| InventoryWorkerError::Store)?;
                let leased = current.job.as_ref().ok_or(InventoryWorkerError::Store)?;
                let repository = current
                    .repository
                    .as_ref()
                    .ok_or(InventoryWorkerError::Store)?;
                let at = inventory_now()?;
                if !slot_precommit_valid(&slot, &current, repository, leased, at)
                    || !inventory_snapshot_current(&scan.snapshot, Instant::now() + QUANTUM)
                {
                    return self
                        .fail_job(
                            leased,
                            JobTerminalReason::SourceReplaced,
                            Some(current.frontier),
                        )
                        .await;
                }
                let prior = current.latest_completion.filter(|fact| {
                    !enable
                        && fact.snapshot_cas_ref == snapshot_ref
                        && fact.evidence_refs.contains(&slot.session_ref)
                        && inventory_job_context_ref(leased)
                            == Some(fact.job_id.to_string().as_str())
                });
                let result_ref = prior.as_ref().map_or(job.job_id, |fact| fact.job_id);
                let fact = if prior.is_none() {
                    let mut evidence_refs = vec![
                        slot.context.adapter_manifest_id.clone(),
                        slot.session_ref,
                        slot.context.worktree_id.to_string(),
                    ];
                    evidence_refs.sort();
                    evidence_refs.dedup();
                    Some(CapabilityInventoryRecorded {
                        job_id: job.job_id,
                        context: slot.context,
                        repository_revision: repository.repository_revision,
                        snapshot_cas_ref: snapshot_ref,
                        dependency_cas_refs: scan.protected.keys().cloned().collect(),
                        evidence_refs,
                        recorded_at_us: at,
                    })
                } else {
                    None
                };
                commit_known(
                    &self.writer,
                    inventory_completion_command(repository, leased, fact, enable, result_ref, at)?,
                    at,
                    current.frontier,
                )
                .await?;
                Ok(InventoryProgress {
                    completed: true,
                    retryable: false,
                })
            }
        }
    }

    async fn fail_job(
        &self,
        job: &DurableJob,
        reason: JobTerminalReason,
        frontier: Option<u64>,
    ) -> Result<InventoryProgress, InventoryWorkerError> {
        let now = inventory_now()?;
        let mut terminal = job.clone();
        let mut payloads = Vec::new();
        if job.state == JobStatus::Queued {
            let lease = inventory_lease(job, now)?;
            terminal.attempt = lease.attempt;
            payloads.push(JournalPayload::JobLease(lease));
        } else if job.state != JobStatus::Leased {
            return Ok(InventoryProgress {
                completed: false,
                retryable: false,
            });
        }
        terminal.state = JobStatus::Failed;
        terminal.lease_until_us = None;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason,
            result_ref: None,
        }));
        payloads.push(JournalPayload::JobState(terminal));
        let command = inventory_command(payloads, now, job.config_hash)?;
        let frontier = match frontier {
            Some(value) => value,
            None => self
                .writer
                .project_current(true)
                .await
                .map_err(|_| InventoryWorkerError::Store)?
                .frontier(),
        };
        commit_known(&self.writer, command, now, frontier).await?;
        Ok(InventoryProgress {
            completed: true,
            retryable: false,
        })
    }
}

async fn commit_known(
    writer: &crate::WriterHandle,
    command: JournalCommand,
    now: i64,
    frontier: u64,
) -> Result<(), InventoryWorkerError> {
    let id = command.command_id();
    let expected = command
        .events()
        .iter()
        .map(|event| event.payload.clone())
        .collect::<Vec<_>>();
    let result = writer.commit_if_frontier(command, now, frontier).await;
    if result.is_ok() {
        return Ok(());
    }
    if writer
        .committed_command(id)
        .await
        .map_err(|_| InventoryWorkerError::Store)?
        .is_some_and(|command| command.payloads == expected)
    {
        return Ok(());
    }
    if matches!(result, Err(crate::WriterActorError::StaleFrontier)) {
        return Err(InventoryWorkerError::StaleFrontier);
    }
    Err(InventoryWorkerError::Store)
}

fn inventory_completion_command(
    repository: &RepositoryInstance,
    job: &DurableJob,
    fact: Option<CapabilityInventoryRecorded>,
    enable: bool,
    result_ref: JobId,
    at: i64,
) -> Result<JournalCommand, InventoryWorkerError> {
    let mut completed = job.clone();
    completed.state = JobStatus::Succeeded;
    completed.lease_until_us = None;
    completed.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(result_ref.to_string()),
    }));
    let mut payloads = Vec::new();
    if let Some(mut fact) = fact {
        let mut repository = repository.clone();
        if enable
            || repository
                .capability_state
                .as_ref()
                .and_then(|state| state.revalidated_inventory_ref)
                .is_none()
        {
            repository.predecessor_revision = Some(repository.repository_revision);
            repository.repository_revision = repository
                .repository_revision
                .checked_add(1)
                .ok_or(InventoryWorkerError::Store)?;
            repository.recorded_at_us = at;
            repository.user_disabled = false;
            repository.capability_state = Some(RepositoryCapabilityState {
                trust_revoked: false,
                revalidated_inventory_ref: Some(job.job_id),
            });
            payloads.push(JournalPayload::RepositoryInstanceRecorded(Box::new(
                repository.clone(),
            )));
        }
        fact.repository_revision = repository.repository_revision;
        payloads.push(JournalPayload::CapabilityInventoryRecorded(Box::new(fact)));
    }
    payloads.push(JournalPayload::JobState(completed));
    inventory_command(payloads, at, job.config_hash)
}

fn publish_inventory_cas(
    cas: &CasStore,
    snapshot: &CapabilityInventorySnapshot,
    payloads: &BTreeMap<String, ProtectedPayload>,
    key: &DeviceKey,
) -> Result<String, InventoryWorkerError> {
    for (expected, payload) in payloads {
        if cas
            .put(payload)
            .map_err(|_| InventoryWorkerError::Store)?
            .to_string()
            != *expected
        {
            return Err(InventoryWorkerError::Store);
        }
    }
    let bytes = serde_json::to_vec(snapshot).map_err(|_| InventoryWorkerError::Store)?;
    let protected = protect(&bytes, key).map_err(|_| InventoryWorkerError::Store)?;
    let reference = cas
        .put(&protected)
        .map_err(|_| InventoryWorkerError::Store)?
        .to_string();
    #[cfg(test)]
    CRASH_AFTER_INVENTORY_CAS.with(|crash| {
        if crash.get() {
            std::process::exit(86);
        }
    });
    Ok(reference)
}

#[cfg(test)]
thread_local! {
    static CRASH_AFTER_INVENTORY_CAS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn inventory_now() -> Result<i64, InventoryWorkerError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| value.as_micros().try_into().ok())
        .ok_or(InventoryWorkerError::Store)
}

pub(crate) fn inventory_budget() -> JobBudget {
    JobBudget {
        max_items: 4096,
        max_bytes: Some(2 * 1024 * 1024),
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 3000,
    }
}

fn inventory_command(
    payloads: Vec<JournalPayload>,
    at: i64,
    hash: [u8; 32],
) -> Result<JournalCommand, InventoryWorkerError> {
    JournalCommand::new(
        CommandId::new_v7(),
        payloads
            .into_iter()
            .map(|payload| JournalEventDraft::runtime(at, hash, INVENTORY_JOB_KIND, payload))
            .collect(),
    )
    .map_err(|_| InventoryWorkerError::Store)
}

fn inventory_lease(job: &DurableJob, at: i64) -> Result<JobLease, InventoryWorkerError> {
    Ok(JobLease {
        job_id: job.job_id,
        target_generation: job.target_generation,
        attempt: job
            .attempt
            .checked_add(1)
            .ok_or(InventoryWorkerError::Store)?,
        lease_until_us: at
            .checked_add(5_000_000)
            .ok_or(InventoryWorkerError::Store)?,
    })
}

fn scan_reason(error: InventoryScanError) -> JobTerminalReason {
    match error {
        InventoryScanError::Budget => JobTerminalReason::BudgetExhausted,
        InventoryScanError::Changed => JobTerminalReason::SourceReplaced,
        InventoryScanError::Unavailable => JobTerminalReason::SourceUnavailable,
        InventoryScanError::Protection => JobTerminalReason::IntegrityFailure,
    }
}
