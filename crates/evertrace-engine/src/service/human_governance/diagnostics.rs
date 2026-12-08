use std::{
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use evertrace_capture::{ConfinedRoot, RuntimeSnapshot};
use evertrace_domain::{config::EffectiveConfig, evidence::hex};
use evertrace_store::{JobStatus, NativeDiagnostics, RuntimeSchedulerView};

pub use evertrace_protocol::dto::{
    HumanDiagnosticCheck, HumanDiagnosticState, HumanDiagnostics, HumanTableDiagnostic,
};

pub(super) fn compile(
    config: &EffectiveConfig,
    runtime: Option<&RuntimeSnapshot>,
    native: &NativeDiagnostics,
    host: Option<crate::HostCanaryDiagnostic>,
    scheduler_paused: bool,
) -> HumanDiagnostics {
    use HumanDiagnosticState::*;
    let observed_at_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .unwrap_or(0);
    let mut checks = Vec::new();
    let mut add = |name: &str, state, count, limit| {
        checks.push(HumanDiagnosticCheck {
            name: name.into(),
            state,
            count,
            limit,
        })
    };
    let journal = native.tables[0].checkpoint;
    add(
        "projection_checkpoints",
        match journal {
            Some(frontier)
                if native
                    .tables
                    .iter()
                    .all(|table| table.checkpoint == Some(frontier)) =>
            {
                Checked
            }
            Some(_) if native.tables.iter().all(|table| table.checkpoint.is_some()) => Inconsistent,
            _ => Unavailable,
        },
        journal,
        None,
    );
    add(
        "fts_metadata",
        match native.fts_index_present {
            Some(true) => Checked,
            Some(false) => Inconsistent,
            None => Unavailable,
        },
        None,
        None,
    );
    add("journal_content", NotChecked, None, None);
    add(
        "objects_rows",
        if native.objects.is_some() {
            Checked
        } else {
            Unavailable
        },
        native.objects_data_row_count.or_else(|| {
            native
                .objects
                .as_ref()
                .map(|snapshot| snapshot.data_rows().count() as u64)
        }),
        None,
    );
    add("relations_content", NotChecked, None, None);
    add("search_content", NotChecked, None, None);
    let deadline = Instant::now() + Duration::from_secs(2);
    for (name, path) in [
        (
            "spool_metadata",
            runtime.map(|value| value.spool_dir.as_path()),
        ),
        ("cas_metadata", runtime.map(|value| value.cas_dir.as_path())),
    ] {
        let count = path.and_then(|path| directory_metadata(path, deadline));
        let recovery_artifacts = if name == "spool_metadata" {
            path.and_then(|path| {
                directory_metadata(&path.join("emergency"), deadline)?
                    .checked_add(directory_metadata(&path.join("quarantine"), deadline)?)
            })
        } else {
            Some(0)
        };
        add(
            name,
            if recovery_artifacts.is_some_and(|count| count != 0) {
                Inconsistent
            } else if count.is_some() && recovery_artifacts.is_some() {
                Checked
            } else {
                Unavailable
            },
            count,
            Some(256),
        );
    }
    add("spool_frames", NotChecked, None, None);
    add("cas_content", NotChecked, None, None);
    add(
        "background_scheduler",
        if scheduler_paused { Disabled } else { Checked },
        None,
        None,
    );
    let summary = native.summary.as_ref();
    let jobs = if summary.is_none() {
        native
            .objects
            .as_ref()
            .and_then(|snapshot| RuntimeSchedulerView::from_snapshot(snapshot).ok())
    } else {
        None
    };
    let job_counts = if let Some(s) = summary {
        let leased_active = if scheduler_paused {
            0
        } else {
            s.jobs_leased_until_us
                .iter()
                .filter(|until| until.is_none_or(|t| t > observed_at_us))
                .count() as u64
        };
        Some(JobDiagnosticCounts {
            queued: s.jobs_queued,
            queued_primary: s.jobs_queued_primary,
            queued_normalization: s.jobs_queued_normalization,
            leased_active,
            failed_history: s.jobs_failed_history,
        })
    } else {
        jobs.as_ref()
            .map(|view| summarize_job_counts(&view.jobs, observed_at_us, scheduler_paused))
    };
    for (name, present_state, count) in [
        ("jobs_queued", Checked, job_counts.map(|c| c.queued)),
        (
            "jobs_queued_primary",
            Checked,
            job_counts.map(|c| c.queued_primary),
        ),
        (
            "jobs_queued_normalization",
            Checked,
            job_counts.map(|c| c.queued_normalization),
        ),
        ("jobs_leased", Checked, job_counts.map(|c| c.leased_active)),
        (
            "jobs_failed_history",
            Historical,
            job_counts.map(|c| c.failed_history),
        ),
    ] {
        let state = if count.is_some() {
            present_state
        } else {
            Unavailable
        };
        add(name, state, count, None);
    }
    let has_jobs_data = summary.is_some() || jobs.is_some();
    for (name, kind, fast_count) in [
        (
            "backup_create_history",
            evertrace_store::QUIESCED_BACKUP_CREATE_JOB_KIND,
            summary.map(|s| s.backup_create_completed),
        ),
        (
            "backup_verify_history",
            evertrace_store::QUIESCED_BACKUP_VERIFY_JOB_KIND,
            summary.map(|s| s.backup_verify_completed),
        ),
    ] {
        add(
            name,
            if has_jobs_data {
                Historical
            } else {
                Unavailable
            },
            fast_count.or_else(|| {
                jobs.as_ref().map(|view| {
                    view.jobs
                        .iter()
                        .filter(|job| {
                            job.kind == kind
                                && job.state == JobStatus::Succeeded
                                && job.terminal.as_ref().is_some_and(|terminal| {
                                    terminal.reason == evertrace_store::JobTerminalReason::Completed
                                })
                        })
                        .count() as u64
                })
            }),
            None,
        );
    }
    add("backup_content_current", NotChecked, None, None);
    let sampled_backup_job_id = if let Some(s) = summary {
        s.latest_backup_create_job_id
    } else {
        jobs.as_ref().and_then(|view| {
            view.jobs
                .iter()
                .filter(|job| {
                    job.kind == evertrace_store::QUIESCED_BACKUP_CREATE_JOB_KIND
                        && job.state == JobStatus::Succeeded
                        && job.terminal.as_ref().is_some_and(|terminal| {
                            terminal.reason == evertrace_store::JobTerminalReason::Completed
                        })
                })
                .max_by_key(|job| job.job_id)
                .map(|job| job.job_id)
        })
    };
    let backup = sampled_backup_job_id.and_then(|job_id| {
        runtime
            .and_then(|value| value.data_dir().ok())
            .and_then(|root| evertrace_store::backup::read_backup_summary(root, job_id).ok())
    });
    add(
        "backup_manifest_sample",
        if sampled_backup_job_id.is_none() {
            NotRun
        } else if backup.is_some() {
            Checked
        } else {
            Unavailable
        },
        backup.as_ref().map(|value| value.frontier),
        None,
    );
    add(
        "backup_sample_declared_bytes",
        if backup.is_some() {
            Historical
        } else {
            NotChecked
        },
        backup.as_ref().map(|value| value.total_bytes),
        None,
    );
    let purge_count = if let Some(s) = summary {
        Some(s.purge_current_count)
    } else {
        native
            .objects
            .as_ref()
            .and_then(|snapshot| {
                evertrace_store::ScopePurgeCurrentView::from_snapshot(snapshot).ok()
            })
            .map(|view| view.events.len() as u64)
    };
    add(
        "purge_current",
        if purge_count.is_some() {
            Checked
        } else {
            Unavailable
        },
        purge_count,
        None,
    );
    let deletion_count = if let Some(s) = summary {
        Some(s.object_deletion_current_count)
    } else {
        native
            .objects
            .as_ref()
            .and_then(|snapshot| {
                evertrace_store::ObjectDeletionCurrentView::from_snapshot(snapshot).ok()
            })
            .map(|view| view.events.len() as u64)
    };
    add(
        "object_deletion_current",
        if deletion_count.is_some() {
            Checked
        } else {
            Unavailable
        },
        deletion_count,
        None,
    );
    add("native_history_cleanup", Unavailable, None, None);
    let llm = &config.config().llm;
    let usage = if let Some(s) = summary {
        if observed_at_us < 0 {
            None
        } else {
            const DAY_US: i64 = 86_400 * 1_000_000;
            let day = observed_at_us / DAY_US;
            Some(s.derivation_run_usage.iter().fold(
                evertrace_domain::semantic::DerivationQuotaUsage::default(),
                |mut total, (created_at_us, run_usage)| {
                    if *created_at_us / DAY_US == day {
                        total.input_tokens =
                            total.input_tokens.saturating_add(run_usage.input_tokens);
                        total.output_tokens =
                            total.output_tokens.saturating_add(run_usage.output_tokens);
                        total.calls = total.calls.saturating_add(run_usage.calls);
                        total.wall_time_us =
                            total.wall_time_us.saturating_add(run_usage.wall_time_us);
                    }
                    total
                },
            ))
        }
    } else {
        native.objects.as_ref().and_then(|snapshot| {
            crate::jobs::synthesis::recorded_daily_usage(snapshot, observed_at_us).ok()
        })
    };
    for (name, used, limit, unlimited) in [
        (
            "llm_daily_calls",
            usage.as_ref().map(|value| u64::from(value.calls)),
            u64::from(llm.daily_call_budget),
            false,
        ),
        (
            "llm_daily_input_tokens",
            usage.as_ref().map(|value| value.input_tokens),
            llm.daily_input_token_budget,
            llm.unlimited_token_budget,
        ),
        (
            "llm_daily_output_tokens",
            usage.as_ref().map(|value| value.output_tokens),
            llm.daily_output_token_budget,
            llm.unlimited_token_budget,
        ),
        (
            "llm_daily_wall_time_us",
            usage.as_ref().map(|value| value.wall_time_us),
            llm.daily_wall_time_budget
                .seconds()
                .saturating_mul(1_000_000),
            false,
        ),
    ] {
        add(
            name,
            quota_state(llm.enabled, used, limit, unlimited),
            used,
            (!unlimited).then_some(limit),
        );
    }
    add("provider_connectivity", NotChecked, None, None);
    add("acceptance_a_f", NotRun, None, None);
    for (name, count) in [
        ("runtime_generation", runtime.map(|value| value.generation)),
        (
            "runtime_snapshot_version",
            runtime.map(|value| u64::from(value.snapshot_version)),
        ),
        (
            "recovery_classifier_revision",
            runtime.map(|value| u64::from(value.recovery_classifier_revision)),
        ),
        (
            "spool_high_watermark_bytes",
            runtime.map(|value| value.main_high_watermark_bytes),
        ),
        (
            "spool_low_watermark_bytes",
            runtime.map(|value| value.main_low_watermark_bytes),
        ),
        (
            "spool_max_main_files",
            runtime.map(|value| u64::from(value.max_main_files)),
        ),
    ] {
        add(
            name,
            if count.is_some() {
                Checked
            } else {
                Unavailable
            },
            count,
            None,
        );
    }
    HumanDiagnostics {
        config_version: config.config().config_version,
        config_hash: hex(&config.hash()),
        observed_at_us,
        algorithm_revision: evertrace_domain::revision::AlgorithmRevision::V1.version(),
        tables: native
            .tables
            .iter()
            .map(|table| HumanTableDiagnostic {
                schema_matches: table.schema_matches,
                version: table.version,
                checkpoint: table.checkpoint,
            })
            .collect(),
        checks,
        host,
    }
}

fn directory_metadata(path: &Path, deadline: Instant) -> Option<u64> {
    let root = ConfinedRoot::open_owned_private(path).ok()?;
    let before = std::fs::symlink_metadata(path).ok()?;
    if !before.is_dir() || before.mode() & 0o077 != 0 {
        return None;
    }
    let entries = root.list_directory(None, 256, deadline).ok()?;
    for entry in &entries {
        if Instant::now() >= deadline {
            return None;
        }
        let metadata = std::fs::symlink_metadata(path.join(&entry.name)).ok()?;
        if metadata.uid() != before.uid()
            || metadata.mode() & 0o077 != 0
            || metadata.dev() != entry.identity.device
            || metadata.ino() != entry.identity.inode
            || metadata.len() != entry.identity.size
            || metadata.ctime() != entry.identity.ctime_seconds
            || u64::try_from(metadata.ctime_nsec()).ok()? != entry.identity.ctime_nanoseconds
        {
            return None;
        }
    }
    root.revalidate().ok()?;
    Some(entries.len() as u64)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JobDiagnosticCounts {
    queued: u64,
    queued_primary: u64,
    queued_normalization: u64,
    leased_active: u64,
    failed_history: u64,
}

fn summarize_job_counts(
    jobs: &[evertrace_store::DurableJob],
    observed_at_us: i64,
    scheduler_paused: bool,
) -> JobDiagnosticCounts {
    let mut counts = JobDiagnosticCounts {
        queued: 0,
        queued_primary: 0,
        queued_normalization: 0,
        leased_active: 0,
        failed_history: 0,
    };
    for job in jobs {
        match job.state {
            JobStatus::Queued => {
                counts.queued += 1;
                if job.kind == "physical_normalization" {
                    counts.queued_normalization += 1;
                } else {
                    counts.queued_primary += 1;
                }
            }
            JobStatus::Leased => {
                let lease_live = job
                    .lease_until_us
                    .is_none_or(|until| until > observed_at_us);
                if !scheduler_paused && lease_live {
                    counts.leased_active += 1;
                }
            }
            JobStatus::Failed => counts.failed_history += 1,
            JobStatus::Succeeded => {}
        }
    }
    counts
}

fn quota_state(
    enabled: bool,
    used: Option<u64>,
    limit: u64,
    unlimited: bool,
) -> HumanDiagnosticState {
    use HumanDiagnosticState::*;
    if !enabled {
        Disabled
    } else {
        match used {
            None => Unavailable,
            Some(value) if !unlimited && value >= limit => Exhausted,
            Some(_) => Checked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_sampling_rejects_permissions_and_links_without_repair() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        let path = std::env::temp_dir().join(format!(
            "evertrace-diagnostics-{}",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let file = path.join("sample");
        std::fs::write(&file, b"unchanged").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(directory_metadata(&path, deadline), Some(1));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(directory_metadata(&path, deadline), None);
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o666);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&file, path.join("link")).unwrap();
        assert_eq!(directory_metadata(&path, deadline), None);
        std::fs::remove_file(path.join("link")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(directory_metadata(&path, deadline), None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(directory_metadata(&path, deadline), Some(1));
        assert_eq!(std::fs::read(&file).unwrap(), b"unchanged");
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(path).unwrap();
    }

    #[test]
    fn recorded_budget_is_not_a_future_request_prediction() {
        use HumanDiagnosticState::*;
        assert_eq!(quota_state(false, Some(5), 5, false), Disabled);
        assert_eq!(quota_state(true, None, 5, false), Unavailable);
        assert_eq!(quota_state(true, Some(5), 5, false), Exhausted);
        assert_eq!(quota_state(true, Some(4), 5, false), Checked);
        assert_eq!(quota_state(true, Some(6), 5, true), Checked);
    }

    #[test]
    fn job_counts_split_normalization_and_exclude_expired_or_paused_leases() {
        use evertrace_domain::ids::JobId;
        use evertrace_store::{DurableJob, JobBudget};
        let mk = |kind: &str, state: JobStatus, lease_until_us: Option<i64>| DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("{kind}-k"),
            target_revision: "rev".into(),
            target_watermark: 1,
            target_generation: 1,
            kind: kind.into(),
            algorithm_revision: "v1".into(),
            model_id: None,
            priority: 0,
            state,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [0; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: Some(1),
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
                max_wall_time_ms: 1000,
            },
            terminal: None,
            lease_until_us,
        };
        let now = 1_000_000_i64;
        let jobs = vec![
            mk("semantic_synthesis_v1", JobStatus::Queued, None),
            mk("physical_normalization", JobStatus::Queued, None),
            mk("physical_normalization", JobStatus::Queued, None),
            mk("physical_normalization", JobStatus::Leased, Some(now - 1)),
            mk(
                "semantic_synthesis_v1",
                JobStatus::Leased,
                Some(now + 10_000),
            ),
            mk("semantic_synthesis_v1", JobStatus::Failed, None),
        ];

        assert_eq!(
            summarize_job_counts(&jobs, now, false),
            JobDiagnosticCounts {
                queued: 3,
                queued_primary: 1,
                queued_normalization: 2,
                leased_active: 1,
                failed_history: 1,
            }
        );
        assert_eq!(
            summarize_job_counts(&jobs, now, true),
            JobDiagnosticCounts {
                queued: 3,
                queued_primary: 1,
                queued_normalization: 2,
                leased_active: 0,
                failed_history: 1,
            }
        );
    }
}
