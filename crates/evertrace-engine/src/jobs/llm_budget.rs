use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use evertrace_domain::{config::LlmConfig, semantic::DerivationQuotaUsage};

pub(crate) const UTC_DAY_US: i64 = 86_400_000_000;
const INTERACTIVE_LLM_QUOTA_FILE: &str = "interactive_llm_daily_usage.json";

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PersistedInteractiveLlmUsage {
    utc_day: i64,
    input_tokens: u64,
    output_tokens: u64,
    calls: u32,
    wall_time_us: u64,
}

struct InteractiveLlmDailyState {
    quota_path: PathBuf,
    utc_day: i64,
    committed: DerivationQuotaUsage,
    reserved: DerivationQuotaUsage,
}

impl InteractiveLlmDailyState {
    fn load(data_dir: &Path) -> Self {
        let quota_path = data_dir.join("runtime").join(INTERACTIVE_LLM_QUOTA_FILE);
        let mut state = Self {
            quota_path,
            utc_day: 0,
            committed: DerivationQuotaUsage::default(),
            reserved: DerivationQuotaUsage::default(),
        };
        if let Ok(meta) = std::fs::symlink_metadata(&state.quota_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && let Ok(bytes) = std::fs::read(&state.quota_path)
            && let Ok(persisted) = serde_json::from_slice::<PersistedInteractiveLlmUsage>(&bytes)
        {
            state.utc_day = persisted.utc_day;
            state.committed = DerivationQuotaUsage {
                input_tokens: persisted.input_tokens,
                output_tokens: persisted.output_tokens,
                calls: persisted.calls,
                wall_time_us: persisted.wall_time_us,
            };
        }
        state
    }

    fn sync_day(&mut self, utc_day: i64) {
        if self.utc_day != utc_day {
            self.utc_day = utc_day;
            self.committed = DerivationQuotaUsage::default();
            self.reserved = DerivationQuotaUsage::default();
        }
    }

    fn persist(&self) {
        use std::{
            io::Write as _,
            os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
        };
        let Some(parent) = self.quota_path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        if std::fs::symlink_metadata(&self.quota_path)
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return;
        }
        let total = add_quota_usage(self.committed, self.reserved);
        let payload = PersistedInteractiveLlmUsage {
            utc_day: self.utc_day,
            input_tokens: total.input_tokens,
            output_tokens: total.output_tokens,
            calls: total.calls,
            wall_time_us: total.wall_time_us,
        };
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return;
        };
        let tmp_path = parent.join(format!(
            ".{INTERACTIVE_LLM_QUOTA_FILE}.{}.tmp",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        let write_ok = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .is_ok();
        if write_ok {
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
            if std::fs::rename(&tmp_path, &self.quota_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}

pub(crate) fn daily_wall_time_budget_us(llm: &LlmConfig) -> u64 {
    llm.daily_wall_time_budget
        .seconds()
        .saturating_mul(1_000_000)
}

pub(crate) fn add_quota_usage(
    left: DerivationQuotaUsage,
    right: DerivationQuotaUsage,
) -> DerivationQuotaUsage {
    DerivationQuotaUsage {
        input_tokens: left.input_tokens.saturating_add(right.input_tokens),
        output_tokens: left.output_tokens.saturating_add(right.output_tokens),
        calls: left.calls.saturating_add(right.calls),
        wall_time_us: left.wall_time_us.saturating_add(right.wall_time_us),
    }
}

pub(crate) fn sub_quota_usage(
    left: DerivationQuotaUsage,
    right: DerivationQuotaUsage,
) -> DerivationQuotaUsage {
    DerivationQuotaUsage {
        input_tokens: left.input_tokens.saturating_sub(right.input_tokens),
        output_tokens: left.output_tokens.saturating_sub(right.output_tokens),
        calls: left.calls.saturating_sub(right.calls),
        wall_time_us: left.wall_time_us.saturating_sub(right.wall_time_us),
    }
}

pub(crate) fn quota_within_budget(llm: &LlmConfig, usage: DerivationQuotaUsage) -> bool {
    usage.calls <= llm.daily_call_budget
        && usage.wall_time_us <= daily_wall_time_budget_us(llm)
        && (llm.unlimited_token_budget
            || (usage.input_tokens <= llm.daily_input_token_budget
                && usage.output_tokens <= llm.daily_output_token_budget))
}

pub(crate) fn quota_allows_additional(
    llm: &LlmConfig,
    current: DerivationQuotaUsage,
    reserve: DerivationQuotaUsage,
) -> bool {
    quota_within_budget(llm, add_quota_usage(current, reserve))
}

pub(crate) fn quota_has_pre_call_capacity(
    llm: &LlmConfig,
    current: DerivationQuotaUsage,
    estimated_input: u64,
) -> bool {
    current.calls < llm.daily_call_budget
        && current.wall_time_us < daily_wall_time_budget_us(llm)
        && (llm.unlimited_token_budget
            || (current.input_tokens.saturating_add(estimated_input)
                <= llm.daily_input_token_budget
                && current.output_tokens < llm.daily_output_token_budget))
}

pub(crate) struct DeepSearchLlmReservation {
    state: Arc<std::sync::Mutex<InteractiveLlmDailyState>>,
    utc_day: i64,
    reserved: DerivationQuotaUsage,
    started: std::time::Instant,
    finished: bool,
}

impl DeepSearchLlmReservation {
    pub(crate) fn finish(mut self, input_tokens: u64, output_tokens: u64, wall_time_us: u64) {
        self.settle(DerivationQuotaUsage {
            input_tokens,
            output_tokens,
            calls: 1,
            wall_time_us,
        });
        self.finished = true;
    }

    fn settle(&self, actual: DerivationQuotaUsage) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.utc_day == self.utc_day {
            guard.reserved = sub_quota_usage(guard.reserved, self.reserved);
            guard.committed = add_quota_usage(guard.committed, actual);
            guard.persist();
        }
    }
}

impl Drop for DeepSearchLlmReservation {
    fn drop(&mut self) {
        if !self.finished {
            let elapsed = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
            // Conservatively retain token reservations when actual provider usage is unavailable.
            self.settle(DerivationQuotaUsage {
                input_tokens: self.reserved.input_tokens,
                output_tokens: self.reserved.output_tokens,
                calls: 1,
                wall_time_us: elapsed,
            });
            self.finished = true;
        }
    }
}

#[derive(Clone)]
pub(crate) struct LlmQuotaTracker {
    state: Arc<std::sync::Mutex<InteractiveLlmDailyState>>,
    concurrency: Arc<crate::provider::ProviderConcurrency>,
    admission: Arc<tokio::sync::Mutex<()>>,
}

impl LlmQuotaTracker {
    pub(crate) fn load(data_dir: &Path) -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(InteractiveLlmDailyState::load(
                data_dir,
            ))),
            concurrency: crate::provider::ProviderConcurrency::new(
                LlmConfig::default().max_concurrency,
            ),
            admission: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub(crate) fn interactive_usage(&self, at_us: i64) -> DerivationQuotaUsage {
        let utc_day = at_us.div_euclid(UTC_DAY_US);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_day(utc_day);
        add_quota_usage(guard.committed, guard.reserved)
    }

    pub(crate) fn concurrency(&self, limit: u8) -> Arc<crate::provider::ProviderConcurrency> {
        self.concurrency.set_limit(limit);
        Arc::clone(&self.concurrency)
    }

    pub(crate) async fn lock_admission(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.admission).lock_owned().await
    }

    pub(crate) fn record_extra(&self, at_us: i64, extra: DerivationQuotaUsage) {
        if extra.input_tokens == 0
            && extra.output_tokens == 0
            && extra.calls == 0
            && extra.wall_time_us == 0
        {
            return;
        }
        let utc_day = at_us.div_euclid(UTC_DAY_US);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_day(utc_day);
        guard.committed = add_quota_usage(guard.committed, extra);
        guard.persist();
    }

    pub(crate) fn try_reserve(
        &self,
        at_us: i64,
        persisted: DerivationQuotaUsage,
        llm: &LlmConfig,
        reserve: DerivationQuotaUsage,
    ) -> Option<DeepSearchLlmReservation> {
        let utc_day = at_us.div_euclid(UTC_DAY_US);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_day(utc_day);
        let current = add_quota_usage(persisted, add_quota_usage(guard.committed, guard.reserved));
        if !quota_allows_additional(llm, current, reserve) {
            return None;
        }
        guard.reserved = add_quota_usage(guard.reserved, reserve);
        guard.persist();
        Some(DeepSearchLlmReservation {
            state: Arc::clone(&self.state),
            utc_day,
            reserved: reserve,
            started: std::time::Instant::now(),
            finished: false,
        })
    }
}
