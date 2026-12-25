package governance

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	diagDayUS            int64 = 86_400 * 1_000_000
	diagMetadataMaxItems       = 256
	diagMetadataTimeout        = 2 * time.Second
)

// DiagnosticsJobSummary summarizes background job queue counts, folding
// physical_normalization separately from primary jobs and respecting
// browse-only scheduler pause and lease expiry.
type DiagnosticsJobSummary struct {
	QueuedTotal         uint64 `json:"queued_total"`
	QueuedPrimary       uint64 `json:"queued_primary"`
	QueuedNormalization uint64 `json:"queued_normalization"`
	LeasedActive        uint64 `json:"leased_active"`
	ExpiredLeases       uint64 `json:"expired_leases"`
	FailedHistory       uint64 `json:"failed_history"`
	HasFailedJob        bool   `json:"has_failed_job"`
	ActiveTabJobs       uint64 `json:"active_tab_jobs"`
}

// DailyLLMUsageSummary aggregates UTC-day LLM usage against configured daily budgets.
type DailyLLMUsageSummary struct {
	Enabled              bool                     `json:"enabled"`
	Calls                uint64                   `json:"calls"`
	CallBudget           uint64                   `json:"call_budget"`
	CallsState           ipc.HumanDiagnosticState `json:"calls_state"`
	InputTokens          uint64                   `json:"input_tokens"`
	InputTokenBudget     *uint64                  `json:"input_token_budget"`
	InputState           ipc.HumanDiagnosticState `json:"input_state"`
	OutputTokens         uint64                   `json:"output_tokens"`
	OutputTokenBudget    *uint64                  `json:"output_token_budget"`
	OutputState          ipc.HumanDiagnosticState `json:"output_state"`
	WallTimeUS           uint64                   `json:"wall_time_us"`
	WallTimeBudgetUS     uint64                   `json:"wall_time_budget_us"`
	WallTimeState        ipc.HumanDiagnosticState `json:"wall_time_state"`
	UnlimitedTokenBudget bool                     `json:"unlimited_token_budget"`
}

// DiagnosticsConfigState exposes active configuration hash and pending restart status.
type DiagnosticsConfigState struct {
	ConfigVersion     uint32  `json:"config_version"`
	ActiveConfigHash  string  `json:"active_config_hash"`
	PendingConfigHash *string `json:"pending_config_hash"`
	RestartRequired   bool    `json:"restart_required"`
}

// DiagnosticsReport is the complete G2 system diagnostics payload covering all
// 36 canonical diagnostic checks, 4 table checkpoints, browse-only scheduler
// state, job queue split, daily LLM usage, failed job banner flag, and active/pending config.
type DiagnosticsReport struct {
	Frontier        uint64                   `json:"frontier"`
	Diagnostics     ipc.HumanDiagnostics     `json:"diagnostics"`
	RegisteredHosts []ipc.RegisteredHostInfo `json:"registered_hosts"`
	SchedulerPaused bool                     `json:"scheduler_paused"`
	Jobs            DiagnosticsJobSummary    `json:"jobs"`
	DailyLLM        DailyLLMUsageSummary     `json:"daily_llm"`
	Config          DiagnosticsConfigState   `json:"config"`
}

// JobView presents one durable job with explicit expired-lease detection.
type JobView struct {
	Job           store.Job `json:"job"`
	LeaseExpired  bool      `json:"lease_expired"`
	Normalization bool      `json:"normalization"`
}

// JobsPageView presents a paginated background jobs view with primary jobs
// separated from folded physical_normalization jobs and historical failure detection.
type JobsPageView struct {
	Frontier          uint64    `json:"frontier"`
	PrimaryJobs       []JobView `json:"primary_jobs"`
	NormalizationJobs []JobView `json:"normalization_jobs"`
	HasMore           bool      `json:"has_more"`
	HasFailedJob      bool      `json:"has_failed_job"`
	NextCursor        *string   `json:"next_cursor"`
}

type diagStoreStats struct {
	frontier                uint64
	ftsPresent              bool
	ftsParityOK             bool
	objectsRowCount         uint64
	jobs                    DiagnosticsJobSummary
	backupCreateCompleted   uint64
	backupVerifyCompleted   uint64
	latestBackupCreateJobID string
	purgeCurrentCount       uint64
	objectDeletionCount     uint64
	dailyUsage              model.DerivationQuotaUsage
	dailyUsageAvailable     bool
}

// Diagnostics compiles all 36 system diagnostic checks and derived operational metrics.
func (s *OpsService) Diagnostics(ctx context.Context) (*DiagnosticsReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	observedAtUS := s.opsNowUS()
	if observedAtUS < 0 {
		observedAtUS = 0
	}
	schedulerPaused := s.isSchedulerPaused()
	effCfg := s.activeConfig()
	cfg := effCfg.Config()
	activeHash, pendingHash, restartRequired := s.ConfigStatus()
	runtimeSnap := s.snapshotRuntime()

	stats, err := s.collectDiagStoreStats(ctx, observedAtUS, schedulerPaused)
	if err != nil {
		return nil, err
	}

	checks := make(codec.NonNilSlice[ipc.HumanDiagnosticCheck], 0, 36)
	addCheck := func(name string, state ipc.HumanDiagnosticState, count, limit *uint64) {
		checks = append(checks, ipc.HumanDiagnosticCheck{
			Name:  name,
			State: state,
			Count: count,
			Limit: limit,
		})
	}

	// 1. projection_checkpoints (all 4 logical table views share unified ACID frontier)
	addCheck("projection_checkpoints", ipc.HumanDiagChecked, opsPtr(stats.frontier), nil)

	// 2. fts_metadata (search_fts virtual table presence + search_docs == search_fts_docsize)
	ftsState := ipc.HumanDiagInconsistent
	if stats.ftsPresent && stats.ftsParityOK {
		ftsState = ipc.HumanDiagChecked
	}
	addCheck("fts_metadata", ftsState, nil, nil)

	// 3. journal_content
	addCheck("journal_content", ipc.HumanDiagNotChecked, nil, nil)

	// 4. objects_rows
	addCheck("objects_rows", ipc.HumanDiagChecked, opsPtr(stats.objectsRowCount), nil)

	// 5-6. relations_content, search_content
	addCheck("relations_content", ipc.HumanDiagNotChecked, nil, nil)
	addCheck("search_content", ipc.HumanDiagNotChecked, nil, nil)

	// 7-8. spool_metadata, cas_metadata (ConfinedRoot private metadata sampling without repair)
	sampleCtx, cancelSample := context.WithTimeout(ctx, diagMetadataTimeout)
	defer cancelSample()

	var spoolDir, casDir string
	if runtimeSnap != nil {
		spoolDir = runtimeSnap.SpoolDir
		casDir = runtimeSnap.CasDir
	}
	diagSampleDirCheck(sampleCtx, "spool_metadata", spoolDir, true, addCheck)
	diagSampleDirCheck(sampleCtx, "cas_metadata", casDir, false, addCheck)

	// 9-10. spool_frames, cas_content
	addCheck("spool_frames", ipc.HumanDiagNotChecked, nil, nil)
	addCheck("cas_content", ipc.HumanDiagNotChecked, nil, nil)

	// 11. background_scheduler (Disabled when --browse-only paused)
	schedState := ipc.HumanDiagChecked
	if schedulerPaused {
		schedState = ipc.HumanDiagDisabled
	}
	addCheck("background_scheduler", schedState, nil, nil)

	// 12-16. jobs_queued, jobs_queued_primary, jobs_queued_normalization, jobs_leased, jobs_failed_history
	addCheck("jobs_queued", ipc.HumanDiagChecked, opsPtr(stats.jobs.QueuedTotal), nil)
	addCheck("jobs_queued_primary", ipc.HumanDiagChecked, opsPtr(stats.jobs.QueuedPrimary), nil)
	addCheck("jobs_queued_normalization", ipc.HumanDiagChecked, opsPtr(stats.jobs.QueuedNormalization), nil)
	addCheck("jobs_leased", ipc.HumanDiagChecked, opsPtr(stats.jobs.LeasedActive), nil)
	addCheck("jobs_failed_history", ipc.HumanDiagHistorical, opsPtr(stats.jobs.FailedHistory), nil)

	// 17-21. backup_create_history, backup_verify_history, backup_content_current, backup_manifest_sample, backup_sample_declared_bytes
	addCheck("backup_create_history", ipc.HumanDiagHistorical, opsPtr(stats.backupCreateCompleted), nil)
	addCheck("backup_verify_history", ipc.HumanDiagHistorical, opsPtr(stats.backupVerifyCompleted), nil)
	addCheck("backup_content_current", ipc.HumanDiagNotChecked, nil, nil)

	var backupSample *diagBackupSummary
	if stats.latestBackupCreateJobID != "" {
		backupRoot := s.store.DataDir()
		if runtimeSnap != nil {
			if dd, ddErr := runtimeSnap.DataDir(); ddErr == nil && dd != "" {
				backupRoot = dd
			}
		}
		backupSample = diagReadBackupSummary(backupRoot, stats.latestBackupCreateJobID)
	}
	switch {
	case stats.latestBackupCreateJobID == "":
		addCheck("backup_manifest_sample", ipc.HumanDiagNotRun, nil, nil)
		addCheck("backup_sample_declared_bytes", ipc.HumanDiagNotChecked, nil, nil)
	case backupSample != nil:
		addCheck("backup_manifest_sample", ipc.HumanDiagChecked, opsPtr(backupSample.frontier), nil)
		addCheck("backup_sample_declared_bytes", ipc.HumanDiagHistorical, opsPtr(backupSample.totalBytes), nil)
	default:
		addCheck("backup_manifest_sample", ipc.HumanDiagUnavailable, nil, nil)
		addCheck("backup_sample_declared_bytes", ipc.HumanDiagNotChecked, nil, nil)
	}

	// 22-24. purge_current, object_deletion_current, native_history_cleanup
	addCheck("purge_current", ipc.HumanDiagChecked, opsPtr(stats.purgeCurrentCount), nil)
	addCheck("object_deletion_current", ipc.HumanDiagChecked, opsPtr(stats.objectDeletionCount), nil)
	addCheck("native_history_cleanup", ipc.HumanDiagUnavailable, nil, nil)

	// 25-28. Daily LLM quota checks
	llmCfg := cfg.Llm
	var usedCalls, usedIn, usedOut, usedWall *uint64
	if stats.dailyUsageAvailable {
		c := uint64(stats.dailyUsage.Calls)
		inTok := stats.dailyUsage.InputTokens
		outTok := stats.dailyUsage.OutputTokens
		w := stats.dailyUsage.WallTimeUS
		usedCalls = &c
		usedIn = &inTok
		usedOut = &outTok
		usedWall = &w
	}

	callLimit := uint64(llmCfg.DailyCallBudget)
	wallLimit := diagSaturatingMulUS(llmCfg.DailyWallTimeBudget.Seconds())
	callsState := diagQuotaState(llmCfg.Enabled, usedCalls, callLimit, false)
	inState := diagQuotaState(llmCfg.Enabled, usedIn, llmCfg.DailyInputTokenBudget, llmCfg.UnlimitedTokenBudget)
	outState := diagQuotaState(llmCfg.Enabled, usedOut, llmCfg.DailyOutputTokenBudget, llmCfg.UnlimitedTokenBudget)
	wallState := diagQuotaState(llmCfg.Enabled, usedWall, wallLimit, false)

	var inLimitPtr, outLimitPtr *uint64
	if !llmCfg.UnlimitedTokenBudget {
		inLimitPtr = opsPtr(llmCfg.DailyInputTokenBudget)
		outLimitPtr = opsPtr(llmCfg.DailyOutputTokenBudget)
	}

	addCheck("llm_daily_calls", callsState, usedCalls, opsPtr(callLimit))
	addCheck("llm_daily_input_tokens", inState, usedIn, inLimitPtr)
	addCheck("llm_daily_output_tokens", outState, usedOut, outLimitPtr)
	addCheck("llm_daily_wall_time_us", wallState, usedWall, opsPtr(wallLimit))

	// 29-30. provider_connectivity, acceptance_a_f
	addCheck("provider_connectivity", ipc.HumanDiagNotChecked, nil, nil)
	addCheck("acceptance_a_f", ipc.HumanDiagNotRun, nil, nil)

	// 31-36. Runtime snapshot metrics
	var rtGen, rtVer, rtCls, spHigh, spLow, spMax *uint64
	rtState := ipc.HumanDiagUnavailable
	if runtimeSnap != nil {
		rtState = ipc.HumanDiagChecked
		rtGen = opsPtr(runtimeSnap.Generation)
		rtVer = opsPtr(uint64(runtimeSnap.SnapshotVersion))
		rtCls = opsPtr(uint64(runtimeSnap.RecoveryClassifierRevision))
		spHigh = opsPtr(runtimeSnap.MainHighWatermarkBytes)
		spLow = opsPtr(runtimeSnap.MainLowWatermarkBytes)
		spMax = opsPtr(uint64(runtimeSnap.MaxMainFiles))
	}
	addCheck("runtime_generation", rtState, rtGen, nil)
	addCheck("runtime_snapshot_version", rtState, rtVer, nil)
	addCheck("recovery_classifier_revision", rtState, rtCls, nil)
	addCheck("spool_high_watermark_bytes", rtState, spHigh, nil)
	addCheck("spool_low_watermark_bytes", rtState, spLow, nil)
	addCheck("spool_max_main_files", rtState, spMax, nil)

	// 4 canonical table checkpoints matching system_overview.html & HumanDiagnostics.Validate()
	schemaOK := true
	ver := uint64(store.SchemaVersion)
	cp := stats.frontier
	tables := codec.NonNilSlice[ipc.HumanTableDiagnostic]{
		{SchemaMatches: &schemaOK, Version: &ver, Checkpoint: &cp},
		{SchemaMatches: &schemaOK, Version: &ver, Checkpoint: &cp},
		{SchemaMatches: &schemaOK, Version: &ver, Checkpoint: &cp},
		{SchemaMatches: opsPtr(stats.ftsPresent && stats.ftsParityOK), Version: &ver, Checkpoint: &cp},
	}

	diag := ipc.HumanDiagnostics{
		ConfigVersion:     cfg.ConfigVersion,
		AlgorithmRevision: opsAlgorithmRevision,
		ConfigHash:        activeHash,
		ObservedAtUS:      observedAtUS,
		Tables:            tables,
		Checks:            checks,
		Host:              s.snapshotHostCanary(),
	}

	return &DiagnosticsReport{
		Frontier:        stats.frontier,
		Diagnostics:     diag,
		RegisteredHosts: s.snapshotRegisteredHosts(),
		SchedulerPaused: schedulerPaused,
		Jobs:            stats.jobs,
		DailyLLM: DailyLLMUsageSummary{
			Enabled:              llmCfg.Enabled,
			Calls:                uint64(stats.dailyUsage.Calls),
			CallBudget:           callLimit,
			CallsState:           callsState,
			InputTokens:          stats.dailyUsage.InputTokens,
			InputTokenBudget:     inLimitPtr,
			InputState:           inState,
			OutputTokens:         stats.dailyUsage.OutputTokens,
			OutputTokenBudget:    outLimitPtr,
			OutputState:          outState,
			WallTimeUS:           stats.dailyUsage.WallTimeUS,
			WallTimeBudgetUS:     wallLimit,
			WallTimeState:        wallState,
			UnlimitedTokenBudget: llmCfg.UnlimitedTokenBudget,
		},
		Config: DiagnosticsConfigState{
			ConfigVersion:     cfg.ConfigVersion,
			ActiveConfigHash:  activeHash,
			PendingConfigHash: pendingHash,
			RestartRequired:   restartRequired,
		},
	}, nil
}

// HasFailedHistoricalJobs reports whether any historical failed job exists in the
// durable jobs table (used by inbox degraded banner detection).
func (s *OpsService) HasFailedHistoricalJobs(ctx context.Context) (bool, error) {
	var count int64
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		count, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM jobs WHERE state = 'failed'`)
		return err
	}); err != nil {
		return false, opsMapStoreErr(err)
	}
	return count > 0, nil
}

// ReadJobsPage returns paginated background jobs ordered newest-first, separating
// primary jobs from folded physical_normalization jobs and labeling expired leases.
func (s *OpsService) ReadJobsPage(ctx context.Context, afterJobID string, limit int) (*JobsPageView, error) {
	if limit <= 0 {
		limit = opsMaxPageLimit
	}
	if limit > opsMaxPageLimit {
		return nil, model.NewError(model.ErrorInvalidInput, "jobs limit exceeds maximum")
	}
	nowUS := s.opsNowUS()

	var (
		frontier   uint64
		jobs       []store.Job
		hasMore    bool
		failedCnt  int64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = opsUint64(meta.SeqCounter)
		jobs, hasMore, err = rx.ListJobs(afterJobID, limit, store.MaxJobsReplyBytes)
		if err != nil {
			return err
		}
		failedCnt, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM jobs WHERE state = 'failed'`)
		return err
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}

	primary := make([]JobView, 0, len(jobs))
	normalization := make([]JobView, 0)
	for _, j := range jobs {
		isNorm := j.Kind == opsJobKindPhysicalNormalization
		expired := j.State == "leased" && j.LeaseUntilUS != nil && *j.LeaseUntilUS <= nowUS
		v := JobView{
			Job:           j,
			LeaseExpired:  expired,
			Normalization: isNorm,
		}
		if isNorm {
			normalization = append(normalization, v)
		} else {
			primary = append(primary, v)
		}
	}

	var nextCursor *string
	if hasMore && len(jobs) > 0 {
		lastID := jobs[len(jobs)-1].JobID
		nextCursor = &lastID
	}

	return &JobsPageView{
		Frontier:          frontier,
		PrimaryJobs:       primary,
		NormalizationJobs: normalization,
		HasMore:           hasMore,
		HasFailedJob:      failedCnt > 0,
		NextCursor:        nextCursor,
	}, nil
}

// ReadJobDetail returns a single durable job with lease-expiry evaluation.
func (s *OpsService) ReadJobDetail(ctx context.Context, jobID string) (*JobView, error) {
	if _, err := model.ParseJobID(jobID); err != nil {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid job_id")
	}
	nowUS := s.opsNowUS()
	var job *store.Job
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		job, err = rx.GetJob(jobID)
		return err
	}); err != nil {
		return nil, opsMapStoreErr(err)
	}
	return &JobView{
		Job:           *job,
		LeaseExpired:  job.State == "leased" && job.LeaseUntilUS != nil && *job.LeaseUntilUS <= nowUS,
		Normalization: job.Kind == opsJobKindPhysicalNormalization,
	}, nil
}

func (s *OpsService) collectDiagStoreStats(ctx context.Context, observedAtUS int64, schedulerPaused bool) (*diagStoreStats, error) {
	stats := &diagStoreStats{}
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		stats.frontier = opsUint64(meta.SeqCounter)

		// FTS virtual table presence + O(1) parity check.
		ftsTblCnt, err := opsQuerySingleInt64(rx.Conn(),
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'search_fts'`)
		if err != nil {
			return err
		}
		stats.ftsPresent = ftsTblCnt == 1
		if stats.ftsPresent {
			_, _, parityOK, err := rx.CheckFTSParity()
			if err != nil {
				return err
			}
			stats.ftsParityOK = parityOK
		}

		// Logical object row count across primary domain tables.
		objCount, err := diagCountObjectRows(rx)
		if err != nil {
			return err
		}
		stats.objectsRowCount = objCount

		// Job queue breakdown & backup history.
		if err := diagSummarizeJobs(rx, observedAtUS, schedulerPaused, stats); err != nil {
			return err
		}

		// Tombstone counts.
		purgeCnt, err := opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM scope_purges`)
		if err != nil {
			return err
		}
		delCnt, err := opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM object_deletions`)
		if err != nil {
			return err
		}
		stats.purgeCurrentCount = opsUint64(purgeCnt)
		stats.objectDeletionCount = opsUint64(delCnt)

		// Daily LLM quota usage for the current UTC day.
		if observedAtUS >= 0 {
			usage, err := diagDailyLLMUsage(rx, observedAtUS)
			if err != nil {
				return err
			}
			stats.dailyUsage = usage
			stats.dailyUsageAvailable = true
		}
		return nil
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return stats, nil
}

func diagCountObjectRows(rx *store.ReadTx) (uint64, error) {
	tables := []string{
		"repositories", "worktrees", "worktree_snapshots", "worktree_transitions",
		"capability_inventories", "sessions", "source_records", "tasks",
		"workstreams", "work_episodes", "work_attempts", "work_checkpoints",
		"work_artifacts", "result_evidence", "work_bindings", "recovery_bundles",
		"semantic_digests", "derivation_runs", "atoms", "procedures",
		"procedure_usages", "procedure_negative_evidence", "proposals",
		"core_memberships", "support_contracts", "recall_needs",
	}
	var total uint64
	for _, tbl := range tables {
		n, err := opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+tbl)
		if err != nil {
			return 0, err
		}
		total += opsUint64(n)
	}
	return total, nil
}

func diagSummarizeJobs(rx *store.ReadTx, observedAtUS int64, schedulerPaused bool, out *diagStoreStats) error {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT job_id, kind, state, lease_until_us, terminal_json
		FROM jobs
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	var latestBackupID string
	for stmt.Step() {
		jobID := stmt.ColumnText(0)
		kind := stmt.ColumnText(1)
		state := stmt.ColumnText(2)
		hasLease := stmt.ColumnType(3) != 0 && stmt.ColumnType(3) != sqlite3.NULL
		leaseUntil := stmt.ColumnInt64(3)
		var termJSON string
		if stmt.ColumnType(4) != sqlite3.NULL {
			termJSON = stmt.ColumnText(4)
		}

		switch state {
		case "queued":
			out.jobs.QueuedTotal++
			if kind == opsJobKindPhysicalNormalization {
				out.jobs.QueuedNormalization++
			} else {
				out.jobs.QueuedPrimary++
			}
		case "leased":
			leaseLive := !hasLease || leaseUntil > observedAtUS
			if !leaseLive {
				out.jobs.ExpiredLeases++
			}
			if !schedulerPaused && leaseLive {
				out.jobs.LeasedActive++
			}
		case "failed":
			out.jobs.FailedHistory++
		case "succeeded":
			if diagTerminalCompleted(termJSON) {
				switch kind {
				case opsJobKindBackupCreate:
					out.backupCreateCompleted++
					if jobID > latestBackupID {
						latestBackupID = jobID
					}
				case opsJobKindBackupVerify:
					out.backupVerifyCompleted++
				}
			}
		}
	}
	if err := stmt.Err(); err != nil {
		return err
	}
	out.latestBackupCreateJobID = latestBackupID
	out.jobs.HasFailedJob = out.jobs.FailedHistory > 0
	if !schedulerPaused {
		out.jobs.ActiveTabJobs = out.jobs.QueuedPrimary + out.jobs.LeasedActive
	}
	return nil
}

func diagTerminalCompleted(termJSON string) bool {
	if strings.TrimSpace(termJSON) == "" {
		return false
	}
	var parsed struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(termJSON), &parsed); err != nil {
		return false
	}
	return parsed.Reason == "completed"
}

func diagDailyLLMUsage(rx *store.ReadTx, observedAtUS int64) (model.DerivationQuotaUsage, error) {
	day := observedAtUS / diagDayUS
	dayStartUS := day * diagDayUS
	dayEndUS := dayStartUS + diagDayUS

	var total model.DerivationQuotaUsage
	addUsage := func(u model.DerivationQuotaUsage) {
		total.InputTokens = diagSaturatingAddU64(total.InputTokens, u.InputTokens)
		total.OutputTokens = diagSaturatingAddU64(total.OutputTokens, u.OutputTokens)
		if uint64(total.Calls)+uint64(u.Calls) > math.MaxUint32 {
			total.Calls = math.MaxUint32
		} else {
			total.Calls += u.Calls
		}
		total.WallTimeUS = diagSaturatingAddU64(total.WallTimeUS, u.WallTimeUS)
	}

	// 1. Primary source: derivation_runs recorded on the current UTC day.
	stmt, _, err := rx.Conn().Prepare(`
		SELECT usage_json
		FROM derivation_runs
		WHERE created_at_us >= ? AND created_at_us < ?
	`)
	if err != nil {
		return total, err
	}
	stmt.BindInt64(1, dayStartUS)
	stmt.BindInt64(2, dayEndUS)
	for stmt.Step() {
		raw := stmt.ColumnText(0)
		var u model.DerivationQuotaUsage
		if json.Unmarshal([]byte(raw), &u) == nil {
			addUsage(u)
		}
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return total, stepErr
	}

	// 2. Non-synthesis LLM jobs (deep_dream_v1, asset_extraction_v1,
	//    procedure_distillation_v1, session_episode_segmentation_v1) that
	//    recorded quota usage in jobs.terminal_json on the same UTC day.
	budgetJobs, err := rx.ListDailyBudgetJobs(dayStartUS)
	if err != nil {
		return total, err
	}
	for _, j := range budgetJobs {
		if j.Kind == "semantic_synthesis_v1" || j.OccurredAtUS >= dayEndUS || j.TerminalJSON == nil {
			continue
		}
		var env struct {
			QuotaUsage *model.DerivationQuotaUsage `json:"quota_usage"`
			Usage      *model.DerivationQuotaUsage `json:"usage"`
		}
		if json.Unmarshal([]byte(*j.TerminalJSON), &env) == nil {
			if env.QuotaUsage != nil {
				addUsage(*env.QuotaUsage)
			} else if env.Usage != nil {
				addUsage(*env.Usage)
			}
		}
	}

	return total, nil
}

func diagSampleDirCheck(
	ctx context.Context,
	name string,
	dirPath string,
	checkSpoolRecovery bool,
	addCheck func(string, ipc.HumanDiagnosticState, *uint64, *uint64),
) {
	limit := uint64(diagMetadataMaxItems)
	if dirPath == "" {
		addCheck(name, ipc.HumanDiagUnavailable, nil, &limit)
		return
	}
	count, ok := diagDirectoryMetadata(ctx, dirPath)
	var countPtr *uint64
	if ok {
		countPtr = &count
	}

	if !checkSpoolRecovery {
		state := ipc.HumanDiagUnavailable
		if ok {
			state = ipc.HumanDiagChecked
		}
		addCheck(name, state, countPtr, &limit)
		return
	}

	emergCnt, emergOK := diagOptionalSubdirMetadata(ctx, filepath.Join(dirPath, "emergency"))
	quarCnt, quarOK := diagOptionalSubdirMetadata(ctx, filepath.Join(dirPath, "quarantine"))
	if !emergOK || !quarOK {
		addCheck(name, ipc.HumanDiagUnavailable, countPtr, &limit)
		return
	}
	if emergCnt > 0 || quarCnt > 0 {
		addCheck(name, ipc.HumanDiagInconsistent, countPtr, &limit)
		return
	}
	if ok {
		addCheck(name, ipc.HumanDiagChecked, countPtr, &limit)
		return
	}
	addCheck(name, ipc.HumanDiagUnavailable, countPtr, &limit)
}

// diagOptionalSubdirMetadata returns (0, true) when path does not exist yet
// (clean empty spool without emergency/quarantine recovery dirs), and otherwise
// enforces the full private confined metadata check without repairing permissions.
func diagOptionalSubdirMetadata(ctx context.Context, path string) (uint64, bool) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, true
		}
		return 0, false
	}
	return diagDirectoryMetadata(ctx, path)
}

// diagDirectoryMetadata inspects a private owned directory without repairing
// permissions or following symlinks, mirroring Rust diagnostics.rs:365-391.
func diagDirectoryMetadata(ctx context.Context, path string) (uint64, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	root, err := security.OpenOwnedPrivate(path)
	if err != nil {
		return 0, false
	}
	defer func() { _ = root.Close() }()

	var before unix.Stat_t
	if err := unix.Lstat(path, &before); err != nil {
		return 0, false
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR || before.Mode&0o077 != 0 {
		return 0, false
	}

	entries, err := root.ListDirectory(ctx, "", diagMetadataMaxItems)
	if err != nil {
		return 0, false
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return 0, false
		}
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(path, entry.Name), &st); err != nil {
			return 0, false
		}
		if st.Uid != before.Uid ||
			st.Mode&0o077 != 0 ||
			st.Dev != entry.Identity.Dev ||
			st.Ino != entry.Identity.Ino ||
			st.Size != entry.Identity.Size ||
			int64(st.Ctim.Sec) != entry.Identity.CtimeSec ||
			int64(st.Ctim.Nsec) != entry.Identity.CtimeNsec {
			return 0, false
		}
	}
	if err := root.Revalidate(); err != nil {
		return 0, false
	}
	return uint64(len(entries)), true
}

type diagBackupSummary struct {
	frontier   uint64
	totalBytes uint64
}

func diagReadBackupSummary(dataDir, jobID string) *diagBackupSummary {
	if dataDir == "" || jobID == "" {
		return nil
	}
	if _, err := model.ParseJobID(jobID); err != nil {
		return nil
	}
	backupDir := filepath.Join(dataDir, "backups", "backup-"+jobID)
	root, err := security.OpenOwnedPrivate(backupDir)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), diagMetadataTimeout)
	defer cancel()
	raw, _, err := root.ReadFileBounded(ctx, store.BackupManifestFileName, store.BackupMaxManifestBytes, security.LimitSingleFile)
	if err != nil {
		return nil
	}
	var manifest store.BackupManifest
	if err := codec.UnmarshalStrict(raw, &manifest); err != nil {
		return nil
	}
	if manifest.ManifestVersion != store.BackupManifestVersion || manifest.JobID != jobID {
		return nil
	}
	var totalBytes uint64
	for _, f := range manifest.Files {
		if f.Size < 0 {
			return nil
		}
		next := diagSaturatingAddU64(totalBytes, uint64(f.Size))
		totalBytes = next
	}
	return &diagBackupSummary{
		frontier:   opsUint64(manifest.SeqCounter),
		totalBytes: totalBytes,
	}
}

func diagQuotaState(enabled bool, used *uint64, limit uint64, unlimited bool) ipc.HumanDiagnosticState {
	if !enabled {
		return ipc.HumanDiagDisabled
	}
	if used == nil {
		return ipc.HumanDiagUnavailable
	}
	if !unlimited && *used >= limit {
		return ipc.HumanDiagExhausted
	}
	return ipc.HumanDiagChecked
}

func diagSaturatingMulUS(seconds uint64) uint64 {
	const usPerSec uint64 = 1_000_000
	if seconds > math.MaxUint64/usPerSec {
		return math.MaxUint64
	}
	return seconds * usPerSec
}

func diagSaturatingAddU64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// diagHasValidDirForTest is unused in production; ensures os import stays clean when needed.
var _ = errors.Is
var _ = os.Geteuid
