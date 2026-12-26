package governance

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/store"
)

func opsFindCheck(t *testing.T, checks []ipc.HumanDiagnosticCheck, name string) ipc.HumanDiagnosticCheck {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("diagnostic check %q not found (total=%d)", name, len(checks))
	return ipc.HumanDiagnosticCheck{}
}

func TestDiagnosticsAll36ChecksAndTableCheckpoints(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()

	// Prepare clean confined spool & cas directories and wire RuntimeSnapshot.
	spoolDir := filepath.Join(env.dataDir, "spool")
	casDir := filepath.Join(env.dataDir, "cas")
	for _, dir := range []string{spoolDir, casDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	env.svc.SetRuntimeSnapshot(&hostwire.RuntimeSnapshot{
		SnapshotVersion:            1,
		Generation:                 42,
		SpoolDir:                   spoolDir,
		CasDir:                     casDir,
		RecoveryClassifierRevision: 3,
		MainHighWatermarkBytes:     64 << 20,
		MainLowWatermarkBytes:      32 << 20,
		MaxMainFiles:               16,
	})

	// Seed an atom + search doc so FTS parity is exercised with live rows.
	atomID := opsMustAtomID(t)
	atomRev := opsMustRevisionID(t)
	atom := opsSeedAtom(t, env.store, atomID, atomRev, "global", nil, "user_explicit", "diag-subject", "diag body text", "", env.nowUS())
	opsSeedSearchDocForAtom(t, env.store, atom)

	rep, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics: %v", err)
	}
	if !rep.Diagnostics.Validate() {
		t.Fatalf("Diagnostics.Validate() failed")
	}
	if len(rep.Diagnostics.Checks) != 36 {
		t.Fatalf("expected exactly 36 checks, got %d", len(rep.Diagnostics.Checks))
	}
	if len(rep.Diagnostics.Tables) != 4 {
		t.Fatalf("expected 4 table checkpoints, got %d", len(rep.Diagnostics.Tables))
	}
	for i, tbl := range rep.Diagnostics.Tables {
		if tbl.SchemaMatches == nil || !*tbl.SchemaMatches {
			t.Fatalf("table[%d] schema_matches=%v, want true", i, tbl.SchemaMatches)
		}
		if tbl.Checkpoint == nil || *tbl.Checkpoint != rep.Frontier {
			t.Fatalf("table[%d] checkpoint=%v != frontier=%d", i, tbl.Checkpoint, rep.Frontier)
		}
	}

	// Verify all 36 check names are unique and key checks match expected state.
	seen := make(map[string]struct{}, 36)
	for _, c := range rep.Diagnostics.Checks {
		if _, dup := seen[c.Name]; dup {
			t.Fatalf("duplicate check name: %s", c.Name)
		}
		seen[c.Name] = struct{}{}
	}

	if c := opsFindCheck(t, rep.Diagnostics.Checks, "fts_metadata"); c.State != ipc.HumanDiagChecked {
		t.Fatalf("expected fts_metadata=checked, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "spool_metadata"); c.State != ipc.HumanDiagChecked {
		t.Fatalf("expected spool_metadata=checked, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "cas_metadata"); c.State != ipc.HumanDiagChecked {
		t.Fatalf("expected cas_metadata=checked, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "background_scheduler"); c.State != ipc.HumanDiagChecked {
		t.Fatalf("expected background_scheduler=checked, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "runtime_generation"); c.State != ipc.HumanDiagChecked || c.Count == nil || *c.Count != 42 {
		t.Fatalf("expected runtime_generation=42, got %+v", c)
	}

	// Corrupt FTS parity directly (delete from search_fts without deleting search_docs) -> Inconsistent.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), `DELETE FROM search_fts`)
	}); err != nil {
		t.Fatalf("corrupt search_fts: %v", err)
	}
	rep2, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics after FTS drift: %v", err)
	}
	if c := opsFindCheck(t, rep2.Diagnostics.Checks, "fts_metadata"); c.State != ipc.HumanDiagInconsistent {
		t.Fatalf("expected fts_metadata=inconsistent after FTS drift, got %+v", c)
	}
}

func TestDiagnosticsBrowseOnlyPausedAndPhysicalNormalizationFold(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()
	cfgHash := env.svc.activeConfigHashBytes()

	// Seed 2 primary queued jobs, 3 physical_normalization queued jobs,
	// 1 active leased job, 1 expired leased job, and 1 failed historical job.
	jobs := []store.Job{
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-prim-1", Kind: "semantic_synthesis_v1",
			TargetRevision: "ep:1", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 0, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-prim-2", Kind: "deep_dream_v1",
			TargetRevision: "scope:global", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 4, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-norm-1", Kind: "physical_normalization",
			TargetRevision: "src:1", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 10, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-norm-2", Kind: "physical_normalization",
			TargetRevision: "src:2", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 10, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-norm-3", Kind: "physical_normalization",
			TargetRevision: "src:3", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 10, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-lease-live", Kind: "asset_extraction_v1",
			TargetRevision: "ep:2", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 2, State: "leased", Attempt: 1, LeaseUntilUS: opsPtr(nowUS + 60_000_000),
			ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-lease-exp", Kind: "asset_extraction_v1",
			TargetRevision: "ep:3", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 2, State: "leased", Attempt: 1, LeaseUntilUS: opsPtr(nowUS - 10_000_000),
			ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: nowUS,
		},
		{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-fail-1", Kind: "procedure_distillation_v1",
			TargetRevision: "ep:4", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 4, State: "failed", Attempt: 2, ConfigHash: cfgHash, BudgetJSON: `{}`,
			TerminalJSON: opsPtr(`{"outcome":"failed","error":"timeout"}`), OccurredAtUS: nowUS,
		},
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, j := range jobs {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed jobs: %v", err)
	}

	// Active scheduler mode.
	rep, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics active: %v", err)
	}
	if rep.SchedulerPaused {
		t.Fatal("expected SchedulerPaused=false")
	}
	if rep.Jobs.QueuedTotal != 5 || rep.Jobs.QueuedPrimary != 2 || rep.Jobs.QueuedNormalization != 3 {
		t.Fatalf("unexpected queued breakdown: %+v", rep.Jobs)
	}
	if rep.Jobs.LeasedActive != 1 || rep.Jobs.ExpiredLeases != 1 {
		t.Fatalf("expected LeasedActive=1 ExpiredLeases=1, got %+v", rep.Jobs)
	}
	if rep.Jobs.FailedHistory != 1 || !rep.Jobs.HasFailedJob {
		t.Fatalf("expected FailedHistory=1 HasFailedJob=true, got %+v", rep.Jobs)
	}
	if rep.Jobs.ActiveTabJobs != 3 { // 2 queued primary + 1 live leased
		t.Fatalf("expected ActiveTabJobs=3, got %d", rep.Jobs.ActiveTabJobs)
	}

	// Verify HasFailedHistoricalJobs helper.
	hasFailed, err := env.svc.HasFailedHistoricalJobs(ctx)
	if err != nil || !hasFailed {
		t.Fatalf("HasFailedHistoricalJobs=(%v, %v), want (true, nil)", hasFailed, err)
	}

	// Verify ReadJobsPage separates primary vs physical_normalization and flags expired leases.
	jobsPage, err := env.svc.ReadJobsPage(ctx, "", 50)
	if err != nil {
		t.Fatalf("ReadJobsPage: %v", err)
	}
	if len(jobsPage.NormalizationJobs) != 3 {
		t.Fatalf("expected 3 folded normalization jobs, got %d", len(jobsPage.NormalizationJobs))
	}
	if len(jobsPage.PrimaryJobs) != 5 {
		t.Fatalf("expected 5 primary jobs, got %d", len(jobsPage.PrimaryJobs))
	}
	if !jobsPage.HasFailedJob {
		t.Fatal("expected JobsPageView.HasFailedJob=true")
	}
	expiredSeen := 0
	for _, j := range jobsPage.PrimaryJobs {
		if j.LeaseExpired {
			expiredSeen++
		}
	}
	if expiredSeen != 1 {
		t.Fatalf("expected 1 job with LeaseExpired=true, got %d", expiredSeen)
	}

	// Verify ReadJobDetail for a known job and a missing job.
	detail, err := env.svc.ReadJobDetail(ctx, jobs[0].JobID)
	if err != nil || detail.Job.JobID != jobs[0].JobID {
		t.Fatalf("ReadJobDetail: (%+v, %v)", detail, err)
	}
	if _, err := env.svc.ReadJobDetail(ctx, "job:missing"); err == nil {
		t.Fatal("expected not_found error for missing job")
	}

	// Switch to browse-only mode (schedulerPaused = true).
	env.svc.SetSchedulerPaused(true)
	repPaused, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics paused: %v", err)
	}
	if !repPaused.SchedulerPaused {
		t.Fatal("expected SchedulerPaused=true")
	}
	if c := opsFindCheck(t, repPaused.Diagnostics.Checks, "background_scheduler"); c.State != ipc.HumanDiagDisabled {
		t.Fatalf("expected background_scheduler=disabled in browse-only mode, got %+v", c)
	}
	if c := opsFindCheck(t, repPaused.Diagnostics.Checks, "jobs_leased"); c.Count == nil || *c.Count != 0 {
		t.Fatalf("expected jobs_leased=0 in browse-only mode, got %+v", c)
	}
	if repPaused.Jobs.ActiveTabJobs != 0 {
		t.Fatalf("expected ActiveTabJobs=0 in browse-only mode, got %d", repPaused.Jobs.ActiveTabJobs)
	}
	if c := opsFindCheck(t, repPaused.Diagnostics.Checks, "jobs_queued_primary"); c.Count == nil || *c.Count != 2 {
		t.Fatalf("expected jobs_queued_primary=2, got %+v", c)
	}
	if c := opsFindCheck(t, repPaused.Diagnostics.Checks, "jobs_queued_normalization"); c.Count == nil || *c.Count != 3 {
		t.Fatalf("expected jobs_queued_normalization=3, got %+v", c)
	}
	if c := opsFindCheck(t, repPaused.Diagnostics.Checks, "jobs_queued"); c.Count == nil || *c.Count != 5 {
		t.Fatalf("expected jobs_queued=5, got %+v", c)
	}
}

func TestDiagnosticsDailyLLMUsageAndBudgets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.DailyCallBudget = 5
	cfg.Llm.DailyInputTokenBudget = 1000
	cfg.Llm.DailyOutputTokenBudget = 500
	cfg.Llm.UnlimitedTokenBudget = false

	env := newOpsTestEnv(t, func(o *OpsServiceOptions) {
		cfg.Runtime.DataDir = o.Config.Config().Runtime.DataDir
		effCfg, err := config.NewEffectiveConfig(cfg)
		if err != nil {
			t.Fatalf("NewEffectiveConfig: %v", err)
		}
		o.Config = effCfg
	})
	ctx := context.Background()
	nowUS := env.nowUS()
	yesterdayUS := env.now.Add(-25 * time.Hour).UnixMicro()
	cfgHash := env.svc.activeConfigHashBytes()

	// Seed:
	// 1. Today's derivation_run: 2 calls, 200 in, 150 out, 50000 us
	// 2. Yesterday's derivation_run (must NOT count): 99 calls, 99999 in/out
	// 3. Today's deep_dream_v1 job with terminal_json: 1 call, 300 in, 100 out, 20000 us
	// 4. Today's semantic_synthesis_v1 job (skipped because synthesis is counted via derivation_runs!)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID: "drun:today",
			ToWatermark:     1,
			Status:          "completed",
			CreatedAtUS:     nowUS,
			UsageJSON:       `{"calls":2,"input_tokens":200,"output_tokens":150,"wall_time_us":50000}`,
			PayloadJSON:     `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID: "drun:yesterday",
			ToWatermark:     1,
			Status:          "completed",
			CreatedAtUS:     yesterdayUS,
			UsageJSON:       `{"calls":99,"input_tokens":99999,"output_tokens":99999}`,
			PayloadJSON:     `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertJob(store.Job{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-dream-today", Kind: "deep_dream_v1",
			TargetRevision: "global", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "succeeded", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`,
			TerminalJSON: opsPtr(`{"outcome":"completed","usage":{"calls":1,"input_tokens":300,"output_tokens":100,"wall_time_us":20000}}`),
			OccurredAtUS: nowUS,
		}); err != nil {
			return err
		}
		if err := tx.UpsertJob(store.Job{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-synth-today", Kind: "semantic_synthesis_v1",
			TargetRevision: "ep:1", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "succeeded", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`,
			TerminalJSON: opsPtr(`{"outcome":"completed","usage":{"calls":10,"input_tokens":5000,"output_tokens":5000}}`),
			OccurredAtUS: nowUS,
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed llm usage: %v", err)
	}

	rep, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics: %v", err)
	}
	if rep.DailyLLM.Calls != 3 || rep.DailyLLM.InputTokens != 500 || rep.DailyLLM.OutputTokens != 250 || rep.DailyLLM.WallTimeUS != 70000 {
		t.Fatalf("expected Calls=3 In=500 Out=250 Wall=70000, got %+v", rep.DailyLLM)
	}
	if rep.DailyLLM.CallsState != ipc.HumanDiagChecked || rep.DailyLLM.InputState != ipc.HumanDiagChecked || rep.DailyLLM.OutputState != ipc.HumanDiagChecked {
		t.Fatalf("expected Checked budgets, got %+v", rep.DailyLLM)
	}

	// Push calls & input tokens to/over budget -> Exhausted.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-dream-2", Kind: "asset_extraction_v1",
			TargetRevision: "ep:9", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "succeeded", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`,
			TerminalJSON: opsPtr(`{"outcome":"completed","usage":{"calls":2,"input_tokens":600,"output_tokens":300}}`),
			OccurredAtUS: nowUS,
		})
	}); err != nil {
		t.Fatalf("seed extra llm job: %v", err)
	}
	rep2, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics exhausted: %v", err)
	}
	if rep2.DailyLLM.Calls != 5 || rep2.DailyLLM.InputTokens != 1100 || rep2.DailyLLM.OutputTokens != 550 {
		t.Fatalf("expected Calls=5 In=1100 Out=550, got %+v", rep2.DailyLLM)
	}
	if rep2.DailyLLM.CallsState != ipc.HumanDiagExhausted || rep2.DailyLLM.InputState != ipc.HumanDiagExhausted || rep2.DailyLLM.OutputState != ipc.HumanDiagExhausted {
		t.Fatalf("expected Exhausted budgets, got %+v", rep2.DailyLLM)
	}

	// In-flight leased LLM job budget reservations MUST NOT inflate observed-actual spend in Diagnostics.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: opsMustJobID(t).String(), IdempotencyKey: "k-dream-leased", Kind: "deep_dream_v1",
			TargetRevision: "global", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			ModelID: opsPtr("test-model"), State: "leased", Attempt: 1, ConfigHash: cfgHash,
			BudgetJSON:   `{"max_calls":9,"max_input_tokens":50000,"max_output_tokens":4096,"max_wall_time_ms":30000}`,
			OccurredAtUS: nowUS,
		})
	}); err != nil {
		t.Fatalf("seed leased llm job: %v", err)
	}
	repLeased, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics with leased job: %v", err)
	}
	if repLeased.DailyLLM.Calls != 5 || repLeased.DailyLLM.InputTokens != 1100 || repLeased.DailyLLM.OutputTokens != 550 {
		t.Fatalf("leased reservation leaked into observed-actual diagnostics spend: %+v", repLeased.DailyLLM)
	}

	// Negative and MaxInt64 timestamps must compute safe UTC day bounds without wrap/overflow.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := diagDailyLLMUsage(rx, -1); err != nil {
			return err
		}
		if _, err := diagDailyLLMUsage(rx, math.MaxInt64); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("diagDailyLLMUsage edge timestamps failed: %v", err)
	}

	// Corrupt derivation_runs.usage_json must surface ErrStoreCorrupt and degrade Diagnostics LLM checks to Unavailable.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID: "drun:corrupt",
			ToWatermark:     1,
			Status:          "completed",
			CreatedAtUS:     nowUS,
			UsageJSON:       `{corrupt`,
			PayloadJSON:     `{}`,
		})
	}); err != nil {
		t.Fatalf("seed corrupt derivation_run: %v", err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		_, uErr := diagDailyLLMUsage(rx, nowUS)
		if !errors.Is(uErr, store.ErrStoreCorrupt) {
			t.Fatalf("expected ErrStoreCorrupt on corrupt usage_json, got %v", uErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("check corrupt usage_json: %v", err)
	}
	repCorrupt, err := env.svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics should degrade cleanly on corrupt usage_json, got err=%v", err)
	}
	for _, checkName := range []string{
		"llm_daily_calls", "llm_daily_input_tokens", "llm_daily_output_tokens", "llm_daily_wall_time_us",
	} {
		if c := opsFindCheck(t, repCorrupt.Diagnostics.Checks, checkName); c.State != ipc.HumanDiagUnavailable {
			t.Fatalf("expected %s=unavailable on corrupt usage_json, got %+v", checkName, c)
		}
	}
}

func TestDiagnosticsPendingRestartConfinedDirsAndBackupSample(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	cfgDir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	initialTOML := "config_version = 1\n[runtime]\ndata_dir = \"" + dataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(initialTOML), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	eff, err := config.ParseTOML(initialTOML)
	if err != nil {
		t.Fatalf("ParseTOML initial: %v", err)
	}
	mgr, err := config.NewManager(cfgPath, eff, config.ManagerHooks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()
	if err := mgr.Initialize(ctx, nil); err != nil {
		t.Fatalf("mgr.Initialize: %v", err)
	}

	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	spoolDir := filepath.Join(dataDir, "spool")
	casDir := filepath.Join(dataDir, "cas")
	svc, err := NewOpsService(st, OpsServiceOptions{
		ConfigManager: mgr,
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}
	svc.SetRuntimeSnapshot(&hostwire.RuntimeSnapshot{
		SnapshotVersion: 1,
		Generation:      7,
		SpoolDir:        spoolDir,
		CasDir:          casDir,
	})

	// Trigger a restart-required change (runtime.data_dir changed).
	otherDataDir := filepath.Join(base, "data-next")
	updatedTOML := "config_version = 1\n[runtime]\ndata_dir = \"" + otherDataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(updatedTOML), 0o600); err != nil {
		t.Fatalf("rewrite config.toml: %v", err)
	}
	reloadRes, err := mgr.Reload(ctx, config.ReloadSourceWeb)
	if err != nil {
		t.Fatalf("mgr.Reload: %v", err)
	}
	if reloadRes.Outcome != config.ReloadOutcomeRestartRequired || reloadRes.PendingHash == nil {
		t.Fatalf("expected restart_required with pending hash, got %+v", reloadRes)
	}

	// Put a non-empty spool/emergency file -> spool_metadata becomes Inconsistent.
	emergDir := filepath.Join(spoolDir, "emergency")
	if err := os.MkdirAll(emergDir, 0o700); err != nil {
		t.Fatalf("mkdir emergency: %v", err)
	}
	if err := os.WriteFile(filepath.Join(emergDir, "orphan.seg"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write emergency file: %v", err)
	}

	// Make cas/ world-readable (0755) -> cas_metadata becomes Inconsistent/Unavailable WITHOUT repairing permissions!
	if err := os.MkdirAll(casDir, 0o700); err != nil {
		t.Fatalf("mkdir cas: %v", err)
	}
	if err := os.Chmod(casDir, 0o755); err != nil {
		t.Fatalf("chmod cas 0755: %v", err)
	}

	// Create a real store backup and record its completed backup_create job so backup_manifest_sample is Checked!
	bkJobID := opsMustJobID(t).String()
	bkRes, err := st.CreateBackup(ctx, store.BackupOptions{JobID: bkJobID})
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: bkJobID, IdempotencyKey: "backup:" + bkJobID, Kind: opsJobKindBackupCreate,
			TargetRevision: "store", TargetWatermark: bkRes.Manifest.SeqCounter, TargetGeneration: 1,
			AlgorithmRevision: "v1", State: "succeeded", Attempt: 1,
			ConfigHash: svc.activeConfigHashBytes(), BudgetJSON: `{}`,
			TerminalJSON: opsPtr(`{"reason":"completed"}`), OccurredAtUS: time.Now().UnixMicro(),
		})
	}); err != nil {
		t.Fatalf("seed backup_create job: %v", err)
	}

	rep, err := svc.Diagnostics(ctx)
	if err != nil {
		t.Fatalf("Diagnostics: %v", err)
	}
	if !rep.Config.RestartRequired || rep.Config.PendingConfigHash == nil {
		t.Fatalf("expected RestartRequired=true and PendingConfigHash!=nil, got %+v", rep.Config)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "spool_metadata"); c.State != ipc.HumanDiagInconsistent {
		t.Fatalf("expected spool_metadata=inconsistent due to non-empty emergency dir, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "cas_metadata"); c.State != ipc.HumanDiagInconsistent && c.State != ipc.HumanDiagUnavailable {
		t.Fatalf("expected cas_metadata=inconsistent/unavailable for 0755 dir, got %+v", c)
	}
	// Confirm permissions were NOT silently repaired.
	info, err := os.Stat(casDir)
	if err != nil {
		t.Fatalf("stat casDir: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("expected casDir perm unchanged (0755), got %o", info.Mode().Perm())
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "backup_manifest_sample"); c.State != ipc.HumanDiagChecked {
		t.Fatalf("expected backup_manifest_sample=checked, got %+v", c)
	}
	if c := opsFindCheck(t, rep.Diagnostics.Checks, "backup_sample_declared_bytes"); c.State != ipc.HumanDiagHistorical || c.Count == nil || *c.Count == 0 {
		t.Fatalf("expected backup_sample_declared_bytes>0, got %+v", c)
	}
}
