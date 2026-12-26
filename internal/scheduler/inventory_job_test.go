package scheduler

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/importer"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type invTestEnv struct {
	clk       *fakeClock
	homeDir   string
	codexHome string
	codexRoot string
	store     *store.Store
	effCfg    *config.EffectiveConfig
	invDeps   *importer.Dependencies
	invSvc    *importer.InventoryService
	opsSvc    *governance.OpsService
	sched     *Scheduler
}

func newInvTestEnv(t *testing.T) *invTestEnv {
	t.Helper()
	clk := newFakeClock(time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC))
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatalf("chmod base: %v", err)
	}
	homeDir := filepath.Join(base, "home")
	dataDir := filepath.Join(base, "data")
	codexHome := filepath.Join(homeDir, ".codex")
	codexRoot := filepath.Join(codexHome, "sessions")
	for _, dir := range []string{homeDir, dataDir, codexHome, codexRoot} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	key, err := security.LoadOrCreateDeviceKey(filepath.Join(dataDir, "keys"))
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st, err := store.Open(dataDir, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	codexAd := codex.New()
	t.Cleanup(func() {
		_ = codexAd.Close()
		_ = st.Close()
	})

	effCfg := config.DefaultEffectiveConfig()
	auth := repo.NewCurrentConfigAuthority(codexHome, "", "")
	deps := &importer.Dependencies{
		Store:      st,
		DeviceKey:  key,
		Authority:  auth,
		GitProbe:   repo.DefaultGitProbe{},
		Policy:     effCfg.Config().SessionImport,
		ConfigHash: effCfg.Hash(),
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd,
		},
		RootsProvider: func() []importer.CatalogRoot {
			return []importer.CatalogRoot{
				{
					HostKind: adapter.HostCodex,
					RootPath: codexRoot,
					State:    importer.RootStateReady,
				},
			}
		},
		Clock:   clk.Now,
		HomeDir: homeDir,
	}
	invSvc := importer.NewInventoryService(deps)

	opsSvc, err := governance.NewOpsService(st, governance.OpsServiceOptions{
		Config:        effCfg,
		ReadAuthority: auth,
		Clock:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	sched, err := New(Options{
		Store:     st,
		Config:    effCfg,
		Clock:     clk,
		Inventory: invSvc,
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}

	return &invTestEnv{
		clk:       clk,
		homeDir:   homeDir,
		codexHome: codexHome,
		codexRoot: codexRoot,
		store:     st,
		effCfg:    effCfg,
		invDeps:   deps,
		invSvc:    invSvc,
		opsSvc:    opsSvc,
		sched:     sched,
	}
}

func (e *invTestEnv) frontier(t *testing.T) uint64 {
	t.Helper()
	var seq int64
	if err := e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		seq = meta.SeqCounter
		return nil
	}); err != nil {
		t.Fatalf("GetStoreMeta: %v", err)
	}
	return uint64(seq)
}

func initGitRepoWithSkill(t *testing.T, dir, secret string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir repo %s: %v", dir, err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=EverTrace Test",
			"GIT_AUTHOR_EMAIL=test@evertrace.local",
			"GIT_COMMITTER_NAME=EverTrace Test",
			"GIT_COMMITTER_EMAIL=test@evertrace.local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial")

	skillDir := filepath.Join(dir, ".agents", "skills", "ops-check")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatalf("mkdir skillDir: %v", err)
	}
	content := "---\nname: ops-check\ndescription: \"Check using api_key=" + secret + " safely\"\n---\nBody.\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0o600); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
}

func seedActiveRepoAndWorktree(
	t *testing.T,
	st *store.Store,
	repoDir string,
	userDisabled bool,
	trustRevoked bool,
	nowUS int64,
) (model.RepositoryID, model.WorktreeID) {
	t.Helper()
	loc, err := (repo.DefaultGitProbe{}).LocateWorkspace(context.Background(), repoDir)
	if err != nil {
		t.Fatalf("LocateWorkspace(%s): %v", repoDir, err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	wtPath := filepath.Clean(repoDir)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       int64(loc.CommonDirFilesystem.Device),
			CommonDirIno:       int64(loc.CommonDirFilesystem.Inode),
			CurrentPath:        wtPath,
			UserDisabled:       userDisabled,
			TrustRevoked:       trustRevoked,
			RecordedAtUS:       nowUS,
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &wtPath,
			RecordedAtUS:     nowUS,
			UpdatedSeq:       tx.Seq(),
			PayloadJSON:      "{}",
		})
	}); err != nil {
		t.Fatalf("seed repo/worktree: %v", err)
	}
	return repoID, wtID
}

func countCapabilityInventories(t *testing.T, st *store.Store, repoID string) int {
	t.Helper()
	var invs []store.CapabilityInventory
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		invs, err = rx.ListCapabilityInventories(repoID, "", "", 64)
		return err
	}); err != nil {
		t.Fatalf("ListCapabilityInventories: %v", err)
	}
	return len(invs)
}

func TestCapabilityInventory_EndToEndOpsRescanEnableAndBareTarget(t *testing.T) {
	env := newInvTestEnv(t)
	ctx := context.Background()

	repoDir := filepath.Join(env.homeDir, "repo-sched-inv")
	secret := "sk_prod_sched_inventory_99887766"
	initGitRepoWithSkill(t, repoDir, secret)
	repoID, wtID := seedActiveRepoAndWorktree(t, env.store, repoDir, false, false, env.clk.NowUS())

	// 1. Enqueue capability_inventory_v1 using exact OpsService.SetRepositoryAccess(Rescan) format.
	rescanReqID := model.NewRequestID()
	rescanRes, err := env.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
		RepositoryID:               repoID,
		Action:                     ipc.RepositoryAccessRescan,
		WorktreeID:                 &wtID,
		ExpectedRepositoryRevision: 1,
		ExpectedFrontier:           env.frontier(t),
		RequestID:                  rescanReqID,
	})
	if err != nil || rescanRes.Status != ipc.HumanActionApplied {
		t.Fatalf("SetRepositoryAccess(Rescan): res=%+v err=%v", rescanRes, err)
	}
	rescanJobID := rescanReqID.String()

	// Run scheduler tick -> claims and executes capability_inventory_v1!
	outcome, err := env.sched.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce(rescan): %v", err)
	}
	if outcome.Progress.Completed < 1 {
		t.Fatalf("expected Completed >= 1, got %+v", outcome.Progress)
	}

	gotJob := mustGetJob(t, env.store, rescanJobID)
	if gotJob.State != "succeeded" {
		t.Fatalf("expected rescan job succeeded (NOT failed/unsupported), got state=%q term=%v",
			gotJob.State, gotJob.TerminalJSON)
	}
	audit, ok := store.DecodeTerminalAudit(gotJob.TerminalJSON)
	if !ok || audit.Outcome != "succeeded" || audit.Reason != "completed" ||
		audit.ResultRef == nil || *audit.ResultRef != rescanJobID {
		t.Fatalf("unexpected rescan terminal audit: ok=%v audit=%+v", ok, audit)
	}

	// Verify capability_inventories row committed, secret redacted, and repository revalidated.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		inv, err := rx.GetCapabilityInventory(rescanJobID)
		if err != nil {
			return err
		}
		if inv.RepositoryID != repoID.String() || inv.WorktreeID != wtID.String() || inv.Cwd != repoDir {
			t.Fatalf("unexpected capability_inventory identity: %+v", inv)
		}
		if inv.RepositoryRevision != 2 {
			t.Fatalf("expected bumped repository_revision=2 on first revalidation, got %d", inv.RepositoryRevision)
		}
		if strings.Contains(inv.PayloadJSON, secret) {
			t.Fatalf("raw secret leaked into capability_inventories.payload_json")
		}
		if !strings.Contains(inv.PayloadJSON, "[REDACTED]") {
			t.Fatalf("expected redacted skill signature in capability_inventories.payload_json, got %s", inv.PayloadJSON)
		}

		r, err := rx.GetRepository(repoID.String())
		if err != nil {
			return err
		}
		if r.RepositoryRevision != 2 || r.UserDisabled || r.TrustRevoked ||
			r.RevalidatedInventoryID == nil || *r.RevalidatedInventoryID != rescanJobID {
			t.Fatalf("unexpected repository state after first inventory: %+v", r)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify rescan persistence: %v", err)
	}

	if cur, err := env.invSvc.IsSnapshotCurrent(ctx, rescanJobID); err != nil || !cur {
		t.Fatalf("expected IsSnapshotCurrent=true after scheduler scan, got (%v, %v)", cur, err)
	}

	// 2. Disable repo -> Enable repo enqueues capability_inventory:enable: -> Scheduler revalidates!
	disRes, err := env.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
		RepositoryID:               repoID,
		Action:                     ipc.RepositoryAccessDisable,
		ExpectedRepositoryRevision: 2,
		ExpectedFrontier:           env.frontier(t),
		RequestID:                  model.NewRequestID(),
	})
	if err != nil || disRes.Status != ipc.HumanActionApplied {
		t.Fatalf("SetRepositoryAccess(Disable): res=%+v err=%v", disRes, err)
	}

	enableReqID := model.NewRequestID()
	enRes, err := env.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
		RepositoryID:               repoID,
		Action:                     ipc.RepositoryAccessEnable,
		WorktreeID:                 &wtID,
		ExpectedRepositoryRevision: 3,
		ExpectedFrontier:           env.frontier(t),
		RequestID:                  enableReqID,
	})
	if err != nil || enRes.Status != ipc.HumanActionApplied {
		t.Fatalf("SetRepositoryAccess(Enable): res=%+v err=%v", enRes, err)
	}
	enableJobID := enableReqID.String()

	if _, err := env.sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(enable): %v", err)
	}
	gotEnable := mustGetJob(t, env.store, enableJobID)
	if gotEnable.State != "succeeded" {
		t.Fatalf("expected enable job succeeded, got state=%q term=%v", gotEnable.State, gotEnable.TerminalJSON)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(repoID.String())
		if err != nil {
			return err
		}
		if r.UserDisabled || r.TrustRevoked || r.RepositoryRevision != 4 ||
			r.RevalidatedInventoryID == nil || *r.RevalidatedInventoryID != enableJobID {
			t.Fatalf("expected re-enabled repo at rev=4 with reval=%s, got %+v", enableJobID, r)
		}
		inv, err := rx.GetCapabilityInventory(enableJobID)
		if err != nil {
			return err
		}
		if inv.RepositoryRevision != 4 {
			t.Fatalf("expected enable inventory at rev=4, got %d", inv.RepositoryRevision)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify enable persistence: %v", err)
	}

	// 3. Bare <repoID> TargetRevision (without @rev) also resolves active worktree and succeeds.
	bareJob := makeQueuedJob(
		JobKindCapabilityInventory,
		"inv:bare:"+repoID.String(),
		repoID.String(),
		0, 0, 1,
		env.effCfg.Hash(),
		nil,
		`{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
	)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(bareJob)
	}); err != nil {
		t.Fatalf("seed bareJob: %v", err)
	}
	if _, err := env.sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(bareJob): %v", err)
	}
	gotBare := mustGetJob(t, env.store, bareJob.JobID)
	if gotBare.State != "succeeded" {
		t.Fatalf("expected bare-target inventory job succeeded, got state=%q term=%v",
			gotBare.State, gotBare.TerminalJSON)
	}
	if countCapabilityInventories(t, env.store, repoID.String()) != 3 {
		t.Fatalf("expected 3 committed capability_inventories rows, got %d",
			countCapabilityInventories(t, env.store, repoID.String()))
	}

	// 4. Rescan referencing prior capability_inventories.job_id preserves prior context & succeeds.
	priorRef, err := model.ParseJobID(enableJobID)
	if err != nil {
		t.Fatalf("ParseJobID(%s): %v", enableJobID, err)
	}
	refReqID := model.NewRequestID()
	refRes, err := env.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
		RepositoryID:               repoID,
		Action:                     ipc.RepositoryAccessRescan,
		WorktreeID:                 &wtID,
		InventoryRef:               &priorRef,
		ExpectedRepositoryRevision: 4,
		ExpectedFrontier:           env.frontier(t),
		RequestID:                  refReqID,
	})
	if err != nil || refRes.Status != ipc.HumanActionApplied {
		t.Fatalf("SetRepositoryAccess(Rescan with InventoryRef): res=%+v err=%v", refRes, err)
	}
	if _, err := env.sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(refReqID): %v", err)
	}
	gotRefJob := mustGetJob(t, env.store, refReqID.String())
	if gotRefJob.State != "succeeded" {
		t.Fatalf("expected InventoryRef rescan succeeded, got state=%q term=%v",
			gotRefJob.State, gotRefJob.TerminalJSON)
	}
	// Non-enable rescan when RevalidatedInventoryID is already set MUST NOT bump repo revision!
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(repoID.String())
		if err != nil {
			return err
		}
		if r.RepositoryRevision != 4 {
			t.Fatalf("expected repo revision to remain 4 on steady-state rescan, got %d", r.RepositoryRevision)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify steady-state rev: %v", err)
	}
}

func TestCapabilityInventory_FailClosedPurgedDisabledUntrustedAndNilScanner(t *testing.T) {
	ctx := context.Background()

	t.Run("purged_repository_fails_closed_without_resurrecting_inventory", func(t *testing.T) {
		env := newInvTestEnv(t)
		repoDir := filepath.Join(env.homeDir, "repo-purged")
		initGitRepoWithSkill(t, repoDir, "sk_prod_purged_11111111")
		repoID, wtID := seedActiveRepoAndWorktree(t, env.store, repoDir, false, false, env.clk.NowUS())

		if _, err := env.store.PurgeRepository(ctx, store.PurgeRepositoryRequest{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			PurgeJobID:         "purge-req-sched-inv",
		}); err != nil {
			t.Fatalf("PurgeRepository: %v", err)
		}

		jobID := model.NewJobID().String()
		job := store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("capability_inventory:scan:%s|%s|root", jobID, wtID.String()),
			Kind:              JobKindCapabilityInventory,
			TargetRevision:    fmt.Sprintf("%s@1", repoID.String()),
			TargetGeneration:  1,
			AlgorithmRevision: JobKindCapabilityInventory,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        env.effCfg.Hash(),
			BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
			OccurredAtUS:      env.clk.NowUS(),
		}
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(job)
		}); err != nil {
			t.Fatalf("seed purged repo job: %v", err)
		}

		if _, err := env.sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce(purged): %v", err)
		}
		assertFailedStaleGeneration(t, mustGetJob(t, env.store, jobID), "purged repo job")
		if got := countCapabilityInventories(t, env.store, repoID.String()); got != 0 {
			t.Fatalf("purged repository resurrected %d capability_inventories rows", got)
		}
	})

	t.Run("disabled_repository_scan_fails_closed", func(t *testing.T) {
		env := newInvTestEnv(t)
		repoDir := filepath.Join(env.homeDir, "repo-disabled")
		initGitRepoWithSkill(t, repoDir, "sk_prod_disabled_22222222")
		repoID, wtID := seedActiveRepoAndWorktree(t, env.store, repoDir, true, false, env.clk.NowUS())

		jobID := model.NewJobID().String()
		job := store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("capability_inventory:scan:%s|%s|root", jobID, wtID.String()),
			Kind:              JobKindCapabilityInventory,
			TargetRevision:    fmt.Sprintf("%s@1", repoID.String()),
			TargetGeneration:  1,
			AlgorithmRevision: JobKindCapabilityInventory,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        env.effCfg.Hash(),
			BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
			OccurredAtUS:      env.clk.NowUS(),
		}
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(job)
		}); err != nil {
			t.Fatalf("seed disabled repo job: %v", err)
		}

		if _, err := env.sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce(disabled): %v", err)
		}
		assertFailedStaleGeneration(t, mustGetJob(t, env.store, jobID), "disabled repo scan job")
		if got := countCapabilityInventories(t, env.store, repoID.String()); got != 0 {
			t.Fatalf("disabled repo scan wrote %d capability_inventories rows", got)
		}
	})

	t.Run("untrusted_host_config_revokes_repository_and_fails_revoked", func(t *testing.T) {
		env := newInvTestEnv(t)
		repoDir := filepath.Join(env.homeDir, "repo-untrusted")
		initGitRepoWithSkill(t, repoDir, "sk_prod_untrusted_33333333")
		repoID, wtID := seedActiveRepoAndWorktree(t, env.store, repoDir, false, false, env.clk.NowUS())

		cfgToml := fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", repoDir)
		if err := os.WriteFile(filepath.Join(env.codexHome, "config.toml"), []byte(cfgToml), 0o600); err != nil {
			t.Fatalf("write untrusted config.toml: %v", err)
		}

		jobID := model.NewJobID().String()
		job := store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("capability_inventory:enable:%s|%s|root", jobID, wtID.String()),
			Kind:              JobKindCapabilityInventory,
			TargetRevision:    fmt.Sprintf("%s@1", repoID.String()),
			TargetGeneration:  1,
			AlgorithmRevision: JobKindCapabilityInventory,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        env.effCfg.Hash(),
			BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
			OccurredAtUS:      env.clk.NowUS(),
		}
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(job)
		}); err != nil {
			t.Fatalf("seed untrusted repo job: %v", err)
		}

		if _, err := env.sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce(untrusted): %v", err)
		}
		got := mustGetJob(t, env.store, jobID)
		audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
		if got.State != "failed" || !ok || audit.Reason != "revoked" {
			t.Fatalf("expected failed/revoked for untrusted repo, got state=%q audit=%+v", got.State, audit)
		}
		if gotCount := countCapabilityInventories(t, env.store, repoID.String()); gotCount != 0 {
			t.Fatalf("untrusted repo wrote %d capability_inventories rows", gotCount)
		}
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			r, err := rx.GetRepository(repoID.String())
			if err != nil {
				return err
			}
			if !r.TrustRevoked {
				t.Fatalf("expected sticky trust_revoked=true persisted on repository")
			}
			return nil
		}); err != nil {
			t.Fatalf("verify trust_revoked: %v", err)
		}
	})

	t.Run("missing_repository_fails_source_unavailable", func(t *testing.T) {
		env := newInvTestEnv(t)
		missingRepo := model.NewRepositoryID()
		wtID := model.NewWorktreeID()
		jobID := model.NewJobID().String()
		job := store.Job{
			JobID:             jobID,
			IdempotencyKey:    fmt.Sprintf("capability_inventory:scan:%s|%s|root", jobID, wtID.String()),
			Kind:              JobKindCapabilityInventory,
			TargetRevision:    fmt.Sprintf("%s@1", missingRepo.String()),
			TargetGeneration:  1,
			AlgorithmRevision: JobKindCapabilityInventory,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        env.effCfg.Hash(),
			BudgetJSON:        `{"max_items":4096,"max_bytes":16777216,"max_wall_time_ms":30000}`,
			OccurredAtUS:      env.clk.NowUS(),
		}
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(job)
		}); err != nil {
			t.Fatalf("seed missing repo job: %v", err)
		}
		if _, err := env.sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce(missing): %v", err)
		}
		got := mustGetJob(t, env.store, jobID)
		audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
		if got.State != "failed" || !ok || audit.Reason != "source_unavailable" {
			t.Fatalf("expected failed/source_unavailable, got state=%q audit=%+v", got.State, audit)
		}
	})

	t.Run("nil_inventory_scanner_preserves_failed_unsupported", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
		st := openTestStore(t, clk)
		effCfg := config.DefaultEffectiveConfig()
		sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		job := makeQueuedJob(
			JobKindCapabilityInventory,
			"inv:nil",
			model.NewRepositoryID().String()+"@1",
			0, 0, 1,
			effCfg.Hash(),
			nil,
			"",
		)
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertJob(job)
		}); err != nil {
			t.Fatalf("seed nil-scanner job: %v", err)
		}
		if _, err := sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
		got := mustGetJob(t, st, job.JobID)
		audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
		if got.State != "failed" || !ok || audit.Reason != "unsupported" {
			t.Fatalf("expected failed/unsupported when Inventory==nil, got state=%q audit=%+v", got.State, audit)
		}
	})

	t.Run("mid_flight_disable_revokes_lease_and_blocks_enable_commit", func(t *testing.T) {
		env := newInvTestEnv(t)
		repoDir := filepath.Join(env.homeDir, "repo-midflight-disable")
		initGitRepoWithSkill(t, repoDir, "sk_prod_midflight_44444444")
		repoID, wtID := seedActiveRepoAndWorktree(t, env.store, repoDir, true, false, env.clk.NowUS())

		enableReqID := model.NewRequestID()
		enRes, err := env.opsSvc.SetRepositoryAccess(ctx, governance.RepoAccessRequest{
			RepositoryID:               repoID,
			Action:                     ipc.RepositoryAccessEnable,
			WorktreeID:                 &wtID,
			ExpectedRepositoryRevision: 1,
			ExpectedFrontier:           env.frontier(t),
			RequestID:                  enableReqID,
		})
		if err != nil || enRes.Status != ipc.HumanActionApplied {
			t.Fatalf("SetRepositoryAccess(Enable): res=%+v err=%v", enRes, err)
		}
		enableJobID := enableReqID.String()

		origAd := env.invDeps.Adapters[adapter.HostCodex]
		revoked := false
		env.invDeps.Adapters[adapter.HostCodex] = &hookInvAdapter{
			HostAdapter: origAd,
			onPlan: func(cbCtx context.Context) {
				if revoked {
					return
				}
				revoked = true
				disRes, disErr := env.opsSvc.SetRepositoryAccess(cbCtx, governance.RepoAccessRequest{
					RepositoryID:               repoID,
					Action:                     ipc.RepositoryAccessDisable,
					ExpectedRepositoryRevision: 1,
					ExpectedFrontier:           env.frontier(t),
					RequestID:                  model.NewRequestID(),
				})
				if disErr != nil || disRes.Status != ipc.HumanActionApplied {
					t.Errorf("mid-flight Disable failed: res=%+v err=%v", disRes, disErr)
				}
			},
		}

		if _, err := env.sched.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce(mid-flight disable): %v", err)
		}
		if !revoked {
			t.Fatalf("expected mid-flight PlanInventory hook to execute")
		}
		got := mustGetJob(t, env.store, enableJobID)
		audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
		if got.State != "failed" || !ok || audit.Reason != "revoked" {
			t.Fatalf("expected job to remain failed/revoked, got state=%q audit=%+v", got.State, audit)
		}
		if gotCount := countCapabilityInventories(t, env.store, repoID.String()); gotCount != 0 {
			t.Fatalf("revoked enable job committed %d capability_inventories rows", gotCount)
		}
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			r, err := rx.GetRepository(repoID.String())
			if err != nil {
				return err
			}
			if !r.UserDisabled {
				t.Fatalf("revoked enable job re-enabled concurrently disabled repository: %+v", r)
			}
			return nil
		}); err != nil {
			t.Fatalf("verify disabled repository stayed disabled: %v", err)
		}
	})
}

type hookInvAdapter struct {
	adapter.HostAdapter
	onPlan func(ctx context.Context)
}

func (h *hookInvAdapter) PlanInventory(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	if h.onPlan != nil {
		h.onPlan(ctx)
	}
	return h.HostAdapter.PlanInventory(ctx, req, budget)
}

type stubInventoryRunner struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, job store.Job, call int) (importer.InventoryJobResult, error)
}

func (s *stubInventoryRunner) ScanQuantum(context.Context, importer.InventoryScanReq) (importer.InventoryScanResult, error) {
	return importer.InventoryScanResult{}, importer.ErrUnsupported
}

func (s *stubInventoryRunner) IsSnapshotCurrent(context.Context, string) (bool, error) {
	return false, nil
}

func (s *stubInventoryRunner) RunInventoryJob(ctx context.Context, job store.Job) (importer.InventoryJobResult, error) {
	s.mu.Lock()
	s.calls++
	c := s.calls
	fn := s.fn
	s.mu.Unlock()
	return fn(ctx, job, c)
}

func TestCapabilityInventory_OutcomeMappingBackoffAndLeaseFencing(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()

	stub := &stubInventoryRunner{}
	sched, err := New(Options{
		Store:     st,
		Config:    effCfg,
		Clock:     clk,
		Inventory: stub,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Terminal error mapping cases.
	cases := []struct {
		name       string
		retErr     error
		wantReason string
	}{
		{name: "budget", retErr: importer.ErrBudget, wantReason: "budget_exhausted"},
		{name: "changed", retErr: importer.ErrChanged, wantReason: "source_replaced"},
		{name: "unavailable", retErr: importer.ErrUnavailable, wantReason: "source_unavailable"},
		{name: "corrupt", retErr: importer.ErrCorrupt, wantReason: "integrity_failure"},
		{name: "invalid", retErr: importer.ErrInvalidCommand, wantReason: "unsupported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub.fn = func(context.Context, store.Job, int) (importer.InventoryJobResult, error) {
				return importer.InventoryJobResult{}, tc.retErr
			}
			job := makeQueuedJob(
				JobKindCapabilityInventory,
				"inv:map:"+tc.name,
				model.NewRepositoryID().String()+"@1",
				0, 0, 1,
				effCfg.Hash(),
				nil,
				"",
			)
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				return tx.UpsertJob(job)
			}); err != nil {
				t.Fatalf("seed %s: %v", tc.name, err)
			}
			out, err := sched.RunOnce(ctx)
			if err != nil {
				t.Fatalf("RunOnce(%s): %v", tc.name, err)
			}
			if out.Progress.Completed < 1 || out.Progress.Retryable {
				t.Fatalf("%s: expected Completed>=1 Retryable=false, got %+v", tc.name, out.Progress)
			}
			got := mustGetJob(t, st, job.JobID)
			audit, ok := store.DecodeTerminalAudit(got.TerminalJSON)
			if got.State != "failed" || !ok || audit.Reason != tc.wantReason {
				t.Fatalf("%s: expected failed/%s, got state=%q audit=%+v", tc.name, tc.wantReason, got.State, audit)
			}
		})
	}

	// 2. StaleFrontier -> requeued with RetryDelay backoff + Retryable=true; runs after backoff elapses.
	retryJob := makeQueuedJob(
		JobKindCapabilityInventory,
		"inv:stale-frontier",
		model.NewRepositoryID().String()+"@1",
		0, 0, 1,
		effCfg.Hash(),
		nil,
		"",
	)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(retryJob)
	}); err != nil {
		t.Fatalf("seed retryJob: %v", err)
	}
	stub.mu.Lock()
	stub.calls = 0
	stub.fn = func(_ context.Context, j store.Job, call int) (importer.InventoryJobResult, error) {
		if call == 1 {
			return importer.InventoryJobResult{}, importer.ErrStaleFrontier
		}
		return importer.InventoryJobResult{SnapshotID: j.JobID}, nil
	}
	stub.mu.Unlock()

	out1, err := sched.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce(stale-frontier 1): %v", err)
	}
	if !out1.Progress.Retryable {
		t.Fatalf("expected Retryable=true on ErrStaleFrontier, got %+v", out1.Progress)
	}
	after1 := mustGetJob(t, st, retryJob.JobID)
	if after1.State != "queued" || after1.BackoffUntilUS == nil || *after1.BackoffUntilUS <= clk.NowUS() {
		t.Fatalf("expected requeued with future backoff, got %+v", after1)
	}

	// Immediate second tick before backoff expires MUST NOT re-execute!
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(during backoff): %v", err)
	}
	stub.mu.Lock()
	callsDuringBackoff := stub.calls
	stub.mu.Unlock()
	if callsDuringBackoff != 1 {
		t.Fatalf("expected backed-off inventory job not to rerun before backoff; calls=%d", callsDuringBackoff)
	}

	// Advance past RetryDelay -> executes and succeeds!
	clk.Advance(RetryDelay + time.Second)
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(after backoff): %v", err)
	}
	after2 := mustGetJob(t, st, retryJob.JobID)
	if after2.State != "succeeded" {
		t.Fatalf("expected succeeded after backoff retry, got %+v", after2)
	}

	// 3. Lease loss mid-flight (ErrInventoryLeaseLost) MUST NOT clobber newer lease/revocation!
	fenceJob := makeQueuedJob(
		JobKindCapabilityInventory,
		"inv:lease-fence",
		model.NewRepositoryID().String()+"@1",
		0, 0, 1,
		effCfg.Hash(),
		nil,
		"",
	)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(fenceJob)
	}); err != nil {
		t.Fatalf("seed fenceJob: %v", err)
	}
	revokedTerm := `{"outcome":"failed","reason":"revoked"}`
	stub.fn = func(cbCtx context.Context, j store.Job, _ int) (importer.InventoryJobResult, error) {
		// Simulate concurrent SetRepositoryAccess(Disable) revoking the leased job mid-scan!
		if err := st.WithWriteTx(cbCtx, func(tx *store.Tx) error {
			live, err := tx.GetJob(j.JobID)
			if err != nil {
				return err
			}
			live.State = "failed"
			live.LeaseUntilUS = nil
			live.TerminalJSON = &revokedTerm
			live.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(*live)
		}); err != nil {
			return importer.InventoryJobResult{}, err
		}
		return importer.InventoryJobResult{}, importer.ErrInventoryLeaseLost
	}
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce(lease-fence): %v", err)
	}
	gotFence := mustGetJob(t, st, fenceJob.JobID)
	auditFence, ok := store.DecodeTerminalAudit(gotFence.TerminalJSON)
	if gotFence.State != "failed" || !ok || auditFence.Reason != "revoked" {
		t.Fatalf("lease-lost worker clobbered concurrent revocation: state=%q audit=%+v",
			gotFence.State, auditFence)
	}
}
