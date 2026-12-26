//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/importer"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func writeDaemonConfigAtomic(t *testing.T, cfgPath, content string) {
	t.Helper()
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		t.Fatalf("rename config: %v", err)
	}
}

func writeDaemonCodexRollout(t *testing.T, homeDir, sessID, wsDir string) string {
	t.Helper()
	sessDir := filepath.Join(homeDir, ".codex", "sessions", "2026", "12", "25")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	p := filepath.Join(sessDir, "rollout-2026-12-25T00-00-00-"+sessID+".jsonl")
	metaLine := fmt.Sprintf(
		`{"timestamp":"2026-12-25T00:00:00Z","type":"session_meta",`+
			`"payload":{"id":%q,"timestamp":"2026-12-25T00:00:00Z","cwd":%q,"originator":"codex_cli_rs"}}`,
		sessID, wsDir,
	)
	lines := strings.Join([]string{
		metaLine,
		`{"timestamp":"2026-12-25T00:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello live reload"}}`,
		"",
	}, "\n")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatalf("write rollout: %v", err)
	}
	return p
}

func lookupSessionImportJob(t *testing.T, st *store.Store, sessID string) (*store.Job, bool) {
	t.Helper()
	var (
		foundJob *store.Job
		found    bool
	)
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`
			SELECT source_key FROM sessions WHERE session_id = ? LIMIT 1
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, sessID)
		if !stmt.Step() {
			return stmt.Err()
		}
		sourceKey := stmt.ColumnText(0)
		j, err := rx.LatestJobByIdempotencyKey(importer.JobKindSessionImport, "session_import:"+sourceKey)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		foundJob = j
		found = true
		return nil
	}); err != nil {
		t.Fatalf("lookupSessionImportJob: %v", err)
	}
	return foundJob, found
}

func TestDaemonLiveConfigReloadSessionImportBidirectionalAndRace(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{
		ConfigPollInterval: time.Hour,
		BrowseOnly:         true, // keep scheduler paused so enqueued job stays inspectable
	})

	exclWs := filepath.Join(env.root, "ws-excl")
	allowWs := filepath.Join(env.root, "ws-allow")
	for _, dir := range []string{exclWs, allowWs} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	hook, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	startupHash := d.ConfigManager().Admit().Hash()

	// 1. allow -> exclude: hot-reload [session_import] to disallow auto_track_active,
	// enable opt_in_only, and exclude exclWs.
	cfgExcluded := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[session_import]\nauto_track_active = false\nopt_in_only = true\nexclude_paths = [%q]\n",
		env.dataDir, exclWs,
	)
	writeDaemonConfigAtomic(t, env.configPath, cfgExcluded)
	reloadExcl, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadExcl.ConfigReload == nil || reloadExcl.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(exclude): resp=%+v err=%v", reloadExcl, err)
	}

	// Present rollout in exclWs MUST return observeChanged=false and enqueue NO job.
	sessID := "01950000-0000-7000-8000-000000000017"
	rolloutPath := writeDaemonCodexRollout(t, env.home, sessID, exclWs)
	obs1, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       sessID,
			TranscriptPath:  rolloutPath,
			FreshSessionCwd: &exclWs,
		},
	})
	if err != nil || obs1.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource(excluded): resp=%+v err=%v", obs1, err)
	}
	if obs1.SessionSourceObserved.Changed {
		t.Fatalf("expected observeChanged=false for excluded workspace, got true")
	}
	if _, hasJob := lookupSessionImportJob(t, d.store, sessID); hasJob {
		t.Fatalf("expected zero session_import_v1 jobs for excluded workspace")
	}

	// Absent rollout in exclWs (pending-fresh path) MUST also return observeChanged=false.
	pendingID := "01950000-0000-7000-8000-000000000018"
	pendingPath := filepath.Join(
		env.home, ".codex", "sessions", "2026", "12", "25",
		"rollout-2026-12-25T00-00-00-"+pendingID+".jsonl",
	)
	obsPending, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       pendingID,
			TranscriptPath:  pendingPath,
			FreshSessionCwd: &exclWs,
		},
	})
	if err != nil || obsPending.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource(excluded pending): resp=%+v err=%v", obsPending, err)
	}
	if obsPending.SessionSourceObserved.Changed {
		t.Fatalf("expected observeChanged=false for excluded pending workspace, got true")
	}

	// 2. exclude -> allow: hot-reload [session_import] to allow exclWs with a distinct config hash.
	cfgAllowed := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[session_import]\nauto_track_active = true\nopt_in_only = false\n"+
			"max_body_import_mib_per_run = 128\nexclude_paths = []\n",
		env.dataDir,
	)
	writeDaemonConfigAtomic(t, env.configPath, cfgAllowed)
	reloadAllow, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadAllow.ConfigReload == nil || reloadAllow.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(allow): resp=%+v err=%v", reloadAllow, err)
	}
	allowHash := d.ConfigManager().Admit().Hash()
	if allowHash == startupHash {
		t.Fatalf("expected distinct config hash after allow reload")
	}

	obs2, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       sessID,
			TranscriptPath:  rolloutPath,
			FreshSessionCwd: &exclWs,
		},
	})
	if err != nil || obs2.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource(re-allowed): resp=%+v err=%v", obs2, err)
	}
	if !obs2.SessionSourceObserved.Changed {
		t.Fatalf("expected observeChanged=true after exclude -> allow hot-reload")
	}
	job, hasJob := lookupSessionImportJob(t, d.store, sessID)
	if !hasJob {
		t.Fatalf("expected session_import_v1 job enqueued after exclude -> allow reload")
	}
	if job.ConfigHash != allowHash {
		t.Fatalf("enqueued job ConfigHash = %x, want hot-reloaded %x (startup=%x)", job.ConfigHash, allowHash, startupHash)
	}

	// 3. opt_in_only with include_paths = [allowWs] allows allowWs and blocks exclWs.
	cfgOptIn := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[session_import]\nauto_track_active = true\nopt_in_only = true\ninclude_paths = [%q]\n",
		env.dataDir, allowWs,
	)
	writeDaemonConfigAtomic(t, env.configPath, cfgOptIn)
	reloadOptIn, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadOptIn.ConfigReload == nil || reloadOptIn.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(opt_in): resp=%+v err=%v", reloadOptIn, err)
	}
	optInHash := d.ConfigManager().Admit().Hash()

	allowSessID := "01950000-0000-7000-8000-000000000019"
	allowRollout := writeDaemonCodexRollout(t, env.home, allowSessID, allowWs)
	obsAllow, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       allowSessID,
			TranscriptPath:  allowRollout,
			FreshSessionCwd: &allowWs,
		},
	})
	if err != nil || obsAllow.SessionSourceObserved == nil || !obsAllow.SessionSourceObserved.Changed {
		t.Fatalf("ObserveSessionSource(opt-in allowed): resp=%+v err=%v", obsAllow, err)
	}
	allowJob, ok := lookupSessionImportJob(t, d.store, allowSessID)
	if !ok || allowJob.ConfigHash != optInHash {
		t.Fatalf("opt-in job ok=%v hash=%x, want %x", ok, func() [32]byte {
			if allowJob != nil {
				return allowJob.ConfigHash
			}
			return [32]byte{}
		}(), optInHash)
	}

	// 4. Concurrent hot-reload toggling + ObserveSessionSource under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			src := cfgExcluded
			if i%2 == 1 {
				src = cfgAllowed
			}
			tmp := fmt.Sprintf("%s.race.%d.tmp", env.configPath, i)
			if err := os.WriteFile(tmp, []byte(src), 0o600); err != nil {
				errCh <- err
				return
			}
			if err := os.Rename(tmp, env.configPath); err != nil {
				errCh <- err
				return
			}
			resp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
			if err != nil || resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
				errCh <- fmt.Errorf("reload %d: resp=%+v err=%v", i, resp, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 16; i++ {
			resp, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind: ipc.CommandObserveSessionSource,
				ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
					SessionID:       sessID,
					TranscriptPath:  rolloutPath,
					FreshSessionCwd: &exclWs,
				},
			})
			if err != nil || resp.SessionSourceObserved == nil {
				errCh <- fmt.Errorf("observe %d: resp=%+v err=%v", i, resp, err)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent live reload/observe failed: %v", err)
	}
}

func TestDaemonLiveConfigReloadProcedureReviewAndRollback(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{
		ConfigPollInterval: time.Hour,
		BrowseOnly:         true,
	})

	wsA := filepath.Join(env.root, "ws-a")
	wsB := filepath.Join(env.root, "ws-b")
	for _, dir := range []string{wsA, wsB} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	// 1. Hot-reload importer, procedure, and review live config simultaneously.
	cfgV1 := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[session_import]\nauto_track_active = true\nopt_in_only = false\n"+
			"max_body_import_mib_per_run = 64\nexclude_paths = [%q]\n\n"+
			"[procedure]\ninclude_probationary = false\nstable_min_outcome_supported = 5\n\n"+
			"[global_promotion]\natom = \"full_auto\"\nprocedure = \"manual\"\ncore_membership = \"full_auto\"\n",
		env.dataDir, wsA,
	)
	writeDaemonConfigAtomic(t, env.configPath, cfgV1)
	resp1, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || resp1.ConfigReload == nil || resp1.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(v1): resp=%+v err=%v", resp1, err)
	}
	hashV1 := d.ConfigManager().Admit().Hash()

	wantGP1 := config.GlobalPromotionConfig{
		Atom:           config.PromotionFullAuto,
		Procedure:      config.PromotionManual,
		CoreMembership: config.PromotionFullAuto,
	}
	assertV1 := func(label string) {
		t.Helper()
		pol := d.importerDeps.LivePolicy()
		if !pol.AutoTrackActive || pol.MaxBodyImportMiBPerRun != 64 || !slices.Equal(pol.ExcludePaths, []string{wsA}) {
			t.Fatalf("%s: importerDeps.LivePolicy() = %+v", label, pol)
		}
		if got := d.importerDeps.LiveConfigHash(); got != hashV1 {
			t.Fatalf("%s: importerDeps.LiveConfigHash() = %x, want %x", label, got, hashV1)
		}
		if d.procedureSvc.LiveIncludeProbationary() || d.procedureSvc.LiveStableMinOutcomeSupported() != 5 {
			t.Fatalf(
				"%s: procedureSvc live = (%v, %d), want (false, 5)",
				label,
				d.procedureSvc.LiveIncludeProbationary(),
				d.procedureSvc.LiveStableMinOutcomeSupported(),
			)
		}
		if got := d.reviewSvc.LiveConfigHash(); got != hashV1 {
			t.Fatalf("%s: reviewSvc.LiveConfigHash() = %x, want %x", label, got, hashV1)
		}
		if got := d.reviewSvc.LiveGlobalPromotion(); got != wantGP1 {
			t.Fatalf("%s: reviewSvc.LiveGlobalPromotion() = %+v, want %+v", label, got, wantGP1)
		}
	}
	assertV1("after v1 reload")

	// 2. Inject a CommitAudit failure during v2 reload and verify ALL three
	// services momentarily saw v2 and then rolled back cleanly to v1!
	cfgV2 := fmt.Sprintf(
		"config_version = 1\n\n[runtime]\ndata_dir = %q\nlog_level = \"info\"\n\n"+
			"[session_import]\nauto_track_active = false\nopt_in_only = true\n"+
			"max_body_import_mib_per_run = 192\nexclude_paths = [%q]\n\n"+
			"[procedure]\ninclude_probationary = true\nstable_min_outcome_supported = 7\n\n"+
			"[global_promotion]\natom = \"manual\"\nprocedure = \"full_auto\"\ncore_membership = \"semi_auto\"\n",
		env.dataDir, wsB,
	)
	writeDaemonConfigAtomic(t, env.configPath, cfgV2)

	injectedErr := errors.New("injected commit audit failure")
	sawCandidateDuringAudit := false
	d.commitConfigAuditHook = func(audit config.ReloadAudit) error {
		if audit.Outcome != config.ReloadOutcomeApplied {
			return nil
		}
		pol := d.importerDeps.LivePolicy()
		if !pol.AutoTrackActive &&
			pol.OptInOnly &&
			pol.MaxBodyImportMiBPerRun == 192 &&
			slices.Equal(pol.ExcludePaths, []string{wsB}) &&
			d.procedureSvc.LiveIncludeProbationary() &&
			d.procedureSvc.LiveStableMinOutcomeSupported() == 7 &&
			d.reviewSvc.LiveConfigHash() == audit.EffectiveConfigHash &&
			d.reviewSvc.LiveGlobalPromotion().CoreMembership == config.PromotionSemiAuto {
			sawCandidateDuringAudit = true
		}
		return injectedErr
	}
	defer func() { d.commitConfigAuditHook = nil }()

	_, reloadErr := d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceCli)
	if reloadErr == nil || !strings.Contains(reloadErr.Error(), injectedErr.Error()) {
		t.Fatalf("ConfigReload(rollback) err = %v, want containing %q", reloadErr, injectedErr.Error())
	}
	if !sawCandidateDuringAudit {
		t.Fatalf("expected applyLiveConfig(candidate) to update all 3 services before CommitAudit")
	}
	assertV1("after CommitAudit rollback")

	// Verify ObserveSessionSource still enforces rolled-back v1 policy (allows wsB, blocks wsA).
	hook, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	sidA := "01950000-0000-7000-8000-000000000020"
	rolloutA := writeDaemonCodexRollout(t, env.home, sidA, wsA)
	obsA, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       sidA,
			TranscriptPath:  rolloutA,
			FreshSessionCwd: &wsA,
		},
	})
	if err != nil || obsA.SessionSourceObserved == nil || obsA.SessionSourceObserved.Changed {
		t.Fatalf("post-rollback excluded wsA: resp=%+v err=%v", obsA, err)
	}

	sidB := "01950000-0000-7000-8000-000000000021"
	rolloutB := writeDaemonCodexRollout(t, env.home, sidB, wsB)
	obsB, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind: ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{
			SessionID:       sidB,
			TranscriptPath:  rolloutB,
			FreshSessionCwd: &wsB,
		},
	})
	if err != nil || obsB.SessionSourceObserved == nil || !obsB.SessionSourceObserved.Changed {
		t.Fatalf("post-rollback allowed wsB: resp=%+v err=%v", obsB, err)
	}
	jobB, ok := lookupSessionImportJob(t, d.store, sidB)
	if !ok || jobB.ConfigHash != hashV1 {
		t.Fatalf("post-rollback jobB ok=%v hash=%x, want %x", ok, func() [32]byte {
			if jobB != nil {
				return jobB.ConfigHash
			}
			return [32]byte{}
		}(), hashV1)
	}
}
