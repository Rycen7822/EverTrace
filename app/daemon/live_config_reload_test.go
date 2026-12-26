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

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/hosts/importer"
	"evertrace/storage/store"
)

func writeDaemonConfigAtomic(t *testing.T, cfgPath, content string) {
	t.Helper()
	atomicWriteFile(t, cfgPath, []byte(content))
}

func writeDaemonCodexRollout(t *testing.T, homeDir, sessID, wsDir string) string {
	t.Helper()
	sessDir := filepath.Join(homeDir, ".codex", "sessions", "2026", "12", "25")
	mustMkdirs(t, sessDir)
	p := filepath.Join(sessDir, "rollout-2026-12-25T00-00-00-"+sessID+".jsonl")
	lines := fmt.Sprintf(
		`{"timestamp":"2026-12-25T00:00:00Z","type":"session_meta",`+
			`"payload":{"id":%q,"timestamp":"2026-12-25T00:00:00Z","cwd":%q,"originator":"codex_cli_rs"}}`+"\n"+
			`{"timestamp":"2026-12-25T00:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello live reload"}}`+"\n",
		sessID, wsDir,
	)
	mustWriteFile(t, p, lines)
	return p
}

func lookupSessionImportJob(t *testing.T, st *store.Store, sessID string) (*store.Job, bool) {
	t.Helper()
	var (
		foundJob *store.Job
		found    bool
	)
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT source_key FROM sessions WHERE session_id = ? LIMIT 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, sessID)
		if !stmt.Step() {
			return stmt.Err()
		}
		j, err := rx.LatestJobByIdempotencyKey(importer.JobKindSessionImport, "session_import:"+stmt.ColumnText(0))
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		foundJob, found = j, true
		return nil
	}); err != nil {
		t.Fatalf("lookupSessionImportJob: %v", err)
	}
	return foundJob, found
}

func mustReloadConfig(t *testing.T, cli *ipc.LocalClient, cfgPath, src string) {
	t.Helper()
	writeDaemonConfigAtomic(t, cfgPath, src)
	resp, err := cli.Call(context.Background(), model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload: resp=%+v err=%v", resp, err)
	}
}

func mustObserveSource(t *testing.T, hook *ipc.LocalClient, sessID, path, cwd string) bool {
	t.Helper()
	resp, err := hook.Call(context.Background(), model.NewRequestID(), ipc.Command{
		Kind:                 ipc.CommandObserveSessionSource,
		ObserveSessionSource: &ipc.ObserveSessionSourceCommand{SessionID: sessID, TranscriptPath: path, FreshSessionCwd: &cwd},
	})
	if err != nil || resp.SessionSourceObserved == nil {
		t.Fatalf("ObserveSessionSource(%s): resp=%+v err=%v", sessID, resp, err)
	}
	return resp.SessionSourceObserved.Changed
}

func TestDaemonLiveConfigReloadSessionImportBidirectionalAndRace(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "")
	d, _, _ := startTestDaemon(t, env, Options{ConfigPollInterval: time.Hour, Paused: true})

	exclWs, allowWs := filepath.Join(env.root, "ws-excl"), filepath.Join(env.root, "ws-allow")
	mustMkdirs(t, exclWs, allowWs)
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)
	hook := dialTestIPC(t, d, ipc.ClientHook, 2*time.Second)
	startupHash := d.ConfigManager().Admit().Hash()

	cfgExcluded := renderTestConfig(env.dataDir, "info", fmt.Sprintf(
		"\n[session_import]\nauto_track_active = false\nopt_in_only = true\nexclude_paths = [%q]\n", exclWs))
	mustReloadConfig(t, cli, env.configPath, cfgExcluded)

	sessID := "01950000-0000-7000-8000-000000000017"
	rolloutPath := writeDaemonCodexRollout(t, env.home, sessID, exclWs)
	if mustObserveSource(t, hook, sessID, rolloutPath, exclWs) {
		t.Fatal("expected observeChanged=false for excluded workspace")
	}
	if _, hasJob := lookupSessionImportJob(t, d.store, sessID); hasJob {
		t.Fatal("expected zero session_import_v1 jobs for excluded workspace")
	}

	pendingID := "01950000-0000-7000-8000-000000000018"
	pendingPath := filepath.Join(env.home, ".codex", "sessions", "2026", "12", "25", "rollout-2026-12-25T00-00-00-"+pendingID+".jsonl")
	if mustObserveSource(t, hook, pendingID, pendingPath, exclWs) {
		t.Fatal("expected observeChanged=false for excluded pending workspace")
	}

	cfgAllowed := renderTestConfig(env.dataDir, "info",
		"\n[session_import]\nauto_track_active = true\nopt_in_only = false\nmax_body_import_mib_per_run = 128\nexclude_paths = []\n")
	mustReloadConfig(t, cli, env.configPath, cfgAllowed)
	allowHash := d.ConfigManager().Admit().Hash()
	if allowHash == startupHash {
		t.Fatal("expected distinct config hash after allow reload")
	}
	if !mustObserveSource(t, hook, sessID, rolloutPath, exclWs) {
		t.Fatal("expected observeChanged=true after exclude -> allow hot-reload")
	}
	if job, ok := lookupSessionImportJob(t, d.store, sessID); !ok || job.ConfigHash != allowHash {
		t.Fatalf("enqueued job ok=%v hash=%v, want %x", ok, job, allowHash)
	}

	cfgOptIn := renderTestConfig(env.dataDir, "info", fmt.Sprintf(
		"\n[session_import]\nauto_track_active = true\nopt_in_only = true\ninclude_paths = [%q]\n", allowWs))
	mustReloadConfig(t, cli, env.configPath, cfgOptIn)
	optInHash := d.ConfigManager().Admit().Hash()

	allowSessID := "01950000-0000-7000-8000-000000000019"
	allowRollout := writeDaemonCodexRollout(t, env.home, allowSessID, allowWs)
	if !mustObserveSource(t, hook, allowSessID, allowRollout, allowWs) {
		t.Fatal("expected observeChanged=true for opt-in allowed workspace")
	}
	if allowJob, ok := lookupSessionImportJob(t, d.store, allowSessID); !ok || allowJob.ConfigHash != optInHash {
		t.Fatalf("opt-in job ok=%v job=%+v, want hash %x", ok, allowJob, optInHash)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 8 {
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
		for i := range 16 {
			if resp, err := hook.Call(ctx, model.NewRequestID(), ipc.Command{
				Kind:                 ipc.CommandObserveSessionSource,
				ObserveSessionSource: &ipc.ObserveSessionSourceCommand{SessionID: sessID, TranscriptPath: rolloutPath, FreshSessionCwd: &exclWs},
			}); err != nil || resp.SessionSourceObserved == nil {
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
	d, _, _ := startTestDaemon(t, env, Options{ConfigPollInterval: time.Hour, Paused: true})

	wsA, wsB := filepath.Join(env.root, "ws-a"), filepath.Join(env.root, "ws-b")
	mustMkdirs(t, wsA, wsB)
	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)

	cfgV1 := renderTestConfig(env.dataDir, "info", fmt.Sprintf(
		"\n[session_import]\nauto_track_active = true\nopt_in_only = false\nmax_body_import_mib_per_run = 64\n"+
			"exclude_paths = [%q]\n\n[procedure]\ninclude_probationary = false\n\n"+
			"[global_promotion]\ncore_membership = \"full_auto\"\n",
		wsA,
	))
	mustReloadConfig(t, cli, env.configPath, cfgV1)
	hashV1 := d.ConfigManager().Admit().Hash()

	wantGP1 := config.GlobalPromotionConfig{CoreMembership: config.PromotionFullAuto}
	assertV1 := func(label string) {
		t.Helper()
		pol := d.importerDeps.LivePolicy()
		if !pol.AutoTrackActive || pol.MaxBodyImportMiBPerRun != 64 || !slices.Equal(pol.ExcludePaths, []string{wsA}) ||
			d.importerDeps.LiveConfigHash() != hashV1 || d.procedureSvc.LiveIncludeProbationary() ||
			d.reviewSvc.LiveConfigHash() != hashV1 || d.reviewSvc.LiveGlobalPromotion() != wantGP1 {
			t.Fatalf("%s: state drifted (pol=%+v proc=%v gp=%+v)", label, pol, d.procedureSvc.LiveIncludeProbationary(), d.reviewSvc.LiveGlobalPromotion())
		}
	}
	assertV1("after v1 reload")

	cfgV2 := renderTestConfig(env.dataDir, "info", fmt.Sprintf(
		"\n[session_import]\nauto_track_active = false\nopt_in_only = true\nmax_body_import_mib_per_run = 192\n"+
			"exclude_paths = [%q]\n\n[procedure]\ninclude_probationary = true\n\n"+
			"[global_promotion]\ncore_membership = \"semi_auto\"\n",
		wsB,
	))
	writeDaemonConfigAtomic(t, env.configPath, cfgV2)

	injectedErr := errors.New("injected commit audit failure")
	sawCandidateDuringAudit := false
	d.commitConfigAuditHook = func(audit config.ReloadAudit) error {
		if audit.Outcome != config.ReloadOutcomeApplied {
			return nil
		}
		pol := d.importerDeps.LivePolicy()
		if !pol.AutoTrackActive && pol.OptInOnly && pol.MaxBodyImportMiBPerRun == 192 &&
			slices.Equal(pol.ExcludePaths, []string{wsB}) && d.procedureSvc.LiveIncludeProbationary() &&
			d.reviewSvc.LiveConfigHash() == audit.EffectiveConfigHash &&
			d.reviewSvc.LiveGlobalPromotion().CoreMembership == config.PromotionSemiAuto {
			sawCandidateDuringAudit = true
		}
		return injectedErr
	}
	defer func() { d.commitConfigAuditHook = nil }()

	_, reloadErr := d.ConfigReload(ctx, model.NewRequestID().String(), config.ReloadSourceCli)
	if reloadErr == nil || !strings.Contains(reloadErr.Error(), injectedErr.Error()) {
		t.Fatalf("ConfigReload(rollback) err = %v, want %q", reloadErr, injectedErr)
	}
	if !sawCandidateDuringAudit {
		t.Fatal("expected applyLiveConfig(candidate) to update all 3 services before CommitAudit")
	}
	assertV1("after CommitAudit rollback")

	hook := dialTestIPC(t, d, ipc.ClientHook, 2*time.Second)
	sidA, sidB := "01950000-0000-7000-8000-000000000020", "01950000-0000-7000-8000-000000000021"
	if mustObserveSource(t, hook, sidA, writeDaemonCodexRollout(t, env.home, sidA, wsA), wsA) {
		t.Fatal("post-rollback excluded wsA unexpectedly changed")
	}
	if !mustObserveSource(t, hook, sidB, writeDaemonCodexRollout(t, env.home, sidB, wsB), wsB) {
		t.Fatal("post-rollback allowed wsB expected changed=true")
	}
	if jobB, ok := lookupSessionImportJob(t, d.store, sidB); !ok || jobB.ConfigHash != hashV1 {
		t.Fatalf("post-rollback jobB ok=%v job=%+v, want hash %x", ok, jobB, hashV1)
	}
}
