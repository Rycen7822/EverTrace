//go:build linux

package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/hosts/recovery"
	"evertrace/storage/store"
)

func TestDaemonCrossActionRequestIDCollisionDeepDreamNoSideEffects(t *testing.T) {
	ctx := context.Background()
	extraTOML := "\n[llm]\nenabled = true\nbase_url = \"http://127.0.0.1:1/v1\"\ntimeout = \"1s\"\n"
	env := newTestDaemonEnv(t, extraTOML)

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	repoDir := filepath.Join(env.root, "dream-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       repoID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       101,
				CurrentPath:        repoDir,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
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
				CurrentPath:      &repoDir,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			t.Fatalf("seed repo/worktree: %v", err)
		}
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{})
	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	countDreamJobs := func() int {
		t.Helper()
		var cnt int
		if err := d.Store().WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM jobs WHERE kind = 'deep_dream_v1'`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if stmt.Step() {
				cnt = int(stmt.ColumnInt64(0))
			}
			return stmt.Err()
		}); err != nil {
			t.Fatalf("count deep_dream_v1 jobs: %v", err)
		}
		return cnt
	}

	sharedReqID := model.NewRequestID()
	reloadResp, err := cli.Call(ctx, sharedReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil || reloadResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("initial ConfigReload: resp=%+v err=%v", reloadResp, err)
	}

	for _, targetRepo := range []*model.RepositoryID{nil, &repoID} {
		_, err = cli.Call(ctx, sharedReqID, ipc.Command{
			Kind:             ipc.CommandTriggerDeepDream,
			TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: targetRepo},
		})
		if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
			t.Fatalf("TriggerDeepDream(repo=%v) reusing config_reload reqID: err=%v, want conflict", targetRepo, err)
		}
		if got := countDreamJobs(); got != 0 {
			t.Fatalf("expected 0 queued deep_dream_v1 jobs after cross-action conflict, got %d", got)
		}
	}

	persistErr := d.persistAuditReplay(
		ctx, sharedReqID.String(), "cli_admin", "trigger_deep_dream", "deep_dream", repoID.String(),
		ipc.DeepDreamTriggerResponse{
			Status:              ipc.DeepDreamQueued,
			QueuedJobIDs:        codec.NonNilSlice[model.JobID]{},
			SkippedRepositories: 0,
		},
	)
	if code, ok := ipc.ErrorCodeOf(persistErr); !ok || code != model.ErrorConflict {
		t.Fatalf("persistAuditReplay(deep_dream) conflict err=%v, want model.ErrorConflict", persistErr)
	}

	freshReqID := model.NewRequestID()
	ddResp, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &repoID},
	})
	if err != nil || ddResp.DeepDreamTriggered == nil ||
		ddResp.DeepDreamTriggered.Status != ipc.DeepDreamQueued ||
		len(ddResp.DeepDreamTriggered.QueuedJobIDs) != 1 {
		t.Fatalf("TriggerDeepDream fresh reqID: resp=%+v err=%v", ddResp, err)
	}
	if got := countDreamJobs(); got != 1 {
		t.Fatalf("expected 1 deep_dream_v1 job after fresh trigger, got %d", got)
	}
	ddReplay, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &repoID},
	})
	if err != nil || ddReplay.DeepDreamTriggered == nil ||
		ddReplay.DeepDreamTriggered.Status != ipc.DeepDreamQueued ||
		len(ddReplay.DeepDreamTriggered.QueuedJobIDs) != 1 ||
		ddReplay.DeepDreamTriggered.QueuedJobIDs[0] != ddResp.DeepDreamTriggered.QueuedJobIDs[0] {
		t.Fatalf("TriggerDeepDream replay mismatch: resp=%+v err=%v", ddReplay, err)
	}
}

func TestDaemonCrossActionRequestIDCollisionRecoveryNoDiskMutation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}

	ctx := context.Background()
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = false\n")
	repoDir := filepath.Join(env.root, "rec-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-q")
	targetFile := filepath.Join(repoDir, "hello.txt")
	const origContent = "line1\nline2\n"
	const modifiedContent = "line1\nline2-modified\n"
	if err := os.WriteFile(targetFile, []byte(origContent), 0o600); err != nil {
		t.Fatalf("write initial hello.txt: %v", err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-q", "-m", "init")
	if err := os.WriteFile(targetFile, []byte(modifiedContent), 0o600); err != nil {
		t.Fatalf("modify hello.txt: %v", err)
	}

	var gitStat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(repoDir, ".git"), &gitStat); err != nil {
		t.Fatalf("lstat .git: %v", err)
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		nowUS := time.Now().UnixMicro()
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       repoID.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       int64(gitStat.Dev),
				CommonDirIno:       int64(gitStat.Ino),
				CurrentPath:        repoDir,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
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
				CurrentPath:      &repoDir,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{}`,
			})
		}); err != nil {
			t.Fatalf("seed repo/worktree: %v", err)
		}
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{
		RecoveryAdapterManifestID: "manifest-reqid-rec-test",
	})

	barReqID := model.NewRecoveryCaptureRequestID()
	pendingBid := model.NewRecoveryBundleID()
	if err := d.Store().WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:     pendingBid.String(),
			RequestID:    barReqID.String(),
			RepositoryID: repoID.String(),
			WorktreeID:   wtID.String(),
			Status:       string(recovery.StatusPending),
			CreatedAtUS:  time.Now().UnixMicro(),
			MetadataJSON: `{"adapter_manifest_id":"manifest-reqid-rec-test","destructive_class":"git_reset_hard","command_digest":"cmd-reqid"}`,
		})
	}); err != nil {
		t.Fatalf("seed pending recovery bundle: %v", err)
	}

	hook, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientHook, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect hook: %v", err)
	}
	defer hook.Close()

	term, err := hook.RequestRecoveryBarrier(ctx, ipc.RecoveryBarrierLocator{
		SpoolRecordID:            "spool-reqid-rec",
		RecoveryCaptureRequestID: barReqID,
		PendingRevisionID:        model.NewRevisionID(),
	})
	if err != nil || term.Status != ipc.RecoveryRequestComplete || term.RecoveryBundleID == nil {
		t.Fatalf("RequestRecoveryBarrier: term=%+v err=%v", term, err)
	}

	runGit("checkout", "--", "hello.txt")

	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 5*time.Second)
	if err != nil {
		t.Fatalf("Connect cli: %v", err)
	}
	defer cli.Close()

	sharedReqID := model.NewRequestID()
	reloadResp, err := cli.Call(ctx, sharedReqID, ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || reloadResp.ConfigReload == nil || reloadResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("initial ConfigReload: resp=%+v err=%v", reloadResp, err)
	}

	_, err = cli.Call(ctx, sharedReqID, ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationPatch,
		},
	})
	if code, ok := ipc.ErrorCodeOf(err); !ok || code != model.ErrorConflict {
		t.Fatalf("RequestRecovery reusing config_reload reqID: err=%v, want conflict", err)
	}
	diskBytes, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read hello.txt after conflict: %v", err)
	}
	if string(diskBytes) != origContent {
		t.Fatalf("hello.txt mutated despite cross-action request_id conflict: got %q, want %q", string(diskBytes), origContent)
	}

	appID := model.NewRecoveryApplicationID()
	status := ipc.RecoveryApplicationApplied
	targetKey := term.RecoveryBundleID.String() + "|" + wtID.String() + "|" + string(ipc.RecoveryApplicationPatch)
	persistErr := d.persistAuditReplay(
		ctx, sharedReqID.String(), "cli_admin", "request_recovery", "recovery_bundle", targetKey,
		ipc.RecoveryActionResponse{
			RecoveryApplicationID: &appID,
			ApplicationStatus:     &status,
		},
	)
	if code, ok := ipc.ErrorCodeOf(persistErr); !ok || code != model.ErrorConflict {
		t.Fatalf("persistAuditReplay(recovery) conflict err=%v, want model.ErrorConflict", persistErr)
	}

	freshReqID := model.NewRequestID()
	applyResp, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationPatch,
		},
	})
	if err != nil || applyResp.RecoveryAction == nil ||
		applyResp.RecoveryAction.ApplicationStatus == nil ||
		*applyResp.RecoveryAction.ApplicationStatus != ipc.RecoveryApplicationApplied {
		t.Fatalf("fresh RequestRecovery: resp=%+v err=%v", applyResp, err)
	}
	restored, err := os.ReadFile(targetFile)
	if err != nil || string(restored) != modifiedContent {
		t.Fatalf("restored hello.txt = %q, want %q (err=%v)", string(restored), modifiedContent, err)
	}
	replayResp, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind: ipc.CommandRequestRecovery,
		RequestRecovery: &ipc.RequestRecoveryCommand{
			RecoveryBundleID:         *term.RecoveryBundleID,
			TargetWorktreeInstanceID: wtID,
			ApplicationKind:          ipc.RecoveryApplicationPatch,
		},
	})
	if err != nil || replayResp.RecoveryAction == nil || !replayResp.RecoveryAction.Replayed {
		t.Fatalf("RequestRecovery replay expected Replayed=true, got %+v err=%v", replayResp, err)
	}
}
