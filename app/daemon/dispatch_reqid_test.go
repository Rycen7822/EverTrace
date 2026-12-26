//go:build linux

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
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

