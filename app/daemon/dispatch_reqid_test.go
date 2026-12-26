//go:build linux

package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func TestDaemonCrossActionRequestIDCollisionDeepDreamNoSideEffects(t *testing.T) {
	ctx := context.Background()
	env := newTestDaemonEnv(t, "\n[llm]\nenabled = true\nbase_url = \"http://127.0.0.1:1/v1\"\ntimeout = \"1s\"\n")

	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	repoDir := filepath.Join(env.root, "dream-repo")
	mustMkdirs(t, repoDir)
	{
		st, err := store.OpenWriter(env.dataDir)
		if err != nil {
			t.Fatalf("pre-open store: %v", err)
		}
		nowUS := time.Now().UnixMicro()
		memtest.SeedRepository(t, st, repoID, repoDir, 101, nowUS)
		memtest.SeedWorktree(t, st, wtID, repoID, repoDir, nowUS)
		_ = st.Close()
	}

	d, _, _ := startTestDaemon(t, env, Options{})
	cli := dialTestIPC(t, d, ipc.ClientCLI, 5*time.Second)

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
	if resp, err := cli.Call(ctx, sharedReqID, ipc.Command{Kind: ipc.CommandConfigReload}); err != nil ||
		resp.ConfigReload == nil || resp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("initial ConfigReload: resp=%+v err=%v", resp, err)
	}

	for _, targetRepo := range []*model.RepositoryID{nil, &repoID} {
		_, err := cli.Call(ctx, sharedReqID, ipc.Command{
			Kind:             ipc.CommandTriggerDeepDream,
			TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: targetRepo},
		})
		assertIPCErrorCode(t, err, model.ErrorConflict)
		if got := countDreamJobs(); got != 0 {
			t.Fatalf("expected 0 queued deep_dream_v1 jobs after cross-action conflict, got %d", got)
		}
	}

	persistErr := d.persistAuditReplay(
		ctx, sharedReqID.String(), "cli_admin", "trigger_deep_dream", "deep_dream", repoID.String(),
		ipc.DeepDreamTriggerResponse{Status: ipc.DeepDreamQueued, QueuedJobIDs: codec.NonNilSlice[model.JobID]{}},
	)
	assertIPCErrorCode(t, persistErr, model.ErrorConflict)

	freshReqID := model.NewRequestID()
	ddResp, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &repoID},
	})
	if err != nil || ddResp.DeepDreamTriggered == nil || ddResp.DeepDreamTriggered.Status != ipc.DeepDreamQueued ||
		len(ddResp.DeepDreamTriggered.QueuedJobIDs) != 1 || countDreamJobs() != 1 {
		t.Fatalf("TriggerDeepDream fresh reqID: resp=%+v err=%v jobs=%d", ddResp, err, countDreamJobs())
	}
	ddReplay, err := cli.Call(ctx, freshReqID, ipc.Command{
		Kind:             ipc.CommandTriggerDeepDream,
		TriggerDeepDream: &ipc.TriggerDeepDreamCommand{RepositoryID: &repoID},
	})
	if err != nil || ddReplay.DeepDreamTriggered == nil || ddReplay.DeepDreamTriggered.Status != ipc.DeepDreamQueued ||
		len(ddReplay.DeepDreamTriggered.QueuedJobIDs) != 1 || ddReplay.DeepDreamTriggered.QueuedJobIDs[0] != ddResp.DeepDreamTriggered.QueuedJobIDs[0] {
		t.Fatalf("TriggerDeepDream replay mismatch: resp=%+v err=%v", ddReplay, err)
	}
}
