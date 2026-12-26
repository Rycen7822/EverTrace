//go:build linux

package work_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func TestSessionEpisodes224KiBPageCapOrderingAndPurgeExclusion(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st := memtest.OpenWriter(t, env.DataDir)

	ctx := context.Background()
	repoKeep, repoPurge := model.NewRepositoryID(), model.NewRepositoryID()
	wtKeep := model.NewWorktreeID()
	taskID, wsID := model.NewTaskID(), model.NewWorkstreamID()
	sessionID := "sess-ep-224k"

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		bigPad := strings.Repeat("x", 85*1024)
		rKeep, wKeep := repoKeep.String(), wtKeep.String()
		for _, wm := range []int64{10, 20, 30, 40} {
			epID := model.NewWorkEpisodeID().String()
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: model.NewRevisionID().String(), EpisodeID: epID, IsCurrent: true,
				TaskID: taskID.String(), WorkstreamID: wsID.String(), RepositoryID: &rKeep, WorktreeID: &wKeep,
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: wm, SemanticWatermark: wm,
				OccurredAtUS: wm * 1_000, IngestedAtUS: wm * 1_000,
				PayloadJSON: fmt.Sprintf(`{"pad":%q,"wm":%d}`, bigPad, wm),
			}, sessionID); err != nil {
				return err
			}
			for _, dWM := range []int64{wm, wm - 5} {
				epIDCopy := epID
				if err := tx.UpsertSemanticDigest(store.SemanticDigest{
					SemanticDigestID: model.NewSemanticDigestID().String(), EpisodeID: &epIDCopy,
					Status: "llm_enriched", TriggerKind: "episode_finalization",
					FromWatermark: dWM - 4, ToWatermark: dWM, RepositoryID: &rKeep,
					CreatedAtUS: dWM * 100, OccurredAtUS: dWM * 100, IngestedAtUS: dWM * 100,
					PayloadJSON: `{"ok":true}`,
				}); err != nil {
					return err
				}
			}
		}
		rPurge := repoPurge.String()
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(), IsCurrent: true,
			TaskID: taskID.String(), WorkstreamID: wsID.String(), RepositoryID: &rPurge,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 50, SemanticWatermark: 50,
			OccurredAtUS: 50_000, IngestedAtUS: 50_000, PayloadJSON: `{"purged":true}`,
		}, sessionID)
	}); err != nil {
		t.Fatalf("seed 224KiB episodes: %v", err)
	}

	if _, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID: repoPurge.String(), RecordedAtUS: 90_000,
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		desc1, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		if err != nil {
			return err
		}
		if len(desc1.Items) != 2 || !desc1.HasMore || desc1.NextCursor == nil ||
			desc1.PageBytes > store.SessionEpisodesMaxPageBytes {
			t.Fatalf("DESC page 1 cap mismatch: items=%d hasMore=%v bytes=%d", len(desc1.Items), desc1.HasMore, desc1.PageBytes)
		}
		if desc1.Items[0].Episode.SourceWatermark != 40 || desc1.Items[1].Episode.SourceWatermark != 30 {
			t.Fatalf("DESC page 1 order mismatch: [%d, %d]", desc1.Items[0].Episode.SourceWatermark, desc1.Items[1].Episode.SourceWatermark)
		}
		digs := desc1.Items[0].Digests
		if len(digs) != 2 || digs[0].ToWatermark >= digs[1].ToWatermark {
			t.Fatalf("per-episode digests not sorted ASC: %+v", digs)
		}

		desc2, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID: sessionID, Descending: true, After: desc1.NextCursor, Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(desc2.Items) != 2 || desc2.HasMore ||
			desc2.Items[0].Episode.SourceWatermark != 20 || desc2.Items[1].Episode.SourceWatermark != 10 {
			t.Fatalf("DESC page 2 mismatch: items=%d hasMore=%v", len(desc2.Items), desc2.HasMore)
		}

		asc1, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionID, Descending: false, Limit: 10})
		if err != nil {
			return err
		}
		if len(asc1.Items) != 2 || !asc1.HasMore ||
			asc1.Items[0].Episode.SourceWatermark != 10 || asc1.Items[1].Episode.SourceWatermark != 20 {
			t.Fatalf("ASC page 1 mismatch: items=%d hasMore=%v", len(asc1.Items), asc1.HasMore)
		}
		asc2, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID: sessionID, Descending: false, After: asc1.NextCursor, Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(asc2.Items) != 2 || asc2.HasMore ||
			asc2.Items[0].Episode.SourceWatermark != 30 || asc2.Items[1].Episode.SourceWatermark != 40 {
			t.Fatalf("ASC page 2 mismatch: items=%d hasMore=%v", len(asc2.Items), asc2.HasMore)
		}
		return nil
	}); err != nil {
		t.Fatalf("ListSessionEpisodes assertions: %v", err)
	}
}
