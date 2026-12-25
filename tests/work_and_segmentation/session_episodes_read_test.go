//go:build linux

package work_and_segmentation_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestSessionEpisodesDescendingToggleCursor224KiBCapLegacyFallbackAndSuppression(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	repoKeep := model.NewRepositoryID()
	repoPurge := model.NewRepositoryID()
	wtKeep := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	sessionID := "sess-ep-read"
	sourceInstID := "si:legacy-fallback"
	hashToForget := strings.Repeat("f", 64)

	var epIDs [4]string
	for i := range epIDs {
		epIDs[i] = model.NewWorkEpisodeID().String()
	}
	atomToForget := model.NewAtomID().String()
	atomToForgetRev := model.NewRevisionID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Seed 4 episodes with watermarks 10, 20, 30, 40 (~85 KiB payload each -> > 224 KiB for 3 cards!).
		bigPad := strings.Repeat("x", 85*1024)
		for i, wm := range []int64{10, 20, 30, 40} {
			rStr := repoKeep.String()
			wStr := wtKeep.String()
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID:        model.NewRevisionID().String(),
				EpisodeID:         epIDs[i],
				IsCurrent:         true,
				TaskID:            taskID.String(),
				WorkstreamID:      wsID.String(),
				RepositoryID:      &rStr,
				WorktreeID:        &wStr,
				LifecycleStatus:   "closed",
				BoundaryStatus:    "confirmed",
				SourceWatermark:   wm,
				SemanticWatermark: wm,
				OccurredAtUS:      wm * 1_000,
				IngestedAtUS:      wm * 1_000,
				PayloadJSON:       fmt.Sprintf(`{"pad":%q,"wm":%d}`, bigPad, wm),
			}, sessionID); err != nil {
				return err
			}
			// Attach 2 per-episode digests out of insertion order to verify ASC watermark sorting.
			for _, dWM := range []int64{wm, wm - 5} {
				epIDCopy := epIDs[i]
				if err := tx.UpsertSemanticDigest(store.SemanticDigest{
					SemanticDigestID: model.NewSemanticDigestID().String(),
					EpisodeID:        &epIDCopy,
					Status:           "llm_enriched",
					TriggerKind:      "episode_finalization",
					FromWatermark:    dWM - 4,
					ToWatermark:      dWM,
					RepositoryID:     &rStr,
					CreatedAtUS:      dWM * 100,
					OccurredAtUS:     dWM * 100,
					IngestedAtUS:     dWM * 100,
					PayloadJSON:      `{"ok":true}`,
				}); err != nil {
					return err
				}
			}
		}

		// Seed a 5th episode in repoPurge (will be hidden after PurgeRepository!).
		rPurge := repoPurge.String()
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        model.NewRevisionID().String(),
			EpisodeID:         model.NewWorkEpisodeID().String(),
			IsCurrent:         true,
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rPurge,
			LifecycleStatus:   "closed",
			BoundaryStatus:    "confirmed",
			SourceWatermark:   50,
			SemanticWatermark: 50,
			OccurredAtUS:      50_000,
			IngestedAtUS:      50_000,
			PayloadJSON:       `{"purged":true}`,
		}, sessionID); err != nil {
			return err
		}

		// Seed 2 legacy source-level digests (episode_id IS NULL).
		for _, wm := range []int64{100, 200} {
			rStr := repoKeep.String()
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: model.NewSemanticDigestID().String(),
				EpisodeID:        nil,
				SourceInstanceID: &sourceInstID,
				Status:           "llm_enriched",
				TriggerKind:      "source_messages",
				FromWatermark:    wm,
				ToWatermark:      wm + 10,
				RepositoryID:     &rStr,
				CreatedAtUS:      wm * 100,
				OccurredAtUS:     wm * 100,
				IngestedAtUS:     wm * 100,
				PayloadJSON:      `{"legacy":true}`,
			}); err != nil {
				return err
			}
		}

		// Seed 2 uncut source records above max watermark (seq 60 normal, seq 61 with suppressionHash linked to atomToForget).
		insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, sourceInstID, "r1",
			60, 60_000, 60_000, &repoKeep, &wtKeep, model.ObservationRoleMessage, codexUserJSON("pending normal"), nil, nil)
		obsForgotten := insertSourceRec(t, tx, model.EvidenceSourceCodexSessionJSONL, sessionID, sourceInstID, "r1",
			61, 61_000, 61_000, &repoKeep, &wtKeep, model.ObservationRoleMessage, codexUserJSON("pending will be forgotten"), nil, &hashToForget)

		// Atom linked to obsForgotten so ForgetObject adds hashToForget to suppression_hashes.
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomToForgetRev, AtomID: atomToForget, IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "forget source obs",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRelation(store.Relation{
			RelationKind: "atom_from_source_observation",
			SourceID:     atomToForgetRev,
			TargetID:     obsForgotten.String(),
		})
	}); err != nil {
		t.Fatalf("seed SessionEpisodes fixture: %v", err)
	}

	// Purge repoPurge so its watermark-50 episode MUST be hidden from ListSessionEpisodes!
	if _, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID: repoPurge.String(),
		RecordedAtUS: 90_000,
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	// 1. Default Descending (newest-first) enforces 224 KiB byte cap (2 * ~85 KiB = ~170 KiB <= 224 KiB;
	//    3rd card would exceed 224 KiB so page 1 returns 2 cards with HasMore=true and NextCursor!).
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page1, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:        sessionID,
			SourceInstanceID: sourceInstID,
			Descending:       true,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		if len(page1.Items) != 2 || !page1.HasMore || page1.NextCursor == nil {
			t.Fatalf("DESC page 1 expected 2 items (224 KiB cap) + HasMore=true, got items=%d hasMore=%v bytes=%d",
				len(page1.Items), page1.HasMore, page1.PageBytes)
		}
		if page1.PageBytes > store.SessionEpisodesMaxPageBytes {
			t.Fatalf("pageBytes=%d exceeded 224 KiB cap %d", page1.PageBytes, store.SessionEpisodesMaxPageBytes)
		}
		if page1.Items[0].Episode.SourceWatermark != 40 || page1.Items[1].Episode.SourceWatermark != 30 {
			t.Fatalf("DESC ordering wrong: got [%d, %d], want [40, 30]",
				page1.Items[0].Episode.SourceWatermark, page1.Items[1].Episode.SourceWatermark)
		}
		// Per-episode digests MUST be sorted ASC by from_watermark even on DESC page!
		digs := page1.Items[0].Digests
		if len(digs) != 2 || digs[0].ToWatermark >= digs[1].ToWatermark {
			t.Fatalf("per-episode digests not sorted ASC: %+v", digs)
		}
		// Legacy source digests returned in DESC order matching query direction.
		if len(page1.LegacyDigests) != 2 || page1.LegacyDigests[0].FromWatermark != 200 || page1.LegacyDigests[1].FromWatermark != 100 {
			t.Fatalf("DESC legacy digests mismatch: %+v", page1.LegacyDigests)
		}
		// PendingUncutCount = 2 before forgetting (seq 60 and seq 61).
		if page1.PendingUncutCount != 2 {
			t.Fatalf("PendingUncutCount before forget = %d, want 2", page1.PendingUncutCount)
		}

		// Page 2 using NextCursor returns remaining [20, 10] with HasMore=false.
		page2, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:  sessionID,
			Descending: true,
			After:      page1.NextCursor,
			Limit:      10,
		})
		if err != nil {
			return err
		}
		if len(page2.Items) != 2 || page2.HasMore || page2.Items[0].Episode.SourceWatermark != 20 || page2.Items[1].Episode.SourceWatermark != 10 {
			t.Fatalf("DESC page 2 mismatch: items=%d hasMore=%v wms=[%v]", len(page2.Items), page2.HasMore, page2.Items)
		}

		// 2. Ascending toggle (`Descending: false`) paginates [10, 20] -> [30, 40] and orders legacy digests ASC!
		asc1, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:        sessionID,
			SourceInstanceID: sourceInstID,
			Descending:       false,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		if len(asc1.Items) != 2 || !asc1.HasMore || asc1.Items[0].Episode.SourceWatermark != 10 || asc1.Items[1].Episode.SourceWatermark != 20 {
			t.Fatalf("ASC page 1 mismatch: items=%d hasMore=%v", len(asc1.Items), asc1.HasMore)
		}
		if len(asc1.LegacyDigests) != 2 || asc1.LegacyDigests[0].FromWatermark != 100 || asc1.LegacyDigests[1].FromWatermark != 200 {
			t.Fatalf("ASC legacy digests mismatch: %+v", asc1.LegacyDigests)
		}
		asc2, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:  sessionID,
			Descending: false,
			After:      asc1.NextCursor,
			Limit:      10,
		})
		if err != nil {
			return err
		}
		if len(asc2.Items) != 2 || asc2.HasMore || asc2.Items[0].Episode.SourceWatermark != 30 || asc2.Items[1].Episode.SourceWatermark != 40 {
			t.Fatalf("ASC page 2 mismatch: items=%d hasMore=%v", len(asc2.Items), asc2.HasMore)
		}
		return nil
	}); err != nil {
		t.Fatalf("ListSessionEpisodes read assertions: %v", err)
	}

	// 3. Forgetting atomToForget suppresses obsForgotten -> PendingUncutCount drops from 2 to 1!
	h := strings.Repeat("1", 64)
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: "atom",
		TargetID:   atomToForget,
		Guards: model.ObjectDeletionGuards{
			SemanticKindHash: h, CanonicalPayloadHash: h, ScopeIdentityHash: h, SourceDerivationGuardHash: h,
		},
		RecordedAtUS: 95_000,
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:  sessionID,
			Descending: true,
			Limit:      2,
		})
		if err != nil {
			return err
		}
		if page.PendingUncutCount != 1 {
			t.Fatalf("PendingUncutCount after forgetting obs = %d, want 1", page.PendingUncutCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify post-forget PendingUncutCount: %v", err)
	}
}
