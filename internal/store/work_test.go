package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"evertrace/internal/model"
)

func TestListSessionEpisodesSuppressesForgottenObservationsAndPagination(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		sessHide      = "sess-ep-hide"
		srcInstHide   = "session-rollout:sess-ep-hide:live"
		sessMixed     = "sess-ep-mixed"
		srcInstMixed  = "session-rollout:sess-ep-mixed:live"
		taskID        = "task:019d0000-0000-7000-8000-000000000701"
		wsID          = "ws:019d0000-0000-7000-8000-000000000702"
		repoID        = "repo:019d0000-0000-7000-8000-000000000703"
		wtID          = "wt:019d0000-0000-7000-8000-000000000704"
		atomForgetID  = "atom:019d0000-0000-7000-8000-000000000705"
		atomForgetRev = "019d0000-0000-7000-8000-000000000706"
	)

	obsHide := "obs:" + strings.Repeat("a", 64)
	recHide := "src:" + strings.Repeat("a", 64)
	supHide := strings.Repeat("a", 64)

	obsUncut := "obs:" + strings.Repeat("b", 64)
	recUncut := "src:" + strings.Repeat("b", 64)
	supUncut := strings.Repeat("b", 64)

	obsLeg := "obs:" + strings.Repeat("c", 64)
	recLeg := "src:" + strings.Repeat("c", 64)
	supLeg := strings.Repeat("c", 64)

	obsKeep1 := "obs:" + strings.Repeat("d", 64)
	recKeep1 := "src:" + strings.Repeat("d", 64)
	supKeep1 := strings.Repeat("d", 64)

	obsKeep2 := "obs:" + strings.Repeat("e", 64)
	recKeep2 := "src:" + strings.Repeat("e", 64)
	supKeep2 := strings.Repeat("e", 64)

	obsUncutKeep := "obs:" + strings.Repeat("f", 64)
	recUncutKeep := "src:" + strings.Repeat("f", 64)

	epHideID := "ep:019d0000-0000-7000-8000-000000000710"
	epHideRev := "019d0000-0000-7000-8000-000000000711"
	dgHideID := "sdig:019d0000-0000-7000-8000-000000000712"
	legHideID := "sdig:019d0000-0000-7000-8000-000000000713"

	epMixHideTopID := "ep:019d0000-0000-7000-8000-000000000720"
	epMixKeep2ID := "ep:019d0000-0000-7000-8000-000000000721"
	epMixHideMidID := "ep:019d0000-0000-7000-8000-000000000722"
	epMixKeep1ID := "ep:019d0000-0000-7000-8000-000000000723"
	epMixHideBotID := "ep:019d0000-0000-7000-8000-000000000724"
	epMixSupersededID := "ep:019d0000-0000-7000-8000-000000000725"

	dgMixKeep2ID := "sdig:019d0000-0000-7000-8000-000000000730"
	dgMixHideReceiptID := "sdig:019d0000-0000-7000-8000-000000000731"
	dgMixRejectedID := "sdig:019d0000-0000-7000-8000-000000000732"
	dgMixKeep1ID := "sdig:019d0000-0000-7000-8000-000000000733"
	legMixHideID := "sdig:019d0000-0000-7000-8000-000000000734"
	legMixKeepID := "sdig:019d0000-0000-7000-8000-000000000735"

	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(b)
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		// Seed source records for sess-ep-hide and sess-ep-mixed.
		srcRecs := []SourceRecord{
			{
				SourceObservationID: obsHide, SourceReceiptID: recHide,
				SourceInstanceID: srcInstHide, SourceRevision: "rev-1", SourceRecordIdentity: "rec-hide",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:hide",
				EventTimeUS: 1000, RecordedAtUS: 1000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supHide), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsUncut, SourceReceiptID: recUncut,
				SourceInstanceID: srcInstHide, SourceRevision: "rev-1", SourceRecordIdentity: "rec-uncut",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 25, CasRef: "cas:uncut",
				EventTimeUS: 2000, RecordedAtUS: 2000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supUncut), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsLeg, SourceReceiptID: recLeg,
				SourceInstanceID: srcInstHide, SourceRevision: "rev-1", SourceRecordIdentity: "rec-leg",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 2, CasRef: "cas:leg",
				EventTimeUS: 3000, RecordedAtUS: 3000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supLeg), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsKeep1, SourceReceiptID: recKeep1,
				SourceInstanceID: srcInstMixed, SourceRevision: "rev-1", SourceRecordIdentity: "rec-keep1",
				SourceSessionRef: sessMixed, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 10, CasRef: "cas:keep1",
				EventTimeUS: 4000, RecordedAtUS: 4000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supKeep1), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsKeep2, SourceReceiptID: recKeep2,
				SourceInstanceID: srcInstMixed, SourceRevision: "rev-1", SourceRecordIdentity: "rec-keep2",
				SourceSessionRef: sessMixed, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 30, CasRef: "cas:keep2",
				EventTimeUS: 5000, RecordedAtUS: 5000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supKeep2), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsUncutKeep, SourceReceiptID: recUncutKeep,
				SourceInstanceID: srcInstMixed, SourceRevision: "rev-1", SourceRecordIdentity: "rec-uncut-keep",
				SourceSessionRef: sessMixed, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 51, CasRef: "cas:uncut-keep",
				EventTimeUS: 6000, RecordedAtUS: 6000, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			// Suppressed uncut record inside sess-ep-mixed (shares supUncut) must also be excluded from pending_uncut_count.
			{
				SourceObservationID: "obs:" + strings.Repeat("1", 64), SourceReceiptID: "src:" + strings.Repeat("1", 64),
				SourceInstanceID: srcInstMixed, SourceRevision: "rev-1", SourceRecordIdentity: "rec-uncut-mix-hide",
				SourceSessionRef: sessMixed, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 50, CasRef: "cas:uncut-mix-hide",
				EventTimeUS: 5500, RecordedAtUS: 5500, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				SuppressionRefHash: strPtr(supUncut), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
		}
		for _, rec := range srcRecs {
			if err := tx.UpsertSourceRecord(rec); err != nil {
				return err
			}
		}

		// Session 1: sess-ep-hide (exact #601 reproducer).
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: epHideRev, EpisodeID: epHideID, IsCurrent: true,
			TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, SemanticWatermark: 10, OccurredAtUS: 1000, IngestedAtUS: 1000,
			PayloadJSON: mustJSON(map[string]any{
				"episode_id":              epHideID,
				"revision_id":             epHideRev,
				"source_observation_refs": []string{obsHide},
			}),
		}, sessHide); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: dgHideID, EpisodeID: strPtr(epHideID),
			Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: 1, ToWatermark: 10, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
			CreatedAtUS: 1100, OccurredAtUS: 1100, IngestedAtUS: 1100,
			PayloadJSON: mustJSON(map[string]any{
				"semantic_digest_id":   dgHideID,
				"episode_id":           epHideID,
				"selected_direct_refs": []string{obsHide},
			}),
		}); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: legHideID, EpisodeID: nil, SourceInstanceID: strPtr(srcInstHide),
			Status: "llm_enriched", TriggerKind: "source_messages",
			FromWatermark: 0, ToWatermark: 2, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
			CreatedAtUS: 1200, OccurredAtUS: 1200, IngestedAtUS: 1200,
			PayloadJSON: mustJSON(map[string]any{
				"semantic_digest_id":   legHideID,
				"selected_direct_refs": []string{obsLeg},
			}),
		}); err != nil {
			return err
		}

		// Session 2: sess-ep-mixed (interleaved suppressed & visible episodes + receipt-cited digest + pagination check).
		for _, spec := range []struct {
			id, rev, life string
			wm            int64
			obsRefs       []string
		}{
			{epMixHideTopID, "019d0000-0000-7000-8000-000000000801", "closed", 40, []string{obsHide}},
			{epMixKeep2ID, "019d0000-0000-7000-8000-000000000802", "closed", 30, []string{obsKeep2}},
			{epMixHideMidID, "019d0000-0000-7000-8000-000000000803", "closed", 20, []string{obsKeep1, obsHide}},
			{epMixKeep1ID, "019d0000-0000-7000-8000-000000000804", "closed", 10, []string{obsKeep1}},
			{epMixHideBotID, "019d0000-0000-7000-8000-000000000805", "closed", 5, []string{obsHide}},
			{epMixSupersededID, "019d0000-0000-7000-8000-000000000806", "superseded", 15, []string{obsKeep1}},
		} {
			if err := tx.UpsertWorkEpisode(WorkEpisode{
				RevisionID: spec.rev, EpisodeID: spec.id, IsCurrent: true,
				TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID), WorktreeID: strPtr(wtID),
				LifecycleStatus: spec.life, BoundaryStatus: "confirmed",
				SourceWatermark: spec.wm, SemanticWatermark: spec.wm,
				OccurredAtUS: spec.wm * 1000, IngestedAtUS: spec.wm * 1000,
				PayloadJSON: mustJSON(map[string]any{
					"episode_id":              spec.id,
					"revision_id":             spec.rev,
					"source_observation_refs": spec.obsRefs,
				}),
			}, sessMixed); err != nil {
				return err
			}
		}

		// Digests on epMixKeep2: 1 visible (obsKeep2), 1 suppressed via source_receipt_id (recHide), 1 rejected_invalid.
		for _, dg := range []SemanticDigest{
			{
				SemanticDigestID: dgMixKeep2ID, EpisodeID: strPtr(epMixKeep2ID),
				Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 21, ToWatermark: 30, RepositoryID: strPtr(repoID),
				CreatedAtUS: 3000, OccurredAtUS: 3000, IngestedAtUS: 3000,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": dgMixKeep2ID, "selected_direct_refs": []string{obsKeep2}}),
			},
			{
				SemanticDigestID: dgMixHideReceiptID, EpisodeID: strPtr(epMixKeep2ID),
				Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 25, ToWatermark: 30, RepositoryID: strPtr(repoID),
				CreatedAtUS: 3100, OccurredAtUS: 3100, IngestedAtUS: 3100,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": dgMixHideReceiptID, "selected_direct_refs": []string{recHide}}),
			},
			{
				SemanticDigestID: dgMixRejectedID, EpisodeID: strPtr(epMixKeep2ID),
				Status: "rejected_invalid", TriggerKind: "episode_finalization",
				FromWatermark: 28, ToWatermark: 30, RepositoryID: strPtr(repoID),
				CreatedAtUS: 3200, OccurredAtUS: 3200, IngestedAtUS: 3200,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": dgMixRejectedID, "selected_direct_refs": []string{obsKeep2}}),
			},
			{
				SemanticDigestID: dgMixKeep1ID, EpisodeID: strPtr(epMixKeep1ID),
				Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 1, ToWatermark: 10, RepositoryID: strPtr(repoID),
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": dgMixKeep1ID, "selected_direct_refs": []string{obsKeep1}}),
			},
			{
				SemanticDigestID: legMixHideID, EpisodeID: nil, SourceInstanceID: strPtr(srcInstMixed),
				Status: "llm_enriched", TriggerKind: "source_messages",
				FromWatermark: 2, ToWatermark: 3, RepositoryID: strPtr(repoID),
				CreatedAtUS: 2000, OccurredAtUS: 2000, IngestedAtUS: 2000,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": legMixHideID, "selected_direct_refs": []string{obsLeg}}),
			},
			{
				SemanticDigestID: legMixKeepID, EpisodeID: nil, SourceInstanceID: strPtr(srcInstMixed),
				Status: "llm_enriched", TriggerKind: "source_messages",
				FromWatermark: 1, ToWatermark: 2, RepositoryID: strPtr(repoID),
				CreatedAtUS: 1500, OccurredAtUS: 1500, IngestedAtUS: 1500,
				PayloadJSON: mustJSON(map[string]any{"semantic_digest_id": legMixKeepID, "selected_direct_refs": []string{obsKeep1}}),
			},
		} {
			if err := tx.UpsertSemanticDigest(dg); err != nil {
				return err
			}
		}

		// Atom derived from [obsHide, obsUncut, obsLeg] to forget via ForgetObject.
		return tx.UpsertAtom(Atom{
			RevisionID: atomForgetRev, AtomID: atomForgetID, IsCurrent: true,
			Kind: "claim", ScopeKind: "repository", RepositoryID: strPtr(repoID),
			LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "forget", Predicate: "contains", Text: "forgotten derived claim",
			CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	// Sanity check BEFORE ForgetObject: sess-ep-hide returns ep1 + dg1 + leg_digest + pending_uncut=1.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessHide, SourceInstanceID: srcInstHide, Descending: true, Limit: 10,
		})
		if err != nil {
			return err
		}
		total, err := rx.CountSessionEpisodes(sessHide)
		if err != nil {
			return err
		}
		if len(page.Items) != 1 || len(page.Items[0].Digests) != 1 || len(page.LegacyDigests) != 1 || page.PendingUncutCount != 1 || total != 1 {
			return fmt.Errorf("pre-forget sess-ep-hide mismatch: items=%d digests=%d legacy=%d uncut=%d total=%d",
				len(page.Items), len(page.Items[0].Digests), len(page.LegacyDigests), page.PendingUncutCount, total)
		}
		return nil
	}); err != nil {
		t.Fatalf("pre-forget check: %v", err)
	}

	// Forget atom derived from [obsHide, obsUncut, obsLeg] with explicit CandidateSuppressionRefHashes.
	guardHash := strings.Repeat("9", 64)
	forgetRes, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      atomForgetID,
		CandidateSuppressionRefHashes: []string{supHide, supUncut, supLeg},
		Guards: model.ObjectDeletionGuards{
			SemanticKindHash:          guardHash,
			CanonicalPayloadHash:      guardHash,
			ScopeIdentityHash:         guardHash,
			SourceDerivationGuardHash: guardHash,
		},
		RecordedAtUS: 9000,
	})
	if err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if len(forgetRes.SuppressedRefHashes) != 3 {
		t.Fatalf("expected 3 suppressed hashes, got %v", forgetRes.SuppressedRefHashes)
	}

	// Post-forget checks:
	// 1. sess-ep-hide omits ep1, dg1, leg_digest, pending_uncut_count == 0, CountSessionEpisodes == 0.
	// 2. sess-ep-mixed omits suppressed episodes/digests/legacy digests while keeping siblings & exact cursor pagination!
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hidePage, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessHide, SourceInstanceID: srcInstHide, Descending: true, Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(hidePage.Items) != 0 || hidePage.HasMore || hidePage.NextCursor != nil {
			return fmt.Errorf("sess-ep-hide expected 0 items & HasMore=false, got items=%d hasMore=%v cur=%v",
				len(hidePage.Items), hidePage.HasMore, hidePage.NextCursor)
		}
		if len(hidePage.LegacyDigests) != 0 {
			return fmt.Errorf("sess-ep-hide expected 0 legacy digests, got %+v", hidePage.LegacyDigests)
		}
		if hidePage.PendingUncutCount != 0 {
			return fmt.Errorf("sess-ep-hide expected pending_uncut_count=0, got %d", hidePage.PendingUncutCount)
		}
		hideTotal, err := rx.CountSessionEpisodes(sessHide)
		if err != nil {
			return err
		}
		if hideTotal != 0 {
			return fmt.Errorf("CountSessionEpisodes(sess-ep-hide)=%d, want 0", hideTotal)
		}
		// Direct helper calls must also omit suppressed digests.
		supp, err := rx.loadSessionEpisodeSuppression()
		if err != nil {
			return err
		}
		epDigs, err := rx.listEpisodeDigestsWithSuppression(epHideID, supp)
		if err != nil {
			return err
		}
		if len(epDigs) != 0 {
			return fmt.Errorf("listEpisodeDigestsWithSuppression(epHideID) leaked %d digests", len(epDigs))
		}
		legDigs, err := rx.listLegacySourceDigestsWithSuppression(srcInstHide, true, supp)
		if err != nil {
			return err
		}
		if len(legDigs) != 0 {
			return fmt.Errorf("listLegacySourceDigestsWithSuppression(srcInstHide) leaked %d digests", len(legDigs))
		}

		// Mixed sibling session: CountSessionEpisodes == 2 (epMixKeep2 and epMixKeep1 ONLY).
		mixTotal, err := rx.CountSessionEpisodes(sessMixed)
		if err != nil {
			return err
		}
		if mixTotal != 2 {
			return fmt.Errorf("CountSessionEpisodes(sess-ep-mixed)=%d, want 2", mixTotal)
		}

		// DESC pagination with Limit=1 must skip suppressed top/mid/bottom episodes without drifting HasMore!
		desc1, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessMixed, SourceInstanceID: srcInstMixed, Descending: true, Limit: 1,
		})
		if err != nil {
			return err
		}
		if len(desc1.Items) != 1 || desc1.Items[0].Episode.EpisodeID != epMixKeep2ID || !desc1.HasMore || desc1.NextCursor == nil {
			return fmt.Errorf("DESC page 1 mismatch: items=%+v hasMore=%v cur=%v", desc1.Items, desc1.HasMore, desc1.NextCursor)
		}
		if len(desc1.Items[0].Digests) != 1 || desc1.Items[0].Digests[0].SemanticDigestID != dgMixKeep2ID {
			return fmt.Errorf("epMixKeep2 digests must omit receipt-suppressed & rejected_invalid digests: got %+v", desc1.Items[0].Digests)
		}
		if len(desc1.LegacyDigests) != 1 || desc1.LegacyDigests[0].SemanticDigestID != legMixKeepID {
			return fmt.Errorf("mixed legacy digests must keep only legMixKeepID: got %+v", desc1.LegacyDigests)
		}
		if desc1.PendingUncutCount != 1 {
			return fmt.Errorf("mixed pending_uncut_count=%d, want 1 (only obsUncutKeep)", desc1.PendingUncutCount)
		}

		desc2, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessMixed, SourceInstanceID: srcInstMixed, Descending: true, After: desc1.NextCursor, Limit: 1,
		})
		if err != nil {
			return err
		}
		if len(desc2.Items) != 1 || desc2.Items[0].Episode.EpisodeID != epMixKeep1ID || desc2.HasMore || desc2.NextCursor != nil {
			return fmt.Errorf("DESC page 2 mismatch (must NOT have phantom HasMore for trailing suppressed ep): items=%+v hasMore=%v cur=%v",
				desc2.Items, desc2.HasMore, desc2.NextCursor)
		}
		if len(desc2.Items[0].Digests) != 1 || desc2.Items[0].Digests[0].SemanticDigestID != dgMixKeep1ID {
			return fmt.Errorf("epMixKeep1 digests mismatch: got %+v", desc2.Items[0].Digests)
		}

		// ASC pagination with Limit=1 must return [epMixKeep1] -> [epMixKeep2] with HasMore=false on page 2!
		asc1, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessMixed, SourceInstanceID: srcInstMixed, Descending: false, Limit: 1,
		})
		if err != nil {
			return err
		}
		if len(asc1.Items) != 1 || asc1.Items[0].Episode.EpisodeID != epMixKeep1ID || !asc1.HasMore || asc1.NextCursor == nil {
			return fmt.Errorf("ASC page 1 mismatch: items=%+v hasMore=%v", asc1.Items, asc1.HasMore)
		}
		asc2, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessMixed, SourceInstanceID: srcInstMixed, Descending: false, After: asc1.NextCursor, Limit: 1,
		})
		if err != nil {
			return err
		}
		if len(asc2.Items) != 1 || asc2.Items[0].Episode.EpisodeID != epMixKeep2ID || asc2.HasMore || asc2.NextCursor != nil {
			return fmt.Errorf("ASC page 2 mismatch: items=%+v hasMore=%v", asc2.Items, asc2.HasMore)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-forget verification: %v", err)
	}
}

func TestListSessionEpisodesDirectSuppressionAndSharedSourceRetention(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		sessionID = "sess-direct-and-shared"
		taskID    = "task:019d0000-0000-7000-8000-000000000850"
		wsID      = "ws:019d0000-0000-7000-8000-000000000851"
		repoID    = "repo:019d0000-0000-7000-8000-000000000852"
	)

	obsShared := "obs:" + strings.Repeat("5", 64)
	recShared := "src:" + strings.Repeat("5", 64)
	supShared := strings.Repeat("5", 64)

	epDirectID := "ep:019d0000-0000-7000-8000-000000000860"
	epDirectRev := "019d0000-0000-7000-8000-000000000861"
	supDirectEp := strings.Repeat("6", 64)

	epSharedID := "ep:019d0000-0000-7000-8000-000000000862"
	epSharedRev := "019d0000-0000-7000-8000-000000000863"
	dgDirectHideID := "sdig:019d0000-0000-7000-8000-000000000864"
	dgKeepID := "sdig:019d0000-0000-7000-8000-000000000865"
	supDirectDg := strings.Repeat("7", 64)

	atom1ID := "atom:019d0000-0000-7000-8000-000000000870"
	atom1Rev := "019d0000-0000-7000-8000-000000000871"
	atom2ID := "atom:019d0000-0000-7000-8000-000000000872"
	atom2Rev := "019d0000-0000-7000-8000-000000000873"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: obsShared, SourceReceiptID: recShared,
			SourceInstanceID: "si:shared", SourceRevision: "r1", SourceRecordIdentity: "rec-shared",
			SourceSessionRef: sessionID, SourceKind: "codex_session_jsonl", ObservationRole: "message",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:shared",
			EventTimeUS: 100, RecordedAtUS: 100, RepositoryID: strPtr(repoID),
			SuppressionRefHash: strPtr(supShared), ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		// epDirect has no source_observation_refs, but its search_doc carries supDirectEp.
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: epDirectRev, EpisodeID: epDirectID, IsCurrent: true,
			TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, SemanticWatermark: 10, OccurredAtUS: 1000, IngestedAtUS: 1000,
			PayloadJSON: `{}`,
		}, sessionID); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "work_episode:" + epDirectRev, RowVariant: "object",
			CandidateID: strPtr(epDirectRev), SourceRef: strPtr(epDirectID),
			ObjectKind: strPtr("work_episode"), InstructionAuthority: "reference_only",
			SuppressionRefHash: strPtr(supDirectEp), Text: "direct suppressed episode",
		}); err != nil {
			return err
		}
		// epShared references obsShared (shared between atom1 and atom2), plus 2 digests:
		// dgDirectHide (suppressed via search_doc) and dgKeep (visible).
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: epSharedRev, EpisodeID: epSharedID, IsCurrent: true,
			TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 20, SemanticWatermark: 20, OccurredAtUS: 2000, IngestedAtUS: 2000,
			PayloadJSON: fmt.Sprintf(`{"source_observation_refs":[%q]}`, obsShared),
		}, sessionID); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: dgDirectHideID, EpisodeID: strPtr(epSharedID),
			Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: 1, ToWatermark: 15, RepositoryID: strPtr(repoID),
			CreatedAtUS: 1500, OccurredAtUS: 1500, IngestedAtUS: 1500, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "semantic_digest:" + dgDirectHideID, RowVariant: "object",
			CandidateID: strPtr(dgDirectHideID), SourceRef: strPtr(dgDirectHideID),
			ObjectKind: strPtr("semantic_digest"), InstructionAuthority: "reference_only",
			SuppressionRefHash: strPtr(supDirectDg), Text: "direct suppressed digest",
		}); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: dgKeepID, EpisodeID: strPtr(epSharedID),
			Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: 16, ToWatermark: 20, RepositoryID: strPtr(repoID),
			CreatedAtUS: 2000, OccurredAtUS: 2000, IngestedAtUS: 2000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Record direct suppression hashes in suppression_hashes (e.g., from restored/migrated ledger)
		// so epDirect and dgDirectHide are suppressed via search_docs.suppression_ref_hash JOIN.
		if err := execSQL(tx.conn, `
			INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES
				(?, 'atom', 'atom:external-ep'),
				(?, 'atom', 'atom:external-dg')
		`, supDirectEp, supDirectDg); err != nil {
			return err
		}

		// Two atoms both derived from obsShared.
		for _, a := range []struct{ id, rev string }{{atom1ID, atom1Rev}, {atom2ID, atom2Rev}} {
			if err := tx.UpsertAtom(Atom{
				RevisionID: a.rev, AtomID: a.id, IsCurrent: true,
				Kind: "fact", ScopeKind: "repository", RepositoryID: strPtr(repoID),
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "agent_inferred",
				Subject: "s", Predicate: "p", Text: "shared",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertRelation(Relation{
				RelationKind: "atom_from_source_observation",
				SourceID:     a.rev,
				TargetID:     obsShared,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed direct/shared fixture: %v", err)
	}

	g := strings.Repeat("9", 64)
	guards := model.ObjectDeletionGuards{
		SemanticKindHash: g, CanonicalPayloadHash: g, ScopeIdentityHash: g, SourceDerivationGuardHash: g,
	}

	// Forget atom1 (sharing obsShared with surviving atom2).
	// obsShared MUST NOT be suppressed yet because atom2 survives; epDirect & dgDirectHide ARE suppressed directly!
	if _, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      atom1ID,
		CandidateSuppressionRefHashes: []string{supShared},
		Guards:                        guards,
		RecordedAtUS:                  5000,
	}); err != nil {
		t.Fatalf("ForgetObject(atom1): %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		if err != nil {
			return err
		}
		total, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if total != 1 || len(page.Items) != 1 || page.Items[0].Episode.EpisodeID != epSharedID {
			return fmt.Errorf("expected only epShared visible (epDirect directly suppressed): total=%d items=%+v", total, page.Items)
		}
		if len(page.Items[0].Digests) != 1 || page.Items[0].Digests[0].SemanticDigestID != dgKeepID {
			return fmt.Errorf("expected dgDirectHide omitted and dgKeep retained: got %+v", page.Items[0].Digests)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify after atom1 forget: %v", err)
	}

	// Now forget surviving atom2 -> supShared enters suppression_hashes -> epShared is omitted too!
	if _, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      atom2ID,
		CandidateSuppressionRefHashes: []string{supShared},
		Guards:                        guards,
		RecordedAtUS:                  6000,
	}); err != nil {
		t.Fatalf("ForgetObject(atom2): %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		if err != nil {
			return err
		}
		total, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if total != 0 || len(page.Items) != 0 {
			return fmt.Errorf("expected 0 episodes after last surviving atom forgotten: total=%d items=%d", total, len(page.Items))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify after atom2 forget: %v", err)
	}
}

func TestListSessionEpisodesPendingUncutIgnoresSuppressedNewerEpisode(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		sessionID = "sess-pending-uncut-suppressed-maxwm"
		srcInst   = "session-rollout:sess-pending-uncut-suppressed-maxwm:live"
		taskID    = "task:019d0000-0000-7000-8000-000000000901"
		wsID      = "ws:019d0000-0000-7000-8000-000000000902"
		repoID    = "repo:019d0000-0000-7000-8000-000000000903"
		ep1ID     = "ep:019d0000-0000-7000-8000-000000000910"
		ep1Rev    = "019d0000-0000-7000-8000-000000000911"
		ep2ID     = "ep:019d0000-0000-7000-8000-000000000912"
		ep2Rev    = "019d0000-0000-7000-8000-000000000913"
		atomID    = "atom:019d0000-0000-7000-8000-000000000914"
		atomRev   = "019d0000-0000-7000-8000-000000000915"
	)

	obs1 := "obs:" + strings.Repeat("1", 64)
	rec1 := "src:" + strings.Repeat("1", 64)
	obsUncut := "obs:" + strings.Repeat("7", 64)
	recUncut := "src:" + strings.Repeat("7", 64)
	obsSup := "obs:" + strings.Repeat("a", 64)
	recSup := "src:" + strings.Repeat("a", 64)
	supHash := strings.Repeat("a", 64)
	supDirectEp1 := strings.Repeat("b", 64)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		for _, rec := range []SourceRecord{
			{
				SourceObservationID: obs1, SourceReceiptID: rec1,
				SourceInstanceID: srcInst, SourceRevision: "r1", SourceRecordIdentity: "rec-1",
				SourceSessionRef: sessionID, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 5, CasRef: "cas:1",
				EventTimeUS: 500, RecordedAtUS: 500, RepositoryID: strPtr(repoID),
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsUncut, SourceReceiptID: recUncut,
				SourceInstanceID: srcInst, SourceRevision: "r1", SourceRecordIdentity: "rec-uncut-7",
				SourceSessionRef: sessionID, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 7, CasRef: "cas:7",
				EventTimeUS: 700, RecordedAtUS: 700, RepositoryID: strPtr(repoID),
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsSup, SourceReceiptID: recSup,
				SourceInstanceID: srcInst, SourceRevision: "r1", SourceRecordIdentity: "rec-sup-10",
				SourceSessionRef: sessionID, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 10, CasRef: "cas:10",
				EventTimeUS: 1000, RecordedAtUS: 1000, RepositoryID: strPtr(repoID),
				SuppressionRefHash: strPtr(supHash), ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
		} {
			if err := tx.UpsertSourceRecord(rec); err != nil {
				return err
			}
		}

		// Visible episode ep1 (wm=5) and newer episode ep2 (wm=10) citing obsSup.
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: ep1Rev, EpisodeID: ep1ID, IsCurrent: true,
			TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 5, SemanticWatermark: 5, OccurredAtUS: 500, IngestedAtUS: 500,
			PayloadJSON: fmt.Sprintf(`{"source_observation_refs":[%q]}`, obs1),
		}, sessionID); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: ep2Rev, EpisodeID: ep2ID, IsCurrent: true,
			TaskID: taskID, WorkstreamID: wsID, RepositoryID: strPtr(repoID),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, SemanticWatermark: 10, OccurredAtUS: 1000, IngestedAtUS: 1000,
			PayloadJSON: fmt.Sprintf(`{"source_observation_refs":[%q]}`, obsSup),
		}, sessionID); err != nil {
			return err
		}

		return tx.UpsertAtom(Atom{
			RevisionID: atomRev, AtomID: atomID, IsCurrent: true,
			Kind: "claim", ScopeKind: "repository", RepositoryID: strPtr(repoID),
			LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "s", Predicate: "p", Text: "to forget",
			CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	// Pre-forget: ep2 (wm=10) is visible, so seq=7 is not above maxWM (PendingUncutCount=0).
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		if err != nil {
			return err
		}
		if len(page.Items) != 2 || page.PendingUncutCount != 0 {
			return fmt.Errorf("pre-forget mismatch: items=%d pending_uncut=%d, want items=2 pending_uncut=0",
				len(page.Items), page.PendingUncutCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("pre-forget check: %v", err)
	}

	// Forget obsSup -> suppresses ep2 (wm=10); visible maxWM drops to ep1 (wm=5),
	// so unsuppressed source_record seq=7 MUST be counted in PendingUncutCount.
	g := strings.Repeat("9", 64)
	if _, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      atomID,
		CandidateSuppressionRefHashes: []string{supHash},
		Guards: model.ObjectDeletionGuards{
			SemanticKindHash: g, CanonicalPayloadHash: g, ScopeIdentityHash: g, SourceDerivationGuardHash: g,
		},
		RecordedAtUS: 5000,
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		for _, desc := range []bool{true, false} {
			page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: sessionID, Descending: desc, Limit: 10})
			if err != nil {
				return err
			}
			if len(page.Items) != 1 || page.Items[0].Episode.EpisodeID != ep1ID {
				return fmt.Errorf("desc=%v: expected only ep1 visible, got %+v", desc, page.Items)
			}
			if page.PendingUncutCount != 1 {
				return fmt.Errorf("desc=%v: PendingUncutCount=%d, want 1 (seq=7 above visible ep1 wm=5, ignoring suppressed ep2 wm=10)",
					desc, page.PendingUncutCount)
			}
		}
		total, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if total != 1 {
			return fmt.Errorf("CountSessionEpisodes=%d, want 1", total)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-forget check: %v", err)
	}

	// Directly suppressing ep1 as well leaves zero visible episodes (maxWM=0),
	// so both unsuppressed source records (seq=5 and seq=7) count as pending uncut.
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return execSQL(tx.conn, `
			INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
			VALUES (?, 'work_episode', ?)
		`, supDirectEp1, ep1ID)
	}); err != nil {
		t.Fatalf("suppress ep1 directly: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		if err != nil {
			return err
		}
		if len(page.Items) != 0 || page.PendingUncutCount != 2 {
			return fmt.Errorf("all-suppressed mismatch: items=%d pending_uncut=%d, want items=0 pending_uncut=2",
				len(page.Items), page.PendingUncutCount)
		}
		total, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if total != 0 {
			return fmt.Errorf("all-suppressed CountSessionEpisodes=%d, want 0", total)
		}
		return nil
	}); err != nil {
		t.Fatalf("all-suppressed check: %v", err)
	}
}
