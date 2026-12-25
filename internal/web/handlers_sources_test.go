package web

import (
	"context"
	"html"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestSessionEpisodesWebUISuppressesForgottenObservations(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	ctx := context.Background()
	const (
		sessHide      = "sess-ep-hide"
		srcInstHide   = "session-rollout:sess-ep-hide:live"
		sessSibling   = "sess-ep-sibling"
		srcInstSib    = "session-rollout:sess-ep-sibling:live"
		atomForgetID  = "atom:019d0000-0000-7000-8000-000000000901"
		atomForgetRev = "019d0000-0000-7000-8000-000000000902"
	)

	wsID := model.WorkstreamID("ws:019d0000-0000-7000-8000-000000000903")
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
	obsKeep2 := "obs:" + strings.Repeat("e", 64)
	recKeep2 := "src:" + strings.Repeat("e", 64)

	epHideID := "ep:019d0000-0000-7000-8000-000000000910"
	epHideRev := "019d0000-0000-7000-8000-000000000911"
	dgHideID := "sdig:019d0000-0000-7000-8000-000000000912"
	legHideID := "sdig:019d0000-0000-7000-8000-000000000913"

	epSibHideID := "ep:019d0000-0000-7000-8000-000000000920"
	epSibHideRev := "019d0000-0000-7000-8000-000000000921"
	dgSibHideID := "sdig:019d0000-0000-7000-8000-000000000922"

	epSibKeep1ID := "ep:019d0000-0000-7000-8000-000000000923"
	epSibKeep1Rev := "019d0000-0000-7000-8000-000000000924"
	dgSibKeep1ID := "sdig:019d0000-0000-7000-8000-000000000925"

	epSibKeep2ID := "ep:019d0000-0000-7000-8000-000000000926"
	epSibKeep2Rev := "019d0000-0000-7000-8000-000000000927"
	dgSibKeep2ID := "sdig:019d0000-0000-7000-8000-000000000928"

	started := int64(1_700_000_000_000_000)
	ended := int64(1_700_000_600_000_000)
	wsHint := filepath.Join(env.dir, "EverTrace")
	repoStr := testRepoID
	wtStr := testWorktreeID
	revHex := strings.Repeat("b", 64)

	seedEpisodeAndDigest := func(tx *store.Tx, sessID, epID, epRev, dgID, phaseLabel, goal, insight, obsRef string, wm int64) error {
		ep := model.WorkEpisode{
			EpisodeID:       model.WorkEpisodeID(epID),
			RevisionID:      model.RevisionID(epRev),
			TaskID:          testTaskID,
			WorkstreamID:    wsID,
			LifecycleStatus: model.EpisodeClosed,
			BoundaryStatus:  model.BoundaryConfirmed,
			SourceWatermark: uint64(wm),
			PhaseContract: model.PhaseContract{
				PhaseKind:  model.PhaseImplement,
				PhaseLabel: phaseLabel,
				LocalGoal:  goal,
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsRef)},
		}
		rawEp, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
			TaskID: testTaskID, WorkstreamID: wsID.String(),
			RepositoryID: &repoStr, WorktreeID: &wtStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: wm, SemanticWatermark: wm,
			OccurredAtUS: started + wm*1000, IngestedAtUS: started + wm*1000,
			PayloadJSON: string(rawEp),
		}, sessID); err != nil {
			return err
		}
		epIDObj := model.WorkEpisodeID(epID)
		epRevObj := model.RevisionID(epRev)
		ki := insight
		dig := model.SemanticDigest{
			SemanticDigestID:   model.SemanticDigestID(dgID),
			EpisodeID:          &epIDObj,
			EpisodeRevisionID:  &epRevObj,
			Status:             model.DigestStatusLLMEnriched,
			Trigger:            model.DigestTriggerEpisodeFinal,
			FromWatermark:      uint64(wm - 1),
			ToWatermark:        uint64(wm),
			CreatedAtUS:        started + wm*1000,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsRef},
			Application: model.SemanticDigestApplication{
				Completeness: model.CompletenessComplete,
				KeyInsight:   &ki,
			},
		}
		rawDig, err := codec.MarshalCanonical(dig)
		if err != nil {
			return err
		}
		epIDCopy := epID
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: dgID, EpisodeID: &epIDCopy,
			Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: wm - 1, ToWatermark: wm,
			RepositoryID: &repoStr, WorktreeID: &wtStr,
			CreatedAtUS: started + wm*1000, OccurredAtUS: started + wm*1000, IngestedAtUS: started + wm*1000,
			PayloadJSON: string(rawDig),
		})
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Seed both sessions in catalog.
		for _, spec := range []struct{ sid, srcInst string }{
			{sessHide, srcInstHide},
			{sessSibling, srcInstSib},
		} {
			srcCopy := spec.srcInst
			if err := tx.UpsertSession(store.Session{
				SourceKey:               spec.srcInst,
				SessionID:               spec.sid,
				SourceInstanceID:        &srcCopy,
				Revision:                1,
				SourcePath:              filepath.Join(env.dir, spec.sid+".jsonl"),
				SourceFormat:            "codex_session_jsonl",
				SourceRevision:          revHex,
				SourceFingerprint:       revHex,
				MetadataState:           "indexed",
				BodyState:               "imported",
				WorkspaceResolutionKind: "repository",
				WorkspaceHint:           &wsHint,
				ResolvedRepositoryID:    &repoStr,
				FileSize:                1024,
				StartedAtUS:             &started,
				EndedAtUS:               &ended,
				UpdatedAtUS:             ended,
				MetadataJSON:            "{}",
			}); err != nil {
				return err
			}
		}

		// Seed source records (suppressed + kept).
		for _, rec := range []store.SourceRecord{
			{
				SourceObservationID: obsHide, SourceReceiptID: recHide,
				SourceInstanceID: srcInstHide, SourceRevision: revHex, SourceRecordIdentity: "rec-hide",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:hide",
				EventTimeUS: started, RecordedAtUS: started, RepositoryID: &repoStr, WorktreeID: &wtStr,
				SuppressionRefHash: &supHide, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsUncut, SourceReceiptID: recUncut,
				SourceInstanceID: srcInstHide, SourceRevision: revHex, SourceRecordIdentity: "rec-uncut",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 25, CasRef: "cas:uncut",
				EventTimeUS: started + 25, RecordedAtUS: started + 25, RepositoryID: &repoStr, WorktreeID: &wtStr,
				SuppressionRefHash: &supUncut, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsLeg, SourceReceiptID: recLeg,
				SourceInstanceID: srcInstHide, SourceRevision: revHex, SourceRecordIdentity: "rec-leg",
				SourceSessionRef: sessHide, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 2, CasRef: "cas:leg",
				EventTimeUS: started + 2, RecordedAtUS: started + 2, RepositoryID: &repoStr, WorktreeID: &wtStr,
				SuppressionRefHash: &supLeg, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsKeep1, SourceReceiptID: recKeep1,
				SourceInstanceID: srcInstSib, SourceRevision: revHex, SourceRecordIdentity: "rec-keep1",
				SourceSessionRef: sessSibling, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 10, CasRef: "cas:keep1",
				EventTimeUS: started + 10, RecordedAtUS: started + 10, RepositoryID: &repoStr, WorktreeID: &wtStr,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: obsKeep2, SourceReceiptID: recKeep2,
				SourceInstanceID: srcInstSib, SourceRevision: revHex, SourceRecordIdentity: "rec-keep2",
				SourceSessionRef: sessSibling, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 30, CasRef: "cas:keep2",
				EventTimeUS: started + 30, RecordedAtUS: started + 30, RepositoryID: &repoStr, WorktreeID: &wtStr,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: "obs:" + strings.Repeat("2", 64), SourceReceiptID: "src:" + strings.Repeat("2", 64),
				SourceInstanceID: srcInstSib, SourceRevision: revHex, SourceRecordIdentity: "rec-sib-uncut-hide",
				SourceSessionRef: sessSibling, SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 99, CasRef: "cas:sib-uncut-hide",
				EventTimeUS: started + 99, RecordedAtUS: started + 99, RepositoryID: &repoStr, WorktreeID: &wtStr,
				SuppressionRefHash: &supUncut, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
		} {
			if err := tx.UpsertSourceRecord(rec); err != nil {
				return err
			}
		}

		// Session 1 (sess-ep-hide): ep1 + dg1 + legacy digest citing obsLeg.
		if err := seedEpisodeAndDigest(tx, sessHide, epHideID, epHideRev, dgHideID,
			"SECRET_EP1_PHASE", "SECRET_EP1_GOAL", "SECRET_DG1_INSIGHT", obsHide, 10); err != nil {
			return err
		}
		legInsight := "SECRET_LEGACY_INSIGHT"
		legDig := model.SemanticDigest{
			SemanticDigestID:   model.SemanticDigestID(legHideID),
			Status:             model.DigestStatusLLMEnriched,
			Trigger:            model.DigestTriggerSourceMessages,
			FromWatermark:      0,
			ToWatermark:        2,
			CreatedAtUS:        started + 5000,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsLeg},
			Application: model.SemanticDigestApplication{
				Completeness: model.CompletenessComplete,
				KeyInsight:   &legInsight,
			},
		}
		rawLeg, err := codec.MarshalCanonical(legDig)
		if err != nil {
			return err
		}
		srcInstHideCopy := srcInstHide
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: legHideID, EpisodeID: nil, SourceInstanceID: &srcInstHideCopy,
			Status: "llm_enriched", TriggerKind: "source_messages",
			FromWatermark: 0, ToWatermark: 2, RepositoryID: &repoStr, WorktreeID: &wtStr,
			CreatedAtUS: started + 5000, OccurredAtUS: started + 5000, IngestedAtUS: started + 5000,
			PayloadJSON: string(rawLeg),
		}); err != nil {
			return err
		}

		// Session 2 (sess-ep-sibling): 1 forgotten episode (wm 20) between 2 retained siblings (wm 10, wm 30).
		if err := seedEpisodeAndDigest(tx, sessSibling, epSibKeep1ID, epSibKeep1Rev, dgSibKeep1ID,
			"RETAINED_SIB_1", "Retained goal 1", "Retained insight 1", obsKeep1, 10); err != nil {
			return err
		}
		if err := seedEpisodeAndDigest(tx, sessSibling, epSibHideID, epSibHideRev, dgSibHideID,
			"SECRET_SIB_HIDE", "Secret sibling goal", "Secret sibling insight", obsHide, 20); err != nil {
			return err
		}
		if err := seedEpisodeAndDigest(tx, sessSibling, epSibKeep2ID, epSibKeep2Rev, dgSibKeep2ID,
			"RETAINED_SIB_2", "Retained goal 2", "Retained insight 2", obsKeep2, 30); err != nil {
			return err
		}

		// Atom to forget.
		return tx.UpsertAtom(store.Atom{
			RevisionID: atomForgetRev, AtomID: atomForgetID, IsCurrent: true,
			Kind: "claim", ScopeKind: "repository", RepositoryID: &repoStr,
			LifecycleStatus: "active", EpistemicStatus: "unverified", Authority: "agent_inferred",
			Subject: "forget", Predicate: "contains", Text: "forgotten derived claim",
			CreatedAtUS: started, OccurredAtUS: started, IngestedAtUS: started, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed web suppression fixture: %v", err)
	}

	// Forget atom derived from [obsHide, obsUncut, obsLeg].
	h := strings.Repeat("8", 64)
	if _, err := env.store.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      atomForgetID,
		CandidateSuppressionRefHashes: []string{supHide, supUncut, supLeg},
		Guards: model.ObjectDeletionGuards{
			SemanticKindHash: h, CanonicalPayloadHash: h, ScopeIdentityHash: h, SourceDerivationGuardHash: h,
		},
		RecordedAtUS: ended + 1000,
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}

	// 1. Direct countSessionEpisodesTotal check: 0 for sess-ep-hide, 2 for sess-ep-sibling.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if got := countSessionEpisodesTotal(rx, sessHide); got != 0 {
			t.Fatalf("countSessionEpisodesTotal(%s)=%d, want 0", sessHide, got)
		}
		if got := countSessionEpisodesTotal(rx, sessSibling); got != 2 {
			t.Fatalf("countSessionEpisodesTotal(%s)=%d, want 2", sessSibling, got)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx count check: %v", err)
	}

	cookie, csrf := env.login()

	// 2. /api/read session_episodes for sess-ep-hide returns 0 count, "0" matching_count, 0 pending_uncut_count, and leaks zero secrets!
	cHide, rHide, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         sessHide,
		"source_instance_id": srcInstHide,
		"limit":              12,
		"descending":         true,
	})
	if cHide != 200 {
		t.Fatalf("session_episodes(sess-ep-hide) failed: %d %v", cHide, rHide)
	}
	if rHide["count"] != float64(0) || rHide["matching_count"] != "0" || rHide["pending_uncut_count"] != float64(0) || rHide["next_cursor"] != nil {
		t.Fatalf("sess-ep-hide response mismatch: count=%v matching=%v uncut=%v next=%v",
			rHide["count"], rHide["matching_count"], rHide["pending_uncut_count"], rHide["next_cursor"])
	}
	hideHTML, _ := rHide["html"].(string)
	for _, secret := range []string{"SECRET_EP1_PHASE", "SECRET_EP1_GOAL", "SECRET_DG1_INSIGHT", "SECRET_LEGACY_INSIGHT", epHideID, dgHideID, legHideID} {
		if strings.Contains(hideHTML, secret) {
			t.Errorf("sess-ep-hide HTML leaked forgotten content %q", secret)
		}
	}

	// 3. /api/read source_catalog selecting sess-ep-hide also omits forgotten episodes/digests/uncut count from detail_html.
	cCat, rCat, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "all"},
			"session_id":         nil,
			"source_instance_id": srcInstHide,
			"unassigned_only":    false,
		},
		"after":             nil,
		"expected_frontier": nil,
	})
	if cCat != 200 {
		t.Fatalf("source_catalog(sess-ep-hide) failed: %d %v", cCat, rCat)
	}
	detailHTML, _ := rCat["detail_html"].(string)
	for _, secret := range []string{"SECRET_EP1_PHASE", "SECRET_DG1_INSIGHT", "SECRET_LEGACY_INSIGHT", "待整理消息"} {
		if strings.Contains(detailHTML, secret) {
			t.Errorf("source_catalog detail_html leaked %q", secret)
		}
	}

	// 4. Sibling session /api/read session_episodes paginates cleanly with limit=1 (2 visible episodes, 0 uncut, zero leaks).
	cSib1, rSib1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         sessSibling,
		"source_instance_id": srcInstSib,
		"limit":              1,
		"start_index":        2,
		"descending":         true,
	})
	if cSib1 != 200 {
		t.Fatalf("session_episodes(sess-ep-sibling) page 1 failed: %d %v", cSib1, rSib1)
	}
	if rSib1["count"] != float64(1) || rSib1["matching_count"] != "2" || rSib1["pending_uncut_count"] != float64(0) || rSib1["next_cursor"] == nil {
		t.Fatalf("sibling page 1 mismatch: count=%v matching=%v uncut=%v next=%v",
			rSib1["count"], rSib1["matching_count"], rSib1["pending_uncut_count"], rSib1["next_cursor"])
	}
	sibHTML1, _ := rSib1["html"].(string)
	if !strings.Contains(sibHTML1, "RETAINED_SIB_2") || !strings.Contains(sibHTML1, "Retained insight 2") {
		t.Errorf("sibling page 1 missing retained episode 2: %s", sibHTML1)
	}
	if strings.Contains(sibHTML1, "SECRET_SIB_HIDE") {
		t.Errorf("sibling page 1 leaked forgotten episode")
	}

	nextCur := html.UnescapeString(rSib1["next_cursor"].(string))
	cSib2, rSib2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         sessSibling,
		"source_instance_id": srcInstSib,
		"after":              nextCur,
		"expected_frontier":  rSib1["frontier"],
		"limit":              1,
		"start_index":        1,
		"descending":         true,
	})
	if cSib2 != 200 {
		t.Fatalf("session_episodes(sess-ep-sibling) page 2 failed: %d %v", cSib2, rSib2)
	}
	if rSib2["count"] != float64(1) || rSib2["matching_count"] != "2" || rSib2["next_cursor"] != nil {
		t.Fatalf("sibling page 2 mismatch: count=%v matching=%v next=%v",
			rSib2["count"], rSib2["matching_count"], rSib2["next_cursor"])
	}
	sibHTML2, _ := rSib2["html"].(string)
	if !strings.Contains(sibHTML2, "RETAINED_SIB_1") || !strings.Contains(sibHTML2, "Retained insight 1") {
		t.Errorf("sibling page 2 missing retained episode 1: %s", sibHTML2)
	}
	if strings.Contains(sibHTML2, "SECRET_SIB_HIDE") {
		t.Errorf("sibling page 2 leaked forgotten episode")
	}
}
