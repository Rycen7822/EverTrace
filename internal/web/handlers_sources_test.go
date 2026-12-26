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

// TestSourceCatalogUnassignedOnlyPaginationAndExactCount covers BUG-011:
// unassigned_only must filter inside SQL WHERE before COUNT and LIMIT so newer
// assigned sessions cannot push unassigned sessions off page 1 or inflate matching_count.
func TestSourceCatalogUnassignedOnlyPaginationAndExactCount(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "AssignedRepo"))

	ctx := context.Background()
	repoStr := testRepoID
	revHex := strings.Repeat("a", 64)
	assignedInst := "session-rollout:sess-assigned-newest:live"
	unassignedInst1 := "session-rollout:sess-unassigned-1:live"
	unassignedInst2 := "session-rollout:sess-unassigned-2:live"
	assignedTitle := "ASSIGNED_NEWEST_SESSION"
	unassignedTitle1 := "UNASSIGNED_SESSION_ONE"
	unassignedTitle2 := "UNASSIGNED_SESSION_TWO"

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, sess := range []store.Session{
			{
				SourceKey: assignedInst, SessionID: "sess-assigned-newest",
				SourceInstanceID: &assignedInst, Revision: 1,
				SourcePath: filepath.Join(env.dir, "a.jsonl"), SourceFormat: "codex_session_jsonl",
				SourceRevision: revHex, SourceFingerprint: revHex, Title: &assignedTitle,
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &repoStr,
				UpdatedAtUS: 3_000_000, MetadataJSON: "{}",
			},
			{
				SourceKey: unassignedInst1, SessionID: "sess-unassigned-1",
				SourceInstanceID: &unassignedInst1, Revision: 1,
				SourcePath: filepath.Join(env.dir, "u1.jsonl"), SourceFormat: "codex_session_jsonl",
				SourceRevision: revHex, SourceFingerprint: revHex, Title: &unassignedTitle1,
				MetadataState: "indexed", BodyState: "not_imported",
				WorkspaceResolutionKind: "unresolved",
				UpdatedAtUS:             2_000_000, MetadataJSON: "{}",
			},
			{
				SourceKey: unassignedInst2, SessionID: "sess-unassigned-2",
				SourceInstanceID: &unassignedInst2, Revision: 1,
				SourcePath: filepath.Join(env.dir, "u2.jsonl"), SourceFormat: "codex_session_jsonl",
				SourceRevision: revHex, SourceFingerprint: revHex, Title: &unassignedTitle2,
				MetadataState: "indexed", BodyState: "not_imported",
				WorkspaceResolutionKind: "unresolved",
				UpdatedAtUS:             1_000_000, MetadataJSON: "{}",
			},
		} {
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed catalog sessions: %v", err)
	}

	cookie, csrf := env.login()

	// Page 1 with unassigned_only=true and limit=1 must return UNASSIGNED_SESSION_ONE (not 0 items!) and exact matching_count="2".
	c1, r1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"unassigned_only": true},
		"limit": 1,
	})
	if c1 != 200 {
		t.Fatalf("source_catalog unassigned page 1 failed: %d %v", c1, r1)
	}
	if r1["count"] != float64(1) || r1["matching_count"] != "2" || r1["next_cursor"] == nil {
		t.Fatalf("unassigned page 1 mismatch: count=%v matching=%v next=%v", r1["count"], r1["matching_count"], r1["next_cursor"])
	}
	html1, _ := r1["html"].(string)
	if !strings.Contains(html1, unassignedTitle1) || strings.Contains(html1, assignedTitle) {
		t.Fatalf("unassigned page 1 html mismatch:\n%s", html1)
	}

	// Page 2 advances cleanly to UNASSIGNED_SESSION_TWO and terminates.
	c2, r2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"unassigned_only": true},
		"after": r1["next_cursor"],
		"limit": 1,
	})
	if c2 != 200 {
		t.Fatalf("source_catalog unassigned page 2 failed: %d %v", c2, r2)
	}
	if r2["count"] != float64(1) || r2["matching_count"] != "2" || r2["next_cursor"] != nil {
		t.Fatalf("unassigned page 2 mismatch: count=%v matching=%v next=%v", r2["count"], r2["matching_count"], r2["next_cursor"])
	}
	html2, _ := r2["html"].(string)
	if !strings.Contains(html2, unassignedTitle2) || strings.Contains(html2, assignedTitle) {
		t.Fatalf("unassigned page 2 html mismatch:\n%s", html2)
	}

	// selection.kind="unassigned" also applies SQL unassigned filter.
	cSel, rSel, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"selection": map[string]any{"kind": "unassigned"}},
		"limit": 1,
	})
	if cSel != 200 || rSel["count"] != float64(1) || rSel["matching_count"] != "2" {
		t.Fatalf("selection.kind=unassigned mismatch: code=%d count=%v matching=%v", cSel, rSel["count"], rSel["matching_count"])
	}
}

// TestRevisionsSourcesAndArchiveRevisionsPagination covers BUG-014:
// handleReadRevisions, handleReadSourceArchive(kind="revisions"), and handleReadSources
// must parse and apply the after cursor so pagination advances deterministically and terminates.
func TestRevisionsSourcesAndArchiveRevisionsPagination(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "PagRepo"))

	ctx := context.Background()
	repoStr := testRepoID
	const (
		atomID = "atom:01960000-0000-7000-8000-000000000410"
		rev1   = "01960000-0000-7000-8000-000000000411"
		rev2   = "01960000-0000-7000-8000-000000000412"
		rev3   = "01960000-0000-7000-8000-000000000413"
		instID = "session-rollout:sess-arc-revs:live"
	)
	obs1 := "obs:" + strings.Repeat("1", 64)
	obs2 := "obs:" + strings.Repeat("2", 64)
	relTarget := "atom:01960000-0000-7000-8000-000000000499"
	arcRevCur := strings.Repeat("c", 64)
	arcRevMid := strings.Repeat("b", 64)
	arcRevOld := strings.Repeat("a", 64)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Seed 3 revisions of the same atom with strictly increasing UpdatedSeq.
		for idx, spec := range []struct {
			revID     string
			seq       int64
			isCurrent bool
		}{
			{rev1, 10, false},
			{rev2, 20, false},
			{rev3, 30, true},
		} {
			a := sampleAtom(atomID, spec.revID, "sub", "revision text", model.RepositoryScope(testRepoID))
			a.EvidenceRefs = codec.NonNilSlice[string]{}
			a.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID]{
				model.SourceObservationID(obs1),
				model.SourceObservationID(obs2),
			}
			raw, err := codec.MarshalCanonical(a)
			if err != nil {
				return err
			}
			if err := tx.UpsertAtom(store.Atom{
				RevisionID:      spec.revID,
				AtomID:          atomID,
				IsCurrent:       spec.isCurrent,
				Kind:            "claim",
				ScopeKind:       "repository",
				RepositoryID:    &repoStr,
				LifecycleStatus: "active",
				EpistemicStatus: "unverified",
				Authority:       "agent_inferred",
				Subject:         "sub",
				Predicate:       "pred",
				Text:            "revision text",
				CreatedAtUS:     int64(1000 + idx),
				OccurredAtUS:    int64(1000 + idx),
				IngestedAtUS:    int64(1000 + idx),
				UpdatedSeq:      spec.seq,
				PayloadJSON:     string(raw),
			}); err != nil {
				return err
			}
		}
		// Add an outgoing relation on rev3 so handleReadSources has 3 distinct direct links
		// (2 source observations + 1 outgoing relation), verifying relation scan isn't truncated by limit=1.
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "supports",
			SourceID:     rev3,
			TargetID:     relTarget,
			UpdatedSeq:   31,
		}); err != nil {
			return err
		}

		// Seed session + 3 source_watermarks for source_archive kind="revisions" pagination.
		instCopy := instID
		if err := tx.UpsertSession(store.Session{
			SourceKey: instID, SessionID: "sess-arc-revs", SourceInstanceID: &instCopy,
			Revision: 1, SourcePath: filepath.Join(env.dir, "revs.jsonl"),
			SourceFormat: "codex_session_jsonl", SourceRevision: arcRevCur, SourceFingerprint: arcRevCur,
			MetadataState: "indexed", BodyState: "imported",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &repoStr,
			UpdatedAtUS: 1000, MetadataJSON: "{}",
		}); err != nil {
			return err
		}
		for _, wm := range []store.SourceWatermark{
			{SourceInstanceID: instID, SourceRevision: arcRevCur, AdmissionSeq: 1, SourceSequence: 10},
			{SourceInstanceID: instID, SourceRevision: arcRevMid, AdmissionSeq: 5, SourceSequence: 50},
			{SourceInstanceID: instID, SourceRevision: arcRevOld, AdmissionSeq: 2, SourceSequence: 20},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed pagination fixtures: %v", err)
	}

	cookie, csrf := env.login()

	// 1. /api/read kind="revisions" with limit=1 across 3 revisions -> rev3, rev2, rev1 then nil cursor.
	wantRevs := []string{rev3, rev2, rev1}
	var after any
	frontier := "0"
	for i, wantRev := range wantRevs {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind":      "revisions",
			"reference": atomID,
			"revision":  rev3,
			"frontier":  frontier,
			"after":     after,
			"limit":     1,
		})
		if c != 200 {
			t.Fatalf("revisions page %d failed: %d %v", i+1, c, r)
		}
		if r["matching_count"] != "3" {
			t.Fatalf("revisions page %d matching_count=%v, want 3", i+1, r["matching_count"])
		}
		h, _ := r["html"].(string)
		if !strings.Contains(h, `data-revision="`+wantRev+`"`) {
			t.Fatalf("revisions page %d missing %s:\n%s", i+1, wantRev, h)
		}
		for j, other := range wantRevs {
			if j != i && strings.Contains(h, `data-revision="`+other+`"`) {
				t.Fatalf("revisions page %d unexpectedly contained %s:\n%s", i+1, other, h)
			}
		}
		if i < len(wantRevs)-1 {
			if r["next_cursor"] == nil {
				t.Fatalf("revisions page %d expected non-nil next_cursor", i+1)
			}
			after = r["next_cursor"]
			frontier = r["frontier"].(string)
		} else if r["next_cursor"] != nil {
			t.Fatalf("revisions final page expected nil next_cursor, got %v", r["next_cursor"])
		}
	}
	// Invalid cursor rejected with 400; future frontier returns conflict.
	if cBad, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": atomID, "revision": rev3, "frontier": "0", "after": "{bad", "limit": 1,
	}); cBad != 400 {
		t.Fatalf("revisions invalid cursor expected 400, got %d", cBad)
	}
	if cConf, rConf, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": atomID, "revision": rev3, "frontier": "999999999", "limit": 1,
	}); cConf != 200 || rConf["conflict"] != true {
		t.Fatalf("revisions future frontier expected conflict=true, got %d %v", cConf, rConf)
	}

	// 2. /api/read kind="source_archive" (query.kind="revisions") with limit=1 across 3 revisions.
	wantArcRevs := []string{arcRevCur, arcRevMid, arcRevOld}
	after = nil
	for i, wantArcRev := range wantArcRevs {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive",
			"query": map[string]any{
				"kind":               "revisions",
				"source_instance_id": instID,
			},
			"after": after,
			"limit": 1,
		})
		if c != 200 {
			t.Fatalf("source_archive revisions page %d failed: %d %v", i+1, c, r)
		}
		if r["matching_count"] != "3" {
			t.Fatalf("source_archive revisions page %d matching_count=%v, want 3", i+1, r["matching_count"])
		}
		basis, _ := r["count_basis"].(map[string]any)
		if basis["unit"] != "archive_revision" || basis["accuracy"] != "exact" {
			t.Fatalf("source_archive revisions count_basis mismatch: %v", basis)
		}
		h, _ := r["html"].(string)
		if !strings.Contains(h, `data-archive-total-pages="3"`) {
			t.Fatalf("source_archive revisions page %d missing data-archive-total-pages=3:\n%s", i+1, h)
		}
		if !strings.Contains(h, `data-archive-revision="`+wantArcRev+`"`) {
			t.Fatalf("source_archive revisions page %d missing %s:\n%s", i+1, wantArcRev, h)
		}
		if i < len(wantArcRevs)-1 {
			if r["next_cursor"] == nil {
				t.Fatalf("source_archive revisions page %d expected non-nil next_cursor", i+1)
			}
			after = r["next_cursor"]
		} else if r["next_cursor"] != nil {
			t.Fatalf("source_archive revisions final page expected nil next_cursor, got %v", r["next_cursor"])
		}
	}

	// 3. /api/read kind="sources" with limit=1 across 3 direct links -> advances and terminates cleanly.
	wantLinks := []string{obs1, obs2, relTarget}
	after = nil
	frontier = "0"
	for i, wantLink := range wantLinks {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind":      "sources",
			"reference": atomID,
			"revision":  rev3,
			"frontier":  frontier,
			"after":     after,
			"limit":     1,
		})
		if c != 200 {
			t.Fatalf("sources page %d failed: %d %v", i+1, c, r)
		}
		if r["matching_count"] != "3" {
			t.Fatalf("sources page %d matching_count=%v, want 3", i+1, r["matching_count"])
		}
		h, _ := r["html"].(string)
		if !strings.Contains(h, `data-link-key="`+wantLink+`"`) {
			t.Fatalf("sources page %d missing link %s:\n%s", i+1, wantLink, h)
		}
		if i < len(wantLinks)-1 {
			if r["next_cursor"] == nil {
				t.Fatalf("sources page %d expected non-nil next_cursor", i+1)
			}
			after = r["next_cursor"]
			frontier = r["frontier"].(string)
		} else if r["next_cursor"] != nil {
			t.Fatalf("sources final page expected nil next_cursor, got %v", r["next_cursor"])
		}
	}
	if cBad, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "sources", "reference": atomID, "revision": rev3, "frontier": "0", "after": "{bad", "limit": 1,
	}); cBad != 400 {
		t.Fatalf("sources invalid cursor expected 400, got %d", cBad)
	}
}

// TestSessionEpisodesEnforcesExpectedFrontierOnPage1 covers BUG-015:
// session_episodes must return {"conflict": true} when expected_frontier > current frontier
// even on page 1 (after == nil).
func TestSessionEpisodesEnforcesExpectedFrontierOnPage1(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EpFrontierRepo"))
	cookie, csrf := env.login()

	// Page 1 (after == nil) with impossible future expected_frontier must return conflict=true.
	cFuture, rFuture, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":              "session_episodes",
		"session_id":        "sess-any",
		"after":             nil,
		"expected_frontier": "999999999",
		"limit":             12,
	})
	if cFuture != 200 || rFuture["conflict"] != true {
		t.Fatalf("session_episodes page 1 future expected_frontier expected conflict=true, got %d %v", cFuture, rFuture)
	}

	// Page 1 with expected_frontier <= current frontier succeeds normally.
	cOK, rOK, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":              "session_episodes",
		"session_id":        "sess-any",
		"after":             nil,
		"expected_frontier": "0",
		"limit":             12,
	})
	if cOK != 200 || rOK["conflict"] != nil || rOK["state"] != "ready" {
		t.Fatalf("session_episodes page 1 valid expected_frontier failed: %d %v", cOK, rOK)
	}
}

// TestSourceArchiveRecordsMatchingCountAndTotalPages covers BUG-016:
// source_archive(kind="records") must return exact SQL matching_count (not sliced len(rows))
// and accurate TotalPages (not hardcoded 2) across full and sequence-filtered queries.
func TestSourceArchiveRecordsMatchingCountAndTotalPages(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "ArcRecRepo"))

	ctx := context.Background()
	repoStr := testRepoID
	instID := "session-rollout:sess-arc-recs:live"
	srcRev := strings.Repeat("d", 64)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		instCopy := instID
		if err := tx.UpsertSession(store.Session{
			SourceKey: instID, SessionID: "sess-arc-recs", SourceInstanceID: &instCopy,
			Revision: 1, SourcePath: filepath.Join(env.dir, "recs.jsonl"),
			SourceFormat: "codex_session_jsonl", SourceRevision: srcRev, SourceFingerprint: srcRev,
			MetadataState: "indexed", BodyState: "imported",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &repoStr,
			UpdatedAtUS: 1000, MetadataJSON: "{}",
		}); err != nil {
			return err
		}
		for seq := int64(1); seq <= 5; seq++ {
			txt := `{"type":"message","role":"user","content":"turn message"}`
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  "obs:" + strings.Repeat("0", 63) + string(rune('0'+seq)),
				SourceReceiptID:      "src:" + strings.Repeat("0", 63) + string(rune('0'+seq)),
				SourceInstanceID:     instID,
				SourceRevision:       srcRev,
				SourceRecordIdentity: "rec-" + string(rune('0'+seq)),
				SourceSessionRef:     "sess-arc-recs",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      "message",
				ArchiveMode:          "exact",
				SourceSequence:       seq,
				CasRef:               "cas:" + string(rune('0'+seq)),
				ProtectedLength:      int64(len(txt)),
				OriginalLength:       int64(len(txt)),
				EventTimeUS:          1_700_000_000_000_000 + seq*1000,
				RecordedAtUS:         1_700_000_000_000_000 + seq*1000,
				RepositoryID:         &repoStr,
				SurfaceText:          &txt,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{"source_role":"user"}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed archive records: %v", err)
	}

	cookie, csrf := env.login()

	// 5 records with limit=2 -> 3 pages, every page reports exact matching_count="5" and data-archive-total-pages="3".
	var after any
	var page1Cursor any
	for pageNum := 1; pageNum <= 3; pageNum++ {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive",
			"query": map[string]any{
				"kind":               "records",
				"source_instance_id": instID,
				"source_revision":    srcRev,
			},
			"after": after,
			"limit": 2,
		})
		if c != 200 {
			t.Fatalf("archive records page %d failed: %d %v", pageNum, c, r)
		}
		if r["matching_count"] != "5" {
			t.Fatalf("archive records page %d matching_count=%v, want 5", pageNum, r["matching_count"])
		}
		h, _ := r["html"].(string)
		if !strings.Contains(h, `data-archive-total-pages="3"`) || !strings.Contains(h, "共 5 条记录") {
			t.Fatalf("archive records page %d missing total pages=3 / count=5:\n%s", pageNum, h)
		}
		if pageNum < 3 {
			if r["next_cursor"] == nil {
				t.Fatalf("archive records page %d expected non-nil next_cursor", pageNum)
			}
			if pageNum == 1 {
				page1Cursor = r["next_cursor"]
			}
			after = r["next_cursor"]
		} else if r["next_cursor"] != nil {
			t.Fatalf("archive records final page expected nil next_cursor, got %v", r["next_cursor"])
		}
	}

	// Reusing page 1 cursor under a different sequence filter must be rejected with 400.
	if cMismatch, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind":               "records",
			"source_instance_id": instID,
			"source_revision":    srcRev,
			"from_sequence":      "2",
			"until_sequence":     "4",
		},
		"after": page1Cursor,
		"limit": 1,
	}); cMismatch != 400 {
		t.Fatalf("expected 400 when reusing unfiltered archive cursor on filtered query, got %d", cMismatch)
	}

	// Sequence range [2, 4) has 2 records; with limit=1, page 1 reports matching_count="2", next_cursor!=nil, total-pages="2".
	cR1, rR1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind":               "records",
			"source_instance_id": instID,
			"source_revision":    srcRev,
			"from_sequence":      "2",
			"until_sequence":     "4",
		},
		"limit": 1,
	})
	if cR1 != 200 || rR1["matching_count"] != "2" || rR1["next_cursor"] == nil {
		t.Fatalf("filtered archive page 1 mismatch: code=%d matching=%v next=%v", cR1, rR1["matching_count"], rR1["next_cursor"])
	}
	if !strings.Contains(rR1["html"].(string), `data-archive-total-pages="2"`) {
		t.Fatalf("filtered archive page 1 missing data-archive-total-pages=2")
	}

	cR2, rR2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind":               "records",
			"source_instance_id": instID,
			"source_revision":    srcRev,
			"from_sequence":      "2",
			"until_sequence":     "4",
		},
		"after": rR1["next_cursor"],
		"limit": 1,
	})
	if cR2 != 200 || rR2["matching_count"] != "2" || rR2["next_cursor"] != nil {
		t.Fatalf("filtered archive page 2 mismatch: code=%d matching=%v next=%v", cR2, rR2["matching_count"], rR2["next_cursor"])
	}
}
