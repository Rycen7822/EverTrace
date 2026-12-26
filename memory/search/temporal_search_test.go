package search

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestTemporalDSLQualifiersAndEventTimeAsOfObsTargets(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	seedRepo(t, st, repoID, false, false)
	seedWorktreeRow(t, st, wtID, repoID, "active")

	const (
		t1US int64 = 1_700_000_000_000_000
		t2US int64 = 1_700_000_005_000_000
		t3US int64 = 1_700_000_010_000_000
	)

	makeObs := func(tag byte) model.SourceObservationID {
		var d [32]byte
		d[0] = 0x91
		d[31] = tag
		return model.SourceObservationIDFromDigest(d)
	}
	obs1 := makeObs(1)
	obs2 := makeObs(2)
	obs3 := makeObs(3)
	obsOtherStream := makeObs(4)

	atomOld := model.NewAtomID()
	revOld := model.NewRevisionID()
	atomNew := model.NewAtomID()
	revNew := model.NewRevisionID()
	atomHist := model.NewAtomID()
	revHist := model.NewRevisionID()

	rStr, wStr := repoID.String(), wtID.String()
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedObs := func(
			obs model.SourceObservationID,
			inst string,
			seq int64,
			evTime int64,
			timeDomain string,
			srcKind string,
			text string,
		) error {
			d := sha256.Sum256([]byte(obs.String()))
			srcID := model.SourceReceiptIDFromDigest(d).String()
			obsStr := obs.String()
			sr := "user"
			ct := string(model.ContentTrustObserved)
			cc := string(model.CaptureCompletenessComplete)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  obsStr,
				SourceReceiptID:      srcID,
				SourceInstanceID:     inst,
				SourceRevision:       "rev1",
				SourceRecordIdentity: obsStr,
				SourceSessionRef:     "sess-temporal",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       seq,
				CasRef:               "cas:" + hex.EncodeToString(d[:]),
				ProtectedLength:      int64(len(text)),
				OriginalLength:       int64(len(text)),
				EventTimeUS:          evTime,
				RecordedAtUS:         evTime,
				RepositoryID:         &rStr,
				WorktreeID:           &wStr,
				SurfaceText:          &text,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
			_, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                obsStr,
				RowVariant:           SearchEvidenceSurface,
				CandidateID:          &obsStr,
				SourceRef:            &obsStr,
				SourceKind:           &srcKind,
				SourceRole:           &sr,
				ContentTrust:         &ct,
				CaptureCompleteness:  &cc,
				InstructionAuthority: "none",
				RepositoryID:         &rStr,
				WorktreeID:           &wStr,
				EventTimeUS:          evTime,
				RecordedAtUS:         evTime,
				SourceSequence:       seq,
				TimeDomain:           timeDomain,
				Text:                 text,
			})
			return err
		}

		if err := seedObs(obs1, "stream-a", 1, t1US, "event_time", SearchEvidenceSurface, "obs turn 1"); err != nil {
			return err
		}
		if err := seedObs(obs2, "stream-a", 2, t2US, "source_timestamp", "codex_session_jsonl", "obs turn 2"); err != nil {
			return err
		}
		if err := seedObs(obs3, "stream-a", 3, t3US, "event_time", SearchEvidenceSurface, "obs turn 3"); err != nil {
			return err
		}
		if err := seedObs(obsOtherStream, "stream-b", 1, t1US, "event_time", SearchEvidenceSurface, "other stream"); err != nil {
			return err
		}

		seedAtom := func(
			aid model.AtomID,
			rid model.RevisionID,
			currentness string,
			evTime int64,
			timeDomain string,
			validFrom int64,
			validUntil *int64,
			text string,
		) error {
			a := model.Atom{
				AtomID:                aid,
				RevisionID:            rid,
				Kind:                  model.AtomKindFact,
				EpistemicStatus:       model.EpistemicSupported,
				LifecycleStatus:       model.AtomLifecycleActive,
				Authority:             model.AuthorityUserExplicit,
				Scope:                 model.RepositoryScope(repoID),
				ApplicabilityExpr:     model.ApplicabilityAlways(),
				ValidityInterval:      model.ValidityInterval{ValidFromUS: validFrom, ValidUntilUS: validUntil},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs1},
				Value:                 model.AtomValue{Subject: "tmp", Predicate: "val", Text: text},
			}
			raw, mErr := json.Marshal(a)
			if mErr != nil {
				return mErr
			}
			if err := tx.UpsertAtom(store.Atom{
				RevisionID:      rid.String(),
				AtomID:          aid.String(),
				IsCurrent:       currentness == "current",
				Kind:            "fact",
				ScopeKind:       "repository",
				RepositoryID:    &rStr,
				WorktreeID:      &wStr,
				LifecycleStatus: "active",
				EpistemicStatus: "supported",
				Authority:       "user_explicit",
				Subject:         "tmp",
				Predicate:       "val",
				Text:            text,
				CreatedAtUS:     evTime,
				OccurredAtUS:    evTime,
				IngestedAtUS:    evTime,
				PayloadJSON:     string(raw),
			}); err != nil {
				return err
			}
			revStr, aStr := rid.String(), aid.String()
			ok, life, auth := "atom_revision", "active", "user_explicit"
			_, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                revStr,
				RowVariant:           "object",
				CandidateID:          &revStr,
				SourceRef:            &aStr,
				ObjectKind:           &ok,
				Currentness:          &currentness,
				Lifecycle:            &life,
				Authority:            &auth,
				InstructionAuthority: "none",
				RepositoryID:         &rStr,
				WorktreeID:           &wStr,
				EventTimeUS:          evTime,
				RecordedAtUS:         evTime,
				SourceSequence:       0,
				TimeDomain:           timeDomain,
				Text:                 text,
			})
			return err
		}

		vUntilT2 := t2US
		if err := seedAtom(atomOld, revOld, "current", t3US, "none", t1US, &vUntilT2, "old validity atom"); err != nil {
			return err
		}
		if err := seedAtom(atomNew, revNew, "current", t3US, "none", t2US, nil, "new validity atom"); err != nil {
			return err
		}
		if err := seedAtom(atomHist, revHist, "historical", t1US, "event_time", t1US, &vUntilT2, "historical event_time atom"); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed temporal fixture: %v", err)
	}

	svc := &Service{Store: st}
	obsRefs := []string{obs1.String(), obs2.String(), obs3.String()}
	revRefs := []string{revOld.String(), revNew.String()}

	itemIDs := func(res *SearchResult) map[string]bool {
		m := make(map[string]bool, len(res.Items))
		for _, it := range res.Items {
			m[it.ObjectRevisionRef] = true
		}
		return m
	}

	t.Run("event_time_before", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "event time before 2023-11-14T22:13:25Z",
			Refs:      obsRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[obs1.String()] || got[obs2.String()] || got[obs3.String()] {
			t.Fatalf("expected only obs1, got status=%s items=%+v", res.Status, res.Items)
		}
	})

	t.Run("event_time_after", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "event time after 2023-11-14T22:13:25Z",
			Refs:      obsRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || got[obs1.String()] || got[obs2.String()] || !got[obs3.String()] {
			t.Fatalf("expected only obs3, got status=%s items=%+v", res.Status, res.Items)
		}
	})

	t.Run("event_time_as_of_obs_targets", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "event time as of 2023-11-14T22:13:25Z",
			Refs:      obsRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[obs1.String()] || !got[obs2.String()] || got[obs3.String()] {
			t.Fatalf("expected obs1+obs2 without obs3, got status=%s items=%+v", res.Status, res.Items)
		}
	})

	t.Run("event_time_between", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "event time between 2023-11-14T22:13:20Z 2023-11-14T22:13:30Z",
			Refs:      obsRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[obs1.String()] || !got[obs2.String()] || got[obs3.String()] {
			t.Fatalf("expected obs1+obs2 in [t1,t3), got status=%s items=%+v", res.Status, res.Items)
		}
	})

	t.Run("event_time_as_of_object_only_without_obs_targets", func(t *testing.T) {
		err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			engine := NewProductionSearch()
			engine.IncludeRawSources = true
			f := DefaultQueryFacetSet()
			f.TemporalMode = TemporalAsOf
			f.TemporalQualifiers = []TemporalQualifier{{Kind: QualifierEventTimeAsOf, AtUS: t2US}}
			f.ExactIdentifiers = []string{revHist.String()}
			res, err := engine.Search(ctx, rx, SearchContext{
				Intent:         IntentStageAssistance,
				RawQuery:       "historical event_time",
				ProtectedQuery: "historical event_time",
				QueryFacets:    f,
				RepositoryID:   &repoID,
				Suppression:    CurrentSuppression(0, nil),
				Budget: RetrievalBudget{
					CandidatesRemaining: 8,
					TokensRemaining:     2000,
					LatencyUSRemaining:  1_000_000,
				},
			})
			if err != nil {
				return err
			}
			if len(res.Candidates) != 1 || res.Candidates[0].CandidateID != revHist.String() {
				t.Fatalf("expected only historical object %s, got %+v", revHist, res.Candidates)
			}
			for _, c := range res.Candidates {
				if c.RowVariant == CandidateEvidenceSurface {
					t.Fatalf("raw evidence_surface leaked into object-only EventTimeAsOf: %+v", c)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithReadTx: %v", err)
		}
	})

	seqRefs := []string{obs1.String(), obs2.String(), obs3.String(), obsOtherStream.String()}
	t.Run("source_sequence_at_most", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "source sequence at most 2",
			Refs:      seqRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[obs1.String()] || !got[obs2.String()] ||
			got[obs3.String()] || got[obsOtherStream.String()] || len(res.Items) != 2 {
			t.Fatalf("expected only stream-a obs1+obs2, got status=%s items=%+v", res.Status, res.Items)
		}
	})
	t.Run("source_sequence_before", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "source sequence before 2",
			Refs:      seqRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[obs1.String()] ||
			got[obs2.String()] || got[obs3.String()] || got[obsOtherStream.String()] || len(res.Items) != 1 {
			t.Fatalf("expected only stream-a obs1, got status=%s items=%+v", res.Status, res.Items)
		}
	})
	t.Run("source_sequence_after", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "source sequence after 2",
			Refs:      seqRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || got[obs1.String()] || got[obs2.String()] ||
			!got[obs3.String()] || got[obsOtherStream.String()] || len(res.Items) != 1 {
			t.Fatalf("expected only stream-a obs3, got status=%s items=%+v", res.Status, res.Items)
		}
	})

	t.Run("valid_as_of_t3", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "valid as of 2023-11-14T22:13:30Z",
			Refs:      revRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || got[revOld.String()] || !got[revNew.String()] {
			t.Fatalf("expected only revNew valid as of t3, got status=%s items=%+v", res.Status, res.Items)
		}
	})
	t.Run("valid_as_of_t2_half_open_boundary", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "valid as of 2023-11-14T22:13:25Z",
			Refs:      revRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || got[revOld.String()] || !got[revNew.String()] {
			t.Fatalf("valid_until=t2 must be exclusive; expected only revNew, got %+v", res.Items)
		}
	})
	t.Run("validity_starts_before_t2", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "validity starts before 2023-11-14T22:13:25Z",
			Refs:      revRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[revOld.String()] || got[revNew.String()] {
			t.Fatalf("expected revOld starting before t2 without revNew, got %+v", res.Items)
		}
	})
	t.Run("validity_starts_after_t1", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "validity starts after 2023-11-14T22:13:20Z",
			Refs:      revRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || got[revOld.String()] || !got[revNew.String()] {
			t.Fatalf("expected only revNew starting after t1, got %+v", res.Items)
		}
	})
	t.Run("validity_overlaps_t1_t2", func(t *testing.T) {
		res, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "validity overlaps 2023-11-14T22:13:20Z 2023-11-14T22:13:25Z",
			Refs:      revRefs,
		})
		if err != nil {
			t.Fatalf("Search err: %v", err)
		}
		got := itemIDs(res)
		if res.Status != StatusOk || !got[revOld.String()] || got[revNew.String()] {
			t.Fatalf("expected revOld overlapping [t1,t2) without revNew, got %+v", res.Items)
		}
	})

	t.Run("timeline_and_latest_by_event_time", func(t *testing.T) {
		revOrder := []string{obs3.String(), obs1.String(), obs2.String()}
		tlRes, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "timeline by event time",
			Refs:      revOrder,
		})
		if err != nil {
			t.Fatalf("timeline err: %v", err)
		}
		if len(tlRes.Items) < 3 ||
			tlRes.Items[0].ObjectRevisionRef != obs1.String() ||
			tlRes.Items[1].ObjectRevisionRef != obs2.String() ||
			tlRes.Items[2].ObjectRevisionRef != obs3.String() {
			t.Fatalf("expected chronological [obs1, obs2, obs3], got %+v", tlRes.Items)
		}

		latRes, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: repoID.String(),
			Input:     "latest by event time",
			Refs:      revOrder,
		})
		if err != nil {
			t.Fatalf("latest err: %v", err)
		}
		if len(latRes.Items) < 1 || latRes.Items[0].ObjectRevisionRef != obs3.String() {
			t.Fatalf("expected latest obs3 first, got %+v", latRes.Items)
		}
	})
}
