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
	"evertrace/tests/memtest"
)

func TestTemporalDSLQualifiersAndEventTimeAsOfObsTargets(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID, wtID := model.NewRepositoryID(), model.NewWorktreeID()
	seedRepo(t, st, repoID, false, false)
	seedWorktreeRow(t, st, wtID, repoID, "active")

	const (
		t1US int64 = 1_700_000_000_000_000
		t2US int64 = 1_700_000_005_000_000
		t3US int64 = 1_700_000_010_000_000
	)
	makeObs := func(tag byte) model.SourceObservationID {
		var d [32]byte
		d[0], d[31] = 0x91, tag
		return model.SourceObservationIDFromDigest(d)
	}
	obs1, obs2, obs3, obsOtherStream := makeObs(1), makeObs(2), makeObs(3), makeObs(4)
	atomOld, revOld := model.NewAtomID(), model.NewRevisionID()
	atomNew, revNew := model.NewAtomID(), model.NewRevisionID()
	atomHist, revHist := model.NewAtomID(), model.NewRevisionID()
	rStr, wStr := repoID.String(), wtID.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedObs := func(obs model.SourceObservationID, inst string, seq, evTime int64, domain, srcKind, text string) error {
			d := sha256.Sum256([]byte(obs.String()))
			obsStr := obs.String()
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: obsStr, SourceReceiptID: model.SourceReceiptIDFromDigest(d).String(),
				SourceInstanceID: inst, SourceRevision: "rev1", SourceRecordIdentity: obsStr,
				SourceSessionRef: "sess-temporal", SourceKind: "codex_session_jsonl",
				ObservationRole: string(model.ObservationRoleMessage), ArchiveMode: "exact",
				SourceSequence: seq, CasRef: "cas:" + hex.EncodeToString(d[:]),
				ProtectedLength: int64(len(text)), OriginalLength: int64(len(text)),
				EventTimeUS: evTime, RecordedAtUS: evTime, RepositoryID: &rStr, WorktreeID: &wStr,
				SurfaceText: &text, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			_, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: obsStr, RowVariant: SearchEvidenceSurface, CandidateID: &obsStr, SourceRef: &obsStr,
				SourceKind: &srcKind, SourceRole: memtest.StrPtr("user"),
				ContentTrust: memtest.StrPtr(string(model.ContentTrustObserved)),
				CaptureCompleteness: memtest.StrPtr(string(model.CaptureCompletenessComplete)),
				InstructionAuthority: "none", RepositoryID: &rStr, WorktreeID: &wStr,
				EventTimeUS: evTime, RecordedAtUS: evTime, SourceSequence: seq, TimeDomain: domain, Text: text,
			})
			return err
		}
		for _, o := range []struct {
			id              model.SourceObservationID
			inst            string
			seq, ev         int64
			dom, kind, text string
		}{
			{obs1, "stream-a", 1, t1US, "event_time", SearchEvidenceSurface, "obs turn 1"},
			{obs2, "stream-a", 2, t2US, "source_timestamp", "codex_session_jsonl", "obs turn 2"},
			{obs3, "stream-a", 3, t3US, "event_time", SearchEvidenceSurface, "obs turn 3"},
			{obsOtherStream, "stream-b", 1, t1US, "event_time", SearchEvidenceSurface, "other stream"},
		} {
			if err := seedObs(o.id, o.inst, o.seq, o.ev, o.dom, o.kind, o.text); err != nil {
				return err
			}
		}

		seedAtom := func(aid model.AtomID, rid model.RevisionID, cur string, ev int64, dom string, vFrom int64, vUntil *int64, text string) error {
			a := model.Atom{
				AtomID: aid, RevisionID: rid, Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicSupported,
				LifecycleStatus: model.AtomLifecycleActive, Authority: model.AuthorityUserExplicit,
				Scope: model.RepositoryScope(repoID), ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval:      model.ValidityInterval{ValidFromUS: vFrom, ValidUntilUS: vUntil},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obs1},
				Value:                 model.AtomValue{Subject: "tmp", Predicate: "val", Text: text},
			}
			raw, err := json.Marshal(a)
			if err != nil {
				return err
			}
			revStr, aStr := rid.String(), aid.String()
			if err := tx.UpsertAtom(store.Atom{
				RevisionID: revStr, AtomID: aStr, IsCurrent: cur == "current", Kind: "fact", ScopeKind: "repository",
				RepositoryID: &rStr, WorktreeID: &wStr, LifecycleStatus: "active", EpistemicStatus: "supported",
				Authority: "user_explicit", Subject: "tmp", Predicate: "val", Text: text,
				CreatedAtUS: ev, OccurredAtUS: ev, IngestedAtUS: ev, PayloadJSON: string(raw),
			}); err != nil {
				return err
			}
			_, err = tx.UpsertSearchDoc(store.SearchDoc{
				DocID: revStr, RowVariant: "object", CandidateID: &revStr, SourceRef: &aStr,
				ObjectKind: memtest.StrPtr("atom_revision"), Currentness: &cur, Lifecycle: memtest.StrPtr("active"),
				Authority: memtest.StrPtr("user_explicit"), InstructionAuthority: "none",
				RepositoryID: &rStr, WorktreeID: &wStr, EventTimeUS: ev, RecordedAtUS: ev, TimeDomain: dom, Text: text,
			})
			return err
		}

		vUntilT2 := memtest.Int64Ptr(t2US)
		if err := seedAtom(atomOld, revOld, "current", t3US, "none", t1US, vUntilT2, "old validity atom"); err != nil {
			return err
		}
		if err := seedAtom(atomNew, revNew, "current", t3US, "none", t2US, nil, "new validity atom"); err != nil {
			return err
		}
		return seedAtom(atomHist, revHist, "historical", t1US, "event_time", t1US, vUntilT2, "historical event_time atom")
	}); err != nil {
		t.Fatalf("seed temporal fixture: %v", err)
	}

	svc := &Service{Store: st}
	obsRefs := []string{obs1.String(), obs2.String(), obs3.String()}
	seqRefs := []string{obs1.String(), obs2.String(), obs3.String(), obsOtherStream.String()}
	revRefs := []string{revOld.String(), revNew.String()}

	cases := []struct {
		name      string
		input     string
		refs      []string
		wantIDs   []string
		forbidIDs []string
		exactLen  int
	}{
		{"event_time_before", "event time before 2023-11-14T22:13:25Z", obsRefs,
			[]string{obs1.String()}, []string{obs2.String(), obs3.String()}, 0},
		{"event_time_after", "event time after 2023-11-14T22:13:25Z", obsRefs,
			[]string{obs3.String()}, []string{obs1.String(), obs2.String()}, 0},
		{"event_time_as_of_obs_targets", "event time as of 2023-11-14T22:13:25Z", obsRefs,
			[]string{obs1.String(), obs2.String()}, []string{obs3.String()}, 0},
		{"event_time_between", "event time between 2023-11-14T22:13:20Z 2023-11-14T22:13:30Z", obsRefs,
			[]string{obs1.String(), obs2.String()}, []string{obs3.String()}, 0},
		{"source_sequence_at_most", "source sequence at most 2", seqRefs,
			[]string{obs1.String(), obs2.String()}, []string{obs3.String(), obsOtherStream.String()}, 2},
		{"source_sequence_before", "source sequence before 2", seqRefs,
			[]string{obs1.String()}, []string{obs2.String(), obs3.String(), obsOtherStream.String()}, 1},
		{"source_sequence_after", "source sequence after 2", seqRefs,
			[]string{obs3.String()}, []string{obs1.String(), obs2.String(), obsOtherStream.String()}, 1},
		{"valid_as_of_t3", "valid as of 2023-11-14T22:13:30Z", revRefs,
			[]string{revNew.String()}, []string{revOld.String()}, 0},
		{"valid_as_of_t2_half_open_boundary", "valid as of 2023-11-14T22:13:25Z", revRefs,
			[]string{revNew.String()}, []string{revOld.String()}, 0},
		{"validity_starts_before_t2", "validity starts before 2023-11-14T22:13:25Z", revRefs,
			[]string{revOld.String()}, []string{revNew.String()}, 0},
		{"validity_starts_after_t1", "validity starts after 2023-11-14T22:13:20Z", revRefs,
			[]string{revNew.String()}, []string{revOld.String()}, 0},
		{"validity_overlaps_t1_t2", "validity overlaps 2023-11-14T22:13:20Z 2023-11-14T22:13:25Z", revRefs,
			[]string{revOld.String()}, []string{revNew.String()}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: repoID.String(), Input: tc.input, Refs: tc.refs,
			})
			if err != nil || res.Status != StatusOk {
				t.Fatalf("Search failed: status=%v err=%v", res, err)
			}
			got := make(map[string]bool, len(res.Items))
			for _, it := range res.Items {
				got[it.ObjectRevisionRef] = true
			}
			if tc.exactLen > 0 && len(res.Items) != tc.exactLen {
				t.Fatalf("expected %d items, got %d (%+v)", tc.exactLen, len(res.Items), res.Items)
			}
			for _, id := range tc.wantIDs {
				if !got[id] {
					t.Fatalf("missing wanted id %s in %+v", id, res.Items)
				}
			}
			for _, id := range tc.forbidIDs {
				if got[id] {
					t.Fatalf("unexpected forbidden id %s in %+v", id, res.Items)
				}
			}
		})
	}

	t.Run("event_time_as_of_object_only_without_obs_targets", func(t *testing.T) {
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			engine := NewProductionSearch()
			engine.IncludeRawSources = true
			f := DefaultQueryFacetSet()
			f.TemporalMode = TemporalAsOf
			f.TemporalQualifiers = []TemporalQualifier{{Kind: QualifierEventTimeAsOf, AtUS: t2US}}
			f.ExactIdentifiers = []string{revHist.String()}
			res, err := engine.Search(ctx, rx, SearchContext{
				Intent: IntentStageAssistance, RawQuery: "historical event_time", ProtectedQuery: "historical event_time",
				QueryFacets: f, RepositoryID: &repoID, Suppression: CurrentSuppression(0, nil),
				Budget: RetrievalBudget{CandidatesRemaining: 8, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000},
			})
			if err != nil {
				return err
			}
			if len(res.Candidates) != 1 || res.Candidates[0].CandidateID != revHist.String() ||
				res.Candidates[0].RowVariant == CandidateEvidenceSurface {
				t.Fatalf("expected only historical object %s, got %+v", revHist, res.Candidates)
			}
			return nil
		}); err != nil {
			t.Fatalf("WithReadTx: %v", err)
		}
	})

	t.Run("timeline_and_latest_by_event_time", func(t *testing.T) {
		revOrder := []string{obs3.String(), obs1.String(), obs2.String()}
		tlRes, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: repoID.String(), Input: "timeline by event time", Refs: revOrder,
		})
		if err != nil || len(tlRes.Items) < 3 ||
			tlRes.Items[0].ObjectRevisionRef != obs1.String() ||
			tlRes.Items[1].ObjectRevisionRef != obs2.String() ||
			tlRes.Items[2].ObjectRevisionRef != obs3.String() {
			t.Fatalf("expected chronological [obs1, obs2, obs3], got res=%+v err=%v", tlRes, err)
		}
		latRes, err := svc.Search(ctx, SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: repoID.String(), Input: "latest by event time", Refs: revOrder,
		})
		if err != nil || len(latRes.Items) < 1 || latRes.Items[0].ObjectRevisionRef != obs3.String() {
			t.Fatalf("expected latest obs3 first, got res=%+v err=%v", latRes, err)
		}
	})
}
