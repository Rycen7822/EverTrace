package search

import (
	"context"
	"slices"
	"testing"

	"evertrace/core/model"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
)

func TestMergeAndRankExactPrecedenceJointBoostAndFade(t *testing.T) {
	exact := makeSearchDoc("rev-exact", "atom_revision", "exact target", nil, nil)
	exact.SourceRef = memtest.StrPtr("atom-exact")
	solo := makeSearchDoc("rev-solo", "atom_revision", "unlinked hit", nil, nil)
	solo.SourceRef = memtest.StrPtr("atom-solo")
	episode := makeSearchDoc("rev-ep", "work_episode", "episode summary digest:sdig-1 obs:obs-shared", nil, memtest.StrPtr("task-a"))
	episode.Lifecycle = memtest.StrPtr("terminal")
	digest := makeSearchDoc("sdig-1", "semantic_digest", "structured digest", nil, nil)
	atom := makeSearchDoc("rev-atom", "atom_revision", "linked atom", nil, nil)
	atom.SourceRef = memtest.StrPtr("atom-linked")

	ranked := MergeAndRank(
		[]store.SearchDoc{exact},
		[]store.SearchDoc{solo, episode, digest, atom},
		nil, map[string]int{},
		map[string]map[string]struct{}{"rev-atom": {"obs:obs-shared": {}}},
		&VitalitySearchOverlay{Mode: VitalityExcludeDormant, Overlay: VitalityOverlaySnapshot{FadeBps: map[string]uint16{"atom-exact": 7_000}}},
	)
	pos := func(id string) int {
		for i, r := range ranked {
			if derefStr(r.Doc.CandidateID) == id {
				return i
			}
		}
		return -1
	}
	if pos("rev-exact") != 0 || pos("rev-ep") >= pos("rev-solo") ||
		pos("sdig-1") >= pos("rev-solo") || pos("rev-atom") >= pos("rev-solo") {
		t.Fatalf("ranking order mismatch: exact=%d ep=%d digest=%d atom=%d solo=%d",
			pos("rev-exact"), pos("rev-ep"), pos("sdig-1"), pos("rev-atom"), pos("rev-solo"))
	}
}

func TestMergeAndRankFadeDemotesFadingBelowFreshDualWhileBeatingWeak(t *testing.T) {
	mk := func(rev, atom, txt string) store.SearchDoc {
		d := makeSearchDoc(rev, "atom_revision", txt, nil, nil)
		d.SourceRef = memtest.StrPtr(atom)
		return d
	}
	exact, fadingTop := mk("rev-exact", "atom-exact", "exact hit"), mk("rev-fading", "atom-fading", "best semantic match")
	freshSecond, freshWeak := mk("rev-fresh", "atom-fresh", "newer match"), mk("rev-weak", "atom-weak", "distant match")

	ranked := MergeAndRank(
		[]store.SearchDoc{exact},
		[]store.SearchDoc{fadingTop, freshSecond, freshWeak},
		nil, map[string]int{fadingTop.DocID: 0, freshSecond.DocID: 1}, nil,
		&VitalitySearchOverlay{
			Mode:    VitalityExcludeDormant,
			Overlay: VitalityOverlaySnapshot{FadeBps: map[string]uint16{"atom-exact": 7_000, "atom-fading": 7_000}},
		},
	)
	got := make([]string, len(ranked))
	for i, r := range ranked {
		got[i] = derefStr(r.Doc.CandidateID)
	}
	want := []string{"rev-exact", "rev-fresh", "rev-fading", "rev-weak"}
	if !slices.Equal(got, want) {
		t.Fatalf("fade ranking mismatch: got=%v want=%v", got, want)
	}
}

func TestHybridCJKFTS5AndSQ8VectorRRFFusionWithInstrAndBM25TieBreak(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	const modelName, dims = "test-embed-v1", 4

	revExact, revDual, revFTSOnly := model.NewRevisionID().String(), model.NewRevisionID().String(), model.NewRevisionID().String()
	revVecOnly, revWildFalse, revWildTrue := model.NewRevisionID().String(), model.NewRevisionID().String(), model.NewRevisionID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, pair := range [][2]string{
			{revExact, "exact lookup unrelated text"},
			{revDual, "中文记忆检索 架构与混合排序 S19_SECRET_CANARY"},
			{revFTSOnly, "中文记忆检索 纯词法命中"},
			{revVecOnly, "dense semantic match only for vector channel"},
			{revWildFalse, "threshold 100XYZab matched only by LIKE"},
			{revWildTrue, "threshold 100%_a'b literal match"},
		} {
			if _, err := tx.UpsertSearchDoc(makeSearchDoc(pair[0], "atom_revision", pair[1], &repoStr, nil)); err != nil {
				return err
			}
		}
		return tx.UpsertVectors(modelName, dims, []vector.UpsertEntry{
			{DocID: "search:object:" + revVecOnly, ContentHash: "h1", ObjectKind: "atom_revision", RepoID: repoStr, Embedding: memtest.UnitVec(dims, 0)},
			{DocID: "search:object:" + revDual, ContentHash: "h2", ObjectKind: "atom_revision", RepoID: repoStr, Embedding: []float32{0.95, 0.31, 0, 0}},
		}, 1_000)
	}); err != nil {
		t.Fatalf("seed db: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		facets := DefaultQueryFacetSet()
		facets.ExactIdentifiers = []string{revExact}
		res, err := NewProductionSearch().SearchWithEmbedding(ctx, rx, SearchContext{
			Intent: IntentStageAssistance, RawQuery: "中文记忆检索", ProtectedQuery: "中文记忆检索",
			QueryFacets: facets, RepositoryID: &repoID, Suppression: CurrentSuppression(0, nil),
			Budget: RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000, HopsRemaining: 1},
		}, modelName, memtest.UnitVec(dims, 0))
		if err != nil {
			return err
		}
		if len(res.Candidates) < 4 || res.Candidates[0].CandidateID != revExact || res.Candidates[1].CandidateID != revDual {
			t.Fatalf("hybrid fusion mismatch: %+v", res.Candidates)
		}
		if _, ok := res.Candidates[1].RetrievalOrigins["fts"]; !ok {
			t.Fatalf("dual hit missing fts origin: %v", res.Candidates[1].RetrievalOrigins)
		}
		if _, ok := res.Candidates[1].RetrievalOrigins["vector"]; !ok {
			t.Fatalf("dual hit missing vector origin: %v", res.Candidates[1].RetrievalOrigins)
		}
		hits, err := QueryFTS(rx, "threshold", HardFilter{ObjectOnly: true, RepositoryID: repoStr, ConditionLiterals: []string{"100%_a'b"}}, 10)
		if err != nil || len(hits) != 1 || derefStr(hits[0].Doc.CandidateID) != revWildTrue {
			t.Fatalf("instr() filter failed: hits=%+v err=%v", hits, err)
		}
		phraseHits, err := QueryFTS(rx, "S19_SECRET_CANARY", HardFilter{ObjectOnly: true, RepositoryID: repoStr}, 10)
		if err != nil || len(phraseHits) != 1 || derefStr(phraseHits[0].Doc.CandidateID) != revDual {
			t.Fatalf("underscore phrase query failed: hits=%+v err=%v", phraseHits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestBM25TieBreakDeterministicDocIDOrder(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, id := range []string{"doc-e", "doc-b", "doc-a", "doc-d", "doc-c"} {
			d := makeSearchDoc(id, "atom_revision", "identical tiebreak corpus alpha beta", nil, nil)
			d.DocID = id
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed tiebreak: %v", err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := QueryFTS(rx, "identical tiebreak", HardFilter{ObjectOnly: true}, 2)
		if err != nil || len(hits) != 2 || hits[0].Doc.DocID != "doc-a" || hits[1].Doc.DocID != "doc-b" {
			t.Fatalf("expected deterministic tie-break [doc-a, doc-b], got hits=%+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tiebreak: %v", err)
	}
}

func TestBucketedSelectionPreventsL0CrowdingOutL2(t *testing.T) {
	candidates := make([]SearchCandidate, 0, 13)
	for i := range 10 {
		ch := string(rune('0' + i))
		candidates = append(candidates, SearchCandidate{
			CandidateID: "ev-" + ch, SourceRef: "obs-" + ch, RowVariant: CandidateEvidenceSurface,
			ObjectKind: SearchEvidenceSurface, Text: "raw evidence turn spam",
			RetrievalOrigins: map[string]struct{}{"evidence_fts": {}},
		})
	}
	ftsOrigin := map[string]struct{}{"fts": {}}
	candidates = append(candidates,
		SearchCandidate{
			CandidateID: "atom-1", SourceRef: "atom:1", RowVariant: CandidateObject,
			ObjectKind: "atom_revision", Text: "durable constraint atom", RetrievalOrigins: ftsOrigin,
		},
		SearchCandidate{
			CandidateID: "proc-1", SourceRef: "proc:1", RowVariant: CandidateObject,
			ObjectKind: "procedure_revision", Text: "runbook procedure", RetrievalOrigins: ftsOrigin,
		},
		SearchCandidate{
			CandidateID: "sdig-1", SourceRef: "sdig:1", RowVariant: CandidateObject,
			ObjectKind: "semantic_digest", Text: "episode digest summary", RetrievalOrigins: ftsOrigin,
		},
	)
	selected, omitted, _ := SelectBucketedCandidates(candidates, 4, 2000, false)
	gotKinds := map[string]bool{}
	for _, c := range selected {
		gotKinds[c.ObjectKind] = true
	}
	if len(selected) != 4 || len(omitted) != 9 || !gotKinds["atom_revision"] || !gotKinds["procedure_revision"] || !gotKinds["semantic_digest"] {
		t.Fatalf("bucketed selection mismatch: selected=%+v omitted=%d", selected, len(omitted))
	}
}

func TestRelationExpansionAndConflictDetection(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	revA, revB, revC := model.NewRevisionID().String(), model.NewRevisionID().String(), model.NewRevisionID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, pair := range [][2]string{
			{revA, "always enable WAL synchronous FULL for durability"},
			{revB, "never enable synchronous FULL because of latency"},
			{revC, "supporting benchmark trace for WAL"},
		} {
			if _, err := tx.UpsertSearchDoc(makeSearchDoc(pair[0], "atom_revision", pair[1], nil, nil)); err != nil {
				return err
			}
		}
		if err := tx.UpsertRelation(store.Relation{RelationKind: AtomContradictsRelation, SourceID: revA, TargetID: revB}); err != nil {
			return err
		}
		return tx.UpsertRelation(store.Relation{RelationKind: AtomSupportsRelation, SourceID: revB, TargetID: revC})
	}); err != nil {
		t.Fatalf("seed relations: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		exp, err := ExpandRelations(rx, []string{revA}, []string{AtomContradictsRelation, AtomSupportsRelation}, 2, 10)
		if err != nil || len(exp.NeighborRefs) != 2 {
			t.Fatalf("expected 2 neighbors across 2 hops, got %+v err=%v", exp, err)
		}
		facets := DefaultQueryFacetSet()
		facets.RelationRequirements = []string{AtomContradictsRelation}
		res, err := NewProductionSearch().Search(ctx, rx, SearchContext{
			Intent: IntentStageAssistance, RawQuery: "synchronous FULL", ProtectedQuery: "synchronous FULL",
			QueryFacets: facets, Suppression: CurrentSuppression(0, nil),
			Budget: RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000, HopsRemaining: 1},
		})
		if err != nil || res.Completeness != CompletenessConflicted {
			t.Fatalf("expected CompletenessConflicted, got res=%+v err=%v", res, err)
		}
		confCount := 0
		for _, c := range res.Candidates {
			if c.Conflicted {
				confCount++
			}
		}
		if confCount != 2 {
			t.Fatalf("expected 2 conflicted candidates, got %d", confCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestOpenWorkEpisodeNonLeakageAndFailClosedGuards(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	openEp := makeSearchDoc("ep-open", "work_episode", "unfinished episode secret topic", nil, nil)
	openEp.Lifecycle = memtest.StrPtr("active")
	closedEp := makeSearchDoc("ep-closed", "work_episode", "finished episode secret topic", nil, nil)
	closedEp.Lifecycle = memtest.StrPtr("terminal")

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.UpsertSearchDoc(openEp); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(closedEp)
		return err
	}); err != nil {
		t.Fatalf("seed episodes: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		engine := NewProductionSearch()
		f := DefaultQueryFacetSet()
		f.LifecycleBoundary = LifecycleAny
		budget := RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000}

		res, err := engine.Search(ctx, rx, SearchContext{
			Intent: IntentStageAssistance, RawQuery: "episode secret topic", ProtectedQuery: "episode secret topic",
			QueryFacets: f, Suppression: CurrentSuppression(0, nil), Budget: budget,
		})
		if err != nil || len(res.Candidates) != 1 || res.Candidates[0].CandidateID != "ep-closed" {
			t.Fatalf("open work_episode leaked! got=%+v err=%v", res, err)
		}
		if suppRes, err := engine.Search(ctx, rx, SearchContext{
			Intent: IntentStageAssistance, RawQuery: "episode", ProtectedQuery: "episode",
			QueryFacets: f, Suppression: UnavailableSuppression(), Budget: budget,
		}); err != nil || suppRes.Completeness != CompletenessUnknown || len(suppRes.Candidates) != 0 {
			t.Fatalf("expected fail-closed empty Unknown on unavailable suppression, got %+v err=%v", suppRes, err)
		}
		negF := DefaultQueryFacetSet()
		negF.Polarity = PolarityNegative
		if negRes, err := engine.Search(ctx, rx, SearchContext{
			Intent: IntentStageAssistance, RawQuery: "episode", ProtectedQuery: "episode",
			QueryFacets: negF, Suppression: CurrentSuppression(0, nil), Budget: budget,
		}); err != nil || negRes.Completeness != CompletenessUnknown || len(negRes.Candidates) != 0 {
			t.Fatalf("expected fail-closed empty Unknown on negative polarity, got %+v err=%v", negRes, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}
