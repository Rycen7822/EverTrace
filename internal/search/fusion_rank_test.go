package search

import (
	"context"
	"path/filepath"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

func strPtr(s string) *string { return &s }

func openTestStore(t *testing.T) (*store.Store, *vector.SQ8Index) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	idx := vector.NewIndex()
	st, err := store.Open(dir, store.WithVectorIndex(idx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, idx
}

func makeSearchDoc(id, kind, text string, repoID, taskID *string) store.SearchDoc {
	return store.SearchDoc{
		DocID:                 "search:object:" + id,
		RowVariant:            "object",
		CandidateID:           strPtr(id),
		SourceRef:             strPtr(id),
		SourceKind:            strPtr("object_projection"),
		ObjectKind:            strPtr(kind),
		Currentness:           strPtr("current"),
		Lifecycle:             strPtr("active"),
		InstructionAuthority:  "none",
		TaskID:                taskID,
		RepositoryID:          repoID,
		EventTimeUS:           1_000,
		RecordedAtUS:          1_000,
		SourceSequence:        1,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  text,
	}
}

func TestMergeAndRankExactPrecedenceJointBoostAndFade(t *testing.T) {
	exact := makeSearchDoc("rev-exact", "atom_revision", "exact target", nil, nil)
	exact.SourceRef = strPtr("atom-exact")
	solo := makeSearchDoc("rev-solo", "atom_revision", "unlinked hit", nil, nil)
	solo.SourceRef = strPtr("atom-solo")
	episode := makeSearchDoc("rev-ep", "work_episode", "episode summary digest:sdig-1 obs:obs-shared", nil, strPtr("task-a"))
	episode.Lifecycle = strPtr("terminal")
	digest := makeSearchDoc("sdig-1", "semantic_digest", "structured digest", nil, nil)
	atom := makeSearchDoc("rev-atom", "atom_revision", "linked atom", nil, nil)
	atom.SourceRef = strPtr("atom-linked")

	// Standalone starts ahead of episode/digest/atom in FTS rank, but episode+digest+atom
	// share corroboration via digest token and atom_obs overlap.
	atomObs := map[string]map[string]struct{}{
		"rev-atom": {"obs:obs-shared": {}},
	}
	// Apply 30% fade to exact hit too — exact hit MUST stay #1 without fade!
	overlay := &VitalitySearchOverlay{
		Mode: VitalityExcludeDormant,
		Overlay: VitalityOverlaySnapshot{
			FadeBps: map[string]uint16{"atom-exact": 7_000},
		},
	}

	ranked := MergeAndRank(
		[]store.SearchDoc{exact},
		[]store.SearchDoc{solo, episode, digest, atom},
		nil,
		map[string]int{},
		atomObs,
		overlay,
	)

	pos := func(id string) int {
		for i, r := range ranked {
			if derefStr(r.Doc.CandidateID) == id {
				return i
			}
		}
		return -1
	}
	if pos("rev-exact") != 0 {
		t.Fatalf("exact hit must stay first, got pos=%d", pos("rev-exact"))
	}
	if pos("rev-ep") >= pos("rev-solo") {
		t.Fatalf("corroborated episode must outrank unlinked solo: ep=%d solo=%d", pos("rev-ep"), pos("rev-solo"))
	}
	if pos("sdig-1") >= pos("rev-solo") {
		t.Fatalf("linked digest must outrank unlinked solo: digest=%d solo=%d", pos("sdig-1"), pos("rev-solo"))
	}
	if pos("rev-atom") >= pos("rev-solo") {
		t.Fatalf("linked atom must outrank unlinked solo: atom=%d solo=%d", pos("rev-atom"), pos("rev-solo"))
	}
}

func TestMergeAndRankFadeDemotesFadingBelowFreshDualWhileBeatingWeak(t *testing.T) {
	exact := makeSearchDoc("rev-exact", "atom_revision", "exact hit", nil, nil)
	exact.SourceRef = strPtr("atom-exact")
	fadingTop := makeSearchDoc("rev-fading", "atom_revision", "best semantic match", nil, nil)
	fadingTop.SourceRef = strPtr("atom-fading")
	freshSecond := makeSearchDoc("rev-fresh", "atom_revision", "newer match", nil, nil)
	freshSecond.SourceRef = strPtr("atom-fresh")
	freshWeak := makeSearchDoc("rev-weak", "atom_revision", "distant match", nil, nil)
	freshWeak.SourceRef = strPtr("atom-weak")

	overlay := &VitalitySearchOverlay{
		Mode: VitalityExcludeDormant,
		Overlay: VitalityOverlaySnapshot{
			FadeBps: map[string]uint16{
				"atom-exact":  7_000,
				"atom-fading": 7_000, // 30% max penalty
			},
		},
	}
	vecRanks := map[string]int{
		fadingTop.DocID:   0,
		freshSecond.DocID: 1,
	}
	ranked := MergeAndRank(
		[]store.SearchDoc{exact},
		[]store.SearchDoc{fadingTop, freshSecond, freshWeak},
		nil,
		vecRanks,
		nil,
		overlay,
	)
	got := make([]string, len(ranked))
	for i, r := range ranked {
		got[i] = derefStr(r.Doc.CandidateID)
	}
	want := []string{"rev-exact", "rev-fresh", "rev-fading", "rev-weak"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("fade ranking mismatch: got=%v want=%v", got, want)
		}
	}
}

func TestHybridCJKFTS5AndSQ8VectorRRFFusionWithInstrAndBM25TieBreak(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID()
	repoStr := repoID.String()

	const modelName = "test-embed-v1"
	const dims = 4

	revExact := model.NewRevisionID().String()
	revDual := model.NewRevisionID().String()
	revFTSOnly := model.NewRevisionID().String()
	revVecOnly := model.NewRevisionID().String()
	revWildcardFalse := model.NewRevisionID().String()
	revWildcardTrue := model.NewRevisionID().String()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		docs := []store.SearchDoc{
			makeSearchDoc(revExact, "atom_revision", "exact lookup unrelated text", &repoStr, nil),
			makeSearchDoc(revDual, "atom_revision", "中文记忆检索 架构与混合排序 S19_SECRET_CANARY", &repoStr, nil),
			makeSearchDoc(revFTSOnly, "atom_revision", "中文记忆检索 纯词法命中", &repoStr, nil),
			makeSearchDoc(revVecOnly, "atom_revision", "dense semantic match only for vector channel", &repoStr, nil),
			makeSearchDoc(revWildcardFalse, "atom_revision", "threshold 100XYZab matched only by LIKE", &repoStr, nil),
			makeSearchDoc(revWildcardTrue, "atom_revision", "threshold 100%_a'b literal match", &repoStr, nil),
		}
		for _, d := range docs {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return tx.UpsertVectors(modelName, dims, []vector.UpsertEntry{
			{DocID: "search:object:" + revVecOnly, ContentHash: "h1", ObjectKind: "atom_revision", RepoID: repoStr, Embedding: []float32{1, 0, 0, 0}},
			{DocID: "search:object:" + revDual, ContentHash: "h2", ObjectKind: "atom_revision", RepoID: repoStr, Embedding: []float32{0.95, 0.31, 0, 0}},
		}, 1_000)
	})
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	// 1. Hybrid Exact + CJK FTS5 + SQ8 Vector RRF fusion.
	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		engine := NewProductionSearch()
		facets := DefaultQueryFacetSet()
		facets.ExactIdentifiers = []string{revExact}
		sctx := SearchContext{
			Intent:         IntentStageAssistance,
			RawQuery:       "中文记忆检索",
			ProtectedQuery: "中文记忆检索",
			QueryFacets:    facets,
			RepositoryID:   &repoID,
			Suppression:    CurrentSuppression(0, nil),
			Budget: RetrievalBudget{
				CandidatesRemaining: 6,
				TokensRemaining:     2000,
				LatencyUSRemaining:  1_000_000,
				HopsRemaining:       1,
			},
		}
		res, err := engine.SearchWithEmbedding(ctx, rx, sctx, modelName, []float32{1, 0, 0, 0})
		if err != nil {
			return err
		}
		if len(res.Candidates) < 4 {
			t.Fatalf("expected >= 4 hybrid candidates, got %d: %+v", len(res.Candidates), res.Candidates)
		}
		// Exact-ID MUST be #0.
		if res.Candidates[0].CandidateID != revExact {
			t.Fatalf("expected exact hit #0=%s, got %s", revExact, res.Candidates[0].CandidateID)
		}
		// Dual FTS+Vector MUST beat FTS-only and Vector-only!
		if res.Candidates[1].CandidateID != revDual {
			t.Fatalf("expected dual FTS+Vector hit #1=%s, got %s", revDual, res.Candidates[1].CandidateID)
		}
		if _, ok := res.Candidates[1].RetrievalOrigins["fts"]; !ok {
			t.Fatalf("dual hit missing fts origin: %v", res.Candidates[1].RetrievalOrigins)
		}
		if _, ok := res.Candidates[1].RetrievalOrigins["vector"]; !ok {
			t.Fatalf("dual hit missing vector origin: %v", res.Candidates[1].RetrievalOrigins)
		}

		// 2. instr() literal substring immunity against SQL LIKE wildcards `100%_a'b`.
		hits, err := QueryFTS(rx, "threshold", HardFilter{
			ObjectOnly:        true,
			RepositoryID:      repoStr,
			ConditionLiterals: []string{"100%_a'b"},
		}, 10)
		if err != nil {
			return err
		}
		if len(hits) != 1 || derefStr(hits[0].Doc.CandidateID) != revWildcardTrue {
			t.Fatalf("instr() filter failed: expected only %s, got %+v", revWildcardTrue, hits)
		}

		// 3. Underscore phrase grouping: S19_SECRET_CANARY matches exact adjacent phrase.
		phraseHits, err := QueryFTS(rx, "S19_SECRET_CANARY", HardFilter{
			ObjectOnly:   true,
			RepositoryID: repoStr,
		}, 10)
		if err != nil {
			return err
		}
		if len(phraseHits) != 1 || derefStr(phraseHits[0].Doc.CandidateID) != revDual {
			t.Fatalf("underscore phrase query failed: got %+v", phraseHits)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestBM25TieBreakDeterministicDocIDOrder(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	// Insert 5 identical-text documents so BM25 scores tie exactly at LIMIT=2!
	ids := []string{"doc-e", "doc-b", "doc-a", "doc-d", "doc-c"}
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, id := range ids {
			d := makeSearchDoc(id, "atom_revision", "identical tiebreak corpus alpha beta", nil, nil)
			d.DocID = id
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed tiebreak: %v", err)
	}

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := QueryFTS(rx, "identical tiebreak", HardFilter{ObjectOnly: true}, 2)
		if err != nil {
			return err
		}
		if len(hits) != 2 || hits[0].Doc.DocID != "doc-a" || hits[1].Doc.DocID != "doc-b" {
			t.Fatalf("expected deterministic tie-break [doc-a, doc-b], got %+v", hits)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read tiebreak: %v", err)
	}
}

func TestBucketedSelectionPreventsL0CrowdingOutL2(t *testing.T) {
	candidates := make([]SearchCandidate, 0, 13)
	for i := 0; i < 10; i++ {
		candidates = append(candidates, SearchCandidate{
			CandidateID:      "ev-" + string(rune('0'+i)),
			SourceRef:        "obs-" + string(rune('0'+i)),
			RowVariant:       CandidateEvidenceSurface,
			ObjectKind:       SearchEvidenceSurface,
			Text:             "raw evidence turn spam",
			RetrievalOrigins: map[string]struct{}{"evidence_fts": {}},
		})
	}
	candidates = append(candidates,
		SearchCandidate{
			CandidateID:      "atom-1",
			SourceRef:        "atom:1",
			RowVariant:       CandidateObject,
			ObjectKind:       "atom_revision",
			Text:             "durable constraint atom",
			RetrievalOrigins: map[string]struct{}{"fts": {}},
		},
		SearchCandidate{
			CandidateID:      "proc-1",
			SourceRef:        "proc:1",
			RowVariant:       CandidateObject,
			ObjectKind:       "procedure_revision",
			Text:             "runbook procedure",
			RetrievalOrigins: map[string]struct{}{"fts": {}},
		},
		SearchCandidate{
			CandidateID:      "sdig-1",
			SourceRef:        "sdig:1",
			RowVariant:       CandidateObject,
			ObjectKind:       "semantic_digest",
			Text:             "episode digest summary",
			RetrievalOrigins: map[string]struct{}{"fts": {}},
		},
	)

	selected, omitted, _ := SelectBucketedCandidates(candidates, 4, 2000, false)
	if len(selected) != 4 {
		t.Fatalf("expected 4 selected, got %d", len(selected))
	}
	gotKinds := map[string]bool{}
	for _, c := range selected {
		gotKinds[c.ObjectKind] = true
	}
	if !gotKinds["atom_revision"] || !gotKinds["procedure_revision"] || !gotKinds["semantic_digest"] {
		t.Fatalf("L0 evidence crowded out L2! selected=%+v", selected)
	}
	if len(omitted) != 9 {
		t.Fatalf("expected 9 omitted refs, got %d", len(omitted))
	}
}

func TestRelationExpansionAndConflictDetection(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	revA := model.NewRevisionID().String()
	revB := model.NewRevisionID().String()
	revC := model.NewRevisionID().String()

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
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
	})
	if err != nil {
		t.Fatalf("seed relations: %v", err)
	}

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// 2-hop expansion from revA reaches revB (hop 1) and revC (hop 2).
		exp, err := ExpandRelations(rx, []string{revA}, []string{AtomContradictsRelation, AtomSupportsRelation}, 2, 10)
		if err != nil {
			return err
		}
		if len(exp.NeighborRefs) != 2 {
			t.Fatalf("expected 2 neighbors across 2 hops, got %v", exp.NeighborRefs)
		}

		// Conflict detection inside ProductionSearch marks revA & revB conflicted -> CompletenessConflicted.
		engine := NewProductionSearch()
		facets := DefaultQueryFacetSet()
		facets.RelationRequirements = []string{AtomContradictsRelation}
		res, err := engine.Search(ctx, rx, SearchContext{
			Intent:         IntentStageAssistance,
			RawQuery:       "synchronous FULL",
			ProtectedQuery: "synchronous FULL",
			QueryFacets:    facets,
			Suppression:    CurrentSuppression(0, nil),
			Budget: RetrievalBudget{
				CandidatesRemaining: 6,
				TokensRemaining:     2000,
				LatencyUSRemaining:  1_000_000,
				HopsRemaining:       1,
			},
		})
		if err != nil {
			return err
		}
		if res.Completeness != CompletenessConflicted {
			t.Fatalf("expected CompletenessConflicted, got %s", res.Completeness)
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
	})
	if err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func TestOpenWorkEpisodeNonLeakageAndFailClosedGuards(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()

	openEp := makeSearchDoc("ep-open", "work_episode", "unfinished episode secret topic", nil, nil)
	openEp.Lifecycle = strPtr("active")
	closedEp := makeSearchDoc("ep-closed", "work_episode", "finished episode secret topic", nil, nil)
	closedEp.Lifecycle = strPtr("terminal")

	if err := ValidateSearchDoc(openEp, false); err == nil {
		t.Fatalf("non-canonical open work_episode must fail ValidateSearchDoc")
	}
	if err := ValidateSearchDoc(closedEp, false); err != nil {
		t.Fatalf("terminal work_episode should pass ValidateSearchDoc: %v", err)
	}

	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.UpsertSearchDoc(openEp); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(closedEp)
		return err
	})
	if err != nil {
		t.Fatalf("seed episodes: %v", err)
	}

	err = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		engine := NewProductionSearch()

		// Even with LifecycleAny, open work_episode MUST NOT leak!
		f := DefaultQueryFacetSet()
		f.LifecycleBoundary = LifecycleAny
		res, err := engine.Search(ctx, rx, SearchContext{
			Intent:         IntentStageAssistance,
			RawQuery:       "episode secret topic",
			ProtectedQuery: "episode secret topic",
			QueryFacets:    f,
			Suppression:    CurrentSuppression(0, nil),
			Budget:         RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000},
		})
		if err != nil {
			return err
		}
		if len(res.Candidates) != 1 || res.Candidates[0].CandidateID != "ep-closed" {
			t.Fatalf("open work_episode leaked! got=%+v", res.Candidates)
		}

		// Suppression Unavailable -> fail-closed Unknown empty result.
		suppRes, err := engine.Search(ctx, rx, SearchContext{
			Intent:         IntentStageAssistance,
			RawQuery:       "episode",
			ProtectedQuery: "episode",
			QueryFacets:    f,
			Suppression:    UnavailableSuppression(),
			Budget:         RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000},
		})
		if err != nil || suppRes.Completeness != CompletenessUnknown || len(suppRes.Candidates) != 0 {
			t.Fatalf("expected fail-closed empty Unknown on unavailable suppression, got %+v err=%v", suppRes, err)
		}

		// Negative polarity -> fail-closed Unknown empty result.
		negF := DefaultQueryFacetSet()
		negF.Polarity = PolarityNegative
		negRes, err := engine.Search(ctx, rx, SearchContext{
			Intent:         IntentStageAssistance,
			RawQuery:       "episode",
			ProtectedQuery: "episode",
			QueryFacets:    negF,
			Suppression:    CurrentSuppression(0, nil),
			Budget:         RetrievalBudget{CandidatesRemaining: 6, TokensRemaining: 2000, LatencyUSRemaining: 1_000_000},
		})
		if err != nil || negRes.Completeness != CompletenessUnknown || len(negRes.Candidates) != 0 {
			t.Fatalf("expected fail-closed empty Unknown on negative polarity, got %+v err=%v", negRes, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}
