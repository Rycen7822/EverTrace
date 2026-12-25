package store

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"evertrace/internal/vector"
)

type goldenFTS5File struct {
	FTS5 struct {
		MaxQueryTerms int `json:"max_query_terms"`
		Cases         []struct {
			Name       string  `json:"name"`
			Input      string  `json:"input"`
			IndexText  string  `json:"index_text"`
			MatchQuery *string `json:"match_query"`
		} `json:"cases"`
	} `json:"fts5"`
}

func TestFTS5Golden32Vectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "parity", "fts5_cjk_and_protect_golden.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var golden goldenFTS5File
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	if golden.FTS5.MaxQueryTerms != MaxQueryTerms {
		t.Fatalf("MaxQueryTerms=%d want %d", MaxQueryTerms, golden.FTS5.MaxQueryTerms)
	}
	if len(golden.FTS5.Cases) != 32 {
		t.Fatalf("expected 32 golden FTS5 vectors, got %d", len(golden.FTS5.Cases))
	}

	for _, tc := range golden.FTS5.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			gotIndex := NormalizeIndexText(tc.Input)
			if gotIndex != tc.IndexText {
				t.Fatalf("NormalizeIndexText(%q):\n got: %q\nwant: %q", tc.Input, gotIndex, tc.IndexText)
			}
			gotQuery, ok := NormalizeQueryText(tc.Input)
			if tc.MatchQuery == nil {
				if ok || gotQuery != "" {
					t.Fatalf("NormalizeQueryText(%q) = (%q, %v), want (\"\", false)", tc.Input, gotQuery, ok)
				}
			} else {
				if !ok || gotQuery != *tc.MatchQuery {
					t.Fatalf("NormalizeQueryText(%q):\n got: (%q, %v)\nwant: (%q, true)",
						tc.Input, gotQuery, ok, *tc.MatchQuery)
				}
			}
		})
	}
}

func TestFTS5SyncCJKUnderscoreTieBreakAndInstr(t *testing.T) {
	s := openTestStore(t)

	// 1. Seed mixed CJK, underscore canary, literal wildcards, and equal-score tie docs.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		docs := []SearchDoc{
			{
				DocID:                "zh-full",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "中文记忆检索 café retrieval",
			},
			{
				DocID:                "zh-single-only",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "单独的记字出现一次",
			},
			{
				DocID:                "canary-exact",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "S19_SECRET_CANARY_external_reference verified",
			},
			{
				DocID:                "canary-partial",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "s19 unrelated note without phrase",
			},
			{
				DocID:                "like-literal",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "literal marker rate=100%_a'b end",
			},
			{
				DocID:                "like-false-positive",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "literal marker rate=100XXa'b end",
			},
			{
				DocID:                "suppressed-doc",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				SuppressionRefHash:   strPtr("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
				Text:                 "suppressed needle needle needle",
			},
			{
				DocID:                "visible-doc",
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "visible needle",
			},
		}
		for _, d := range docs {
			if _, err := tx.UpsertSearchDoc(d); err != nil {
				return err
			}
		}
		// Insert 6 identical-text docs in scrambled doc_id order to force exact BM25 boundary tie.
		for _, id := range []string{"tie-f", "tie-b", "tie-d", "tie-a", "tie-e", "tie-c"} {
			if _, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                id,
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "tiebreaker alpha uniform score",
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed search_docs: %v", err)
	}

	// 2. Manual DELETE before upsert: update "zh-single-only" to remove old token completely.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID:                "zh-single-only",
			RowVariant:           "object",
			ObjectKind:           strPtr("atom_revision"),
			Currentness:          strPtr("current"),
			Lifecycle:            strPtr("active"),
			InstructionAuthority: "none",
			Text:                 "completely replaced text",
		})
		return err
	}); err != nil {
		t.Fatalf("update search_doc: %v", err)
	}

	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 14 || ftsCnt != 14 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		// Old token "单独" from updated doc must NOT match (zero stale inverted entries).
		staleHits, err := rx.SearchFTS(FTSSearchRequest{Query: "单独", Limit: 10})
		if err != nil {
			return err
		}
		if len(staleHits) != 0 {
			t.Fatalf("expected 0 hits for replaced token, got %d", len(staleHits))
		}

		// CJK substring bigram & unigram & folded Latin queries.
		for _, q := range []string{"检索", "记忆检索", "检", "cafe", "RETRIEVAL", `NOT foo:bar "quoted" * 检索`} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: q, Limit: 5})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", q, err)
			}
			if len(hits) == 0 || hits[0].Doc.DocID != "zh-full" {
				t.Fatalf("SearchFTS(%q) expected zh-full first, got %+v", q, hits)
			}
		}

		// Underscore phrase grouping matches exact phrase only.
		canaryHits, err := rx.SearchFTS(FTSSearchRequest{Query: "S19_SECRET_CANARY_external_reference", Limit: 5})
		if err != nil {
			return err
		}
		if len(canaryHits) != 1 || canaryHits[0].Doc.DocID != "canary-exact" {
			t.Fatalf("underscore phrase query expected [canary-exact], got %+v", canaryHits)
		}

		// Deterministic BM25 boundary tie-break: top 3 of 6 equal-score docs MUST be tie-a, tie-b, tie-c!
		tieHits, err := rx.SearchFTS(FTSSearchRequest{Query: "tiebreaker alpha", Limit: 3})
		if err != nil {
			return err
		}
		if len(tieHits) != 3 || tieHits[0].Doc.DocID != "tie-a" || tieHits[1].Doc.DocID != "tie-b" || tieHits[2].Doc.DocID != "tie-c" {
			t.Fatalf("expected deterministic tie-break [tie-a tie-b tie-c], got [%s %s %s]",
				tieHits[0].Doc.DocID, tieHits[1].Doc.DocID, tieHits[2].Doc.DocID)
		}

		// instr() literal matching immune to SQL LIKE % and _ wildcards.
		litHits, err := rx.SearchFTS(FTSSearchRequest{
			Query:             "literal marker",
			Limit:             5,
			ConditionLiterals: []string{"100%_a'b"},
		})
		if err != nil {
			return err
		}
		if len(litHits) != 1 || litHits[0].Doc.DocID != "like-literal" {
			t.Fatalf("instr() literal filter expected [like-literal], got %+v", litHits)
		}

		// Pre-LIMIT suppression filtering: suppressed-doc has stronger TF, but must be filtered BEFORE Limit=1!
		suppHits, err := rx.SearchFTS(FTSSearchRequest{
			Query:               "needle",
			Limit:               1,
			SuppressedRefHashes: []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		})
		if err != nil {
			return err
		}
		if len(suppHits) != 1 || suppHits[0].Doc.DocID != "visible-doc" {
			t.Fatalf("pre-LIMIT suppression expected [visible-doc], got %+v", suppHits)
		}
		return nil
	}); err != nil {
		t.Fatalf("FTS search verification: %v", err)
	}

	// Optimize and Compact preserve FTS parity and searchability.
	if err := s.Optimize(context.Background()); err != nil {
		t.Fatalf("Optimize: %v", err)
	}
	if err := s.Compact(context.Background()); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 14 || ftsCnt != 14 {
			t.Fatalf("post-compact FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-compact verify: %v", err)
	}
}

func TestUnifiedVitalitySurvivesCopyAndCascadeVectorPurge(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	// 1. Insert search_docs + search_vectors + vitality + proposal_audits + negative_pairs.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		for _, id := range []string{"doc-v1", "doc-v2"} {
			if _, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                id,
				RowVariant:           "object",
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				Text:                 "vector test " + id,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc-v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "doc-v2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 1000); err != nil {
			return err
		}

		// Dormant memory vitality: weak hit MUST NOT wake dormant; strong use MUST wake!
		dormantAt := int64(500)
		reason := "idle_expired"
		if err := tx.UpsertMemoryVitality(MemoryVitality{
			ObjectKind:        "atom",
			ObjectID:          "atom:dormant-1",
			State:             "dormant",
			DormantAtUS:       &dormantAt,
			DormantReason:     &reason,
			FadeMultiplierBPS: 7000,
			UpdatedAtUS:       500,
		}); err != nil {
			return err
		}
		vAfterWeak, err := tx.RecordWeakHit("atom", "atom:dormant-1", 600, 3)
		if err != nil {
			return err
		}
		if vAfterWeak.State != "dormant" {
			t.Fatalf("weak hit woke dormant memory: %+v", vAfterWeak)
		}

		// Active weak streak caps at maxStreak=3.
		for i := range 5 {
			v, err := tx.RecordWeakHit("atom", "atom:active-1", int64(100+i), 3)
			if err != nil {
				return err
			}
			if i >= 2 && v.WeakStreak != 3 {
				t.Fatalf("expected weak_streak capped at 3, got %d", v.WeakStreak)
			}
		}
		// Strong use resets weak_streak=0 and restores fade_multiplier_bps=10000.
		vWoke, err := tx.RecordStrongUse("atom", "atom:dormant-1", 700, true, true)
		if err != nil {
			return err
		}
		if vWoke.State != "active" || vWoke.WeakStreak != 0 || vWoke.FadeMultiplierBPS != 10000 || vWoke.StrongUseCount != 1 || vWoke.ManualWakeAtUS != 700 {
			t.Fatalf("unexpected strong-use wake state: %+v", vWoke)
		}

		// Proposal audit: revision bump resets deep_dream_ignore_count, preserves recurrence_count!
		if _, err := tx.RecordProposalAudit("proposal:1", "rev-1", 2, 1, 1000); err != nil {
			return err
		}
		pa2, err := tx.RecordProposalAudit("proposal:1", "rev-2", 0, 1, 2000)
		if err != nil {
			return err
		}
		if pa2.DeepDreamIgnoreCount != 0 || pa2.RecurrenceCount != 2 || pa2.LastRecurredAtUS != 2000 {
			t.Fatalf("proposal audit revision bump failed: %+v", pa2)
		}

		// Negative pairs: symmetric key + revision invalidation.
		if err := tx.UpsertNegativePair("repository", "atom:b", "rev-b1", "atom:a", "rev-a1", 1000); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed vitality & vectors: %v", err)
	}

	// Verify vector search finds doc-v1, and symmetric negative pair lookup works.
	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(context.Background(), "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 2)
		if err != nil {
			return err
		}
		if len(hits) != 2 || hits[0].DocID != "doc-v1" {
			t.Fatalf("unexpected vector hits: %+v", hits)
		}
		ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a1", "atom:b", "rev-b1")
		if err != nil || !ok {
			t.Fatalf("expected symmetric negative pair match, got ok=%v err=%v", ok, err)
		}
		// Bumped revision must NOT match.
		ok2, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a2", "atom:b", "rev-b1")
		if err != nil || ok2 {
			t.Fatalf("expected rev-bumped negative pair mismatch, got ok=%v err=%v", ok2, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read vectors & negative pairs: %v", err)
	}

	// 2. Delete search_docs doc-v1 -> ON DELETE CASCADE automatically deletes search_vectors!
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		return tx.DeleteSearchDoc("doc-v1")
	}); err != nil {
		t.Fatalf("DeleteSearchDoc: %v", err)
	}
	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		remVecs, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'doc-v1'`)
		if err != nil {
			return err
		}
		if remVecs != 0 {
			t.Fatalf("ON DELETE CASCADE failed: doc-v1 still has %d search_vectors rows", remVecs)
		}
		hits, err := rx.SearchVectors(context.Background(), "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 5)
		if err != nil {
			return err
		}
		for _, h := range hits {
			if h.DocID == "doc-v1" {
				t.Fatalf("deleted doc-v1 ghost leaked into vector search hits: %+v", hits)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify cascade delete: %v", err)
	}

	// 3. Copy evertrace.sqlite to a brand new directory (new dev/ino!) and verify
	//    unified vitality tables survive intact (no legacy vitality.sqlite inode wipe!).
	if err := s.Compact(context.Background()); err != nil {
		t.Fatalf("compact before copy: %v", err)
	}
	dbBytes, err := os.ReadFile(s.DBPath())
	if err != nil {
		t.Fatalf("read db bytes: %v", err)
	}
	copyRoot := filepath.Join(t.TempDir(), "copied-data")
	if err := os.MkdirAll(filepath.Join(copyRoot, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyRoot, "store", "evertrace.sqlite"), dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sCopy, err := Open(copyRoot)
	if err != nil {
		t.Fatalf("Open copied store: %v", err)
	}
	defer sCopy.Close()
	if err := sCopy.WithReadTx(context.Background(), func(rx *ReadTx) error {
		v, err := rx.GetMemoryVitality("atom", "atom:dormant-1")
		if err != nil || v.StrongUseCount != 1 {
			t.Fatalf("vitality lost after DB copy/inode change: v=%+v err=%v", v, err)
		}
		pa, err := rx.GetProposalAudit("proposal:1")
		if err != nil || pa.RecurrenceCount != 2 {
			t.Fatalf("proposal_audits lost after DB copy: pa=%+v err=%v", pa, err)
		}
		ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a1", "atom:b", "rev-b1")
		if err != nil || !ok {
			t.Fatalf("negative pair lost after DB copy: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify copied store vitality: %v", err)
	}
}

func TestNegativePairsLRUCap4096(t *testing.T) {
	s := openTestStore(t)

	// Insert 4098 pairs in one transaction -> oldest 2 must be evicted, cap stays 4096!
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		// Pre-populate 4096 directly to keep test sub-second, then insert 2 via UpsertNegativePair.
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
			VALUES (?, ?, 'r1', ?, 'r1', ?)
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for i := range MaxNegativePairs {
			idA := "atom:a"
			idB := "atom:b-" + string(rune('0'+(i/1000)%10)) + string(rune('0'+(i/100)%10)) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
			key, l, r, _ := CanonicalNegativePairKey("repository", idA, idB)
			stmt.BindText(1, key)
			stmt.BindText(2, l)
			stmt.BindText(3, r)
			stmt.BindInt64(4, int64(1000+i))
			if err := stmt.Exec(); err != nil {
				return err
			}
			if err := stmt.Reset(); err != nil {
				return err
			}
		}
		if err := tx.UpsertNegativePair("repository", "atom:a", "r1", "atom:new-1", "r1", 90000); err != nil {
			return err
		}
		return tx.UpsertNegativePair("repository", "atom:a", "r1", "atom:new-2", "r1", 90001)
	}); err != nil {
		t.Fatalf("seed 4098 negative pairs: %v", err)
	}

	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		cnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM deep_dream_negative_pairs`)
		if err != nil || cnt != MaxNegativePairs {
			t.Fatalf("expected negative pair count=%d, got %d err=%v", MaxNegativePairs, cnt, err)
		}
		// Oldest two (atom:b-0000, atom:b-0001) must be evicted; newest two must exist.
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "r1", "atom:b-0000", "r1"); err != nil || ok {
			t.Fatalf("expected oldest pair atom:b-0000 evicted, got ok=%v err=%v", ok, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "r1", "atom:b-0001", "r1"); err != nil || ok {
			t.Fatalf("expected second-oldest pair atom:b-0001 evicted, got ok=%v err=%v", ok, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "r1", "atom:b-0002", "r1"); err != nil || !ok {
			t.Fatalf("expected atom:b-0002 retained, got ok=%v err=%v", ok, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "r1", "atom:new-2", "r1"); err != nil || !ok {
			t.Fatalf("expected newest pair atom:new-2 retained, got ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify LRU eviction: %v", err)
	}
}
