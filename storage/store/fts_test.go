package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"evertrace/storage/vector"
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
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "golden", "fts5_cjk_and_protect_golden.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var golden goldenFTS5File
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	if golden.FTS5.MaxQueryTerms != MaxQueryTerms || len(golden.FTS5.Cases) != 32 {
		t.Fatalf("MaxQueryTerms=%d cases=%d", golden.FTS5.MaxQueryTerms, len(golden.FTS5.Cases))
	}
	for _, tc := range golden.FTS5.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if got := NormalizeIndexText(tc.Input); got != tc.IndexText {
				t.Fatalf("NormalizeIndexText(%q) = %q, want %q", tc.Input, got, tc.IndexText)
			}
			gotQ, ok := BuildMatchQuery(tc.Input)
			if tc.MatchQuery == nil {
				if ok || gotQ != "" {
					t.Fatalf("BuildMatchQuery(%q) = (%q, %v), want empty", tc.Input, gotQ, ok)
				}
			} else if !ok || gotQ != *tc.MatchQuery {
				t.Fatalf("BuildMatchQuery(%q) = (%q, %v), want (%q, true)", tc.Input, gotQ, ok, *tc.MatchQuery)
			}
		})
	}
}

func TestFTS5SyncCJKUnderscoreTieBreakAndCompact(t *testing.T) {
	s := openTestStore(t)
	mustWriteTx(t, s, func(tx *Tx) error {
		docs := []struct{ id, text string }{
			{"zh-full", "中文记忆检索 café retrieval"},
			{"zh-single-only", "单独的记字出现一次"},
			{"canary-exact", "S19_SECRET_CANARY_external_reference verified"},
			{"canary-partial", "s19 unrelated note without phrase"},
		}
		for _, d := range docs {
			if err := seedObjDoc(tx, d.id, d.id, d.id, "atom_revision", nil, nil, nil, d.text); err != nil {
				return err
			}
		}
		for _, id := range []string{"tie-f", "tie-b", "tie-d", "tie-a", "tie-e", "tie-c"} {
			if err := seedObjDoc(tx, id, id, id, "atom_revision", nil, nil, nil, "tiebreaker alpha uniform score"); err != nil {
				return err
			}
		}
		return nil
	})

	mustWriteTx(t, s, func(tx *Tx) error {
		return seedObjDoc(tx, "zh-single-only", "zh-single-only", "zh-single-only", "atom_revision", nil, nil, nil, "completely replaced text")
	})

	mustReadTx(t, s, func(rx *ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 10 || ftsCnt != 10 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		if hits, err := searchFTS(rx, "单独", 10); err != nil || len(hits) != 0 {
			t.Fatalf("expected 0 hits for replaced token, got len=%d err=%v", len(hits), err)
		}
		for _, q := range []string{"检索", "记忆检索", "检", "cafe", "RETRIEVAL", `NOT foo:bar "quoted" * 检索`} {
			hits, err := searchFTS(rx, q, 5)
			if err != nil || len(hits) == 0 || hits[0].Doc.DocID != "zh-full" {
				t.Fatalf("searchFTS(%q) expected zh-full first, got %+v err=%v", q, hits, err)
			}
		}
		if hits, err := searchFTS(rx, "S19_SECRET_CANARY_external_reference", 5); err != nil || len(hits) != 1 || hits[0].Doc.DocID != "canary-exact" {
			t.Fatalf("underscore phrase query expected [canary-exact], got %+v err=%v", hits, err)
		}
		tieHits, err := searchFTS(rx, "tiebreaker alpha", 3)
		if err != nil || len(tieHits) != 3 || tieHits[0].Doc.DocID != "tie-a" || tieHits[1].Doc.DocID != "tie-b" || tieHits[2].Doc.DocID != "tie-c" {
			t.Fatalf("expected deterministic tie-break [tie-a tie-b tie-c], got %+v err=%v", tieHits, err)
		}
		return nil
	})

	if err := s.Compact(context.Background()); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	mustReadTx(t, s, func(rx *ReadTx) error {
		if docs, fts, ok, err := rx.CheckFTSParity(); err != nil || !ok || docs != 10 || fts != 10 {
			t.Fatalf("post-compact FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	})
}

func TestUnifiedVitalitySurvivesCopyAndCascadeVectorPurge(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	mustWriteTx(t, s, func(tx *Tx) error {
		for _, id := range []string{"doc-v1", "doc-v2"} {
			if err := seedObjDoc(tx, id, id, id, "atom_revision", nil, nil, nil, "vector test "+id); err != nil {
				return err
			}
		}
		if err := tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc-v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "doc-v2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 1000); err != nil {
			return err
		}
		if err := seedAtom(tx, "arev:dormant-1", "atom:dormant-1", "global", nil, nil, "dormant test"); err != nil {
			return err
		}
		dormantAt := int64(500)
		reason := "idle_expired"
		if err := tx.UpsertMemoryVitality(MemoryVitality{
			ObjectKind: "atom", ObjectID: "atom:dormant-1", State: "dormant",
			DormantAtUS: &dormantAt, DormantReason: &reason, FadeMultiplierBPS: 7000, UpdatedAtUS: 500,
		}); err != nil {
			return err
		}
		vWoke, err := tx.RecordStrongUse("atom", "atom:dormant-1", 700, true, true)
		if err != nil || vWoke.State != "active" || vWoke.WeakStreak != 0 ||
			vWoke.FadeMultiplierBPS != 10000 || vWoke.StrongUseCount != 1 || vWoke.ManualWakeAtUS != 700 {
			t.Fatalf("unexpected strong-use wake state: %+v err=%v", vWoke, err)
		}

		if err := seedProposal(tx, "rev-1", "proposal:1", "atom", "pending", nil); err != nil {
			return err
		}
		if _, err := tx.RecordProposalAudit("proposal:1", "rev-1", 2, 1, 1000); err != nil {
			return err
		}
		if err := seedProposal(tx, "rev-2", "proposal:1", "atom", "pending", nil); err != nil {
			return err
		}
		pa2, err := tx.RecordProposalAudit("proposal:1", "rev-2", 0, 1, 2000)
		if err != nil || pa2.DeepDreamIgnoreCount != 0 || pa2.RecurrenceCount != 2 || pa2.LastRecurredAtUS != 2000 {
			t.Fatalf("proposal audit revision bump failed: %+v err=%v", pa2, err)
		}
		return tx.UpsertNegativePair("repository", "atom:b", "rev-b1", "atom:a", "rev-a1", 1000)
	})

	mustReadTx(t, s, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(context.Background(), "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 2)
		if err != nil || len(hits) != 2 || hits[0].DocID != "doc-v1" {
			t.Fatalf("unexpected vector hits: %+v err=%v", hits, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a1", "atom:b", "rev-b1"); err != nil || !ok {
			t.Fatalf("expected symmetric negative pair match, got ok=%v err=%v", ok, err)
		}
		if ok2, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a2", "atom:b", "rev-b1"); err != nil || ok2 {
			t.Fatalf("expected rev-bumped negative pair mismatch, got ok=%v err=%v", ok2, err)
		}
		return nil
	})

	mustWriteTx(t, s, func(tx *Tx) error {
		_, err := deleteSearchDocsConnWhere(tx.conn, `doc_id = ?`, []any{"doc-v1"})
		tx.MarkVectorsDirty()
		return err
	})
	mustReadTx(t, s, func(rx *ReadTx) error {
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'doc-v1'`)
		hits, err := rx.SearchVectors(context.Background(), "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 5)
		if err != nil {
			return err
		}
		for _, h := range hits {
			if h.DocID == "doc-v1" {
				t.Fatalf("deleted doc-v1 ghost leaked into vector hits: %+v", hits)
			}
		}
		return nil
	})

	if err := s.Compact(context.Background()); err != nil {
		t.Fatalf("compact before copy: %v", err)
	}
	dbBytes, err := os.ReadFile(s.DBPath())
	if err != nil {
		t.Fatal(err)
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
	mustReadTx(t, sCopy, func(rx *ReadTx) error {
		if v, err := rx.GetMemoryVitality("atom", "atom:dormant-1"); err != nil || v.StrongUseCount != 1 {
			t.Fatalf("vitality lost after DB copy: v=%+v err=%v", v, err)
		}
		if pa, err := rx.GetProposalAudit("proposal:1"); err != nil || pa.RecurrenceCount != 2 {
			t.Fatalf("proposal audit lost after DB copy: pa=%+v err=%v", pa, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a", "rev-a1", "atom:b", "rev-b1"); err != nil || !ok {
			t.Fatalf("negative pair lost after DB copy: ok=%v err=%v", ok, err)
		}
		return nil
	})
}

func TestNegativePairsLRUCap4096(t *testing.T) {
	s := openTestStore(t)
	mustWriteTx(t, s, func(tx *Tx) error {
		for i := range MaxNegativePairs {
			key := fmt.Sprintf("v1:repository:atom:a%05d:atom:b%05d", i, i)
			if err := execSQL(tx.conn, `
				INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
				VALUES (?, ?, 'r1', ?, 'r1', ?)`, key, fmt.Sprintf("atom:a%05d", i), fmt.Sprintf("atom:b%05d", i), int64(i+1)); err != nil {
				return err
			}
		}
		return tx.UpsertNegativePair("repository", "atom:newest-a", "ra", "atom:newest-b", "rb", 999999)
	})
	mustReadTx(t, s, func(rx *ReadTx) error {
		assertSQLCount(t, rx, MaxNegativePairs, `SELECT COUNT(*) FROM deep_dream_negative_pairs`)
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:a00000", "r1", "atom:b00000", "r1"); err != nil || ok {
			t.Fatalf("oldest pair should have been evicted: ok=%v err=%v", ok, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repository", "atom:newest-a", "ra", "atom:newest-b", "rb"); err != nil || !ok {
			t.Fatalf("newest pair should survive: ok=%v err=%v", ok, err)
		}
		return nil
	})
}
