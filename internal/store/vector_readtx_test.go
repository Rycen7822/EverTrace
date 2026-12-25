package store

import (
	"context"
	"errors"
	"sync"
	"testing"

	"evertrace/internal/vector"
)

func insertTestSearchDoc(t *testing.T, tx *Tx, docID string) {
	t.Helper()
	if _, err := tx.UpsertSearchDoc(SearchDoc{
		DocID:                docID,
		RowVariant:           "object",
		ObjectKind:           strPtr("atom_revision"),
		Currentness:          strPtr("current"),
		Lifecycle:            strPtr("active"),
		InstructionAuthority: "none",
		Text:                 "vector regression " + docID,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%q): %v", docID, err)
	}
}

func TestStoreWithReadTxHydratesAndCachesSQ8Arena(t *testing.T) {
	ctx := context.Background()
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		insertTestSearchDoc(t, tx, "doc:a")
		insertTestSearchDoc(t, tx, "doc:b")
		return tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 100)
	}); err != nil {
		t.Fatalf("seed write tx: %v", err)
	}

	// Evict arena to 0 B RAM (matches R2-BUG-024 repro sequence).
	vecIdx.EvictIdle(0)
	if st := vecIdx.Stats(); st.Loaded || st.DocCount != 0 || st.ArenaBytes != 0 {
		t.Fatalf("expected evicted arena, got %+v", st)
	}

	// First WithReadTx MUST hydrate the shared SQ8Index arena.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 5)
		if err != nil {
			return err
		}
		if len(hits) != 2 || hits[0].DocID != "doc:a" || hits[0].Score < 0.99 {
			t.Fatalf("first ReadTx search unexpected hits: %+v", hits)
		}
		return nil
	}); err != nil {
		t.Fatalf("first WithReadTx: %v", err)
	}

	st := vecIdx.Stats()
	if !st.Loaded || st.DocCount != 2 || st.ArenaBytes <= 0 || st.Model != "embed-v1" || st.Dimension != 4 {
		t.Fatalf("ReadTx.SearchVectors failed to hydrate SQ8Index arena: %+v", st)
	}

	// Subsequent sequential and concurrent WithReadTx calls must serve cached hits cleanly.
	for i := range 5 {
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{0, 1, 0, 0}, vector.ScopeFilter{}, 2)
			if err != nil {
				return err
			}
			if len(hits) != 2 || hits[0].DocID != "doc:b" || hits[0].Score < 0.99 {
				t.Fatalf("iter %d cached ReadTx search unexpected hits: %+v", i, hits)
			}
			return nil
		}); err != nil {
			t.Fatalf("iter %d WithReadTx: %v", i, err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
					hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 2)
					if err != nil {
						return err
					}
					if len(hits) != 2 || hits[0].DocID != "doc:a" {
						return errors.New("unexpected concurrent hit order")
					}
					return nil
				}); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WithReadTx search error: %v", err)
	}
	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 2 {
		t.Fatalf("expected hydrated arena after concurrent reads, got %+v", st)
	}
}

func TestStoreRolledBackWriteTxNeverLeaksVectors(t *testing.T) {
	ctx := context.Background()
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		insertTestSearchDoc(t, tx, "doc:base")
		return tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc:base", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 10)
	}); err != nil {
		t.Fatalf("seed base: %v", err)
	}

	// Hydrate arena via ReadTx.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
		if err != nil || len(hits) != 1 || hits[0].DocID != "doc:base" {
			t.Fatalf("warmup search: hits=%+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("warmup WithReadTx: %v", err)
	}

	errRollback := errors.New("intentional rollback")
	upserted := make(chan struct{})
	releaseWrite := make(chan struct{})
	writeErrCh := make(chan error, 1)

	go func() {
		writeErrCh <- s.WithWriteTx(ctx, func(tx *Tx) error {
			insertTestSearchDoc(t, tx, "doc:ghost")
			if err := tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
				{DocID: "doc:ghost", ContentHash: "hg", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			}, 20); err != nil {
				return err
			}
			// Inside WriteTx (TXN_WRITE), writer sees its own uncommitted vector.
			inTxHits, err := tx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
			if err != nil {
				return err
			}
			if len(inTxHits) != 2 || inTxHits[0].DocID != "doc:ghost" {
				t.Errorf("in-WriteTx search expected doc:ghost first, got %+v", inTxHits)
			}
			close(upserted)
			<-releaseWrite
			return errRollback
		})
	}()

	<-upserted

	// Concurrent WithReadTx MUST NOT observe uncommitted doc:ghost.
	for i := range 3 {
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
			if err != nil {
				return err
			}
			if len(hits) != 1 || hits[0].DocID != "doc:base" {
				t.Fatalf("concurrent ReadTx iter %d leaked uncommitted vector: %+v", i, hits)
			}
			return nil
		}); err != nil {
			close(releaseWrite)
			t.Fatalf("concurrent ReadTx iter %d: %v", i, err)
		}
	}

	close(releaseWrite)
	if err := <-writeErrCh; !errors.Is(err, errRollback) {
		t.Fatalf("expected rollback error, got %v", err)
	}

	// Post-rollback WithReadTx must re-hydrate cleanly with ONLY doc:base.
	for i := range 3 {
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
			if err != nil {
				return err
			}
			if len(hits) != 1 || hits[0].DocID != "doc:base" {
				t.Fatalf("post-rollback iter %d saw ghost vector: %+v", i, hits)
			}
			return nil
		}); err != nil {
			t.Fatalf("post-rollback WithReadTx iter %d: %v", i, err)
		}
	}
	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("expected post-rollback hydrated arena with 1 doc, got %+v", st)
	}
}

func TestStoreOldPinnedReadTxRacingWithWriteTxNeverClobbersArena(t *testing.T) {
	ctx := context.Background()
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		insertTestSearchDoc(t, tx, "doc:keep")
		insertTestSearchDoc(t, tx, "doc:del1")
		insertTestSearchDoc(t, tx, "doc:del2")
		return tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc:keep", ContentHash: "hk1", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
			{DocID: "doc:del1", ContentHash: "hd1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "doc:del2", ContentHash: "hd2", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
		}, 10)
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	// Case A: arena evicted (nil); old pinned ReadTx pauses before WriteTx commits delete + update,
	// then resumes. Old ReadTx must see its pinned pre-commit snapshot (WAL isolation),
	// and MUST NOT install stale/deleted rows into vecIdx.
	vecIdx.EvictIdle(0)

	pinnedA := make(chan struct{})
	resumeA := make(chan struct{})
	oldErrA := make(chan error, 1)
	go func() {
		oldErrA <- s.WithReadTx(ctx, func(rx *ReadTx) error {
			close(pinnedA)
			<-resumeA
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 10)
			if err != nil {
				return err
			}
			if len(hits) != 3 || hits[0].DocID != "doc:del1" {
				t.Errorf("Case A old ReadTx violated WAL snapshot isolation: got %+v", hits)
			}
			return nil
		})
	}()

	<-pinnedA
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.DeleteSearchDoc("doc:del1"); err != nil {
			return err
		}
		return tx.UpsertVectors("embed-v1", 4, []vector.UpsertEntry{
			{DocID: "doc:keep", ContentHash: "hk2", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		}, 20)
	}); err != nil {
		close(resumeA)
		t.Fatalf("Case A WriteTx: %v", err)
	}

	close(resumeA)
	if err := <-oldErrA; err != nil {
		t.Fatalf("Case A old ReadTx: %v", err)
	}
	if st := vecIdx.Stats(); st.Loaded {
		t.Fatalf("Case A stale pinned ReadTx must not hydrate arena with stale/deleted rows: %+v", st)
	}

	// Fresh ReadTx hydrates post-commit state cleanly (zero deleted doc:del1, updated doc:keep).
	for i := range 3 {
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 10)
			if err != nil {
				return err
			}
			if len(hits) != 2 || hits[0].DocID != "doc:keep" || hits[0].Score < 0.99 {
				t.Fatalf("Case A fresh ReadTx iter %d unexpected hits: %+v", i, hits)
			}
			for _, h := range hits {
				if h.DocID == "doc:del1" {
					t.Fatalf("Case A fresh ReadTx iter %d returned deleted doc:del1: %+v", i, hits)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("Case A fresh ReadTx iter %d: %v", i, err)
		}
	}
	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 2 {
		t.Fatalf("Case A expected fresh arena with 2 docs, got %+v", st)
	}

	// Case B: fresh arena already hydrated with post-delete state; older pinned ReadTx resumes
	// and MUST NOT clobber the newer arena with deleted doc:del2.
	pinnedB := make(chan struct{})
	resumeB := make(chan struct{})
	oldErrB := make(chan error, 1)
	go func() {
		oldErrB <- s.WithReadTx(ctx, func(rx *ReadTx) error {
			close(pinnedB)
			<-resumeB
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{0, 0, 1, 0}, vector.ScopeFilter{}, 10)
			if err != nil {
				return err
			}
			if len(hits) != 2 || hits[0].DocID != "doc:del2" {
				t.Errorf("Case B old ReadTx violated WAL snapshot isolation: got %+v", hits)
			}
			return nil
		})
	}()

	<-pinnedB
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.DeleteVectors([]string{"doc:del2"})
	}); err != nil {
		close(resumeB)
		t.Fatalf("Case B WriteTx delete: %v", err)
	}

	// Fresh reader hydrates arena with only [doc:keep] BEFORE old reader resumes.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 10)
		if err != nil || len(hits) != 1 || hits[0].DocID != "doc:keep" {
			t.Fatalf("Case B fresh hydrate: hits=%+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		close(resumeB)
		t.Fatalf("Case B fresh ReadTx: %v", err)
	}

	close(resumeB)
	if err := <-oldErrB; err != nil {
		t.Fatalf("Case B old ReadTx: %v", err)
	}

	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("Case B stale ReadTx clobbered fresh arena: %+v", st)
	}
	for i := range 3 {
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{0, 0, 1, 0}, vector.ScopeFilter{}, 10)
			if err != nil {
				return err
			}
			if len(hits) != 1 || hits[0].DocID != "doc:keep" {
				t.Fatalf("Case B post-check iter %d saw deleted doc:del2: %+v", i, hits)
			}
			return nil
		}); err != nil {
			t.Fatalf("Case B post-check iter %d: %v", i, err)
		}
	}
}

func TestStoreCompactInvalidatesVectorIndex(t *testing.T) {
	ctx := context.Background()
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	// Create search_docs row via WithWriteTx (seq_counter = 1), then upsert vector
	// via autocommit UpsertTx on s.writer so outerTxEpoch == outerTxDoneEpoch == 0
	// and canReuse would otherwise reuse the pre-Compact slab if Compact did not Invalidate().
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		insertTestSearchDoc(t, tx, "doc:compact")
		return nil
	}); err != nil {
		t.Fatalf("seed doc: %v", err)
	}

	s.writerMu.Lock()
	err := vecIdx.UpsertTx(ctx, s.writer, "embed-v1", 4, []vector.UpsertEntry{
		{DocID: "doc:compact", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10)
	s.writerMu.Unlock()
	if err != nil {
		t.Fatalf("autocommit UpsertTx: %v", err)
	}

	// Hydrate arena via WithReadTx (mutatedInPlace=false, seqCounter=1, txConfirmed >= outerTxEpoch).
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
		if err != nil || len(hits) != 1 || hits[0].Score > 0.1 {
			t.Fatalf("pre-compact search expected score ~0, got %+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("pre-compact WithReadTx: %v", err)
	}
	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("expected hydrated arena before Compact, got %+v", st)
	}

	// Rewrite vec_sq8 in place on s.writer without bumping seq_counter or row count,
	// so only Compact's s.vectorIndex.Invalidate() forces a fresh arena reload.
	newScale, newQ, err := vector.Quantize([]float32{1, 0, 0, 0})
	if err != nil {
		t.Fatalf("quantize: %v", err)
	}
	rawVec := make([]byte, len(newQ))
	for i, v := range newQ {
		rawVec[i] = byte(v)
	}
	s.writerMu.Lock()
	stmt, _, prepErr := s.writer.Prepare(
		`UPDATE search_vectors SET scale_f32 = ?, vec_sq8 = ? WHERE doc_id = 'doc:compact'`,
	)
	if prepErr != nil {
		s.writerMu.Unlock()
		t.Fatalf("prepare raw update: %v", prepErr)
	}
	stmt.BindFloat(1, float64(newScale))
	stmt.BindBlob(2, rawVec)
	execErr := stmt.Exec()
	stmt.Close()
	s.writerMu.Unlock()
	if execErr != nil {
		t.Fatalf("exec raw update: %v", execErr)
	}

	// Compact (VACUUM + WAL truncate) must succeed cleanly (no lingering probe conn)
	// and invalidate s.vectorIndex so the next ReadTx reloads fresh vectors.
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		hits, err := rx.SearchVectors(ctx, "embed-v1", []float32{1, 0, 0, 0}, vector.ScopeFilter{}, 4)
		if err != nil {
			return err
		}
		if len(hits) != 1 || hits[0].DocID != "doc:compact" || hits[0].Score < 0.99 {
			t.Fatalf("post-compact search did not reload invalidated arena: got %+v", hits)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-compact WithReadTx: %v", err)
	}
	if st := vecIdx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("expected re-hydrated arena after Compact, got %+v", st)
	}
}
