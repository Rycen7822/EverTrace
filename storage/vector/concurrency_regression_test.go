package vector

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

func openExtraReader(t *testing.T, dbPath string) *sqlite3.Conn {
	t.Helper()
	r, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open extra reader: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Exec(`PRAGMA query_only = ON; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 2000;`); err != nil {
		t.Fatalf("extra reader pragmas: %v", err)
	}
	return r
}

func beginPinnedROTx(t *testing.T, conn *sqlite3.Conn) {
	t.Helper()
	if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
		t.Fatalf("BEGIN DEFERRED: %v", err)
	}
	if _, err := readStoreMeta(conn); err != nil {
		_ = conn.Exec(`ROLLBACK`)
		t.Fatalf("pin read snapshot: %v", err)
	}
}

func endPinnedROTx(t *testing.T, conn *sqlite3.Conn) {
	t.Helper()
	if !conn.GetAutocommit() {
		if err := conn.Exec(`ROLLBACK`); err != nil {
			t.Fatalf("ROLLBACK read tx: %v", err)
		}
	}
}

func commitUpsert(t *testing.T, idx *SQ8Index, writer *sqlite3.Conn, model string, dim uint32, entries []UpsertEntry, nowUS int64) int64 {
	t.Helper()
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	seq := bumpSeq(t, writer)
	if err := idx.UpsertTx(context.Background(), writer, model, dim, entries, nowUS); err != nil {
		_ = tx.Rollback()
		t.Fatalf("upsert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	idx.InvalidateSeq(seq)
	return seq
}

func TestSQ8IndexReadTxCacheReuseAcrossReadersAfterWriteTx(t *testing.T) {
	writer, reader1, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:a", "doc:b")
	commitUpsert(t, idx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10)

	for i := range 5 {
		beginPinnedROTx(t, reader1)
		hits1, err1 := idx.Search(ctx, reader1, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, reader1)
		if err1 != nil || len(hits1) != 2 || hits1[0].DocID != "doc:a" {
			t.Fatalf("reader1 iter %d: hits=%+v err=%v", i, hits1, err1)
		}

		beginPinnedROTx(t, reader2)
		hits2, err2 := idx.Search(ctx, reader2, "embed-v1", []float32{0, 1, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, reader2)
		if err2 != nil || len(hits2) != 2 || hits2[0].DocID != "doc:b" {
			t.Fatalf("reader2 iter %d: hits=%+v err=%v", i, hits2, err2)
		}
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 || st.Loads != 1 {
		t.Fatalf("expected single-load hydrated arena reused across readers, got %+v", st)
	}
}

func TestSQ8IndexPinnedReadTxIsolationAndNoStaleClobber(t *testing.T) {
	writer, readerOld, dbPath := openWALPair(t)
	readerNew := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1")
	commitUpsert(t, idx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-old", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10)

	// Case A: stale pinned ReadTx must not install pre-commit slab when cache is cold.
	beginPinnedROTx(t, readerOld)
	commitUpsert(t, idx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-new", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 20)

	oldHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(oldHits) != 2 || (oldHits[0].DocID == "v0" && oldHits[0].Score > 0.1) {
		t.Fatalf("Case A readerOld broke WAL isolation: hits=%+v err=%v", oldHits, err)
	}
	if st := idx.Stats(); st.Loaded {
		t.Fatalf("Case A stale TXN_READ must not install pre-commit slab: %+v", st)
	}

	beginPinnedROTx(t, readerNew)
	newHits, err := idx.Search(ctx, readerNew, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerNew)
	if err != nil || len(newHits) != 2 || newHits[0].DocID != "v0" || newHits[0].Score < 0.99 {
		t.Fatalf("Case A readerNew expected updated v0, got %+v err=%v", newHits, err)
	}

	// Case B: stale pinned ReadTx must not clobber already-hydrated fresh slab.
	beginPinnedROTx(t, readerOld)
	tx3, err := writer.BeginImmediate()
	if err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("begin tx3: %v", err)
	}
	seq3 := bumpSeq(t, writer)
	if err := writer.Exec(`DELETE FROM search_docs WHERE doc_id = 'v1'`); err != nil {
		_ = tx3.Rollback()
		endPinnedROTx(t, readerOld)
		t.Fatalf("delete v1: %v", err)
	}
	if err := tx3.Commit(); err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("commit tx3: %v", err)
	}
	idx.InvalidateSeq(seq3)

	beginPinnedROTx(t, readerNew)
	afterDel, err := idx.Search(ctx, readerNew, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerNew)
	if err != nil || len(afterDel) != 1 || afterDel[0].DocID != "v0" {
		endPinnedROTx(t, readerOld)
		t.Fatalf("Case B readerNew expected [v0], got %+v err=%v", afterDel, err)
	}

	staleHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{0, 0, 1, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(staleHits) != 2 || staleHits[0].DocID != "v1" {
		t.Fatalf("Case B stale readerOld expected [v1, v0], got %+v err=%v", staleHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("Case B stale readerOld clobbered fresh 1-doc arena: %+v", st)
	}
}

func TestSQ8IndexWriteTxIsolatedFromReadTxAndConcurrentRace(t *testing.T) {
	writer, reader0, dbPath := openWALPair(t)
	reader1 := openExtraReader(t, dbPath)
	ctx := context.Background()
	baseTime := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	idx := NewIndex(WithClock(func() time.Time {
		return baseTime.Add(time.Duration(tick.Add(1)) * time.Minute)
	}))
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:base", "doc:rb", "doc:live")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:base", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Uncommitted deferred write tx visible to writer, invisible to reader, gone on rollback.
	if err := writer.Exec(`BEGIN DEFERRED`); err != nil {
		t.Fatalf("BEGIN DEFERRED: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:rb", ContentHash: "hrb", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 20); err != nil {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("UpsertTx in deferred tx: %v", err)
	}
	wHits, err := idx.Search(ctx, writer, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(wHits) != 2 || wHits[0].DocID != "doc:rb" {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("writer TXN_WRITE expected doc:rb first, got %+v err=%v", wHits, err)
	}
	beginPinnedROTx(t, reader0)
	rHits, err := idx.Search(ctx, reader0, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, reader0)
	if err != nil || len(rHits) != 1 || rHits[0].DocID != "doc:base" {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("concurrent TXN_READ leaked uncommitted vector: %+v err=%v", rHits, err)
	}
	if err := writer.Exec(`ROLLBACK`); err != nil {
		t.Fatalf("ROLLBACK: %v", err)
	}

	// Concurrent reads + writes + invalidations + idle evictions under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 10 {
			tx, err := writer.BeginImmediate()
			if err != nil {
				errCh <- err
				return
			}
			seq := bumpSeq(t, writer)
			if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
				{DocID: "doc:live", ContentHash: fmt.Sprintf("h%d", i), ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			}, int64(30+i)); err != nil {
				_ = tx.Rollback()
				errCh <- err
				return
			}
			if err := tx.Commit(); err != nil {
				errCh <- err
				return
			}
			idx.InvalidateSeq(seq)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 10 {
			idx.EvictIdle(time.Minute)
			idx.Invalidate()
		}
	}()
	for _, r := range []*sqlite3.Conn{reader0, reader1} {
		wg.Add(1)
		go func(c *sqlite3.Conn) {
			defer wg.Done()
			for range 15 {
				beginPinnedROTx(t, c)
				_, err := idx.Search(ctx, c, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
				endPinnedROTx(t, c)
				if err != nil {
					errCh <- err
					return
				}
			}
		}(r)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent op error: %v", err)
	}

	got, err := idx.Search(ctx, reader0, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(got) != 2 || got[0].DocID != "doc:live" || got[0].Score < 0.99 {
		t.Fatalf("post-race expected [doc:live, doc:base], got %+v err=%v", got, err)
	}
}
