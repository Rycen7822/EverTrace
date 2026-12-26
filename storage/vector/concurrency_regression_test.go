package vector

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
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

func exactSQ8GroundTruth(
	t *testing.T,
	conn *sqlite3.Conn,
	model string,
	query []float32,
	topK int,
) []Hit {
	t.Helper()
	qScale, qInt8, err := Quantize(query)
	if err != nil {
		t.Fatalf("quantize query: %v", err)
	}
	dim := len(query)

	stmt, _, err := conn.Prepare(
		`SELECT doc_id, scale_f32, vec_sq8 FROM search_vectors WHERE model = ? AND dimension = ?`,
	)
	if err != nil {
		t.Fatalf("prepare ground truth: %v", err)
	}
	defer stmt.Close()
	stmt.BindText(1, model)
	stmt.BindInt64(2, int64(dim))

	var hits []Hit
	qScale64 := float64(qScale)
	for stmt.Step() {
		docID := stmt.ColumnText(0)
		scale := float32(stmt.ColumnFloat(1))
		raw := stmt.ColumnRawBlob(2)
		if len(raw) != dim {
			t.Fatalf("ground truth corrupt vec len=%d want=%d", len(raw), dim)
		}
		vec := make([]int8, dim)
		for i, b := range raw {
			vec[i] = int8(b)
		}
		dot := dotInt8(qInt8, vec)
		score := clampCosine(float64(dot) * qScale64 * float64(scale))
		hits = append(hits, Hit{DocID: docID, Score: score})
	}
	if err := stmt.Err(); err != nil {
		t.Fatalf("step ground truth: %v", err)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].DocID < hits[j].DocID
	})
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits
}

func TestSQ8IndexReadTxCacheReuseAcrossReadersAfterWriteTx(t *testing.T) {
	writer, reader1, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:a", "doc:b")
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	seq := bumpSeq(t, writer)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		_ = tx.Rollback()
		t.Fatalf("seed upsert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	idx.InvalidateSeq(seq)

	var loads int
	idx.mu.Lock()
	idx.testAfterLoadRead = func() { loads++ }
	idx.mu.Unlock()
	defer func() {
		idx.mu.Lock()
		idx.testAfterLoadRead = nil
		idx.mu.Unlock()
	}()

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
	if loads != 1 {
		t.Fatalf("expected 1 loadArena reused across all reader1/reader2 TXN_READ searches after write tx, got %d", loads)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 || st.Loads != 1 {
		t.Fatalf("expected single-load hydrated arena, got %+v", st)
	}
}

func TestSQ8IndexMidLoadWriteCommitNeverInstallsStaleSlab(t *testing.T) {
	writer, reader, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1")
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	seq1 := bumpSeq(t, writer)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10); err != nil {
		_ = tx.Rollback()
		t.Fatalf("seed upsert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	idx.InvalidateSeq(seq1)

	var once sync.Once
	var writeErr error
	idx.mu.Lock()
	idx.testAfterLoadRead = func() {
		once.Do(func() {
			done := make(chan error, 1)
			go func() {
				tx2, err := writer.BeginImmediate()
				if err != nil {
					done <- err
					return
				}
				seq2 := bumpSeq(t, writer)
				if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
					{DocID: "v0", ContentHash: "h0-new", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
				}, 20); err != nil {
					_ = tx2.Rollback()
					done <- err
					return
				}
				if err := tx2.Commit(); err != nil {
					done <- err
					return
				}
				idx.InvalidateSeq(seq2)
				done <- nil
			}()
			writeErr = <-done
		})
	}
	idx.mu.Unlock()

	beginPinnedROTx(t, reader)
	_, err = idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, reader)
	idx.mu.Lock()
	idx.testAfterLoadRead = nil
	idx.mu.Unlock()
	if err != nil {
		t.Fatalf("racing search: %v", err)
	}
	if writeErr != nil {
		t.Fatalf("racing write: %v", writeErr)
	}
	if st := idx.Stats(); st.Loaded {
		t.Fatalf("mid-load invalidated read must not install stale slab: %+v", st)
	}

	for _, c := range []*sqlite3.Conn{reader, reader2} {
		beginPinnedROTx(t, c)
		got, err := idx.Search(ctx, c, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, c)
		if err != nil || len(got) != 2 || got[0].DocID != "v0" || got[0].Score < 0.99 {
			t.Fatalf("post-race search expected updated v0 score>0.99, got %+v err=%v", got, err)
		}
	}
}

func TestSQ8IndexPinnedReadTxIsolationAndNoStaleClobber(t *testing.T) {
	writer, readerOld, dbPath := openWALPair(t)
	readerNew := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1")
	tx1, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	seq1 := bumpSeq(t, writer)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-old", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10); err != nil {
		_ = tx1.Rollback()
		t.Fatalf("seed: %v", err)
	}
	if err := tx1.Commit(); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}
	idx.InvalidateSeq(seq1)

	beginPinnedROTx(t, readerOld)

	tx2, err := writer.BeginImmediate()
	if err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("begin tx2: %v", err)
	}
	seq2 := bumpSeq(t, writer)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-new", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 20); err != nil {
		_ = tx2.Rollback()
		endPinnedROTx(t, readerOld)
		t.Fatalf("update v0: %v", err)
	}
	if err := tx2.Commit(); err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("commit tx2: %v", err)
	}
	idx.InvalidateSeq(seq2)

	oldHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(oldHits) != 2 {
		t.Fatalf("Case A readerOld search: hits=%+v err=%v", oldHits, err)
	}
	for _, h := range oldHits {
		if h.DocID == "v0" && h.Score > 0.1 {
			t.Fatalf("Case A readerOld broke WAL snapshot isolation: %+v", oldHits)
		}
	}
	if st := idx.Stats(); st.Loaded {
		t.Fatalf("Case A stale TXN_READ must not install pre-commit slab: %+v", st)
	}

	beginPinnedROTx(t, readerNew)
	newHits, err := idx.Search(ctx, readerNew, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerNew)
	if err != nil || len(newHits) != 2 || newHits[0].DocID != "v0" || newHits[0].Score < 0.99 {
		t.Fatalf("Case A readerNew expected updated v0 score>0.99, got %+v err=%v", newHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 {
		t.Fatalf("Case A readerNew failed to hydrate arena: %+v", st)
	}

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
		t.Fatalf("Case B stale readerOld expected pre-delete [v1, v0], got %+v err=%v", staleHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("Case B stale readerOld clobbered fresh 1-doc arena: %+v", st)
	}
}

func TestSQ8IndexWriteTxIsolatedFromReadTxAndSlab(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:base", "doc:deferred-rb")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:base", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("seed: %v", err)
	}

	beginPinnedROTx(t, reader)
	if hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); err != nil || len(hits) != 1 {
		endPinnedROTx(t, reader)
		t.Fatalf("warmup: hits=%+v err=%v", hits, err)
	}
	endPinnedROTx(t, reader)

	if err := writer.Exec(`BEGIN DEFERRED`); err != nil {
		t.Fatalf("BEGIN DEFERRED on writer: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:deferred-rb", ContentHash: "hrb", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 20); err != nil {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("UpsertTx in deferred write tx: %v", err)
	}
	if writer.TxnState("") != sqlite3.TXN_WRITE {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("expected TXN_WRITE after UpsertTx in BEGIN DEFERRED, got %v", writer.TxnState(""))
	}

	wHits, err := idx.Search(ctx, writer, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(wHits) != 2 || wHits[0].DocID != "doc:deferred-rb" {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("writer TXN_WRITE search expected doc:deferred-rb first, got %+v err=%v", wHits, err)
	}
	beginPinnedROTx(t, reader)
	rHits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, reader)
	if err != nil || len(rHits) != 1 || rHits[0].DocID != "doc:base" {
		_ = writer.Exec(`ROLLBACK`)
		t.Fatalf("concurrent TXN_READ leaked uncommitted vector: %+v err=%v", rHits, err)
	}

	if err := writer.Exec(`ROLLBACK`); err != nil {
		t.Fatalf("ROLLBACK deferred write tx: %v", err)
	}

	beginPinnedROTx(t, reader)
	postHits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, reader)
	if err != nil || len(postHits) != 1 || postHits[0].DocID != "doc:base" {
		t.Fatalf("post-rollback TXN_READ saw ghost vector: %+v err=%v", postHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("expected post-rollback hydrated arena with 1 doc, got %+v", st)
	}
}

func TestSQ8IndexConcurrentStressExactParityRace(t *testing.T) {
	writer, reader0, dbPath := openWALPair(t)
	reader1 := openExtraReader(t, dbPath)
	ctx := context.Background()
	baseTime := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	idx := NewIndex(WithClock(func() time.Time {
		return baseTime.Add(time.Duration(tick.Add(1)) * time.Minute)
	}))
	defer idx.Close()

	const (
		numDocs = 24
		dim     = 8
		rounds  = 40
	)
	rng := rand.New(rand.NewPCG(2026048, 715))
	randVec := func(r *rand.Rand) []float32 {
		v := make([]float32, dim)
		for i := range v {
			v[i] = float32(r.NormFloat64())
		}
		if v[0] == 0 {
			v[0] = 1
		}
		return v
	}

	docIDs := make([]string, numDocs)
	seedEntries := make([]UpsertEntry, numDocs)
	for i := range numDocs {
		docIDs[i] = fmt.Sprintf("v%d", i)
		seedEntries[i] = UpsertEntry{
			DocID:       docIDs[i],
			ContentHash: fmt.Sprintf("seed-%d", i),
			ObjectKind:  "atom_revision",
			RepoID:      fmt.Sprintf("repo:%d", i%3),
			Embedding:   randVec(rng),
		}
	}
	insertSearchDocs(t, writer, docIDs...)
	if err := idx.UpsertTx(ctx, writer, "embed-stress", dim, seedEntries, 1); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}

	for round := range rounds {
		slot := rng.IntN(numDocs)
		docID := docIDs[slot]
		writeOp := round % 4
		newVec := randVec(rng)
		q0 := randVec(rng)
		q1 := randVec(rng)
		ctrlOp := round % 3

		var wg sync.WaitGroup
		errCh := make(chan error, 4)

		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := writer.BeginImmediate()
			if err != nil {
				errCh <- err
				return
			}
			seq := bumpSeq(t, writer)
			entry := UpsertEntry{
				DocID:       docID,
				ContentHash: fmt.Sprintf("r%d-%d", round, slot),
				ObjectKind:  "atom_revision",
				RepoID:      fmt.Sprintf("repo:%d", slot%3),
				Embedding:   newVec,
			}
			switch writeOp {
			case 0, 2:
				stmt, _, err := writer.Prepare(`DELETE FROM search_vectors WHERE doc_id = ?`)
				if err != nil {
					_ = tx.Rollback()
					errCh <- err
					return
				}
				stmt.BindText(1, docID)
				execErr := stmt.Exec()
				stmt.Close()
				if execErr != nil {
					_ = tx.Rollback()
					errCh <- execErr
					return
				}
			case 1, 3:
				if err := idx.UpsertTx(ctx, writer, "embed-stress", dim, []UpsertEntry{entry}, int64(round+10)); err != nil {
					_ = tx.Rollback()
					errCh <- err
					return
				}
			}
			if writeOp < 2 {
				if err := tx.Commit(); err != nil {
					errCh <- err
					return
				}
				idx.InvalidateSeq(seq)
				errCh <- nil
			} else {
				errCh <- tx.Rollback()
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			switch ctrlOp {
			case 0:
				idx.Invalidate()
			case 1:
				idx.EvictIdle(time.Minute)
			case 2:
				idx.EvictIdle(time.Minute)
				idx.Invalidate()
			}
		}()

		for _, tc := range []struct {
			c *sqlite3.Conn
			q []float32
		}{{reader0, q0}, {reader1, q1}} {
			wg.Add(1)
			go func(c *sqlite3.Conn, q []float32) {
				defer wg.Done()
				for range 4 {
					beginPinnedROTx(t, c)
					_, err := idx.Search(ctx, c, "embed-stress", q, ScopeFilter{}, numDocs)
					endPinnedROTx(t, c)
					if err != nil {
						errCh <- err
						return
					}
				}
			}(tc.c, tc.q)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("round %d concurrent op error: %v", round, err)
			}
		}

		checkQuery := randVec(rng)
		want := exactSQ8GroundTruth(t, reader0, "embed-stress", checkQuery, numDocs)
		for _, tc := range []struct {
			name string
			conn *sqlite3.Conn
		}{
			{"reader0", reader0},
			{"reader1", reader1},
			{"writer", writer},
		} {
			got, err := idx.Search(ctx, tc.conn, "embed-stress", checkQuery, ScopeFilter{}, numDocs)
			if err != nil {
				t.Fatalf("round %d quiescent %s search: %v", round, tc.name, err)
			}
			if len(got) != len(want) {
				t.Fatalf("round %d quiescent %s len=%d want=%d (got=%+v want=%+v)", round, tc.name, len(got), len(want), got, want)
			}
			for i := range want {
				if got[i].DocID != want[i].DocID || math.Abs(float64(got[i].Score-want[i].Score)) > 1e-6 {
					t.Fatalf("round %d quiescent %s hit[%d] mismatch: got=%+v want=%+v", round, tc.name, i, got[i], want[i])
				}
			}
		}
	}
}
