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

// exactSQ8GroundTruth queries search_vectors directly from SQLite in a single
// read snapshot and computes exact SQ8 cosine hits ordered by (Score DESC, DocID ASC).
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

// TestSQ8IndexSnapshotDataVersionIsolatedInsideReadTx verifies SQLite's WAL
// read-snapshot data_version invariant inside loadArena: if another connection
// commits while loadArena's read transaction is active, PRAGMA data_version
// captured inside the active read tx stays at the pre-commit watermark while
// readDataVersion after tx.End observes the post-commit watermark.
func TestSQ8IndexSnapshotDataVersionIsolatedInsideReadTx(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1", "v2")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}

	// Pin reader's initial data_version before loadArena.
	beforeDV, err := readDataVersion(reader)
	if err != nil {
		t.Fatalf("beforeDV: %v", err)
	}

	commitDone := make(chan error, 1)
	var dvInsideAfterCommit int64
	var dvInsideErr error

	snap, err := loadArena(ctx, reader, "embed-v1", 4, func() {
		// Commit a delete on writer WHILE reader's loadArena read tx is still active.
		go func() {
			commitDone <- idx.DeleteTx(ctx, writer, []string{"v2"})
		}()
		if err := <-commitDone; err != nil {
			dvInsideErr = err
			return
		}
		// PRAGMA data_version while STILL inside the active read snapshot tx
		// must still report the pre-commit snapshot watermark.
		dvInsideAfterCommit, dvInsideErr = readDataVersion(reader)
	})
	if err != nil {
		t.Fatalf("loadArena: %v", err)
	}
	if dvInsideErr != nil {
		t.Fatalf("hook error: %v", dvInsideErr)
	}
	if snap.slab == nil || snap.slab.count() != 3 {
		t.Fatalf("expected pre-commit snapshot with 3 rows, got slab=%v", snap.slab)
	}
	if snap.dataVersion != beforeDV {
		t.Fatalf("snap.dataVersion=%d want pre-commit beforeDV=%d", snap.dataVersion, beforeDV)
	}
	if dvInsideAfterCommit != snap.dataVersion {
		t.Fatalf("in-tx data_version shifted across external commit: inside=%d snap=%d", dvInsideAfterCommit, snap.dataVersion)
	}

	postDV, err := readDataVersion(reader)
	if err != nil {
		t.Fatalf("postDV: %v", err)
	}
	if postDV == snap.dataVersion {
		t.Fatalf("expected post-tx data_version (%d) to differ from pre-commit snap.dataVersion (%d)", postDV, snap.dataVersion)
	}
}

// TestSQ8IndexOuterTxDeleteCommitRacingWithSearchNeverReturnsDeleted deterministically
// reproduces BUG-048 failure #1: an outer-tx DeleteTx + COMMIT racing with
// Invalidate + Search while loadArena holds a pre-commit read snapshot.
// Previously, postDV was read outside loadArena's tx and stamped onto the
// pre-commit slab, causing subsequent fast-path Searches to permanently return
// the deleted document.
func TestSQ8IndexOuterTxDeleteCommitRacingWithSearchNeverReturnsDeleted(t *testing.T) {
	writer, reader, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1", "v2", "v3", "v4")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0", ObjectKind: "atom_revision", Embedding: []float32{0.2, 0.98, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0.3, 0.95, 0, 0}},
		{DocID: "v2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{1.0, 0.0, 0, 0}},
		{DocID: "v3", ContentHash: "h3", ObjectKind: "atom_revision", Embedding: []float32{0.4, 0.91, 0, 0}},
		{DocID: "v4", ContentHash: "h4", ObjectKind: "atom_revision", Embedding: []float32{0.5, 0.86, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}

	// Warm up reader connSync with initial 5 docs (v2 is top hit for [1,0,0,0]).
	query := []float32{1, 0, 0, 0}
	hits, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 10)
	if err != nil || len(hits) != 5 || hits[0].DocID != "v2" {
		t.Fatalf("initial search expected 5 hits with v2 first, got %+v err=%v", hits, err)
	}

	// Run writer's outer tx on its own goroutine (strict single-goroutine conn ownership).
	deleteReady := make(chan struct{})
	commitTrigger := make(chan struct{})
	writerDone := make(chan error, 1)

	go func() {
		tx, err := writer.BeginImmediate()
		if err != nil {
			writerDone <- fmt.Errorf("begin immediate: %w", err)
			return
		}
		if err := idx.DeleteTx(ctx, writer, []string{"v2"}); err != nil {
			_ = tx.Rollback()
			writerDone <- fmt.Errorf("outer DeleteTx: %w", err)
			return
		}
		close(deleteReady)
		<-commitTrigger
		writerDone <- tx.Commit()
	}()

	<-deleteReady
	// Simulate concurrent Invalidate (matches shrunk Tear repro [delete_tx | invalidate | search]).
	idx.Invalidate()

	// Deterministically commit writer's DeleteTx WHILE reader's loadArena holds its pre-commit read snapshot.
	var triggerOnce sync.Once
	idx.mu.Lock()
	idx.testAfterLoadRead = func() {
		triggerOnce.Do(func() {
			close(commitTrigger)
			if err := <-writerDone; err != nil {
				t.Errorf("writer commit failed: %v", err)
			}
		})
	}
	idx.mu.Unlock()

	// Concurrent Search observes the pre-commit snapshot (linearizable), but MUST NOT
	// cache the pre-commit slab under the post-commit data_version.
	if _, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 10); err != nil {
		t.Fatalf("racing search: %v", err)
	}

	idx.mu.Lock()
	idx.testAfterLoadRead = nil
	idx.mu.Unlock()

	// Quiescent post-commit verification across all connections (repeated to exercise fast path).
	for _, tc := range []struct {
		name string
		conn *sqlite3.Conn
	}{
		{"reader", reader},
		{"reader2", reader2},
		{"writer", writer},
	} {
		for iter := range 3 {
			got, err := idx.Search(ctx, tc.conn, "embed-v1", query, ScopeFilter{}, 10)
			if err != nil {
				t.Fatalf("%s iter %d search: %v", tc.name, iter, err)
			}
			if len(got) != 4 {
				t.Fatalf("%s iter %d got %d hits (%+v), want 4 (deleted v2 must never appear)", tc.name, iter, len(got), got)
			}
			for _, h := range got {
				if h.DocID == "v2" {
					t.Fatalf("%s iter %d returned DELETED doc v2: %+v", tc.name, iter, got)
				}
			}
		}
	}

	// Also verify the case where Search finishes BEFORE COMMIT (no hook), then COMMIT lands:
	// connSync recorded pre-commit snapDV, so post-commit Search must miss fast path & reload.
	tx2, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin tx2: %v", err)
	}
	if err := idx.DeleteTx(ctx, writer, []string{"v4"}); err != nil {
		_ = tx2.Rollback()
		t.Fatalf("delete v4 in tx2: %v", err)
	}
	preCommitHits, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 10)
	if err != nil || len(preCommitHits) != 4 {
		_ = tx2.Rollback()
		t.Fatalf("pre-commit search expected 4 hits, got %+v err=%v", preCommitHits, err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("commit tx2: %v", err)
	}
	for _, tc := range []struct {
		name string
		conn *sqlite3.Conn
	}{
		{"reader", reader},
		{"reader2", reader2},
		{"writer", writer},
	} {
		got, err := idx.Search(ctx, tc.conn, "embed-v1", query, ScopeFilter{}, 10)
		if err != nil {
			t.Fatalf("post-tx2 %s search: %v", tc.name, err)
		}
		if len(got) != 3 {
			t.Fatalf("post-tx2 %s got %d hits (%+v), want 3", tc.name, len(got), got)
		}
		for _, h := range got {
			if h.DocID == "v4" {
				t.Fatalf("post-tx2 %s returned DELETED doc v4: %+v", tc.name, got)
			}
		}
	}
}

// TestSQ8IndexEvictIdleAndAutocommitUpsertRacingWithSearchNeverReturnsStale
// deterministically reproduces BUG-048 failure #2: after EvictIdle drops
// idx.slab to nil, an autocommit UpsertTx (or DeleteTx) races with Search's
// cold loadArena. Both the in-tx commit window AND the post-postDV/pre-lock
// window are verified so neither stale embeddings nor deleted docs can ever be
// cached.
func TestSQ8IndexEvictIdleAndAutocommitUpsertRacingWithSearchNeverReturnsStale(t *testing.T) {
	writer, reader, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	var clockNS atomic.Int64
	clockNS.Store(time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC).UnixNano())
	idx := NewIndex(WithClock(func() time.Time { return time.Unix(0, clockNS.Load()) }))
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1", "v2", "v3", "v4")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0", ObjectKind: "atom_revision", Embedding: []float32{0.5, 0.5, 0.5, 0.5}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0.1, 0.99, 0, 0}},
		{DocID: "v2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0.2, 0.98, 0, 0}},
		{DocID: "v3", ContentHash: "h3-old", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v4", ContentHash: "h4", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 0, 1}},
	}, 10); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}

	// Hydrate, then advance past idle timeout and evict to nil slab (0 B RAM).
	if _, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 5); err != nil {
		t.Fatalf("initial hydrate: %v", err)
	}
	clockNS.Add(int64(DefaultIdleEvictTimeout))
	idx.EvictIdle(0)
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected unloaded slab after EvictIdle(0), got %+v", st)
	}

	// Subtest A: autocommit UpsertTx updates v3 (same row count!) WHILE loadArena
	// holds its pre-write read snapshot and idx.slab == nil.
	var onceA sync.Once
	var upsertErrA error
	idx.mu.Lock()
	idx.testAfterLoadRead = func() {
		onceA.Do(func() {
			done := make(chan error, 1)
			go func() {
				done <- idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
					{DocID: "v3", ContentHash: "h3-newA", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
				}, 20)
			}()
			upsertErrA = <-done
		})
	}
	idx.mu.Unlock()

	if _, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 5); err != nil {
		t.Fatalf("racing search A: %v", err)
	}
	idx.mu.Lock()
	idx.testAfterLoadRead = nil
	idx.mu.Unlock()
	if upsertErrA != nil {
		t.Fatalf("racing upsert A: %v", upsertErrA)
	}

	// Quiescent searches MUST see v3's NEW embedding [1,0,0,0] (score ~1.0).
	for _, tc := range []struct {
		name string
		conn *sqlite3.Conn
	}{
		{"reader", reader},
		{"reader2", reader2},
		{"writer", writer},
	} {
		for iter := range 3 {
			got, err := idx.Search(ctx, tc.conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 5)
			if err != nil {
				t.Fatalf("subtest A %s iter %d: %v", tc.name, iter, err)
			}
			if len(got) != 5 || got[0].DocID != "v3" || got[0].Score < 0.99 {
				t.Fatalf("subtest A %s iter %d returned stale embedding: got=%+v want v3 score>0.99", tc.name, iter, got)
			}
		}
	}

	// Subtest B: isolate hole #2 (txMutationEpoch bump + slabDirty when idx.slab == nil).
	// Autocommit UpsertTx + DeleteTx commit AFTER postDV already matched snapDV,
	// right BEFORE syncAndEnsureLoaded acquires idx.mu.Lock().
	clockNS.Add(int64(DefaultIdleEvictTimeout))
	idx.EvictIdle(0)
	if idx.Stats().Loaded {
		t.Fatalf("expected unloaded slab before subtest B")
	}

	var onceB sync.Once
	var writeErrB error
	idx.mu.Lock()
	idx.testBeforeInstallLock = func() {
		onceB.Do(func() {
			done := make(chan error, 1)
			go func() {
				if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
					{DocID: "v3", ContentHash: "h3-newB", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
				}, 30); err != nil {
					done <- err
					return
				}
				done <- idx.DeleteTx(ctx, writer, []string{"v4"})
			}()
			writeErrB = <-done
		})
	}
	idx.mu.Unlock()

	if _, err := idx.Search(ctx, reader, "embed-v1", []float32{0, 0, 1, 0}, ScopeFilter{}, 5); err != nil {
		t.Fatalf("racing search B: %v", err)
	}
	idx.mu.Lock()
	idx.testBeforeInstallLock = nil
	idx.mu.Unlock()
	if writeErrB != nil {
		t.Fatalf("racing write B: %v", writeErrB)
	}

	// Quiescent searches MUST see v3=[0,0,1,0] (score ~1.0) and MUST NOT see deleted v4.
	for _, tc := range []struct {
		name string
		conn *sqlite3.Conn
	}{
		{"reader", reader},
		{"reader2", reader2},
		{"writer", writer},
	} {
		for iter := range 3 {
			got, err := idx.Search(ctx, tc.conn, "embed-v1", []float32{0, 0, 1, 0}, ScopeFilter{}, 5)
			if err != nil {
				t.Fatalf("subtest B %s iter %d: %v", tc.name, iter, err)
			}
			if len(got) != 4 || got[0].DocID != "v3" || got[0].Score < 0.99 {
				t.Fatalf("subtest B %s iter %d returned stale/wrong results: got=%+v", tc.name, iter, got)
			}
			for _, h := range got {
				if h.DocID == "v4" {
					t.Fatalf("subtest B %s iter %d returned DELETED doc v4: %+v", tc.name, iter, got)
				}
			}
		}
	}
}

// TestSQ8IndexUnrelatedCommitPlusOuterTxInPlaceUpdateNeverServesStale verifies
// that an unrelated SQLite commit before an uncommitted outer-tx in-place
// UpsertTx (same row count, same timestamp) cannot falsely mark the pre-commit
// slab as confirmed and cause subsequent post-commit searches to skip reload.
func TestSQ8IndexUnrelatedCommitPlusOuterTxInPlaceUpdateNeverServesStale(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:target", "doc:other")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:target", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "doc:other", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}

	// Warm up reader at dv = V1.
	query := []float32{1, 0, 0, 0}
	if hits, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 4); err != nil || len(hits) != 2 {
		t.Fatalf("warmup search: hits=%+v err=%v", hits, err)
	}

	// Commit an unrelated SQLite write to advance reader's data_version (V1 -> V2).
	insertSearchDocs(t, writer, "doc:unrelated")

	// Start outer tx updating doc:target in place (same count, same timestamp), NOT committed yet.
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:target", ContentHash: "h1-updated", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 10); err != nil {
		_ = tx.Rollback()
		t.Fatalf("outer upsert: %v", err)
	}

	// Reader searches BEFORE commit: sees data_version V2 (!= V1), loads pre-commit doc:target (~0.0).
	before, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 4)
	if err != nil || len(before) != 2 {
		_ = tx.Rollback()
		t.Fatalf("pre-commit search: hits=%+v err=%v", before, err)
	}
	for _, h := range before {
		if h.DocID == "doc:target" && h.Score > 0.1 {
			_ = tx.Rollback()
			t.Fatalf("dirty read before commit: %+v", before)
		}
	}

	// Commit outer tx (advances reader data_version V2 -> V3; row count is STILL 2).
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit outer tx: %v", err)
	}

	// Reader MUST reload and observe updated doc:target score ~1.0 (not cached stale ~0.0).
	for iter := range 3 {
		after, err := idx.Search(ctx, reader, "embed-v1", query, ScopeFilter{}, 4)
		if err != nil {
			t.Fatalf("post-commit iter %d: %v", iter, err)
		}
		if len(after) != 2 || after[0].DocID != "doc:target" || after[0].Score < 0.99 {
			t.Fatalf("post-commit iter %d served stale embedding: got=%+v want doc:target score>0.99", iter, after)
		}
	}
}

// TestSQ8IndexFastPathRemainsWarmAfterOuterTx verifies that repeated Searches
// on a reader connection hit the O(1) fast path without reloading after an
// outer-tx commit (production store.WithWriteTx path) or rollback when no
// further SQLite writes occur.
func TestSQ8IndexFastPathRemainsWarmAfterOuterTx(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "doc:a", "doc:b")
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		_ = tx.Rollback()
		t.Fatalf("outer upsert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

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
		hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2)
		if err != nil || len(hits) != 2 || hits[0].DocID != "doc:a" {
			t.Fatalf("search %d: hits=%+v err=%v", i, hits, err)
		}
	}
	if loads != 1 {
		t.Fatalf("expected exactly 1 loadArena across 5 fast-path searches after outer-tx commit, got %d", loads)
	}
}

// TestSQ8IndexConcurrentStressExactParityRace runs concurrent outer-tx/autocommit
// UpsertTx & DeleteTx, Invalidate, EvictIdle, and multi-reader Search under -race,
// checking exact SQ8 parity against SQLite ground truth at every quiescent barrier.
func TestSQ8IndexConcurrentStressExactParityRace(t *testing.T) {
	writer, reader0, dbPath := openWALPair(t)
	reader1 := openExtraReader(t, dbPath)
	ctx := context.Background()
	baseTime := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	idx := NewIndex(
		WithMaxWorkers(2),
		WithIdleTimeout(time.Second),
		WithClock(func() time.Time { return baseTime.Add(time.Duration(tick.Add(1)) * time.Second) }),
	)
	defer idx.Close()

	const (
		numDocs = 24
		dim     = 8
		rounds  = 60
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
		writeOp := round % 6 // 0: delete_tx commit, 1: upsert_tx commit, 2: delete_auto, 3: upsert_auto, 4: delete_tx rollback, 5: upsert_tx rollback
		newVec := randVec(rng)
		q0 := randVec(rng)
		q1 := randVec(rng)
		ctrlOp := round % 3 // 0: invalidate, 1: evict_idle, 2: both

		var wg sync.WaitGroup
		errCh := make(chan error, 4)

		// Writer goroutine (strict owner of writer conn).
		wg.Add(1)
		go func() {
			defer wg.Done()
			entry := UpsertEntry{
				DocID:       docID,
				ContentHash: fmt.Sprintf("r%d-%d", round, slot),
				ObjectKind:  "atom_revision",
				RepoID:      fmt.Sprintf("repo:%d", slot%3),
				Embedding:   newVec,
			}
			switch writeOp {
			case 0, 4: // outer-tx DeleteTx (commit or rollback)
				tx, err := writer.BeginImmediate()
				if err != nil {
					errCh <- err
					return
				}
				if err := idx.DeleteTx(ctx, writer, []string{docID}); err != nil {
					_ = tx.Rollback()
					errCh <- err
					return
				}
				if writeOp == 0 {
					errCh <- tx.Commit()
				} else {
					errCh <- tx.Rollback()
				}
			case 1, 5: // outer-tx UpsertTx (commit or rollback)
				tx, err := writer.BeginImmediate()
				if err != nil {
					errCh <- err
					return
				}
				if err := idx.UpsertTx(ctx, writer, "embed-stress", dim, []UpsertEntry{entry}, int64(round+10)); err != nil {
					_ = tx.Rollback()
					errCh <- err
					return
				}
				if writeOp == 1 {
					errCh <- tx.Commit()
				} else {
					errCh <- tx.Rollback()
				}
			case 2: // autocommit DeleteTx
				errCh <- idx.DeleteTx(ctx, writer, []string{docID})
			case 3: // autocommit UpsertTx
				errCh <- idx.UpsertTx(ctx, writer, "embed-stress", dim, []UpsertEntry{entry}, int64(round+10))
			}
		}()

		// Control goroutine: Invalidate / EvictIdle.
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch ctrlOp {
			case 0:
				idx.Invalidate()
			case 1:
				idx.EvictIdle(0)
			case 2:
				idx.EvictIdle(0)
				idx.Invalidate()
			}
		}()

		// Reader 0 goroutine (strict owner of reader0 conn).
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				if _, err := idx.Search(ctx, reader0, "embed-stress", q0, ScopeFilter{}, numDocs); err != nil {
					errCh <- err
					return
				}
			}
		}()

		// Reader 1 goroutine (strict owner of reader1 conn).
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				if _, err := idx.Search(ctx, reader1, "embed-stress", q1, ScopeFilter{}, numDocs); err != nil {
					errCh <- err
					return
				}
			}
		}()

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("round %d concurrent op error: %v", round, err)
			}
		}

		// Quiescent exact parity check against SQLite ground truth on reader0, reader1, and writer!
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

func beginPinnedROTx(t *testing.T, conn *sqlite3.Conn) {
	t.Helper()
	if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
		t.Fatalf("BEGIN DEFERRED: %v", err)
	}
	if _, err := readDataVersion(conn); err != nil {
		_ = conn.Exec(`ROLLBACK`)
		t.Fatalf("PRAGMA data_version: %v", err)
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

// TestSQ8IndexReadTxHydratesAndCachesFastPath verifies SQLite TxnState
// classification, arena hydration under BEGIN DEFERRED (TXN_READ), O(1)
// connSync fast-path reuse across repeated read transactions, and zero
// ping-pong reloads across multiple readers sharing the same snapshot.
func TestSQ8IndexReadTxHydratesAndCachesFastPath(t *testing.T) {
	writer, reader1, dbPath := openWALPair(t)
	reader2 := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	// Verify SQLite TxnState semantics relied upon by Search.
	beginPinnedROTx(t, reader1)
	if reader1.GetAutocommit() || reader1.TxnState("") != sqlite3.TXN_READ {
		endPinnedROTx(t, reader1)
		t.Fatalf("expected TXN_READ on pinned RO conn, autocommit=%v state=%v", reader1.GetAutocommit(), reader1.TxnState(""))
	}
	endPinnedROTx(t, reader1)

	txImm, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	if writer.GetAutocommit() || writer.TxnState("") != sqlite3.TXN_WRITE {
		_ = txImm.Rollback()
		t.Fatalf("expected TXN_WRITE on BEGIN IMMEDIATE, autocommit=%v state=%v", writer.GetAutocommit(), writer.TxnState(""))
	}
	_ = txImm.Rollback()

	insertSearchDocs(t, writer, "doc:a", "doc:b")
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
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

	idx.EvictIdle(0)
	if st := idx.Stats(); st.Loaded {
		t.Fatalf("expected unloaded arena after EvictIdle(0), got %+v", st)
	}

	var loads int
	idx.mu.Lock()
	idx.testAfterLoadRead = func() { loads++ }
	idx.mu.Unlock()
	defer func() {
		idx.mu.Lock()
		idx.testAfterLoadRead = nil
		idx.mu.Unlock()
	}()

	// 5 sequential BEGIN DEFERRED read transactions on reader1 must hydrate once
	// and hit the O(1) connSync fast path on calls 2..5.
	for i := range 5 {
		beginPinnedROTx(t, reader1)
		hits, err := idx.Search(ctx, reader1, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, reader1)
		if err != nil || len(hits) != 2 || hits[0].DocID != "doc:a" {
			t.Fatalf("reader1 iter %d: hits=%+v err=%v", i, hits, err)
		}
	}
	if loads != 1 {
		t.Fatalf("expected 1 loadArena across 5 TXN_READ searches on reader1, got %d", loads)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 || st.ArenaBytes <= 0 {
		t.Fatalf("expected hydrated arena after TXN_READ search, got %+v", st)
	}

	// Interleaving reader2 with reader1 must validate reader2 once without
	// evicting reader1 from connSync (zero ping-pong reloads).
	for i := range 5 {
		beginPinnedROTx(t, reader2)
		hits2, err2 := idx.Search(ctx, reader2, "embed-v1", []float32{0, 1, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, reader2)
		if err2 != nil || len(hits2) != 2 || hits2[0].DocID != "doc:b" {
			t.Fatalf("reader2 iter %d: hits=%+v err=%v", i, hits2, err2)
		}

		beginPinnedROTx(t, reader1)
		hits1, err1 := idx.Search(ctx, reader1, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		endPinnedROTx(t, reader1)
		if err1 != nil || len(hits1) != 2 || hits1[0].DocID != "doc:a" {
			t.Fatalf("reader1 interleaved iter %d: hits=%+v err=%v", i, hits1, err1)
		}
	}
	if loads != 2 {
		t.Fatalf("expected exactly 2 loadArena calls across 10 interleaved two-reader TXN_READ searches, got %d", loads)
	}
}

// TestSQ8IndexPinnedReadTxIsolationAndNoStaleClobber verifies that an old
// pinned TXN_READ snapshot racing with concurrent writes (including same-count,
// same-timestamp, zero-seq_counter in-place updates and deletes) preserves WAL
// snapshot isolation and never clobbers idx.slab with stale/deleted vectors.
func TestSQ8IndexPinnedReadTxIsolationAndNoStaleClobber(t *testing.T) {
	writer, readerOld, dbPath := openWALPair(t)
	readerNew := openExtraReader(t, dbPath)
	ctx := context.Background()
	idx := NewIndex()
	defer idx.Close()

	insertSearchDocs(t, writer, "v0", "v1")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-old", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		{DocID: "v1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
	}, 10); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Subtest A: idx.slab == nil, readerOld pins S0, writer updates v0 in-place
	// (same count, same timestamp, seq_counter == 0). readerOld must see old v0
	// and MUST NOT install stale S0 into idx.slab.
	idx.EvictIdle(0)
	beginPinnedROTx(t, readerOld)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-new", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
	}, 10); err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("in-place update: %v", err)
	}

	oldHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(oldHits) != 2 {
		t.Fatalf("subtest A readerOld search: hits=%+v err=%v", oldHits, err)
	}
	for _, h := range oldHits {
		if h.DocID == "v0" && h.Score > 0.1 {
			t.Fatalf("subtest A readerOld broke WAL snapshot isolation: %+v", oldHits)
		}
	}
	if st := idx.Stats(); st.Loaded {
		t.Fatalf("subtest A stale TXN_READ must not install pre-commit slab: %+v", st)
	}

	// readerNew hydrates fresh post-update S1.
	beginPinnedROTx(t, readerNew)
	newHits, err := idx.Search(ctx, readerNew, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerNew)
	if err != nil || len(newHits) != 2 || newHits[0].DocID != "v0" || newHits[0].Score < 0.99 {
		t.Fatalf("subtest A readerNew expected updated v0 score>0.99, got %+v err=%v", newHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 {
		t.Fatalf("subtest A readerNew failed to hydrate arena: %+v", st)
	}

	// Subtest B: readerOld is already warm in connSync and pinned in BEGIN DEFERRED
	// when writer mutates idx.slab in-place via autocommit UpsertTx. Invariant 1
	// (arenaEpoch bump + connSync clear) prevents readerOld from hitting mutated slab.
	beginPinnedROTx(t, readerOld)
	warmHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(warmHits) != 2 || warmHits[0].DocID != "v0" || warmHits[0].Score < 0.99 {
		t.Fatalf("subtest B warmup readerOld: hits=%+v err=%v", warmHits, err)
	}

	beginPinnedROTx(t, readerOld)
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "v0", ContentHash: "h0-v2", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 0, 1}},
	}, 20); err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("subtest B in-place update: %v", err)
	}
	isoHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(isoHits) != 2 || isoHits[0].DocID != "v0" || isoHits[0].Score < 0.99 {
		t.Fatalf("subtest B pinned readerOld broke WAL isolation after in-place UpsertTx: got %+v err=%v", isoHits, err)
	}

	// Subtest C: fresh arena holds post-delete S2 ([v0]); stale readerOld resumes
	// holding pre-delete [v0, v1] and must NOT clobber idx.slab.
	beginPinnedROTx(t, readerOld)
	if err := idx.DeleteTx(ctx, writer, []string{"v1"}); err != nil {
		endPinnedROTx(t, readerOld)
		t.Fatalf("subtest C delete v1: %v", err)
	}
	beginPinnedROTx(t, readerNew)
	afterDel, err := idx.Search(ctx, readerNew, "embed-v1", []float32{0, 0, 0, 1}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerNew)
	if err != nil || len(afterDel) != 1 || afterDel[0].DocID != "v0" {
		endPinnedROTx(t, readerOld)
		t.Fatalf("subtest C readerNew expected [v0], got %+v err=%v", afterDel, err)
	}

	staleHits, err := idx.Search(ctx, readerOld, "embed-v1", []float32{0, 0, 1, 0}, ScopeFilter{}, 4)
	endPinnedROTx(t, readerOld)
	if err != nil || len(staleHits) != 2 || staleHits[0].DocID != "v1" {
		t.Fatalf("subtest C stale readerOld expected pre-delete [v1, v0], got %+v err=%v", staleHits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 1 {
		t.Fatalf("subtest C stale readerOld clobbered fresh 1-doc arena: %+v", st)
	}
}

// TestSQ8IndexWriteTxIsolatedFromReadTxAndSlab verifies both BEGIN IMMEDIATE
// and BEGIN DEFERRED + DML (TXN_WRITE) stay isolated from idx.slab and
// concurrent TXN_READ readers, and rolled-back writes never leak.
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

	// Hydrate via TXN_READ.
	beginPinnedROTx(t, reader)
	if hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); err != nil || len(hits) != 1 {
		endPinnedROTx(t, reader)
		t.Fatalf("warmup: hits=%+v err=%v", hits, err)
	}
	endPinnedROTx(t, reader)

	// Start BEGIN DEFERRED on writer, perform DML -> promotes to TXN_WRITE.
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

	// Writer sees its own uncommitted vector; concurrent TXN_READ does not.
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
