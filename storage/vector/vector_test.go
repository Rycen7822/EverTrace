package vector

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/storage/sqlite"
)

func openTestDB(t *testing.T, dsn string) *sqlite3.Conn {
	t.Helper()
	conn, err := sqlite3.Open(dsn)
	if err != nil {
		t.Fatalf("open sqlite %q: %v", dsn, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := initVectorTestSchema(conn); err != nil {
		t.Fatalf("init schema: %v", err)
	}
	return conn
}

func openWALPair(t *testing.T) (writer, reader *sqlite3.Conn, dbPath string) {
	t.Helper()
	dbPath = filepath.Join(t.TempDir(), "evertrace.sqlite")
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create db file: %v", err)
	}
	_ = f.Close()

	writer, err = sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	if err := writer.Exec(`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 2000;`); err != nil {
		t.Fatalf("writer pragmas: %v", err)
	}
	if err := initVectorTestSchema(writer); err != nil {
		t.Fatalf("init schema: %v", err)
	}

	reader, err = sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if err := reader.Exec(`PRAGMA query_only = ON; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 2000;`); err != nil {
		t.Fatalf("reader pragmas: %v", err)
	}
	return writer, reader, dbPath
}

func initVectorTestSchema(conn *sqlite3.Conn) error {
	return conn.Exec(`
		PRAGMA foreign_keys = ON;
		CREATE TABLE IF NOT EXISTS store_meta (
			id                         INTEGER PRIMARY KEY CHECK (id = 1),
			schema_version             INTEGER NOT NULL,
			store_uuid                 TEXT NOT NULL,
			seq_counter                INTEGER NOT NULL DEFAULT 0,
			object_deletion_generation INTEGER NOT NULL DEFAULT 0,
			scope_purge_generation     INTEGER NOT NULL DEFAULT 0,
			vector_model               TEXT NOT NULL DEFAULT '',
			vector_dimension           INTEGER NOT NULL DEFAULT 0 CHECK (vector_dimension >= 0)
		) WITHOUT ROWID;
		INSERT OR IGNORE INTO store_meta (id, schema_version, store_uuid)
		VALUES (1, 1, '01950000-0000-7000-8000-000000000001');
		CREATE TABLE IF NOT EXISTS search_docs (
			doc_id                TEXT NOT NULL UNIQUE,
			row_variant           TEXT NOT NULL,
			instruction_authority TEXT NOT NULL,
			text                  TEXT NOT NULL,
			updated_seq           INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS search_vectors (
			doc_id        TEXT PRIMARY KEY REFERENCES search_docs(doc_id) ON DELETE CASCADE,
			model         TEXT NOT NULL,
			dimension     INTEGER NOT NULL CHECK (dimension > 0),
			content_hash  TEXT NOT NULL,
			object_kind   TEXT NOT NULL DEFAULT '',
			repository_id TEXT NOT NULL DEFAULT '',
			worktree_id   TEXT NOT NULL DEFAULT '',
			task_id       TEXT NOT NULL DEFAULT '',
			scale_f32     REAL NOT NULL,
			vec_sq8       BLOB NOT NULL CHECK (length(vec_sq8) = dimension),
			updated_at_us INTEGER NOT NULL
		);
	`)
}

func insertSearchDocs(t *testing.T, conn *sqlite3.Conn, docIDs ...string) {
	t.Helper()
	tx, err := conn.BeginImmediate()
	if err != nil {
		t.Fatalf("begin insert search_docs: %v", err)
	}
	defer tx.End(&err)
	for _, id := range docIDs {
		if err = sqlite.Exec(conn,
			`INSERT OR IGNORE INTO search_docs (doc_id, row_variant, instruction_authority, text, updated_seq)
			 VALUES (?, 'object', 'none', 'fixture', 1)`, id,
		); err != nil {
			t.Fatalf("insert search_doc %q: %v", id, err)
		}
	}
}

func bumpSeq(t *testing.T, conn *sqlite3.Conn) int64 {
	t.Helper()
	v, err := sqlite.QuerySingleInt64(conn, `UPDATE store_meta SET seq_counter = seq_counter + 1 WHERE id = 1 RETURNING seq_counter`)
	if err != nil {
		t.Fatalf("bumpSeq: %v", err)
	}
	return v
}

func TestQuantizeValidationAndAccuracy(t *testing.T) {
	t.Parallel()
	badCases := []struct {
		name string
		vec  []float32
		want error
	}{
		{"empty", nil, ErrInvalidVector},
		{"empty_slice", []float32{}, ErrInvalidVector},
		{"nan", []float32{float32(math.NaN()), 1, 0, 0}, ErrInvalidVector},
		{"pos_inf", []float32{float32(math.Inf(1)), 1, 0, 0}, ErrInvalidVector},
		{"neg_inf", []float32{1, float32(math.Inf(-1)), 0, 0}, ErrInvalidVector},
		{"zero_norm", []float32{0, 0, 0, 0}, ErrZeroNorm},
		{"neg_zero_norm", []float32{float32(math.Copysign(0, -1)), 0, 0, 0}, ErrZeroNorm},
	}
	for _, tc := range badCases {
		if _, _, err := Quantize(tc.vec); !errors.Is(err, tc.want) {
			t.Fatalf("Quantize(%s) err=%v, want %v", tc.name, err, tc.want)
		}
	}

	scale, q, err := Quantize([]float32{3.0, -4.0, 0.0, 0.0})
	if err != nil {
		t.Fatalf("Quantize valid: %v", err)
	}
	if want := float32(0.8 / 127.0); math.Abs(float64(scale-want)) > 1e-7 {
		t.Fatalf("scale=%g want=%g", scale, want)
	}
	if len(q) != 4 || q[0] != 95 || q[1] != -127 || q[2] != 0 || q[3] != 0 {
		t.Fatalf("unexpected q=%v", q)
	}
	for _, factor := range []float32{1e30, 1e-30} {
		s, qv, err := Quantize([]float32{3 * factor, -4 * factor, 0, 0})
		if err != nil || s <= 0 || qv[1] != -127 {
			t.Fatalf("Quantize scale=%g got s=%g q=%v err=%v", factor, s, qv, err)
		}
	}
}

func TestDotInt8ParityAllLengthsAndExtremes(t *testing.T) {
	t.Parallel()
	refDot := func(a, b []int8) int32 {
		var s int32
		for i := range a {
			s += int32(a[i]) * int32(b[i])
		}
		return s
	}
	rng := rand.New(rand.NewPCG(42, 99))
	for _, n := range []int{0, 1, 2, 7, 8, 9, 15, 16, 31, 64, 127, 512, 1024, 1536} {
		a, b := make([]int8, n), make([]int8, n)
		for i := range n {
			a[i] = int8(rng.IntN(256) - 128)
			b[i] = int8(rng.IntN(256) - 128)
		}
		if got, want := dotInt8(a, b), refDot(a, b); got != want {
			t.Fatalf("len=%d dotInt8=%d want=%d", n, got, want)
		}
	}
	for _, pair := range [][2]int8{{-128, -128}, {-128, 127}, {127, -128}, {127, 127}, {0, -128}} {
		a, b := make([]int8, 1024), make([]int8, 1024)
		for i := range a {
			a[i], b[i] = pair[0], pair[1]
		}
		if got, want := dotInt8(a, b), refDot(a, b); got != want {
			t.Fatalf("extreme %v: dotInt8=%d want=%d", pair, got, want)
		}
	}
}

func TestSQ8IndexLazyZeroIdleRAMAndIdleEviction(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := now
	idx := NewIndex(WithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}))
	defer idx.Close()
	ctx := context.Background()

	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 || st.DocCount != 0 {
		t.Fatalf("fresh index must hold 0 B RAM, got %+v", st)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 5); err != nil || len(hits) != 0 || idx.Stats().Loaded {
		t.Fatalf("empty search got hits=%v err=%v stats=%+v", hits, err, idx.Stats())
	}

	insertSearchDocs(t, conn, "doc:a", "doc:b")
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 1, 0, 0}},
	}, 100); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if idx.Stats().Loaded {
		t.Fatalf("UpsertTx must not hydrate unloaded arena")
	}

	hashes, err := idx.ExistingHashes(ctx, conn, "embed-v1", 4, []string{"doc:a", "doc:b", "doc:missing"})
	if err != nil || len(hashes) != 2 || hashes["doc:a"] != "h1" || hashes["doc:b"] != "h2" || idx.Stats().Loaded {
		t.Fatalf("ExistingHashes got %v err=%v loaded=%v", hashes, err, idx.Stats().Loaded)
	}

	hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2)
	if err != nil || len(hits) != 2 || hits[0].DocID != "doc:a" || hits[1].DocID != "doc:b" {
		t.Fatalf("unexpected hits=%+v err=%v", hits, err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 2 || st.ArenaBytes <= 0 || st.Model != "embed-v1" || st.Dimension != 4 {
		t.Fatalf("expected loaded stats, got %+v", st)
	}

	clockMu.Lock()
	curTime = now.Add(14*time.Minute + 59*time.Second)
	clockMu.Unlock()
	idx.EvictIdle(DefaultIdleEvictTimeout)
	idx.EvictIdle(0)
	if !idx.Stats().Loaded {
		t.Fatalf("arena evicted prematurely before 15m")
	}

	clockMu.Lock()
	curTime = now.Add(15 * time.Minute)
	clockMu.Unlock()
	idx.EvictIdle(0)
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected evicted arena after 15m, got %+v", st)
	}

	hits, err = idx.Search(ctx, conn, "embed-v1", []float32{0, 1, 0, 0}, ScopeFilter{}, 1)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:b" || !idx.Stats().Loaded {
		t.Fatalf("post-eviction search got hits=%+v err=%v", hits, err)
	}
	if err := idx.Close(); err != nil || idx.Stats().Loaded {
		t.Fatalf("Close failed or remained loaded: err=%v", err)
	}
}

func TestSQ8IndexModelDriftAndValidation(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, conn, "doc:a", "doc:b", "doc:c", "doc:d")
	badDim := []UpsertEntry{{DocID: "doc:a", ContentHash: "h1", Embedding: []float32{1, 0}}}
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, badDim, 1); !errors.Is(err, ErrDimensionMismatch) {
		t.Fatalf("expected ErrDimensionMismatch, got %v", err)
	}
	for _, bad := range [][]float32{nil, {float32(math.NaN()), 0, 0, 0}, {float32(math.Inf(-1)), 0, 0, 0}, {0, 0, 0, 0}} {
		if _, err := idx.Search(ctx, conn, "embed-v1", bad, ScopeFilter{}, 4); err == nil {
			t.Fatalf("expected error on invalid query %v", bad)
		}
	}

	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert v1: %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v2", []float32{1, 0, 0, 0}, ScopeFilter{}, 2); err != nil || len(hits) != 0 {
		t.Fatalf("model mismatch got %+v err=%v", hits, err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0, 0, 0, 0, 0}, ScopeFilter{}, 2); err != nil || len(hits) != 0 {
		t.Fatalf("dim mismatch got %+v err=%v", hits, err)
	}
	if err := idx.UpsertTx(ctx, conn, "embed-v2", 8, []UpsertEntry{
		{DocID: "doc:d", ContentHash: "hd", ObjectKind: "atom_revision", Embedding: []float32{1, 1, 1, 1, 1, 1, 1, 1}},
	}, 20); err != nil {
		t.Fatalf("upsert v2 8d drift: %v", err)
	}
	hits, err := idx.Search(ctx, conn, "embed-v2", []float32{1, 1, 1, 1, 1, 1, 1, 1}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:d" {
		t.Fatalf("8d drift expected [doc:d], got %+v err=%v", hits, err)
	}
	if err := idx.UpsertTx(ctx, conn, "embed-v3", 8, nil, 30); err != nil {
		t.Fatalf("empty drift reset: %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v3", []float32{1, 1, 1, 1, 1, 1, 1, 1}, ScopeFilter{}, 4); err != nil || len(hits) != 0 {
		t.Fatalf("expected 0 docs under embed-v3, got %+v err=%v", hits, err)
	}
}

func TestSQ8IndexScopePreFilterAndTieBreak(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	var docIDs []string
	var entries []UpsertEntry
	for i := range 25 {
		id := fmt.Sprintf("doc:crowd:%02d", i)
		docIDs = append(docIDs, id)
		entries = append(entries, UpsertEntry{
			DocID: id, ContentHash: fmt.Sprintf("hc%d", i), ObjectKind: "work_episode",
			RepoID: "repo:crowd", Embedding: []float32{0.99, 0.01, 0, 0},
		})
	}
	specials := []UpsertEntry{
		{DocID: "doc:target:repo", ContentHash: "h1", ObjectKind: "work_episode", RepoID: "repo:target", Embedding: []float32{0.6, 0.8, 0, 0}},
		{
			DocID: "doc:target:wt", ContentHash: "h2", ObjectKind: "atom_revision",
			RepoID: "repo:other", WtID: "wt:target", Embedding: []float32{0.55, 0.83, 0, 0},
		},
		{DocID: "doc:target:task", ContentHash: "h3", ObjectKind: "semantic_digest", TaskID: "task:target", Embedding: []float32{0.5, 0.86, 0, 0}},
		{DocID: "doc:global:atom", ContentHash: "h4", ObjectKind: "atom_revision", Embedding: []float32{0.7, 0.71, 0, 0}},
		{DocID: "doc:global:proc", ContentHash: "h5", ObjectKind: "procedure_revision", Embedding: []float32{0.8, 0.6, 0, 0}},
	}
	for _, e := range specials {
		docIDs = append(docIDs, e.DocID)
		entries = append(entries, e)
	}
	insertSearchDocs(t, conn, docIDs...)
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, entries, 100); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	q := []float32{1, 0, 0, 0}
	checkFilter := func(name string, f ScopeFilter, topK int, want ...string) {
		t.Helper()
		hits, err := idx.Search(ctx, conn, "embed-v1", q, f, topK)
		if err != nil || len(hits) != len(want) {
			t.Fatalf("%s: got %+v err=%v, want %v", name, hits, err, want)
		}
		for i, id := range want {
			if id != "" && hits[i].DocID != id {
				t.Fatalf("%s[%d]=%q want %q", name, i, hits[i].DocID, id)
			}
		}
	}
	checkFilter("repo", ScopeFilter{RepoID: "repo:target"}, 4, "doc:target:repo")
	checkFilter("repo+global", ScopeFilter{RepoID: "repo:target", IncludeGlobalAtoms: true}, 4, "doc:global:atom", "doc:target:repo")
	checkFilter("kind", ScopeFilter{ObjectKinds: []string{"work_episode"}, RepoID: "repo:target", IncludeGlobalAtoms: true}, 4, "doc:target:repo")
	checkFilter("multiScope", ScopeFilter{RepoID: "repo:target", WtID: "wt:target", TaskID: "task:target"}, 10, "", "", "")
	checkFilter("globalOnly", ScopeFilter{GlobalOnly: true}, 10, "doc:global:proc", "doc:global:atom")
	checkFilter("unknownRepo", ScopeFilter{RepoID: "repo:nonexistent"}, 10)

	// Deterministic tie-break across > pruneMinBatch identical-score rows.
	const n = 400
	a := newArena(arenaKey{model: "tie", dim: 4}, n)
	scale, qv, err := Quantize([]float32{0.6, 0.8, 0, 0})
	if err != nil {
		t.Fatalf("quantize: %v", err)
	}
	raw := int8SliceAsBytes(qv)
	for _, p := range rand.New(rand.NewPCG(7, 11)).Perm(n) {
		a.appendRaw(fmt.Sprintf("doc:%04d", p), "atom_revision", "repo:1", "", "", scale, raw)
	}
	ties, err := a.search(ctx, qv, scale, ScopeFilter{}, 10)
	if err != nil || len(ties) != 10 {
		t.Fatalf("tie-break len=%d err=%v", len(ties), err)
	}
	for i := range 10 {
		if want := fmt.Sprintf("doc:%04d", i); ties[i].DocID != want {
			t.Fatalf("tie-break[%d]=%q want=%q", i, ties[i].DocID, want)
		}
	}
}

func TestSQ8IndexOnDeleteCascadeAndGenerationBump(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, writer, "doc:1", "doc:2", "doc:3")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:2", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0.9, 0.1, 0, 0}},
		{DocID: "doc:3", ContentHash: "h3", ObjectKind: "atom_revision", Embedding: []float32{0.8, 0.2, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); err != nil || len(hits) != 3 {
		t.Fatalf("initial search got %+v err=%v", hits, err)
	}

	steps := []struct {
		docID   string
		col     string
		wantLen int
		wantTop string
	}{
		{"doc:1", "object_deletion_generation", 2, "doc:2"},
		{"doc:2", "scope_purge_generation", 1, "doc:3"},
		{"doc:3", "seq_counter", 0, ""},
	}
	for i, st := range steps {
		q := fmt.Sprintf(
			"BEGIN IMMEDIATE; DELETE FROM search_docs WHERE doc_id = '%s'; UPDATE store_meta SET %s = %s + 1 WHERE id = 1; COMMIT;",
			st.docID, st.col, st.col,
		)
		if err := writer.Exec(q); err != nil {
			t.Fatalf("step %d exec: %v", i, err)
		}
		hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		if err != nil || len(hits) != st.wantLen || (st.wantLen > 0 && hits[0].DocID != st.wantTop) {
			t.Fatalf("step %d search got %+v err=%v", i, hits, err)
		}
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected unloaded arena after last vector removed, got %+v", st)
	}
}

func TestSQ8IndexRecallAt10VsFloat32Exact(t *testing.T) {
	t.Parallel()
	normVec := func(v []float32) {
		var sumSq float64
		for _, x := range v {
			sumSq += float64(x) * float64(x)
		}
		inv := float32(1.0 / math.Sqrt(sumSq))
		for i := range v {
			v[i] *= inv
		}
	}

	for _, dim := range []int{1024, 1536} {
		t.Run(fmt.Sprintf("%dd", dim), func(t *testing.T) {
			const (
				numDocs    = 4000
				numTopics  = 200
				numQueries = 50
				topK       = 10
			)
			rng := rand.New(rand.NewPCG(2026, uint64(dim)))
			topics := make([][]float32, numTopics)
			for c := range numTopics {
				v := make([]float32, dim)
				for d := range dim {
					v[d] = float32(rng.NormFloat64())
				}
				normVec(v)
				topics[c] = v
			}

			unitDocs := make([][]float32, numDocs)
			a := newArena(arenaKey{model: fmt.Sprintf("embed-%d", dim), dim: uint32(dim)}, numDocs)
			qBuf := make([]int8, dim)
			invSqrtDim := 1.0 / math.Sqrt(float64(dim))
			for i := range numDocs {
				topic := topics[i%numTopics]
				noiseScale := 0.15 + 0.08*float64(i/numTopics)
				v := make([]float32, dim)
				for d := range dim {
					v[d] = float32(float64(topic[d]) + noiseScale*rng.NormFloat64()*invSqrtDim)
				}
				normVec(v)
				unitDocs[i] = v
				scale, err := QuantizeInto(qBuf, v)
				if err != nil {
					t.Fatalf("quantize doc %d: %v", i, err)
				}
				a.appendRaw(fmt.Sprintf("doc:%05d", i), "atom_revision", fmt.Sprintf("repo:%d", i%7), "", "", scale, int8SliceAsBytes(qBuf))
			}

			var totalHits, absErrCount int
			var absErrSum float64
			ctx := context.Background()
			for qi := range numQueries {
				topic := topics[qi%numTopics]
				qv := make([]float32, dim)
				for d := range dim {
					qv[d] = float32(float64(topic[d]) + 0.12*rng.NormFloat64()*invSqrtDim)
				}
				normVec(qv)
				qScale, qInt8, err := Quantize(qv)
				if err != nil {
					t.Fatalf("quantize query: %v", err)
				}

				exact := make([]Hit, numDocs)
				for i := range numDocs {
					var dot float64
					for d, u := range unitDocs[i] {
						dot += float64(qv[d]) * float64(u)
					}
					exactCos := clampCosine(dot)
					exact[i] = Hit{DocID: fmt.Sprintf("doc:%05d", i), Score: exactCos}
					if i < 200 {
						sqCos := clampCosine(float64(dotInt8(qInt8, a.data[i*dim:(i+1)*dim])) * float64(qScale) * float64(a.scales[i]))
						absErrSum += math.Abs(float64(exactCos - sqCos))
						absErrCount++
					}
				}
				sort.Slice(exact, func(i, j int) bool {
					if exact[i].Score != exact[j].Score {
						return exact[i].Score > exact[j].Score
					}
					return exact[i].DocID < exact[j].DocID
				})
				exactTop := make(map[string]struct{}, topK)
				for _, h := range exact[:topK] {
					exactTop[h.DocID] = struct{}{}
				}

				got, err := a.search(ctx, qInt8, qScale, ScopeFilter{}, topK)
				if err != nil {
					t.Fatalf("arena search: %v", err)
				}
				for _, h := range got {
					if _, ok := exactTop[h.DocID]; ok {
						totalHits++
					}
				}
			}

			recall := float64(totalHits) / float64(numQueries*topK)
			mae := absErrSum / float64(absErrCount)
			if recall < 0.99 {
				t.Fatalf("%dd Recall@%d = %.4f < 0.99", dim, topK, recall)
			}
			if mae > 0.002 {
				t.Fatalf("%dd Cosine MAE = %.6f > 0.002", dim, mae)
			}
		})
	}
}

func TestSQ8IndexContextCancelBatchChunkAndEdgeErrors(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := idx.UpsertTx(cancelled, conn, "m", 4, nil, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on UpsertTx, got %v", err)
	}
	if _, err := idx.ExistingHashes(cancelled, conn, "m", 4, []string{"d"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ExistingHashes, got %v", err)
	}
	if _, err := idx.Search(cancelled, conn, "m", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Search, got %v", err)
	}

	ctx := context.Background()
	if err := idx.UpsertTx(ctx, nil, "m", 4, nil, 1); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "", 4, nil, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := idx.Search(ctx, nil, "m", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn on Search, got %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "m", []float32{1, 0, 0, 0}, ScopeFilter{}, 0); err != nil || len(hits) != 0 {
		t.Fatalf("topK=0 got %+v err=%v", hits, err)
	}

	const total = 320
	docIDs := make([]string, total)
	entries := make([]UpsertEntry, total)
	for i := range total {
		id := fmt.Sprintf("doc:%04d", i)
		docIDs[i] = id
		entries[i] = UpsertEntry{
			DocID: id, ContentHash: fmt.Sprintf("hash:%d", i), ObjectKind: "atom_revision",
			RepoID: "repo:batch", Embedding: []float32{1, float32(i) * 0.001, 0, 0},
		}
	}
	insertSearchDocs(t, conn, docIDs...)
	entries = append(entries, UpsertEntry{
		DocID: "doc:0000", ContentHash: "hash:0:updated", ObjectKind: "atom_revision",
		RepoID: "repo:batch", Embedding: []float32{0, 1, 0, 0},
	})
	if err := idx.UpsertTx(ctx, conn, "embed-batch", 4, entries, 100); err != nil {
		t.Fatalf("batch upsert: %v", err)
	}
	hashes, err := idx.ExistingHashes(ctx, conn, "embed-batch", 4, docIDs)
	if err != nil || len(hashes) != total || hashes["doc:0000"] != "hash:0:updated" || hashes["doc:0319"] != "hash:319" {
		t.Fatalf("chunked ExistingHashes: len=%d err=%v", len(hashes), err)
	}
	hits, err := idx.Search(ctx, conn, "embed-batch", []float32{0, 1, 0, 0}, ScopeFilter{}, 1)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:0000" || hits[0].Score < 0.99 {
		t.Fatalf("duplicate last-wins search got %+v err=%v", hits, err)
	}

	if err := conn.Exec(`UPDATE search_vectors SET scale_f32 = 0.0 WHERE doc_id = 'doc:0319'`); err != nil {
		t.Fatalf("corrupt scale_f32: %v", err)
	}
	idx.Invalidate()
	if _, err := idx.Search(ctx, conn, "embed-batch", []float32{1, 0, 0, 0}, ScopeFilter{}, 5); !errors.Is(err, ErrCorruptVector) {
		t.Fatalf("expected ErrCorruptVector, got %v", err)
	}
}
