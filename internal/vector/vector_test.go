package vector

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

// openTestDB opens a SQLite database initialized with the exact store_meta,
// search_docs, and search_vectors DDL from schema_v2_final.sql.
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
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "evertrace.sqlite")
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

	if err := writer.Exec(`
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		PRAGMA foreign_keys = ON;
		PRAGMA busy_timeout = 2000;
	`); err != nil {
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
			last_vitality_sweep_at_us  INTEGER NOT NULL DEFAULT 0,
			config_version             INTEGER NOT NULL DEFAULT 0,
			effective_config_hash      BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'
			                           CHECK (length(effective_config_hash) = 32),
			vector_model               TEXT NOT NULL DEFAULT '',
			vector_dimension           INTEGER NOT NULL DEFAULT 0 CHECK (vector_dimension >= 0),
			config_current_json        TEXT,
			config_attempt_json        TEXT
		) WITHOUT ROWID;

		INSERT OR IGNORE INTO store_meta (id, schema_version, store_uuid)
		VALUES (1, 1, '01950000-0000-7000-8000-000000000001');

		CREATE TABLE IF NOT EXISTS search_docs (
			doc_id                 TEXT NOT NULL UNIQUE,
			row_variant            TEXT NOT NULL,
			instruction_authority  TEXT NOT NULL,
			text                   TEXT NOT NULL,
			updated_seq            INTEGER NOT NULL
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
		CREATE INDEX IF NOT EXISTS idx_search_vectors_repo
			ON search_vectors (repository_id, model, dimension);
		CREATE INDEX IF NOT EXISTS idx_search_vectors_model_scope
			ON search_vectors (model, dimension, object_kind, repository_id, worktree_id, task_id);
	`)
}

func insertSearchDocs(t *testing.T, conn *sqlite3.Conn, docIDs ...string) {
	t.Helper()
	tx, err := conn.BeginImmediate()
	if err != nil {
		t.Fatalf("begin insert search_docs: %v", err)
	}
	defer tx.End(&err)

	stmt, _, err := conn.Prepare(
		`INSERT OR IGNORE INTO search_docs (doc_id, row_variant, instruction_authority, text, updated_seq)
		 VALUES (?, 'object', 'none', 'fixture', 1)`,
	)
	if err != nil {
		t.Fatalf("prepare insert search_docs: %v", err)
	}
	defer stmt.Close()

	for _, id := range docIDs {
		stmt.BindText(1, id)
		if err = stmt.Exec(); err != nil {
			t.Fatalf("insert search_doc %q: %v", id, err)
		}
		if err = stmt.Reset(); err != nil {
			t.Fatalf("reset search_doc stmt: %v", err)
		}
	}
}

func TestQuantizeValidationAndAccuracy(t *testing.T) {
	t.Parallel()

	// Rejects empty, NaN, +Inf, -Inf, zero-norm.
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
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Quantize(tc.vec); !errors.Is(err, tc.want) {
				t.Fatalf("Quantize(%s) err=%v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// Symmetric int8 range [-127, 127] and exact unit-vector cosine preservation.
	scale, q, err := Quantize([]float32{3.0, -4.0, 0.0, 0.0})
	if err != nil {
		t.Fatalf("Quantize valid: %v", err)
	}
	// Unit vector is [0.6, -0.8, 0, 0]; scale = 0.8/127.
	wantScale := float32(0.8 / 127.0)
	if math.Abs(float64(scale-wantScale)) > 1e-7 {
		t.Fatalf("scale=%g want=%g", scale, wantScale)
	}
	if len(q) != 4 || q[0] != 95 || q[1] != -127 || q[2] != 0 || q[3] != 0 {
		t.Fatalf("unexpected q=%v", q)
	}

	// Very large and very small finite float32 values must not overflow/underflow.
	for _, factor := range []float32{1e30, 1e-30} {
		s, qv, err := Quantize([]float32{3 * factor, -4 * factor, 0, 0})
		if err != nil {
			t.Fatalf("Quantize scale=%g failed: %v", factor, err)
		}
		if s <= 0 || qv[1] != -127 {
			t.Fatalf("Quantize scale=%g unexpected s=%g q=%v", factor, s, qv)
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
	lengths := []int{0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 512, 1024, 1536, 4096}
	for _, n := range lengths {
		a := make([]int8, n)
		b := make([]int8, n)
		for i := range n {
			a[i] = int8(rng.IntN(256) - 128)
			b[i] = int8(rng.IntN(256) - 128)
		}
		want := refDot(a, b)
		if got := dotInt8Generic(a, b); got != want {
			t.Fatalf("len=%d dotInt8Generic=%d want=%d", n, got, want)
		}
		if got := dotInt8(a, b); got != want {
			t.Fatalf("len=%d dotInt8=%d want=%d", n, got, want)
		}
	}

	// Extreme [-128, -128] and [127, -127] saturation traps (critical if SIMD is ever enabled).
	extremes := [][2]int8{{-128, -128}, {-128, 127}, {127, -128}, {127, 127}, {-127, -127}, {0, -128}}
	for _, pair := range extremes {
		a := make([]int8, 1024)
		b := make([]int8, 1024)
		for i := range a {
			a[i] = pair[0]
			b[i] = pair[1]
		}
		want := refDot(a, b)
		if got := dotInt8(a, b); got != want {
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

	// Fresh index holds 0 B RAM.
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 || st.DocCount != 0 {
		t.Fatalf("fresh index must hold 0 B RAM, got %+v", st)
	}

	// Search on empty store holds 0 B RAM.
	ctx := context.Background()
	hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 5)
	if err != nil || len(hits) != 0 {
		t.Fatalf("empty search got hits=%v err=%v", hits, err)
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("empty search must not load arena, got %+v", st)
	}

	// UpsertTx persists to SQLite WITHOUT hydrating in-memory arena (0 B idle RAM!).
	insertSearchDocs(t, conn, "doc:a", "doc:b")
	err = idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 1, 0, 0}},
	}, 100)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("UpsertTx must not hydrate unloaded arena (0 B idle RAM), got %+v", st)
	}

	// ExistingHashes reads directly from SQLite WITHOUT hydrating arena (0 B idle RAM!).
	hashes, err := idx.ExistingHashes(ctx, conn, "embed-v1", 4, []string{"doc:a", "doc:b", "doc:missing"})
	if err != nil {
		t.Fatalf("ExistingHashes: %v", err)
	}
	if len(hashes) != 2 || hashes["doc:a"] != "h1" || hashes["doc:b"] != "h2" {
		t.Fatalf("unexpected hashes: %v", hashes)
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("ExistingHashes must not hydrate arena, got %+v", st)
	}

	// First vector Search triggers lazy hydration.
	hits, err = idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) != 2 || hits[0].DocID != "doc:a" || hits[1].DocID != "doc:b" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
	st := idx.Stats()
	if !st.Loaded || st.DocCount != 2 || st.ArenaBytes <= 0 || st.Model != "embed-v1" || st.Dimension != 4 {
		t.Fatalf("expected loaded stats, got %+v", st)
	}

	// Default IdleTimeout reports DefaultIdleEvictTimeout.
	if got := idx.IdleTimeout(); got != DefaultIdleEvictTimeout {
		t.Fatalf("default IdleTimeout()=%v, want %v", got, DefaultIdleEvictTimeout)
	}

	// EvictIdle before 15 minutes keeps arena warm (both explicit and <=0 default).
	clockMu.Lock()
	curTime = now.Add(14*time.Minute + 59*time.Second)
	clockMu.Unlock()
	idx.EvictIdle(DefaultIdleEvictTimeout)
	idx.EvictIdle(0)
	idx.EvictIdle(-1)
	if !idx.Stats().Loaded {
		t.Fatalf("arena evicted prematurely before 15m")
	}

	// EvictIdle at 15 minutes releases arena back to 0 B RAM.
	clockMu.Lock()
	curTime = now.Add(15 * time.Minute)
	clockMu.Unlock()
	idx.EvictIdle(0)
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 || st.DocCount != 0 {
		t.Fatalf("expected 0 B after 15m idle eviction, got %+v", st)
	}

	// Subsequent Search transparently rehydrates from SQLite.
	hits, err = idx.Search(ctx, conn, "embed-v1", []float32{0, 1, 0, 0}, ScopeFilter{}, 1)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:b" {
		t.Fatalf("post-eviction search got hits=%+v err=%v", hits, err)
	}
	if !idx.Stats().Loaded {
		t.Fatalf("expected rehydrated arena")
	}

	// WithIdleTimeout configures the threshold honored by EvictIdle(0).
	customIdx := NewIndex(
		WithIdleTimeout(5*time.Minute),
		WithClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curTime
		}),
	)
	defer customIdx.Close()
	if got := customIdx.IdleTimeout(); got != 5*time.Minute {
		t.Fatalf("custom IdleTimeout()=%v, want 5m", got)
	}
	if _, err := customIdx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 1); err != nil {
		t.Fatalf("custom hydrate: %v", err)
	}
	clockMu.Lock()
	curTime = curTime.Add(4*time.Minute + 59*time.Second)
	clockMu.Unlock()
	customIdx.EvictIdle(0)
	if !customIdx.Stats().Loaded {
		t.Fatalf("custom WithIdleTimeout arena evicted prematurely before 5m")
	}
	clockMu.Lock()
	curTime = curTime.Add(time.Second)
	clockMu.Unlock()
	customIdx.EvictIdle(0)
	if st := customIdx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected custom WithIdleTimeout arena evicted at 5m, got %+v", st)
	}

	// Close releases arena back to 0 B RAM.
	if err := idx.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected 0 B after Close, got %+v", st)
	}
}

func TestSQ8IndexModelDriftAndValidation(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, conn, "doc:a", "doc:b", "doc:c", "doc:d")

	// Reject bad vectors BEFORE mutating store_meta or search_vectors.
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", Embedding: []float32{1, 0}}, // dim mismatch
	}, 1); !errors.Is(err, ErrDimensionMismatch) {
		t.Fatalf("expected ErrDimensionMismatch, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", Embedding: []float32{float32(math.NaN()), 0, 0, 0}},
	}, 1); !errors.Is(err, ErrInvalidVector) {
		t.Fatalf("expected ErrInvalidVector for NaN, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", Embedding: []float32{float32(math.Inf(1)), 0, 0, 0}},
	}, 1); !errors.Is(err, ErrInvalidVector) {
		t.Fatalf("expected ErrInvalidVector for Inf, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "h1", Embedding: []float32{0, 0, 0, 0}},
	}, 1); !errors.Is(err, ErrZeroNorm) {
		t.Fatalf("expected ErrZeroNorm, got %v", err)
	}

	// Search rejects NaN / Inf / zero-norm / empty queries.
	for _, bad := range [][]float32{
		nil,
		{float32(math.NaN()), 0, 0, 0},
		{float32(math.Inf(-1)), 0, 0, 0},
		{0, 0, 0, 0},
	} {
		if _, err := idx.Search(ctx, conn, "embed-v1", bad, ScopeFilter{}, 4); err == nil {
			t.Fatalf("expected error on invalid query %v", bad)
		}
	}

	// Populate embed-v1 (4d).
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert v1: %v", err)
	}

	// Hydrate and check query mismatches return empty slice (no error).
	if hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2); err != nil || len(hits) != 2 {
		t.Fatalf("search v1 got hits=%+v err=%v", hits, err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v2", []float32{1, 0, 0, 0}, ScopeFilter{}, 2); err != nil || len(hits) != 0 {
		t.Fatalf("model mismatch must return empty slice, got hits=%+v err=%v", hits, err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0, 0, 0, 0, 0}, ScopeFilter{}, 2); err != nil || len(hits) != 0 {
		t.Fatalf("dim mismatch must return empty slice, got hits=%+v err=%v", hits, err)
	}
	if hashes, err := idx.ExistingHashes(ctx, conn, "embed-v2", 4, []string{"doc:a"}); err != nil || len(hashes) != 0 {
		t.Fatalf("ExistingHashes model mismatch must return empty map, got %v err=%v", hashes, err)
	}

	// Same-dimension model drift (embed-v1 4d -> embed-v2 4d): auto-clears & re-initializes.
	if err := idx.UpsertTx(ctx, conn, "embed-v2", 4, []UpsertEntry{
		{DocID: "doc:c", ContentHash: "hc", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 0, 1, 0}},
	}, 20); err != nil {
		t.Fatalf("upsert v2 same-dim drift: %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); err != nil || len(hits) != 0 {
		t.Fatalf("old model must return empty after drift, got %+v err=%v", hits, err)
	}
	hits, err := idx.Search(ctx, conn, "embed-v2", []float32{0, 0, 1, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:c" {
		t.Fatalf("new model after drift expected [doc:c], got %+v err=%v", hits, err)
	}

	// Dimension drift (embed-v2 4d -> embed-v2 8d): auto-clears & re-initializes.
	if err := idx.UpsertTx(ctx, conn, "embed-v2", 8, []UpsertEntry{
		{DocID: "doc:d", ContentHash: "hd", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 1, 1, 1, 1, 1, 1, 1}},
	}, 30); err != nil {
		t.Fatalf("upsert v2 8d drift: %v", err)
	}
	hits, err = idx.Search(ctx, conn, "embed-v2", []float32{1, 1, 1, 1, 1, 1, 1, 1}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:d" {
		t.Fatalf("8d drift expected [doc:d], got %+v err=%v", hits, err)
	}

	// Same-dimension model drift with empty entries still wipes old rows & updates store_meta.
	if err := idx.UpsertTx(ctx, conn, "embed-v3", 8, nil, 40); err != nil {
		t.Fatalf("empty drift reset: %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v2", []float32{1, 1, 1, 1, 1, 1, 1, 1}, ScopeFilter{}, 4); err != nil || len(hits) != 0 {
		t.Fatalf("expected empty after empty drift reset, got %+v err=%v", hits, err)
	}
	if hits, err := idx.Search(ctx, conn, "embed-v3", []float32{1, 1, 1, 1, 1, 1, 1, 1}, ScopeFilter{}, 4); err != nil || len(hits) != 0 {
		t.Fatalf("expected 0 docs under embed-v3, got %+v err=%v", hits, err)
	}
}

func TestSQ8IndexScopePreFilterNonSaturationAndGlobalAtoms(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	var docIDs []string
	var entries []UpsertEntry

	// 25 out-of-scope vectors scoring ~0.9999 to saturate any post-filtered top-4.
	for i := range 25 {
		id := fmt.Sprintf("doc:crowd:%02d", i)
		docIDs = append(docIDs, id)
		entries = append(entries, UpsertEntry{
			DocID:       id,
			ContentHash: fmt.Sprintf("hc%d", i),
			ObjectKind:  "work_episode",
			RepoID:      "repo:crowd",
			Embedding:   []float32{0.99, 0.01, 0, 0},
		})
	}

	// Target in-scope rows across repo, worktree, task, and global atom/procedure.
	specials := []UpsertEntry{
		{DocID: "doc:target:repo", ContentHash: "h1", ObjectKind: "work_episode", RepoID: "repo:target", Embedding: []float32{0.6, 0.8, 0, 0}},
		{DocID: "doc:target:wt", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: "repo:other", WtID: "wt:target", Embedding: []float32{0.55, 0.83, 0, 0}},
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

	// Unfiltered top-4 is completely saturated by out-of-scope crowd.
	globalTop4, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{}, 4)
	if err != nil || len(globalTop4) != 4 {
		t.Fatalf("unfiltered top-4: hits=%+v err=%v", globalTop4, err)
	}
	for _, h := range globalTop4 {
		if h.DocID == "doc:target:repo" {
			t.Fatalf("unexpected target in unfiltered top-4: %+v", globalTop4)
		}
	}

	// Repo pre-filter returns target immediately without saturation.
	repoHits, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{RepoID: "repo:target"}, 4)
	if err != nil || len(repoHits) != 1 || repoHits[0].DocID != "doc:target:repo" {
		t.Fatalf("repo filter expected [doc:target:repo], got %+v err=%v", repoHits, err)
	}

	// Repo pre-filter + IncludeGlobalAtoms includes global atom_revision (NOT global procedure_revision!).
	withGlobal, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{
		RepoID:             "repo:target",
		IncludeGlobalAtoms: true,
	}, 4)
	if err != nil || len(withGlobal) != 2 || withGlobal[0].DocID != "doc:global:atom" || withGlobal[1].DocID != "doc:target:repo" {
		t.Fatalf("repo + IncludeGlobalAtoms expected [doc:global:atom, doc:target:repo], got %+v err=%v", withGlobal, err)
	}

	// Explicit ObjectKinds ANDs with scope filter: work_episode excludes global atom_revision even with IncludeGlobalAtoms.
	kindRestricted, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{
		ObjectKinds:        []string{"work_episode"},
		RepoID:             "repo:target",
		IncludeGlobalAtoms: true,
	}, 4)
	if err != nil || len(kindRestricted) != 1 || kindRestricted[0].DocID != "doc:target:repo" {
		t.Fatalf("kindRestricted expected [doc:target:repo], got %+v err=%v", kindRestricted, err)
	}

	// OR semantics across TaskID / RepoID / WtID.
	multiScope, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{
		RepoID: "repo:target",
		WtID:   "wt:target",
		TaskID: "task:target",
	}, 10)
	if err != nil || len(multiScope) != 3 {
		t.Fatalf("multiScope expected 3 hits, got %+v err=%v", multiScope, err)
	}

	// GlobalOnly returns only global items (task/repo/wt all empty).
	globalOnly, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{GlobalOnly: true}, 10)
	if err != nil || len(globalOnly) != 2 || globalOnly[0].DocID != "doc:global:proc" || globalOnly[1].DocID != "doc:global:atom" {
		t.Fatalf("GlobalOnly expected [doc:global:proc, doc:global:atom], got %+v err=%v", globalOnly, err)
	}

	// Unknown scope/kind short-circuits to empty.
	empty, err := idx.Search(ctx, conn, "embed-v1", q, ScopeFilter{RepoID: "repo:nonexistent"}, 10)
	if err != nil || len(empty) != 0 {
		t.Fatalf("unknown repo expected empty, got %+v err=%v", empty, err)
	}
}

func TestSQ8IndexDeterministicTieBreak(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex(WithMaxWorkers(4))
	defer idx.Close()
	ctx := context.Background()

	// Create 3000 identical vectors (forces multi-worker parallel fan-out) with shuffled IDs.
	const n = 3000
	docIDs := make([]string, n)
	entries := make([]UpsertEntry, n)
	rng := rand.New(rand.NewPCG(7, 11))
	perm := rng.Perm(n)
	for i, p := range perm {
		id := fmt.Sprintf("doc:%05d", p)
		docIDs[i] = id
		entries[i] = UpsertEntry{
			DocID:       id,
			ContentHash: "same",
			ObjectKind:  "atom_revision",
			RepoID:      "repo:1",
			Embedding:   []float32{0.6, 0.8, 0, 0},
		}
	}
	insertSearchDocs(t, conn, docIDs...)
	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, entries, 1); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	hits, err := idx.Search(ctx, conn, "embed-v1", []float32{0.6, 0.8, 0, 0}, ScopeFilter{}, 10)
	if err != nil || len(hits) != 10 {
		t.Fatalf("expected 10 hits, got len=%d err=%v", len(hits), err)
	}
	for i := range 10 {
		want := fmt.Sprintf("doc:%05d", i)
		if hits[i].DocID != want {
			t.Fatalf("tie-break[%d]=%q want=%q (all=%+v)", i, hits[i].DocID, want, hits)
		}
	}
}

func TestSQ8IndexOnDeleteCascadeAndExplicitDelete(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, writer, "doc:1", "doc:2", "doc:3", "doc:4")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:1", ContentHash: "h1", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:2", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0.9, 0.1, 0, 0}},
		{DocID: "doc:3", ContentHash: "h3", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0.8, 0.2, 0, 0}},
		{DocID: "doc:4", ContentHash: "h4", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0.7, 0.3, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// Hydrate arena via reader connection.
	hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 4 || hits[0].DocID != "doc:1" {
		t.Fatalf("initial search got %+v err=%v", hits, err)
	}

	// Delete doc:1 from search_docs -> SQLite ON DELETE CASCADE removes doc:1 from search_vectors!
	if err := writer.Exec(`DELETE FROM search_docs WHERE doc_id = 'doc:1'`); err != nil {
		t.Fatalf("delete search_docs: %v", err)
	}

	// Verify SQLite table directly has zero orphan row for doc:1.
	hashes, err := idx.ExistingHashes(ctx, reader, "embed-v1", 4, []string{"doc:1", "doc:2", "doc:3", "doc:4"})
	if err != nil {
		t.Fatalf("ExistingHashes after cascade: %v", err)
	}
	if _, exists := hashes["doc:1"]; exists || len(hashes) != 3 {
		t.Fatalf("expected doc:1 cascaded out of search_vectors, got %v", hashes)
	}

	// Search via reader MUST automatically detect the cascade and never return ghost doc:1.
	hits, err = idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 3 || hits[0].DocID != "doc:2" {
		t.Fatalf("post-cascade reader search got %+v err=%v", hits, err)
	}

	// Also verify same-connection ON DELETE CASCADE detection on writer.
	if err := writer.Exec(`DELETE FROM search_docs WHERE doc_id = 'doc:2'`); err != nil {
		t.Fatalf("delete doc:2: %v", err)
	}
	hits, err = idx.Search(ctx, writer, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 2 || hits[0].DocID != "doc:3" {
		t.Fatalf("post-cascade writer search got %+v err=%v", hits, err)
	}

	// Explicit DeleteTx swap-remove (including missing IDs cleanly).
	if err := idx.DeleteTx(ctx, writer, []string{"doc:3", "doc:missing"}); err != nil {
		t.Fatalf("DeleteTx: %v", err)
	}
	hits, err = idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:4" {
		t.Fatalf("post-DeleteTx search got %+v err=%v", hits, err)
	}

	// Deleting the final vector clears arena to 0 B RAM.
	if err := idx.DeleteTx(ctx, writer, []string{"doc:4"}); err != nil {
		t.Fatalf("DeleteTx last: %v", err)
	}
	if st := idx.Stats(); st.Loaded || st.ArenaBytes != 0 {
		t.Fatalf("expected 0 B after deleting last vector, got %+v", st)
	}
}

func TestSQ8IndexTransactionRollbackIsolation(t *testing.T) {
	writer, reader, _ := openWALPair(t)
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, writer, "doc:committed", "doc:rolledback")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:committed", ContentHash: "h1", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert committed: %v", err)
	}

	// Hydrate arena via reader.
	hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:committed" {
		t.Fatalf("initial search got %+v err=%v", hits, err)
	}

	// Start outer transaction on writer, upsert doc:rolledback, verify reader does NOT see it, then ROLLBACK.
	tx, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin immediate: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:rolledback", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
	}, 20); err != nil {
		_ = tx.Rollback()
		t.Fatalf("upsert in tx: %v", err)
	}

	// Concurrent reader MUST NOT observe uncommitted vector!
	hits, err = idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:committed" {
		_ = tx.Rollback()
		t.Fatalf("dirty read of uncommitted vector: %+v err=%v", hits, err)
	}

	// Writer searching inside its own uncommitted tx sees its own uncommitted row without poisoning reader!
	inTxHits, err := idx.Search(ctx, writer, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(inTxHits) != 2 || inTxHits[0].DocID != "doc:rolledback" {
		_ = tx.Rollback()
		t.Fatalf("in-tx search expected doc:rolledback first, got %+v err=%v", inTxHits, err)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	// After rollback, neither reader nor writer sees doc:rolledback.
	for name, c := range map[string]*sqlite3.Conn{"reader": reader, "writer": writer} {
		hits, err := idx.Search(ctx, c, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
		if err != nil || len(hits) != 1 || hits[0].DocID != "doc:committed" {
			t.Fatalf("%s after rollback saw ghost vector: %+v err=%v", name, hits, err)
		}
	}

	// Now test outer transaction COMMIT updating an existing doc_id in-place with SAME timestamp.
	tx2, err := writer.BeginImmediate()
	if err != nil {
		t.Fatalf("begin tx2: %v", err)
	}
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:committed", ContentHash: "h1-updated", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
	}, 10); err != nil {
		_ = tx2.Rollback()
		t.Fatalf("upsert tx2: %v", err)
	}
	// Reader searches BEFORE commit -> still sees old score (~0.0).
	before, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(before) != 1 || before[0].Score > 0.1 {
		_ = tx2.Rollback()
		t.Fatalf("before tx2 commit expected score ~0, got %+v err=%v", before, err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("commit tx2: %v", err)
	}
	// Reader searches AFTER commit -> MUST see updated score (~1.0)!
	after, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4)
	if err != nil || len(after) != 1 || after[0].Score < 0.99 {
		t.Fatalf("after tx2 commit expected score ~1.0, got %+v err=%v", after, err)
	}
}

func TestSQ8IndexRecallAt10VsFloat32Exact(t *testing.T) {
	t.Parallel()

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
				var sumSq float64
				for d := range dim {
					x := rng.NormFloat64()
					v[d] = float32(x)
					sumSq += x * x
				}
				inv := float32(1.0 / math.Sqrt(sumSq))
				for d := range dim {
					v[d] *= inv
				}
				topics[c] = v
			}

			// Generate unit-normalized realistic semantic embeddings: each of 200 topics
			// has 20 documents with a graded relevance spectrum (close, medium, weak)
			// rather than 125 identical-variance duplicates.
			unitDocs := make([][]float32, numDocs)
			a := newArena(fmt.Sprintf("embed-%d", dim), dim, numDocs, 0, 0)
			qBuf := make([]int8, dim)
			for i := range numDocs {
				topic := topics[i%numTopics]
				rankInTopic := i / numTopics // 0..19
				noiseScale := 0.15 + 0.08*float64(rankInTopic)
				v := make([]float32, dim)
				var sumSq float64
				for d := range dim {
					x := float64(topic[d]) + noiseScale*rng.NormFloat64()/math.Sqrt(float64(dim))
					v[d] = float32(x)
					sumSq += x * x
				}
				inv := float32(1.0 / math.Sqrt(sumSq))
				for d := range dim {
					v[d] *= inv
				}
				unitDocs[i] = v

				scale, err := QuantizeInto(qBuf, v)
				if err != nil {
					t.Fatalf("quantize doc %d: %v", i, err)
				}
				a.appendRaw(fmt.Sprintf("doc:%05d", i), "atom_revision", fmt.Sprintf("repo:%d", i%7), "", "", scale, int8SliceAsBytes(qBuf))
			}

			var totalHits, totalExpected int
			var absErrSum float64
			var absErrCount int
			ctx := context.Background()

			for qi := range numQueries {
				topic := topics[qi%numTopics]
				qv := make([]float32, dim)
				var sumSq float64
				for d := range dim {
					x := float64(topic[d]) + 0.12*rng.NormFloat64()/math.Sqrt(float64(dim))
					qv[d] = float32(x)
					sumSq += x * x
				}
				inv := float32(1.0 / math.Sqrt(sumSq))
				for d := range dim {
					qv[d] *= inv
				}

				qScale, qInt8, err := Quantize(qv)
				if err != nil {
					t.Fatalf("quantize query: %v", err)
				}

				// Exact float32 cosine ground truth (using pre-normalized unit vectors).
				exact := make([]Hit, numDocs)
				for i := range numDocs {
					var dot float64
					u := unitDocs[i]
					for d := range dim {
						dot += float64(qv[d]) * float64(u[d])
					}
					exactCos := clampCosine(dot)
					exact[i] = Hit{DocID: fmt.Sprintf("doc:%05d", i), Score: exactCos}
					if i < 200 {
						sqDot := dotInt8(qInt8, a.data[i*dim:(i+1)*dim])
						sqCos := clampCosine(float64(sqDot) * float64(qScale) * float64(a.scales[i]))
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

				got, err := a.search(ctx, qInt8, qScale, ScopeFilter{}, topK, defaultMaxWorkers)
				if err != nil {
					t.Fatalf("arena search: %v", err)
				}
				for _, h := range got {
					if _, ok := exactTop[h.DocID]; ok {
						totalHits++
					}
				}
				totalExpected += topK
			}

			recall := float64(totalHits) / float64(totalExpected)
			mae := absErrSum / float64(absErrCount)
			t.Logf("SQ8 %dd: Recall@%d = %.4f (%d/%d), Cosine MAE = %.6f",
				dim, topK, recall, totalHits, totalExpected, mae)
			if recall < 0.99 {
				t.Fatalf("%dd Recall@%d = %.4f < 0.99", dim, topK, recall)
			}
			if mae > 0.002 {
				t.Fatalf("%dd Cosine MAE = %.6f > 0.002", dim, mae)
			}
		})
	}
}

func TestSQ8IndexMemoryBudget100k1024d(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 100k memory budget test in -short mode")
	}

	const (
		numDocs = 100_000
		dim     = 1024
	)

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	a := newArena("embed-1024", dim, numDocs, 0, 0)
	row := make([]byte, dim)
	for i := range dim {
		row[i] = byte(int8((i % 255) - 127))
	}
	repos := []string{"repo:0", "repo:1", "repo:2", "repo:3", "repo:4", "repo:5", "repo:6"}
	for i := range numDocs {
		a.appendRaw(fmt.Sprintf("doc:%06d", i), "atom_revision", repos[i%len(repos)], "", "", 0.004, row)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	arenaMiB := float64(a.arenaBytes()) / (1024 * 1024)
	var heapDeltaMiB float64
	if after.HeapAlloc > before.HeapAlloc {
		heapDeltaMiB = float64(after.HeapAlloc-before.HeapAlloc) / (1024 * 1024)
	}

	// Keep arena reachable across ReadMemStats and run one 15%-scoped latency check.
	q := make([]int8, dim)
	for i := range q {
		q[i] = int8((i % 127) - 63)
	}
	start := time.Now()
	hits, err := a.search(context.Background(), q, 0.004, ScopeFilter{RepoID: "repo:0"}, 10, defaultMaxWorkers)
	elapsed := time.Since(start)
	runtime.KeepAlive(a)

	if err != nil || len(hits) != 10 {
		t.Fatalf("100k scoped search failed: len=%d err=%v", len(hits), err)
	}

	t.Logf("100k x 1024d: ArenaBytes=%.2f MiB, HeapAllocDelta=%.2f MiB, 14.3%%-scoped Search=%v",
		arenaMiB, heapDeltaMiB, elapsed)
	if arenaMiB > 120.0 {
		t.Fatalf("ArenaBytes %.2f MiB exceeds 120 MiB budget", arenaMiB)
	}
	if heapDeltaMiB > 120.0 {
		t.Fatalf("HeapAlloc delta %.2f MiB exceeds 120 MiB budget", heapDeltaMiB)
	}
}

func TestSQ8IndexConcurrentSearchAndUpsertRace(t *testing.T) {
	writer, _, dbPath := openWALPair(t)
	baseTime := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	idx := NewIndex(
		WithMaxWorkers(4),
		WithIdleTimeout(time.Second),
		WithClock(func() time.Time { return baseTime.Add(time.Duration(tick.Add(1)) * time.Second) }),
	)
	defer idx.Close()
	ctx := context.Background()

	const initDocs = 128
	const extraDocs = 64
	const dim = 32

	allIDs := make([]string, initDocs+extraDocs)
	for i := range allIDs {
		allIDs[i] = fmt.Sprintf("doc:%04d", i)
	}
	insertSearchDocs(t, writer, allIDs...)

	rng := rand.New(rand.NewPCG(100, 200))
	makeVec := func() []float32 {
		v := make([]float32, dim)
		for i := range v {
			v[i] = float32(rng.NormFloat64())
		}
		return v
	}

	initEntries := make([]UpsertEntry, initDocs)
	for i := range initDocs {
		initEntries[i] = UpsertEntry{
			DocID:       allIDs[i],
			ContentHash: fmt.Sprintf("h%d", i),
			ObjectKind:  "atom_revision",
			RepoID:      fmt.Sprintf("repo:%d", i%4),
			Embedding:   makeVec(),
		}
	}
	if err := idx.UpsertTx(ctx, writer, "embed-race", dim, initEntries, 1); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}

	// Open 4 independent read-only connections (matching store's RO pool cap = 4).
	readers := make([]*sqlite3.Conn, 4)
	for i := range readers {
		r, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
		if err != nil {
			t.Fatalf("open reader[%d]: %v", i, err)
		}
		if err := r.Exec(`PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;`); err != nil {
			_ = r.Close()
			t.Fatalf("reader[%d] pragmas: %v", i, err)
		}
		readers[i] = r
		t.Cleanup(func() { _ = r.Close() })
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	// 4 concurrent Search readers.
	for rIdx, rConn := range readers {
		wg.Add(1)
		go func(id int, c *sqlite3.Conn) {
			defer wg.Done()
			localRng := rand.New(rand.NewPCG(uint64(id+1), 999))
			q := make([]float32, dim)
			for i := 0; !stop.Load() || i < 10; i++ {
				for d := range q {
					q[d] = float32(localRng.NormFloat64())
				}
				hits, err := idx.Search(ctx, c, "embed-race", q, ScopeFilter{
					RepoID:             fmt.Sprintf("repo:%d", i%4),
					IncludeGlobalAtoms: true,
				}, 5)
				if err != nil {
					errCh <- fmt.Errorf("reader[%d] iter %d: %w", id, i, err)
					return
				}
				for j := 1; j < len(hits); j++ {
					if hits[j-1].Score < hits[j].Score ||
						(hits[j-1].Score == hits[j].Score && hits[j-1].DocID >= hits[j].DocID) {
						errCh <- fmt.Errorf("reader[%d] non-deterministic order: %+v", id, hits)
						return
					}
				}
				if i%17 == 0 {
					_ = idx.Stats()
				}
			}
		}(rIdx, rConn)
	}

	// Single writer goroutine running upserts, deletes, and occasional EvictIdle.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer stop.Store(true)
		for i := range extraDocs {
			entry := UpsertEntry{
				DocID:       allIDs[initDocs+i],
				ContentHash: fmt.Sprintf("hx%d", i),
				ObjectKind:  "atom_revision",
				RepoID:      fmt.Sprintf("repo:%d", i%4),
				Embedding:   makeVec(),
			}
			if err := idx.UpsertTx(ctx, writer, "embed-race", dim, []UpsertEntry{entry}, int64(100+i)); err != nil {
				errCh <- fmt.Errorf("writer upsert[%d]: %w", i, err)
				return
			}
			if i%10 == 5 {
				if err := idx.DeleteTx(ctx, writer, []string{allIDs[i]}); err != nil {
					errCh <- fmt.Errorf("writer delete[%d]: %w", i, err)
					return
				}
			}
			if i == extraDocs/2 {
				idx.EvictIdle(0)
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestSQ8IndexContextCancellation(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := idx.UpsertTx(ctx, conn, "embed-v1", 4, nil, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on UpsertTx, got %v", err)
	}
	if _, err := idx.ExistingHashes(ctx, conn, "embed-v1", 4, []string{"doc:1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ExistingHashes, got %v", err)
	}
	if _, err := idx.Search(ctx, conn, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Search, got %v", err)
	}
}

func TestSQ8IndexBatchChunkingDuplicateUpsertAndEdgeErrors(t *testing.T) {
	conn := openTestDB(t, ":memory:")
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	// Nil connection & invalid input guards.
	if err := idx.UpsertTx(ctx, nil, "m", 4, nil, 1); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn on UpsertTx, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "", 4, nil, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on empty model, got %v", err)
	}
	if err := idx.UpsertTx(ctx, conn, "m", 0, nil, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on zero dim, got %v", err)
	}
	if err := idx.DeleteTx(ctx, nil, []string{"doc:1"}); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn on DeleteTx, got %v", err)
	}
	if _, err := idx.ExistingHashes(ctx, nil, "m", 4, []string{"doc:1"}); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn on ExistingHashes, got %v", err)
	}
	if _, err := idx.Search(ctx, nil, "m", []float32{1, 0, 0, 0}, ScopeFilter{}, 4); !errors.Is(err, ErrNilConn) {
		t.Fatalf("expected ErrNilConn on Search, got %v", err)
	}
	if hits, err := idx.Search(ctx, conn, "m", []float32{1, 0, 0, 0}, ScopeFilter{}, 0); err != nil || len(hits) != 0 {
		t.Fatalf("topK=0 must return empty, got %+v err=%v", hits, err)
	}

	// Test >256 entries to exercise chunked ExistingHashes & DeleteTx (sqlBatchChunkSize=256).
	const total = 320
	docIDs := make([]string, total)
	entries := make([]UpsertEntry, total)
	for i := range total {
		id := fmt.Sprintf("doc:%04d", i)
		docIDs[i] = id
		entries[i] = UpsertEntry{
			DocID:       id,
			ContentHash: fmt.Sprintf("hash:%d", i),
			ObjectKind:  "atom_revision",
			RepoID:      "repo:batch",
			Embedding:   []float32{1, float32(i) * 0.001, 0, 0},
		}
	}
	insertSearchDocs(t, conn, docIDs...)

	// Include duplicate doc_id in same batch: last occurrence must win in both SQLite and arena.
	entries = append(entries, UpsertEntry{
		DocID:       "doc:0000",
		ContentHash: "hash:0:updated",
		ObjectKind:  "atom_revision",
		RepoID:      "repo:batch",
		Embedding:   []float32{0, 1, 0, 0},
	})
	if err := idx.UpsertTx(ctx, conn, "embed-batch", 4, entries, 100); err != nil {
		t.Fatalf("batch upsert: %v", err)
	}

	hashes, err := idx.ExistingHashes(ctx, conn, "embed-batch", 4, docIDs)
	if err != nil {
		t.Fatalf("chunked ExistingHashes: %v", err)
	}
	if len(hashes) != total || hashes["doc:0000"] != "hash:0:updated" || hashes["doc:0319"] != "hash:319" {
		t.Fatalf("unexpected chunked hashes: len=%d d0=%q d319=%q", len(hashes), hashes["doc:0000"], hashes["doc:0319"])
	}

	// Hydrate arena and verify duplicate last-wins vector [0, 1, 0, 0] scores ~1.0 on [0, 1, 0, 0].
	hits, err := idx.Search(ctx, conn, "embed-batch", []float32{0, 1, 0, 0}, ScopeFilter{}, 1)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:0000" || hits[0].Score < 0.99 {
		t.Fatalf("duplicate last-wins search got %+v err=%v", hits, err)
	}

	// Chunked DeleteTx removing 300 docs (>256 chunk boundary).
	if err := idx.DeleteTx(ctx, conn, docIDs[:300]); err != nil {
		t.Fatalf("chunked DeleteTx: %v", err)
	}
	if st := idx.Stats(); !st.Loaded || st.DocCount != 20 {
		t.Fatalf("expected 20 remaining docs in arena, got %+v", st)
	}
	hits, err = idx.Search(ctx, conn, "embed-batch", []float32{1, 0, 0, 0}, ScopeFilter{}, 50)
	if err != nil || len(hits) != 20 {
		t.Fatalf("post chunked delete expected 20 hits, got len=%d err=%v", len(hits), err)
	}

	// Corrupt persisted scale_f32 <= 0 must return ErrCorruptVector on both reload and digest scan.
	if err := conn.Exec(`UPDATE search_vectors SET scale_f32 = 0.0 WHERE doc_id = 'doc:0319'`); err != nil {
		t.Fatalf("corrupt scale_f32: %v", err)
	}
	if _, _, err := scanVectorDigest(conn, "embed-batch", 4); !errors.Is(err, ErrCorruptVector) {
		t.Fatalf("expected scanVectorDigest ErrCorruptVector on non-positive scale_f32, got %v", err)
	}
	idx.Invalidate()
	if _, err := idx.Search(ctx, conn, "embed-batch", []float32{1, 0, 0, 0}, ScopeFilter{}, 5); !errors.Is(err, ErrCorruptVector) {
		t.Fatalf("expected ErrCorruptVector on non-positive scale_f32, got %v", err)
	}
}

func TestSQ8IndexGenerationBumpAndConnSyncPruning(t *testing.T) {
	writer, reader, dbPath := openWALPair(t)
	idx := NewIndex()
	defer idx.Close()
	ctx := context.Background()

	insertSearchDocs(t, writer, "doc:a", "doc:b")
	if err := idx.UpsertTx(ctx, writer, "embed-v1", 4, []UpsertEntry{
		{DocID: "doc:a", ContentHash: "ha", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{1, 0, 0, 0}},
		{DocID: "doc:b", ContentHash: "hb", ObjectKind: "atom_revision", RepoID: "repo:1", Embedding: []float32{0, 1, 0, 0}},
	}, 10); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// Exercise connSync weak-pointer pruning across 24 short-lived read connections.
	for i := range 24 {
		c, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
		if err != nil {
			t.Fatalf("open short-lived reader %d: %v", i, err)
		}
		hits, err := idx.Search(ctx, c, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2)
		_ = c.Close()
		if err != nil || len(hits) != 2 || hits[0].DocID != "doc:a" {
			t.Fatalf("short-lived reader %d got %+v err=%v", i, hits, err)
		}
	}

	// Simulate store.ForgetObject bumping object_deletion_generation alongside cascade.
	if err := writer.Exec(`
		BEGIN IMMEDIATE;
		DELETE FROM search_docs WHERE doc_id = 'doc:a';
		UPDATE store_meta SET object_deletion_generation = object_deletion_generation + 1 WHERE id = 1;
		COMMIT;
	`); err != nil {
		t.Fatalf("simulate forget: %v", err)
	}
	hits, err := idx.Search(ctx, reader, "embed-v1", []float32{1, 0, 0, 0}, ScopeFilter{}, 2)
	if err != nil || len(hits) != 1 || hits[0].DocID != "doc:b" {
		t.Fatalf("post-forget search expected [doc:b], got %+v err=%v", hits, err)
	}
}
