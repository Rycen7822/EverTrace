package vector

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/ncruces/go-sqlite3"
)

// DefaultIdleEvictTimeout is the default 15-minute idle eviction threshold for
// releasing the in-memory SQ8 slab back to 0 B RAM.
const DefaultIdleEvictTimeout = 15 * time.Minute

// ScopeFilter expresses the superset metadata pre-filter evaluated before any
// vector dot product is computed so out-of-scope vectors never saturate top-K.
//
// Boolean semantics match EverTrace's scope pre-filter:
//   - If len(ObjectKinds) > 0: object_kind IN ObjectKinds
//   - If GlobalOnly: task_id == "" && repository_id == "" && worktree_id == ""
//   - If any of TaskID, RepoID, WtID is non-empty:
//     (task_id == TaskID || repository_id == RepoID || worktree_id == WtID ||
//     (IncludeGlobalAtoms && object_kind == "atom_revision" && global))
//   - All active top-level clauses are ANDed together.
type ScopeFilter struct {
	ObjectKinds        []string
	GlobalOnly         bool
	TaskID             string
	RepoID             string
	WtID               string
	IncludeGlobalAtoms bool
}

// UpsertEntry is a single document embedding to validate, L2-normalize,
// quantize to symmetric SQ8, and persist into search_vectors.
type UpsertEntry struct {
	DocID       string
	ContentHash string
	ObjectKind  string
	RepoID      string
	WtID        string
	TaskID      string
	Embedding   []float32
}

// Hit is a single vector search match ordered by (Score DESC, DocID ASC).
type Hit struct {
	DocID string
	Score float32
}

// Stats reports the current in-memory SQ8 arena status without triggering a load.
type Stats struct {
	Loaded     bool
	Model      string
	Dimension  uint32
	DocCount   int
	ArenaBytes int64
	LastAccess time.Time
}

// Index defines the zero-CGO SQ8 vector engine contract backed by SQLite
// search_vectors + store_meta.{vector_model, vector_dimension}.
type Index interface {
	UpsertTx(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, entries []UpsertEntry, nowUS int64) error
	DeleteTx(ctx context.Context, conn *sqlite3.Conn, docIDs []string) error
	ExistingHashes(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, docIDs []string) (map[string]string, error)
	Search(ctx context.Context, conn *sqlite3.Conn, model string, query []float32, filter ScopeFilter, topK int) ([]Hit, error)
	EvictIdle(maxIdle time.Duration)
	Close() error
	Stats() Stats
}

// Option configures an SQ8Index instance.
type Option func(*SQ8Index)

// WithClock overrides the wall clock used for idle LRU eviction tracking.
func WithClock(fn func() time.Time) Option {
	return func(idx *SQ8Index) {
		if fn != nil {
			idx.clock = fn
		}
	}
}

// WithIdleTimeout configures the default idle eviction duration.
func WithIdleTimeout(d time.Duration) Option {
	return func(idx *SQ8Index) {
		if d > 0 {
			idx.idleTimeout = d
		}
	}
}

// WithMaxWorkers caps the parallel goroutine fan-out during vector search.
func WithMaxWorkers(n int) Option {
	return func(idx *SQ8Index) {
		if n > 0 {
			idx.maxWorkers = n
		}
	}
}

type connWatermark struct {
	dataVersion  int64
	totalChanges int64
	arenaEpoch   uint64
}

// SQ8Index is the production pure-Go zero-CGO lazy SQ8 vector engine.
// It holds 0 B of vector memory until the first matching vector Search,
// stays atomically synchronized with SQLite search_vectors (including
// ON DELETE CASCADE from search_docs and model/dimension drift), and supports
// concurrent Search + UpsertTx safely under -race.
type SQ8Index struct {
	// Lock ordering invariant (strictly acyclic): loadMu -> mu.
	// Never acquire loadMu while holding mu, and never perform slow SQLite
	// scans while holding mu.
	loadMu sync.Mutex
	mu     sync.RWMutex

	clock       func() time.Time
	idleTimeout time.Duration
	maxWorkers  int

	slab            *arena
	lastAccessNS    atomic.Int64
	arenaEpoch      uint64
	slabDirty       bool
	txMutationEpoch uint64
	connSync        map[weak.Pointer[sqlite3.Conn]]connWatermark
}

// NewIndex constructs a lazy SQ8Index with 0 B initial vector memory and zero
// background goroutines.
func NewIndex(opts ...Option) *SQ8Index {
	idx := &SQ8Index{
		clock:       time.Now,
		idleTimeout: DefaultIdleEvictTimeout,
		maxWorkers:  defaultMaxWorkers,
		connSync:    make(map[weak.Pointer[sqlite3.Conn]]connWatermark),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(idx)
		}
	}
	return idx
}

var _ Index = (*SQ8Index)(nil)

// UpsertTx validates and quantizes every entry, persists them atomically to
// search_vectors + store_meta, and keeps any loaded in-memory arena consistent
// without hydrating an unloaded arena (preserving 0 B idle RAM).
//
// On same-dimension model drift or dimension change, search_vectors is cleared
// and store_meta.{vector_model, vector_dimension} is updated atomically.
func (idx *SQ8Index) UpsertTx(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	dim uint32,
	entries []UpsertEntry,
	nowUS int64,
) error {
	model = strings.TrimSpace(model)
	if model == "" || dim == 0 {
		return ErrInvalidInput
	}
	if conn == nil {
		return ErrNilConn
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	// Validate and quantize all entries upfront before touching SQLite or the arena.
	prepared := make([]preparedEntry, len(entries))
	for i := range entries {
		e := &entries[i]
		if e.DocID == "" {
			return fmt.Errorf("%w: empty doc_id at index %d", ErrInvalidInput, i)
		}
		if uint32(len(e.Embedding)) != dim {
			return fmt.Errorf("%w: doc_id=%q len=%d want=%d", ErrDimensionMismatch, e.DocID, len(e.Embedding), dim)
		}
		scale, q, err := Quantize(e.Embedding)
		if err != nil {
			return fmt.Errorf("doc_id=%q: %w", e.DocID, err)
		}
		prepared[i] = preparedEntry{
			docID:       e.DocID,
			contentHash: e.ContentHash,
			objectKind:  e.ObjectKind,
			repoID:      e.RepoID,
			wtID:        e.WtID,
			taskID:      e.TaskID,
			scale:       scale,
			vecSQ8:      q,
		}
	}

	// Snapshot pre-write connection watermarks to detect any prior raw SQL
	// modifications (such as ON DELETE CASCADE from search_docs) on this conn.
	preDV, err := readDataVersion(conn)
	if err != nil {
		return err
	}
	preChanges := conn.TotalChanges()

	wasAutocommit, drifted, metaAfter, err := upsertSQLite(ctx, conn, model, dim, prepared, nowUS)
	if err != nil {
		return err
	}

	var postDV int64
	var postChanges int64
	if wasAutocommit {
		if dv, dvErr := readDataVersion(conn); dvErr == nil {
			postDV = dv
		}
		postChanges = conn.TotalChanges()
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if !wasAutocommit {
		// Caller owns an uncommitted outer transaction: never expose uncommitted
		// vectors in the shared arena (prevents dirty reads and rollback ghosts).
		idx.txMutationEpoch++
		idx.slabDirty = true
		return nil
	}

	// If the arena is unloaded, keep it unloaded (0 B idle RAM!).
	if idx.slab == nil {
		if drifted {
			idx.arenaEpoch++
		}
		return nil
	}

	if drifted {
		// Model or dimension changed: drop old slab completely (stays 0 B until next Search).
		idx.slab = nil
		idx.slabDirty = false
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	// Verify this connection did not execute unexpected raw DML (e.g. ON DELETE CASCADE)
	// before UpsertTx while the slab was loaded.
	wp := weak.Make(conn)
	wm, tracked := idx.connSync[wp]
	if idx.slabDirty ||
		idx.slab.model != model ||
		idx.slab.dim != int(dim) ||
		idx.slab.objDelGen != metaAfter.objDelGen ||
		idx.slab.scopePurgeGen != metaAfter.scopePurgeGen ||
		(tracked && (wm.dataVersion != preDV || wm.totalChanges != preChanges || wm.arenaEpoch != idx.arenaEpoch)) {
		idx.slabDirty = true
		return nil
	}

	for i := range prepared {
		e := &prepared[i]
		idx.slab.upsertInPlace(e.docID, e.objectKind, e.repoID, e.wtID, e.taskID, e.scale, e.vecSQ8)
	}
	if tracked {
		idx.connSync[wp] = connWatermark{
			dataVersion:  postDV,
			totalChanges: postChanges,
			arenaEpoch:   idx.arenaEpoch,
		}
	}
	return nil
}

// DeleteTx removes the specified docIDs from search_vectors and, if committed
// directly, updates any loaded in-memory arena in O(k) via swap-remove.
func (idx *SQ8Index) DeleteTx(ctx context.Context, conn *sqlite3.Conn, docIDs []string) error {
	if conn == nil {
		return ErrNilConn
	}
	if len(docIDs) == 0 {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}

	preDV, err := readDataVersion(conn)
	if err != nil {
		return err
	}
	preChanges := conn.TotalChanges()

	wasAutocommit, err := deleteSQLite(ctx, conn, docIDs)
	if err != nil {
		return err
	}

	var postDV int64
	var postChanges int64
	if wasAutocommit {
		if dv, dvErr := readDataVersion(conn); dvErr == nil {
			postDV = dv
		}
		postChanges = conn.TotalChanges()
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if !wasAutocommit {
		idx.txMutationEpoch++
		idx.slabDirty = true
		return nil
	}
	if idx.slab == nil {
		return nil
	}

	wp := weak.Make(conn)
	wm, tracked := idx.connSync[wp]
	if idx.slabDirty || (tracked && (wm.dataVersion != preDV || wm.totalChanges != preChanges || wm.arenaEpoch != idx.arenaEpoch)) {
		idx.slabDirty = true
		return nil
	}

	for _, id := range docIDs {
		idx.slab.deleteInPlace(id)
	}
	if idx.slab.count() == 0 {
		idx.slab = nil
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}
	if tracked {
		idx.connSync[wp] = connWatermark{
			dataVersion:  postDV,
			totalChanges: postChanges,
			arenaEpoch:   idx.arenaEpoch,
		}
	}
	return nil
}

// ExistingHashes queries content_hash values for docIDs matching (model, dim)
// directly from SQLite without loading the in-memory SQ8 arena (0 B idle RAM).
// Returns an empty map if store_meta.(vector_model, vector_dimension) mismatches.
func (idx *SQ8Index) ExistingHashes(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	dim uint32,
	docIDs []string,
) (map[string]string, error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	model = strings.TrimSpace(model)
	if model == "" || dim == 0 || len(docIDs) == 0 {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		return map[string]string{}, nil
	}
	return existingHashesSQLite(ctx, conn, model, dim, docIDs)
}

// Search performs pre-filtered SQ8 cosine similarity search returning hits
// ordered deterministically by (Score DESC, DocID ASC).
//
// Semantics:
//   - Returns empty slice if topK <= 0 or model is empty.
//   - Rejects empty, NaN, Inf, or zero-norm query vectors with ErrInvalidVector / ErrZeroNorm.
//   - Returns empty slice (no error) if store_meta.(vector_model, vector_dimension)
//     does not match (model, len(query)) — never mixes incompatible embedding spaces.
//   - Lazily hydrates the contiguous noscan SQ8 arena on first matching query.
func (idx *SQ8Index) Search(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	query []float32,
	filter ScopeFilter,
	topK int,
) ([]Hit, error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	model = strings.TrimSpace(model)
	if topK <= 0 || model == "" {
		return []Hit{}, nil
	}

	qScale, qQuery, err := Quantize(query)
	if err != nil {
		return nil, err
	}
	queryDim := uint32(len(query))

	// If caller searches inside an uncommitted write transaction, execute against
	// a transaction-local snapshot so uncommitted writes never leak into the shared arena.
	if !conn.GetAutocommit() {
		return idx.searchInTx(ctx, conn, model, queryDim, qQuery, qScale, filter, topK)
	}

	// Fast path: check O(1) connection watermarks before acquiring loadMu.
	curDV, err := readDataVersion(conn)
	if err != nil {
		return nil, err
	}
	curChanges := conn.TotalChanges()
	wp := weak.Make(conn)

	idx.mu.RLock()
	if idx.slab != nil && !idx.slabDirty && idx.slab.model == model && uint32(idx.slab.dim) == queryDim {
		if wm, ok := idx.connSync[wp]; ok &&
			wm.dataVersion == curDV &&
			wm.totalChanges == curChanges &&
			wm.arenaEpoch == idx.arenaEpoch {
			hits, scanErr := idx.slab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
			idx.mu.RUnlock()
			if scanErr != nil {
				return nil, scanErr
			}
			idx.touchLastAccess()
			return hits, nil
		}
	}
	idx.mu.RUnlock()

	// Slow path: synchronize arena with SQLite under loadMu (prevents cold-start thundering herd).
	if matched, err := idx.syncAndEnsureLoaded(ctx, conn, model, queryDim, curDV, curChanges, wp); err != nil {
		return nil, err
	} else if !matched {
		return []Hit{}, nil
	}

	idx.mu.RLock()
	if idx.slab == nil || idx.slab.model != model || uint32(idx.slab.dim) != queryDim {
		idx.mu.RUnlock()
		return []Hit{}, nil
	}
	hits, err := idx.slab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
	idx.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	idx.touchLastAccess()
	return hits, nil
}

func (idx *SQ8Index) searchInTx(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	queryDim uint32,
	qQuery []int8,
	qScale float32,
	filter ScopeFilter,
	topK int,
) ([]Hit, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, err
	}
	meta, err := readStoreMeta(conn)
	restore()
	if err != nil {
		return nil, err
	}
	if meta.model != model || meta.dim == 0 || meta.dim != queryDim {
		return []Hit{}, nil
	}
	localSlab, err := loadArena(ctx, conn, model, queryDim, meta.objDelGen, meta.scopePurgeGen)
	if err != nil || localSlab == nil {
		return []Hit{}, err
	}
	return localSlab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
}

func (idx *SQ8Index) syncAndEnsureLoaded(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	queryDim uint32,
	curDV, curChanges int64,
	wp weak.Pointer[sqlite3.Conn],
) (bool, error) {
	idx.loadMu.Lock()
	defer idx.loadMu.Unlock()

	// Re-check under read lock and snapshot all scalar arena fields so we never
	// touch curSlab fields after releasing mu.RLock (avoids racing with UpsertTx/DeleteTx).
	idx.mu.RLock()
	curSlab := idx.slab
	var (
		hasSlab          bool
		curModel         string
		curDim           uint32
		curObjDelGen     int64
		curScopePurgeGen int64
		curTxConfirmed   uint64
	)
	if curSlab != nil {
		hasSlab = true
		curModel = curSlab.model
		curDim = uint32(curSlab.dim)
		curObjDelGen = curSlab.objDelGen
		curScopePurgeGen = curSlab.scopePurgeGen
		curTxConfirmed = curSlab.txConfirmed
	}
	dirty := idx.slabDirty
	txEpoch := idx.txMutationEpoch
	curEpoch := idx.arenaEpoch
	wm, tracked := idx.connSync[wp]
	idx.mu.RUnlock()

	if hasSlab && !dirty && curModel == model && curDim == queryDim &&
		tracked && wm.dataVersion == curDV && wm.totalChanges == curChanges && wm.arenaEpoch == curEpoch {
		return true, nil
	}

	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return false, err
	}
	meta, err := readStoreMeta(conn)
	restore()
	if err != nil {
		return false, err
	}

	// Query model/dimension mismatch: return empty without hydrating or mixing spaces.
	if meta.model != model || meta.dim == 0 || meta.dim != queryDim {
		if hasSlab && (curModel != meta.model || curDim != meta.dim) {
			idx.mu.Lock()
			if idx.slab != nil && (idx.slab.model != meta.model || uint32(idx.slab.dim) != meta.dim) {
				idx.slab = nil
				idx.slabDirty = false
				idx.lastAccessNS.Store(0)
				idx.arenaEpoch++
				idx.clearConnSyncLocked()
			}
			idx.mu.Unlock()
		}
		return false, nil
	}

	// Determine whether an existing loaded slab can be reused without full reload.
	needReload := !hasSlab ||
		dirty ||
		curModel != model ||
		curDim != queryDim ||
		curObjDelGen != meta.objDelGen ||
		curScopePurgeGen != meta.scopePurgeGen ||
		curTxConfirmed < txEpoch

	if !needReload {
		restore, err := withInterrupt(ctx, conn)
		if err != nil {
			return false, err
		}
		dbCount, countErr := countVectors(conn, model, queryDim)
		restore()
		if countErr != nil {
			return false, countErr
		}
		// Re-check current slab count under RLock in case an autocommit UpsertTx/DeleteTx
		// concurrently updated the slab while we queried SQLite.
		idx.mu.RLock()
		if idx.slab == nil || idx.slabDirty || idx.slab != curSlab || int64(idx.slab.count()) != dbCount {
			needReload = true
		}
		idx.mu.RUnlock()
	}

	if !needReload {
		idx.mu.Lock()
		if idx.slab == curSlab && !idx.slabDirty && idx.arenaEpoch == curEpoch {
			idx.recordConnSyncLocked(wp, curDV, curChanges, idx.arenaEpoch)
		}
		idx.mu.Unlock()
		return true, nil
	}

	// Full lazy hydration outside idx.mu so Stats()/concurrent readers never stall on SQLite I/O.
	newSlab, err := loadArena(ctx, conn, model, queryDim, meta.objDelGen, meta.scopePurgeGen)
	if err != nil {
		return false, err
	}

	// Re-read data_version after load in case a commit landed concurrently.
	postDV, err := readDataVersion(conn)
	if err != nil {
		return false, err
	}
	postChanges := conn.TotalChanges()

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if newSlab == nil {
		idx.slab = nil
		if idx.txMutationEpoch == txEpoch {
			idx.slabDirty = false
		}
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return false, nil
	}

	newSlab.txEpoch = txEpoch
	// If an uncommitted outer tx ran before this reload, require one reload on
	// the next observed commit advance unless this reload already saw it.
	if txEpoch == 0 {
		newSlab.txConfirmed = 0
	} else if tracked && (curDV != wm.dataVersion || curChanges != wm.totalChanges) {
		newSlab.txConfirmed = txEpoch
	} else {
		newSlab.txConfirmed = txEpoch - 1
	}

	idx.slab = newSlab
	idx.lastAccessNS.Store(idx.clock().UnixNano())
	if idx.txMutationEpoch == txEpoch {
		idx.slabDirty = false
	}
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
	idx.recordConnSyncLocked(wp, postDV, postChanges, idx.arenaEpoch)
	return true, nil
}

func (idx *SQ8Index) touchLastAccess() {
	idx.lastAccessNS.Store(idx.clock().UnixNano())
}

func (idx *SQ8Index) clearConnSyncLocked() {
	clear(idx.connSync)
}

func (idx *SQ8Index) recordConnSyncLocked(wp weak.Pointer[sqlite3.Conn], dv, changes int64, epoch uint64) {
	if len(idx.connSync) >= 16 {
		for k := range idx.connSync {
			if k.Value() == nil {
				delete(idx.connSync, k)
			}
		}
		if len(idx.connSync) >= 64 {
			clear(idx.connSync)
		}
	}
	idx.connSync[wp] = connWatermark{
		dataVersion:  dv,
		totalChanges: changes,
		arenaEpoch:   epoch,
	}
}

// Invalidate marks any cached in-memory arena stale so the next Search reloads
// fresh rows from SQLite.
func (idx *SQ8Index) Invalidate() {
	idx.mu.Lock()
	idx.slabDirty = true
	idx.clearConnSyncLocked()
	idx.mu.Unlock()
}

// EvictIdle releases the in-memory SQ8 arena (returning to 0 B RAM) if it has
// been idle for at least maxIdle. Passing maxIdle < 0 is a no-op; passing 0
// evicts immediately.
func (idx *SQ8Index) EvictIdle(maxIdle time.Duration) {
	if maxIdle < 0 {
		return
	}
	now := idx.clock()
	if maxIdle > 0 {
		lastNS := idx.lastAccessNS.Load()
		if lastNS != 0 && now.Sub(time.Unix(0, lastNS)) < maxIdle {
			return
		}
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.slab == nil {
		return
	}
	lastNS := idx.lastAccessNS.Load()
	if maxIdle == 0 || now.Sub(time.Unix(0, lastNS)) >= maxIdle {
		idx.slab = nil
		idx.slabDirty = false
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
	}
}

// Close releases all in-memory arena resources immediately, returning RAM to 0 B.
func (idx *SQ8Index) Close() error {
	idx.mu.Lock()
	idx.slab = nil
	idx.slabDirty = false
	idx.lastAccessNS.Store(0)
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
	idx.mu.Unlock()
	return nil
}

// Stats returns a point-in-time snapshot of the in-memory arena without
// triggering hydration (0 B when unloaded).
func (idx *SQ8Index) Stats() Stats {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	if idx.slab == nil {
		return Stats{}
	}
	var last time.Time
	if ns := idx.lastAccessNS.Load(); ns != 0 {
		last = time.Unix(0, ns)
	}
	return Stats{
		Loaded:     true,
		Model:      idx.slab.model,
		Dimension:  uint32(idx.slab.dim),
		DocCount:   idx.slab.count(),
		ArenaBytes: idx.slab.arenaBytes(),
		LastAccess: last,
	}
}
