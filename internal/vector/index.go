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

	slab             *arena
	lastAccessNS     atomic.Int64
	arenaEpoch       uint64
	slabDirty        bool
	txMutationEpoch  uint64
	outerTxEpoch     uint64
	outerTxDoneEpoch uint64
	lastWriteSeq     int64
	hasUnbumpedWrite bool
	unbumpedWriteSeq int64
	connSync         map[weak.Pointer[sqlite3.Conn]]connWatermark

	// Deterministic test hooks (nil in production).
	testAfterLoadRead     func()
	testBeforeInstallLock func()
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

	// Snapshot pre-write connection watermarks and mutation epochs to detect
	// prior raw SQL modifications (e.g. ON DELETE CASCADE) or concurrent writes.
	preDV, err := readDataVersion(conn)
	if err != nil {
		return err
	}
	preChanges := conn.TotalChanges()

	idx.mu.RLock()
	preMutEpoch := idx.txMutationEpoch
	preOuterTxEpoch := idx.outerTxEpoch
	idx.mu.RUnlock()

	wasAutocommit, drifted, metaAfter, err := upsertSQLite(ctx, conn, model, dim, prepared, nowUS)
	if err != nil {
		return err
	}

	var postDV int64
	var postChanges int64
	var postDVOK bool
	if wasAutocommit {
		if dv, dvErr := readDataVersion(conn); dvErr == nil {
			postDV = dv
			postDVOK = true
		}
		postChanges = conn.TotalChanges()
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.recordWriteSeqLocked(metaAfter.seqCounter)

	if !wasAutocommit {
		// Caller owns an uncommitted outer transaction: never expose uncommitted
		// vectors in the shared arena (prevents dirty reads and rollback ghosts).
		idx.txMutationEpoch++
		idx.outerTxEpoch++
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	// SQLite allows at most one write transaction at a time, so completing an
	// autocommit BEGIN IMMEDIATE ... COMMIT proves every outer transaction
	// observed before upsertSQLite has already finished (committed or rolled back).
	if preOuterTxEpoch > idx.outerTxDoneEpoch {
		idx.outerTxDoneEpoch = preOuterTxEpoch
	}

	// Always advance txMutationEpoch on every committed write — even when
	// idx.slab == nil (cold start or after EvictIdle) — so a concurrent
	// loadArena cannot clear slabDirty or cache stale watermarks over this write.
	idx.txMutationEpoch++

	// If the arena is unloaded, keep it unloaded (0 B idle RAM!) while marking
	// dirty and clearing watermarks so any in-flight loadArena must reload.
	if idx.slab == nil {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	if drifted {
		// Model or dimension changed: drop old slab completely (stays 0 B until next Search).
		idx.slab = nil
		idx.slabDirty = true
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	// Verify this connection did not execute unexpected raw DML (e.g. ON DELETE CASCADE)
	// before UpsertTx, no concurrent writer/invalidation raced, and the loaded slab
	// is confirmed against all outer transactions.
	wp := weak.Make(conn)
	wm, tracked := idx.connSync[wp]
	if idx.slabDirty ||
		!postDVOK ||
		postDV != preDV ||
		idx.txMutationEpoch-1 != preMutEpoch ||
		idx.slab.mutEpoch != preMutEpoch ||
		idx.slab.txConfirmed < idx.outerTxEpoch ||
		idx.slab.model != model ||
		idx.slab.dim != int(dim) ||
		idx.slab.objDelGen != metaAfter.objDelGen ||
		idx.slab.scopePurgeGen != metaAfter.scopePurgeGen ||
		(tracked && (wm.dataVersion != preDV || wm.totalChanges != preChanges || wm.arenaEpoch != idx.arenaEpoch)) {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	for i := range prepared {
		e := &prepared[i]
		idx.slab.upsertInPlace(e.docID, e.objectKind, e.repoID, e.wtID, e.taskID, e.scale, e.vecSQ8)
	}
	idx.slab.mutEpoch = idx.txMutationEpoch
	idx.slab.seqCounter = metaAfter.seqCounter
	idx.slab.mutatedInPlace = true
	// Advance arenaEpoch and clear other connections' watermarks so no pinned
	// TXN_READ snapshot from before this in-place write can hit the mutated slab.
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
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

	idx.mu.RLock()
	preMutEpoch := idx.txMutationEpoch
	preOuterTxEpoch := idx.outerTxEpoch
	idx.mu.RUnlock()

	wasAutocommit, delSeq, err := deleteSQLite(ctx, conn, docIDs)
	if err != nil {
		return err
	}

	var postDV int64
	var postChanges int64
	var postDVOK bool
	if wasAutocommit {
		if dv, dvErr := readDataVersion(conn); dvErr == nil {
			postDV = dv
			postDVOK = true
		}
		postChanges = conn.TotalChanges()
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.recordWriteSeqLocked(delSeq)

	if !wasAutocommit {
		idx.txMutationEpoch++
		idx.outerTxEpoch++
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	if preOuterTxEpoch > idx.outerTxDoneEpoch {
		idx.outerTxDoneEpoch = preOuterTxEpoch
	}

	idx.txMutationEpoch++

	if idx.slab == nil {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	wp := weak.Make(conn)
	wm, tracked := idx.connSync[wp]
	if idx.slabDirty ||
		!postDVOK ||
		postDV != preDV ||
		idx.txMutationEpoch-1 != preMutEpoch ||
		idx.slab.mutEpoch != preMutEpoch ||
		idx.slab.txConfirmed < idx.outerTxEpoch ||
		(tracked && (wm.dataVersion != preDV || wm.totalChanges != preChanges || wm.arenaEpoch != idx.arenaEpoch)) {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}

	for _, id := range docIDs {
		idx.slab.deleteInPlace(id)
	}
	if idx.slab.count() == 0 {
		idx.slab = nil
		idx.slabDirty = false
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil
	}
	idx.slab.mutEpoch = idx.txMutationEpoch
	idx.slab.seqCounter = delSeq
	idx.slab.mutatedInPlace = true
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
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

	// If caller searches inside an active write transaction (e.g. Store.WithWriteTx
	// or explicit BEGIN IMMEDIATE / BEGIN + DML), execute against a tx-local
	// snapshot so uncommitted writes stay isolated and never leak into idx.slab.
	// Pinned read-only transactions (TXN_READ / TXN_NONE under BEGIN DEFERRED)
	// participate in arena caching and live-tip-verified hydration.
	inTx := !conn.GetAutocommit()
	if inTx && conn.TxnState("") == sqlite3.TXN_WRITE {
		return idx.searchInTx(ctx, conn, model, queryDim, qQuery, qScale, filter, topK)
	}
	inReadTx := inTx

	// Fast path: check O(1) connection watermarks before acquiring loadMu.
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, err
	}
	curDV, err := readDataVersion(conn)
	restore()
	if err != nil {
		return nil, err
	}
	curChanges := conn.TotalChanges()
	wp := weak.Make(conn)

	idx.mu.RLock()
	if idx.slab != nil && !idx.slabDirty &&
		idx.slab.mutEpoch == idx.txMutationEpoch &&
		idx.slab.model == model && uint32(idx.slab.dim) == queryDim {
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
	for attempt := range 2 {
		localSlab, matched, verifiedEpoch, err := idx.syncAndEnsureLoaded(
			ctx, conn, model, queryDim, curDV, curChanges, wp, inReadTx,
		)
		if err != nil {
			return nil, err
		}
		if !matched {
			return []Hit{}, nil
		}
		if localSlab != nil {
			return localSlab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
		}

		idx.mu.RLock()
		if idx.slab != nil &&
			(!inReadTx || idx.arenaEpoch == verifiedEpoch) &&
			idx.slab.model == model && uint32(idx.slab.dim) == queryDim {
			hits, err := idx.slab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
			idx.mu.RUnlock()
			if err != nil {
				return nil, err
			}
			idx.touchLastAccess()
			return hits, nil
		}
		idx.mu.RUnlock()

		if attempt == 0 {
			// EvictIdle or concurrent replacement changed idx.slab before RLock;
			// refresh watermarks and retry once.
			restore, err := withInterrupt(ctx, conn)
			if err != nil {
				return nil, err
			}
			curDV, err = readDataVersion(conn)
			restore()
			if err != nil {
				return nil, err
			}
			curChanges = conn.TotalChanges()
		}
	}
	return idx.searchInTx(ctx, conn, model, queryDim, qQuery, qScale, filter, topK)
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
	snap, err := loadArena(ctx, conn, model, queryDim, nil)
	if err != nil || !snap.metaMatched || snap.slab == nil {
		return []Hit{}, err
	}
	return snap.slab.search(ctx, qQuery, qScale, filter, topK, idx.maxWorkers)
}

func (idx *SQ8Index) syncAndEnsureLoaded(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	queryDim uint32,
	curDV, curChanges int64,
	wp weak.Pointer[sqlite3.Conn],
	inReadTx bool,
) (localSlab *arena, matched bool, verifiedEpoch uint64, err error) {
	idx.loadMu.Lock()
	defer idx.loadMu.Unlock()

	// Re-check under read lock and snapshot all scalar arena fields so we never
	// touch curSlab fields after releasing mu.RLock (avoids racing with UpsertTx/DeleteTx).
	idx.mu.RLock()
	curSlab := idx.slab
	var (
		hasSlab           bool
		curModel          string
		curDim            uint32
		curSeqCounter     int64
		curObjDelGen      int64
		curScopePurgeGen  int64
		curMutEpoch       uint64
		curTxConfirmed    uint64
		curMutatedInPlace bool
	)
	if curSlab != nil {
		hasSlab = true
		curModel = curSlab.model
		curDim = uint32(curSlab.dim)
		curSeqCounter = curSlab.seqCounter
		curObjDelGen = curSlab.objDelGen
		curScopePurgeGen = curSlab.scopePurgeGen
		curMutEpoch = curSlab.mutEpoch
		curTxConfirmed = curSlab.txConfirmed
		curMutatedInPlace = curSlab.mutatedInPlace
	}
	dirty := idx.slabDirty
	startMutEpoch := idx.txMutationEpoch
	startOuterTxEpoch := idx.outerTxEpoch
	startOuterTxDoneEpoch := idx.outerTxDoneEpoch
	curEpoch := idx.arenaEpoch
	wm, tracked := idx.connSync[wp]
	afterLoadRead := idx.testAfterLoadRead
	beforeInstall := idx.testBeforeInstallLock
	idx.mu.RUnlock()

	if hasSlab && !dirty &&
		curMutEpoch == startMutEpoch &&
		curModel == model && curDim == queryDim &&
		tracked && wm.dataVersion == curDV && wm.totalChanges == curChanges && wm.arenaEpoch == curEpoch {
		return nil, true, curEpoch, nil
	}

	// Determine whether an existing loaded slab can potentially be reused without
	// a full reload (only when clean, up to date with all mutations, and confirmed
	// against all prior outer transactions). For pinned TXN_READ connections, also
	// require a non-in-place-mutated slab with a matching positive store seq_counter
	// so an older pinned snapshot can never reuse a newer slab.
	canReuse := hasSlab &&
		!dirty &&
		curMutEpoch == startMutEpoch &&
		curModel == model &&
		curDim == queryDim &&
		curTxConfirmed >= startOuterTxEpoch &&
		(!inReadTx || (!curMutatedInPlace && curSeqCounter > 0))

	if canReuse {
		restore, err := withInterrupt(ctx, conn)
		if err != nil {
			return nil, false, 0, err
		}
		meta, err := readStoreMeta(conn)
		restore()
		if err != nil {
			return nil, false, 0, err
		}

		// Query model/dimension mismatch: return empty without hydrating or mixing spaces.
		if meta.model != model || meta.dim == 0 || meta.dim != queryDim {
			if !inReadTx && (curModel != meta.model || curDim != meta.dim) {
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
			return nil, false, 0, nil
		}

		seqOK := !inReadTx || curSeqCounter == meta.seqCounter
		if seqOK && curObjDelGen == meta.objDelGen && curScopePurgeGen == meta.scopePurgeGen {
			restore, err := withInterrupt(ctx, conn)
			if err != nil {
				return nil, false, 0, err
			}
			dbCount, countErr := countVectors(conn, model, queryDim)
			restore()
			if countErr != nil {
				return nil, false, 0, countErr
			}

			idx.mu.Lock()
			if idx.slab == curSlab &&
				!idx.slabDirty &&
				idx.arenaEpoch == curEpoch &&
				idx.txMutationEpoch == startMutEpoch &&
				idx.outerTxEpoch == startOuterTxEpoch &&
				idx.slab.mutEpoch == idx.txMutationEpoch &&
				idx.slab.txConfirmed >= idx.outerTxEpoch &&
				int64(idx.slab.count()) == dbCount {
				idx.recordConnSyncLocked(wp, curDV, curChanges, idx.arenaEpoch)
				epoch := idx.arenaEpoch
				idx.mu.Unlock()
				return nil, true, epoch, nil
			}
			idx.mu.Unlock()
		}

		// Re-snapshot mutation epochs right before loadArena in case a write landed
		// while we ran the lightweight reuse checks above.
		idx.mu.RLock()
		startMutEpoch = idx.txMutationEpoch
		startOuterTxEpoch = idx.outerTxEpoch
		startOuterTxDoneEpoch = idx.outerTxDoneEpoch
		idx.mu.RUnlock()
	}

	// Full lazy hydration outside idx.mu so Stats()/concurrent readers never stall on SQLite I/O.
	// loadArena captures snap.dataVersion + snap.totalChanges INSIDE its active read snapshot tx.
	snap, err := loadArena(ctx, conn, model, queryDim, afterLoadRead)
	if err != nil {
		return nil, false, 0, err
	}

	// Verify data_version + TotalChanges AFTER loadArena completes.
	// For autocommit connections, loadArena's read tx already closed so postDV
	// detects any concurrent commit. For pinned TXN_READ connections, conn's
	// own data_version stays pinned until the caller ends its tx, so we also
	// verify live WAL tip freshness via probeLiveSnapshot before installing.
	var probeRes probeResult
	probeFresh := true
	if inReadTx {
		if dbPath := connDBPath(conn); dbPath != "" {
			idx.mu.RLock()
			needContentCheck := idx.needProbeContentCheckLocked(snap.meta.seqCounter)
			idx.mu.RUnlock()

			probeRes, err = probeLiveSnapshot(ctx, dbPath, model, queryDim, snap, needContentCheck)
			if err != nil {
				return nil, false, 0, err
			}
			probeFresh = probeRes.fresh
		}
	}

	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, false, 0, err
	}
	postDV, err := readDataVersion(conn)
	restore()
	if err != nil {
		return nil, false, 0, err
	}
	postChanges := conn.TotalChanges()

	if beforeInstall != nil {
		beforeInstall()
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	mutChanged := postDV != snap.dataVersion ||
		postChanges != snap.totalChanges ||
		idx.txMutationEpoch != startMutEpoch

	if mutChanged {
		// A concurrent write or Invalidate raced with loadArena. Keep slabDirty=true,
		// do not install the stale snapshot into idx.slab, and never stamp connSync
		// with a newer data_version. Return snap.slab for this caller to scan locally.
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		if !snap.metaMatched || snap.slab == nil {
			return nil, false, 0, nil
		}
		return snap.slab, true, 0, nil
	}

	if inReadTx && !probeFresh {
		// This pinned ReadTx holds an older WAL snapshot than the live committed tip.
		// Never install its stale rows into idx.slab; preserve an already-fresh
		// idx.slab if it matches probeRes, otherwise mark idx.slabDirty.
		if probeRes.hasMeta && idx.slab != nil && !idx.slabDirty {
			slabMatchesProbe := idx.slab.seqCounter == probeRes.meta.seqCounter &&
				idx.slab.model == probeRes.meta.model &&
				uint32(idx.slab.dim) == probeRes.meta.dim &&
				idx.slab.objDelGen == probeRes.meta.objDelGen &&
				idx.slab.scopePurgeGen == probeRes.meta.scopePurgeGen &&
				(!probeRes.hasCount || int64(idx.slab.count()) == probeRes.count)
			if !slabMatchesProbe {
				idx.slabDirty = true
				idx.arenaEpoch++
				idx.clearConnSyncLocked()
			}
		}
		if !snap.metaMatched || snap.slab == nil {
			return nil, false, 0, nil
		}
		return snap.slab, true, 0, nil
	}

	if !snap.metaMatched {
		if idx.slab != nil && (idx.slab.model != snap.meta.model || uint32(idx.slab.dim) != snap.meta.dim) {
			idx.slab = nil
			idx.slabDirty = false
			idx.lastAccessNS.Store(0)
			idx.arenaEpoch++
			idx.clearConnSyncLocked()
		}
		return nil, false, 0, nil
	}

	if snap.slab == nil {
		idx.slab = nil
		idx.slabDirty = false
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return nil, false, 0, nil
	}

	// If another reader already installed the exact same clean snapshot, retain
	// idx.slab and idx.arenaEpoch so existing readers remain warm in connSync.
	if idx.slab != nil && !idx.slabDirty &&
		idx.slab.mutEpoch == startMutEpoch &&
		idx.slab.matchesSnapshot(snap) {
		idx.lastAccessNS.Store(idx.clock().UnixNano())
		idx.recordConnSyncLocked(wp, snap.dataVersion, snap.totalChanges, idx.arenaEpoch)
		return nil, true, idx.arenaEpoch, nil
	}

	snap.slab.mutEpoch = startMutEpoch
	snap.slab.txEpoch = startOuterTxEpoch
	snap.slab.txConfirmed = startOuterTxDoneEpoch
	snap.slab.seqCounter = snap.meta.seqCounter
	snap.slab.digest = snap.digest

	idx.slab = snap.slab
	idx.lastAccessNS.Store(idx.clock().UnixNano())
	idx.slabDirty = false
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
	// Record the IN-TX snapshot watermark (never a post-tx data_version).
	idx.recordConnSyncLocked(wp, snap.dataVersion, snap.totalChanges, idx.arenaEpoch)
	return nil, true, idx.arenaEpoch, nil
}

func (idx *SQ8Index) recordWriteSeqLocked(seq int64) {
	if seq <= 0 || seq <= idx.lastWriteSeq {
		idx.hasUnbumpedWrite = true
		idx.unbumpedWriteSeq = seq
		return
	}
	idx.lastWriteSeq = seq
}

func (idx *SQ8Index) needProbeContentCheckLocked(seq int64) bool {
	if seq <= 0 {
		return true
	}
	return idx.hasUnbumpedWrite && idx.unbumpedWriteSeq == seq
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
	idx.txMutationEpoch++
	idx.slabDirty = true
	idx.arenaEpoch++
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
