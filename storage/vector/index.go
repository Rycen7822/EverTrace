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

const DefaultIdleEvictTimeout = 15 * time.Minute

// ScopeFilter ANDs ObjectKinds, GlobalOnly, and (TaskID || RepoID || WtID || (IncludeGlobalAtoms && global atom_revision)).
// Evaluated pre-scoring so out-of-scope vectors never displace top-K results.
type ScopeFilter struct {
	ObjectKinds        []string
	GlobalOnly         bool
	TaskID             string
	RepoID             string
	WtID               string
	IncludeGlobalAtoms bool
}

type UpsertEntry struct {
	DocID       string
	ContentHash string
	ObjectKind  string
	RepoID      string
	WtID        string
	TaskID      string
	Embedding   []float32
}

type Hit struct {
	DocID string
	Score float32
}

type Stats struct {
	Loaded     bool
	Model      string
	Dimension  uint32
	DocCount   int
	ArenaBytes int64
	LastAccess time.Time
}

type Option func(*SQ8Index)

func WithClock(fn func() time.Time) Option {
	return func(idx *SQ8Index) {
		if fn != nil {
			idx.clock = fn
		}
	}
}

func WithIdleTimeout(d time.Duration) Option {
	return func(idx *SQ8Index) {
		if d > 0 {
			idx.idleTimeout = d
		}
	}
}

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

type SQ8Index struct {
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

	testAfterLoadRead     func()
	testBeforeInstallLock func()
}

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

func (idx *SQ8Index) IdleTimeout() time.Duration {
	if idx.idleTimeout > 0 {
		return idx.idleTimeout
	}
	return DefaultIdleEvictTimeout
}

type txSyncState struct {
	preDV           int64
	preChanges      int64
	preMutEpoch     uint64
	preOuterTxEpoch uint64
}

func (idx *SQ8Index) prepareTxSync(conn *sqlite3.Conn) (txSyncState, error) {
	preDV, err := readDataVersion(conn)
	if err != nil {
		return txSyncState{}, err
	}
	preChanges := conn.TotalChanges()

	idx.mu.RLock()
	st := txSyncState{
		preDV:           preDV,
		preChanges:      preChanges,
		preMutEpoch:     idx.txMutationEpoch,
		preOuterTxEpoch: idx.outerTxEpoch,
	}
	idx.mu.RUnlock()
	return st, nil
}

func (idx *SQ8Index) commitTxSync(
	conn *sqlite3.Conn,
	pre txSyncState,
	wasAutocommit bool,
	drifted bool,
	seqCounter int64,
	canApply func(slab *arena) bool,
	apply func(slab *arena) (evicted bool),
) {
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
	idx.recordWriteSeqLocked(seqCounter)

	if !wasAutocommit {
		idx.txMutationEpoch++
		idx.outerTxEpoch++
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return
	}

	// SQLite allows at most one write transaction at a time, so completing an
	// autocommit BEGIN IMMEDIATE ... COMMIT proves every outer transaction
	// observed before the SQLite write has already finished (committed or rolled back).
	if pre.preOuterTxEpoch > idx.outerTxDoneEpoch {
		idx.outerTxDoneEpoch = pre.preOuterTxEpoch
	}

	idx.txMutationEpoch++

	if idx.slab == nil {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return
	}

	if drifted {
		idx.slab = nil
		idx.slabDirty = true
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return
	}

	wp := weak.Make(conn)
	wm, tracked := idx.connSync[wp]
	if idx.slabDirty ||
		!postDVOK ||
		postDV != pre.preDV ||
		idx.txMutationEpoch-1 != pre.preMutEpoch ||
		idx.slab.mutEpoch != pre.preMutEpoch ||
		idx.slab.txConfirmed < idx.outerTxEpoch ||
		(canApply != nil && !canApply(idx.slab)) ||
		(tracked && (wm.dataVersion != pre.preDV || wm.totalChanges != pre.preChanges || wm.arenaEpoch != idx.arenaEpoch)) {
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return
	}

	if apply(idx.slab) {
		idx.slab = nil
		idx.slabDirty = false
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		return
	}
	idx.slab.mutEpoch = idx.txMutationEpoch
	idx.slab.seqCounter = seqCounter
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
}

// UpsertTx atomically clears search_vectors and updates store_meta on model or dimension drift, leaving an unloaded arena at 0 B RAM.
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

	pre, err := idx.prepareTxSync(conn)
	if err != nil {
		return err
	}

	wasAutocommit, drifted, metaAfter, err := upsertSQLite(ctx, conn, model, dim, prepared, nowUS)
	if err != nil {
		return err
	}

	idx.commitTxSync(
		conn, pre, wasAutocommit, drifted, metaAfter.seqCounter,
		func(slab *arena) bool {
			return slab.model == model &&
				slab.dim == int(dim) &&
				slab.objDelGen == metaAfter.objDelGen &&
				slab.scopePurgeGen == metaAfter.scopePurgeGen
		},
		func(slab *arena) bool {
			for i := range prepared {
				e := &prepared[i]
				slab.upsertInPlace(e.docID, e.objectKind, e.repoID, e.wtID, e.taskID, e.scale, e.vecSQ8)
			}
			return false
		},
	)
	return nil
}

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

	pre, err := idx.prepareTxSync(conn)
	if err != nil {
		return err
	}

	wasAutocommit, delSeq, err := deleteSQLite(ctx, conn, docIDs)
	if err != nil {
		return err
	}

	idx.commitTxSync(
		conn, pre, wasAutocommit, false, delSeq, nil,
		func(slab *arena) bool {
			for _, id := range docIDs {
				slab.deleteInPlace(id)
			}
			return slab.count() == 0
		},
	)
	return nil
}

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

// Search returns an empty slice (nil error) on (vector_model, vector_dimension) mismatch;
// bad or zero-norm queries return ErrInvalidVector/ErrZeroNorm.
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

	inTx := !conn.GetAutocommit()
	if inTx && conn.TxnState("") == sqlite3.TXN_WRITE {
		return idx.searchInTx(ctx, conn, model, queryDim, qQuery, qScale, filter, topK)
	}
	inReadTx := inTx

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

		idx.mu.RLock()
		startMutEpoch = idx.txMutationEpoch
		startOuterTxEpoch = idx.outerTxEpoch
		startOuterTxDoneEpoch = idx.outerTxDoneEpoch
		idx.mu.RUnlock()
	}

	snap, err := loadArena(ctx, conn, model, queryDim, afterLoadRead)
	if err != nil {
		return nil, false, 0, err
	}

	// In SQLite WAL mode, PRAGMA data_version stays frozen during a pinned TXN_READ tx,
	// so inReadTx must probe the live WAL tip via a separate connection before caching.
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
		idx.slabDirty = true
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
		if !snap.metaMatched || snap.slab == nil {
			return nil, false, 0, nil
		}
		return snap.slab, true, 0, nil
	}

	if inReadTx && !probeFresh {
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

func (idx *SQ8Index) Invalidate() {
	idx.mu.Lock()
	idx.txMutationEpoch++
	idx.slabDirty = true
	idx.arenaEpoch++
	idx.clearConnSyncLocked()
	idx.mu.Unlock()
}

func (idx *SQ8Index) EvictIdle(maxIdle time.Duration) {
	if maxIdle <= 0 {
		maxIdle = idx.IdleTimeout()
	}
	now := idx.clock()
	lastNS := idx.lastAccessNS.Load()
	if lastNS != 0 && now.Sub(time.Unix(0, lastNS)) < maxIdle {
		return
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.slab == nil {
		return
	}
	lastNS = idx.lastAccessNS.Load()
	if lastNS == 0 || now.Sub(time.Unix(0, lastNS)) >= maxIdle {
		idx.slab = nil
		idx.slabDirty = false
		idx.lastAccessNS.Store(0)
		idx.arenaEpoch++
		idx.clearConnSyncLocked()
	}
}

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
