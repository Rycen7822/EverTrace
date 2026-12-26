package vector

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	Loads      uint64
}

type Option func(*SQ8Index)

func WithClock(fn func() time.Time) Option {
	return func(idx *SQ8Index) {
		if fn != nil {
			idx.clock = fn
		}
	}
}

type SQ8Index struct {
	mu           sync.RWMutex
	clock        func() time.Time
	slab         *arena
	lastAccessNS atomic.Int64
	loads        uint64
	minSeq       int64
}

func NewIndex(opts ...Option) *SQ8Index {
	idx := &SQ8Index{clock: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(idx)
		}
	}
	return idx
}

// UpsertTx atomically clears search_vectors and updates store_meta on model or dimension drift, leaving an unloaded arena at 0 B RAM.
func (idx *SQ8Index) UpsertTx(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, entries []UpsertEntry, nowUS int64) error {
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
		prepared[i] = preparedEntry{entry: e, scale: scale, vecSQ8: q}
	}

	wasAutocommit, err := upsertSQLite(ctx, conn, model, dim, prepared, nowUS)
	if err != nil {
		return err
	}
	if wasAutocommit {
		idx.Invalidate()
	}
	return nil
}

func (idx *SQ8Index) ExistingHashes(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, docIDs []string) (map[string]string, error) {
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
func (idx *SQ8Index) Search(ctx context.Context, conn *sqlite3.Conn, model string, query []float32, filter ScopeFilter, topK int) ([]Hit, error) {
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

	var slab *arena
	if !conn.GetAutocommit() && conn.TxnState("") == sqlite3.TXN_WRITE {
		slab, _, _, err = loadArena(ctx, conn, model, queryDim)
	} else {
		slab, err = idx.resolveArena(ctx, conn, model, queryDim)
	}
	if err != nil || slab == nil {
		return []Hit{}, err
	}
	return slab.search(ctx, qQuery, qScale, filter, topK)
}

func (idx *SQ8Index) resolveArena(ctx context.Context, conn *sqlite3.Conn, model string, queryDim uint32) (*arena, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, err
	}
	meta, err := readStoreMeta(conn)
	restore()
	if err != nil || meta.model != model || meta.dim == 0 || meta.dim != queryDim {
		return nil, err
	}

	idx.mu.RLock()
	slab := idx.slab
	stale := meta.seqCounter < idx.minSeq || (slab != nil && meta.olderThan(slab.key))
	idx.mu.RUnlock()

	if slab != nil && slab.key == meta {
		idx.lastAccessNS.Store(idx.clock().UnixNano())
		return slab, nil
	}
	if stale {
		s, _, _, err := loadArena(ctx, conn, model, queryDim)
		return s, err
	}

	idx.mu.Lock()
	if idx.slab != nil && idx.slab.key == meta {
		s := idx.slab
		idx.lastAccessNS.Store(idx.clock().UnixNano())
		idx.mu.Unlock()
		return s, nil
	}
	if meta.seqCounter < idx.minSeq || (idx.slab != nil && meta.olderThan(idx.slab.key)) {
		idx.mu.Unlock()
		s, _, _, err := loadArena(ctx, conn, model, queryDim)
		return s, err
	}

	loaded, snapKey, matched, err := loadArena(ctx, conn, model, queryDim)
	if err != nil || !matched {
		idx.mu.Unlock()
		return nil, err
	}
	idx.loads++
	if snapKey.seqCounter >= idx.minSeq && (idx.slab == nil || !snapKey.olderThan(idx.slab.key)) {
		idx.slab = loaded
		if loaded != nil {
			idx.lastAccessNS.Store(idx.clock().UnixNano())
		} else {
			idx.lastAccessNS.Store(0)
		}
	}
	idx.mu.Unlock()
	return loaded, nil
}

func (idx *SQ8Index) Invalidate() { idx.InvalidateSeq(0) }

func (idx *SQ8Index) InvalidateSeq(seq int64) {
	idx.mu.Lock()
	idx.slab = nil
	idx.lastAccessNS.Store(0)
	if seq > idx.minSeq {
		idx.minSeq = seq
	}
	idx.mu.Unlock()
}

func (idx *SQ8Index) ObserveSeq(seq int64) {
	idx.mu.Lock()
	if seq > idx.minSeq {
		idx.minSeq = seq
	}
	idx.mu.Unlock()
}

func (idx *SQ8Index) EvictIdle(maxIdle time.Duration) {
	if maxIdle <= 0 {
		maxIdle = DefaultIdleEvictTimeout
	}
	now := idx.clock()
	if lastNS := idx.lastAccessNS.Load(); lastNS != 0 && now.Sub(time.Unix(0, lastNS)) < maxIdle {
		return
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.slab == nil {
		return
	}
	if lastNS := idx.lastAccessNS.Load(); lastNS == 0 || now.Sub(time.Unix(0, lastNS)) >= maxIdle {
		idx.slab = nil
		idx.lastAccessNS.Store(0)
	}
}

func (idx *SQ8Index) Close() error {
	idx.mu.Lock()
	idx.slab = nil
	idx.lastAccessNS.Store(0)
	idx.minSeq = 0
	idx.mu.Unlock()
	return nil
}

func (idx *SQ8Index) Stats() Stats {
	idx.mu.RLock()
	slab, loads := idx.slab, idx.loads
	idx.mu.RUnlock()
	if slab == nil {
		return Stats{Loads: loads}
	}
	return Stats{
		Loaded:     true,
		Model:      slab.key.model,
		Dimension:  slab.key.dim,
		DocCount:   len(slab.docs),
		ArenaBytes: int64(len(slab.data)),
		Loads:      loads,
	}
}
