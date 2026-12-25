package vector

import (
	"context"
	"math"
	"runtime"
	"sort"
	"sync"
	"unsafe"
)

const (
	// atomRevisionKind is the canonical object_kind string for global atom inheritance.
	atomRevisionKind = "atom_revision"

	// notFoundID is returned by interner.lookup when a string has never been interned.
	notFoundID uint32 = math.MaxUint32

	// defaultMaxWorkers caps parallel scan fan-out cleanly to saturate memory
	// bandwidth without excessive goroutine scheduling or heap-merge overhead.
	defaultMaxWorkers = 8

	// minRowsPerWorker avoids spawning goroutines for tiny corpora/shards.
	minRowsPerWorker = 1024

	// parallelCancelCheckMask checks ctx.Err() every 4096 rows inside scan loops.
	parallelCancelCheckMask = 4095
)

// interner maps scope strings to dense uint32 IDs with "" permanently assigned ID 0.
type interner struct {
	toID map[string]uint32
	vals []string
}

func newInterner() interner {
	return interner{
		toID: map[string]uint32{"": 0},
		vals: []string{""},
	}
}

func (in *interner) intern(s string) uint32 {
	if s == "" {
		return 0
	}
	if id, ok := in.toID[s]; ok {
		return id
	}
	id := uint32(len(in.vals))
	in.vals = append(in.vals, s)
	in.toID[s] = id
	return id
}

func (in *interner) lookup(s string) uint32 {
	if s == "" {
		return 0
	}
	if id, ok := in.toID[s]; ok {
		return id
	}
	return notFoundID
}

func (in *interner) memBytes() int64 {
	var total int64
	total += int64(cap(in.vals)) * int64(unsafe.Sizeof(""))
	for _, s := range in.vals {
		total += int64(len(s))
	}
	// Approximate map bucket overhead (~48 bytes per entry).
	total += int64(len(in.toID)) * 48
	return total
}

// compiledFilter translates ScopeFilter strings into integer IDs once per Search
// so per-row filtering is ~2ns of pure uint32 comparisons with zero allocations.
type compiledFilter struct {
	impossible         bool
	unfiltered         bool
	checkKinds         bool
	singleKind         uint32
	kindSet            []uint32
	globalOnly         bool
	hasScope           bool
	taskID             uint32
	repoID             uint32
	wtID               uint32
	includeGlobalAtoms bool
	atomKindID         uint32
}

func compileFilter(f ScopeFilter, kinds, repos, wts, tasks *interner) compiledFilter {
	cf := compiledFilter{
		globalOnly: f.GlobalOnly,
		taskID:     notFoundID,
		repoID:     notFoundID,
		wtID:       notFoundID,
		atomKindID: notFoundID,
	}

	if len(f.ObjectKinds) > 0 {
		cf.checkKinds = true
		var matched []uint32
		for _, k := range f.ObjectKinds {
			id := kinds.lookup(k)
			if id == notFoundID {
				continue
			}
			dup := false
			for _, existing := range matched {
				if existing == id {
					dup = true
					break
				}
			}
			if !dup {
				matched = append(matched, id)
			}
		}
		if len(matched) == 0 {
			cf.impossible = true
			return cf
		}
		if len(matched) == 1 {
			cf.singleKind = matched[0]
		} else {
			cf.kindSet = matched
		}
	}

	hasScope := f.TaskID != "" || f.RepoID != "" || f.WtID != ""
	if hasScope {
		cf.hasScope = true
		anyPossible := false
		if f.TaskID != "" {
			cf.taskID = tasks.lookup(f.TaskID)
			if cf.taskID != notFoundID {
				anyPossible = true
			}
		}
		if f.RepoID != "" {
			cf.repoID = repos.lookup(f.RepoID)
			if cf.repoID != notFoundID {
				anyPossible = true
			}
		}
		if f.WtID != "" {
			cf.wtID = wts.lookup(f.WtID)
			if cf.wtID != notFoundID {
				anyPossible = true
			}
		}
		if f.IncludeGlobalAtoms {
			cf.includeGlobalAtoms = true
			cf.atomKindID = kinds.lookup(atomRevisionKind)
			if cf.atomKindID != notFoundID {
				anyPossible = true
			}
		}
		if !anyPossible {
			cf.impossible = true
			return cf
		}
	}

	if !cf.checkKinds && !cf.globalOnly && !cf.hasScope {
		cf.unfiltered = true
	}
	return cf
}

func (cf *compiledFilter) matches(kind, repo, wt, task uint32) bool {
	if cf.checkKinds {
		if cf.kindSet == nil {
			if kind != cf.singleKind {
				return false
			}
		} else {
			found := false
			for _, k := range cf.kindSet {
				if kind == k {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	if cf.globalOnly {
		if task != 0 || repo != 0 || wt != 0 {
			return false
		}
	}
	if cf.hasScope {
		if task == cf.taskID || repo == cf.repoID || wt == cf.wtID {
			return true
		}
		if cf.includeGlobalAtoms && kind == cf.atomKindID && task == 0 && repo == 0 && wt == 0 {
			return true
		}
		return false
	}
	return true
}

// arena holds the lazy contiguous SQ8 in-memory slab.
// All large slices (data, scales, kindIDs, repoIDs, wtIDs, taskIDs) are
// pointer-free ("noscan") spans, yielding 0ms Go GC scan overhead.
type arena struct {
	model          string
	dim            int
	seqCounter     int64
	objDelGen      int64
	scopePurgeGen  int64
	mutEpoch       uint64
	txEpoch        uint64
	txConfirmed    uint64
	mutatedInPlace bool
	digest         vectorDigest

	data    []int8    // len = N * dim (noscan)
	scales  []float32 // len = N       (noscan)
	kindIDs []uint32  // len = N       (noscan)
	repoIDs []uint32  // len = N       (noscan)
	wtIDs   []uint32  // len = N       (noscan)
	taskIDs []uint32  // len = N       (noscan)

	docIDs  []string          // len = N
	posByID map[string]uint32 // doc_id -> row index

	kinds interner
	repos interner
	wts   interner
	tasks interner
}

func newArena(model string, dim int, capacity int, objDelGen, scopePurgeGen int64) *arena {
	if capacity < 0 {
		capacity = 0
	}
	return &arena{
		model:         model,
		dim:           dim,
		objDelGen:     objDelGen,
		scopePurgeGen: scopePurgeGen,
		data:          make([]int8, 0, capacity*dim),
		scales:        make([]float32, 0, capacity),
		kindIDs:       make([]uint32, 0, capacity),
		repoIDs:       make([]uint32, 0, capacity),
		wtIDs:         make([]uint32, 0, capacity),
		taskIDs:       make([]uint32, 0, capacity),
		docIDs:        make([]string, 0, capacity),
		posByID:       make(map[string]uint32, capacity),
		kinds:         newInterner(),
		repos:         newInterner(),
		wts:           newInterner(),
		tasks:         newInterner(),
	}
}

func (a *arena) count() int {
	return len(a.docIDs)
}

func (a *arena) matchesSnapshot(snap arenaSnapshot) bool {
	return !a.mutatedInPlace &&
		snap.slab != nil &&
		a.model == snap.meta.model &&
		uint32(a.dim) == snap.meta.dim &&
		a.seqCounter == snap.meta.seqCounter &&
		a.objDelGen == snap.meta.objDelGen &&
		a.scopePurgeGen == snap.meta.scopePurgeGen &&
		a.count() == snap.slab.count() &&
		a.digest == snap.digest
}

// appendRaw appends a new row during bulk hydration (assumes docID is unique).
func (a *arena) appendRaw(docID, objectKind, repoID, wtID, taskID string, scale float32, rawVec []byte) {
	idx := uint32(len(a.docIDs))
	offset := len(a.data)
	need := offset + a.dim
	if need > cap(a.data) {
		newCap := cap(a.data) * 2
		if newCap < need {
			newCap = need
		}
		grown := make([]int8, need, newCap)
		copy(grown, a.data)
		a.data = grown
	} else {
		a.data = a.data[:need]
	}
	copy(int8SliceAsBytes(a.data[offset:need]), rawVec)

	a.scales = append(a.scales, scale)
	a.kindIDs = append(a.kindIDs, a.kinds.intern(objectKind))
	a.repoIDs = append(a.repoIDs, a.repos.intern(repoID))
	a.wtIDs = append(a.wtIDs, a.wts.intern(wtID))
	a.taskIDs = append(a.taskIDs, a.tasks.intern(taskID))
	a.docIDs = append(a.docIDs, docID)
	a.posByID[docID] = idx
}

// upsertInPlace inserts or updates a single quantized entry in O(1) amortized time.
func (a *arena) upsertInPlace(docID, objectKind, repoID, wtID, taskID string, scale float32, q []int8) {
	kindID := a.kinds.intern(objectKind)
	repoIDNum := a.repos.intern(repoID)
	wtIDNum := a.wts.intern(wtID)
	taskIDNum := a.tasks.intern(taskID)

	if idx, ok := a.posByID[docID]; ok {
		i := int(idx)
		copy(a.data[i*a.dim:(i+1)*a.dim], q)
		a.scales[i] = scale
		a.kindIDs[i] = kindID
		a.repoIDs[i] = repoIDNum
		a.wtIDs[i] = wtIDNum
		a.taskIDs[i] = taskIDNum
		return
	}

	idx := uint32(len(a.docIDs))
	a.data = append(a.data, q...)
	a.scales = append(a.scales, scale)
	a.kindIDs = append(a.kindIDs, kindID)
	a.repoIDs = append(a.repoIDs, repoIDNum)
	a.wtIDs = append(a.wtIDs, wtIDNum)
	a.taskIDs = append(a.taskIDs, taskIDNum)
	a.docIDs = append(a.docIDs, docID)
	a.posByID[docID] = idx
}

// deleteInPlace removes docID in O(1) time via swap-remove.
func (a *arena) deleteInPlace(docID string) bool {
	idx, ok := a.posByID[docID]
	if !ok {
		return false
	}
	last := len(a.docIDs) - 1
	i := int(idx)
	if i != last {
		copy(a.data[i*a.dim:(i+1)*a.dim], a.data[last*a.dim:(last+1)*a.dim])
		a.scales[i] = a.scales[last]
		a.kindIDs[i] = a.kindIDs[last]
		a.repoIDs[i] = a.repoIDs[last]
		a.wtIDs[i] = a.wtIDs[last]
		a.taskIDs[i] = a.taskIDs[last]
		moved := a.docIDs[last]
		a.docIDs[i] = moved
		a.posByID[moved] = idx
	}
	a.docIDs[last] = ""
	a.docIDs = a.docIDs[:last]
	a.data = a.data[:last*a.dim]
	a.scales = a.scales[:last]
	a.kindIDs = a.kindIDs[:last]
	a.repoIDs = a.repoIDs[:last]
	a.wtIDs = a.wtIDs[:last]
	a.taskIDs = a.taskIDs[:last]
	delete(a.posByID, docID)
	return true
}

// arenaBytes estimates resident memory held by this arena.
func (a *arena) arenaBytes() int64 {
	var total int64
	total += int64(cap(a.data))        // 1 byte per int8
	total += int64(cap(a.scales)) * 4  // float32
	total += int64(cap(a.kindIDs)) * 4 // uint32
	total += int64(cap(a.repoIDs)) * 4 // uint32
	total += int64(cap(a.wtIDs)) * 4   // uint32
	total += int64(cap(a.taskIDs)) * 4 // uint32
	total += int64(cap(a.docIDs)) * int64(unsafe.Sizeof(""))
	for _, id := range a.docIDs {
		total += int64(len(id))
	}
	// Approximate map[string]uint32 footprint (~36 bytes per entry including bucket fill).
	total += int64(len(a.posByID)) * 36
	total += a.kinds.memBytes() + a.repos.memBytes() + a.wts.memBytes() + a.tasks.memBytes()
	return total
}

// search executes a pre-filtered parallel SQ8 cosine scan over the arena.
// Caller must hold read lock (or exclusive ownership) over a for the duration of search.
func (a *arena) search(
	ctx context.Context,
	qQuery []int8,
	qScale float32,
	filter ScopeFilter,
	topK int,
	maxWorkers int,
) ([]Hit, error) {
	n := len(a.docIDs)
	if n == 0 || topK <= 0 {
		return []Hit{}, nil
	}

	cf := compileFilter(filter, &a.kinds, &a.repos, &a.wts, &a.tasks)
	if cf.impossible {
		return []Hit{}, nil
	}

	if topK > n {
		topK = n
	}

	workers := resolveWorkers(n, maxWorkers)
	if workers <= 1 {
		h, err := a.scanRange(ctx, 0, n, qQuery, qScale, &cf, topK)
		if err != nil {
			return nil, err
		}
		sortHits(h)
		return h, nil
	}

	shards := make([][]Hit, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	chunk := (n + workers - 1) / workers

	for w := range workers {
		start := w * chunk
		if start >= n {
			break
		}
		end := start + chunk
		if end > n {
			end = n
		}
		wg.Add(1)
		go func(slot, lo, hi int) {
			defer wg.Done()
			shards[slot], errs[slot] = a.scanRange(ctx, lo, hi, qQuery, qScale, &cf, topK)
		}(w, start, end)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}

	total := 0
	for _, s := range shards {
		total += len(s)
	}
	if total == 0 {
		return []Hit{}, nil
	}

	merged := make([]Hit, 0, total)
	for _, s := range shards {
		merged = append(merged, s...)
	}
	sortHits(merged)
	if len(merged) > topK {
		merged = merged[:topK]
	}
	return merged, nil
}

func resolveWorkers(n, maxWorkers int) int {
	if n < minRowsPerWorker*2 {
		return 1
	}
	workers := runtime.GOMAXPROCS(0)
	if maxWorkers <= 0 {
		maxWorkers = defaultMaxWorkers
	}
	if workers > maxWorkers {
		workers = maxWorkers
	}
	if maxBySize := n / minRowsPerWorker; workers > maxBySize {
		workers = maxBySize
	}
	if workers < 1 {
		return 1
	}
	return workers
}

// scanRange scans rows [lo, hi) using a bounded min-heap of size <= topK.
func (a *arena) scanRange(
	ctx context.Context,
	lo, hi int,
	qQuery []int8,
	qScale float32,
	cf *compiledFilter,
	topK int,
) ([]Hit, error) {
	dim := a.dim
	data := a.data
	scales := a.scales
	docIDs := a.docIDs

	capHeap := topK
	if shardLen := hi - lo; capHeap > shardLen {
		capHeap = shardLen
	}
	h := make([]Hit, 0, capHeap)
	qScale64 := float64(qScale)

	if cf.unfiltered {
		for i := lo; i < hi; i++ {
			if ctx != nil && ((i-lo)&parallelCancelCheckMask) == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			off := i * dim
			dot := dotInt8(qQuery, data[off:off+dim])
			score := clampCosine(float64(dot) * qScale64 * float64(scales[i]))
			if len(h) < topK {
				h = heapPush(h, Hit{DocID: docIDs[i], Score: score})
			} else if score > h[0].Score || (score == h[0].Score && docIDs[i] < h[0].DocID) {
				h[0] = Hit{DocID: docIDs[i], Score: score}
				heapSiftDown(h, 0)
			}
		}
		return h, nil
	}

	kindIDs := a.kindIDs
	repoIDs := a.repoIDs
	wtIDs := a.wtIDs
	taskIDs := a.taskIDs

	for i := lo; i < hi; i++ {
		if ctx != nil && ((i-lo)&parallelCancelCheckMask) == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if !cf.matches(kindIDs[i], repoIDs[i], wtIDs[i], taskIDs[i]) {
			continue
		}
		off := i * dim
		dot := dotInt8(qQuery, data[off:off+dim])
		score := clampCosine(float64(dot) * qScale64 * float64(scales[i]))
		if len(h) < topK {
			h = heapPush(h, Hit{DocID: docIDs[i], Score: score})
		} else if score > h[0].Score || (score == h[0].Score && docIDs[i] < h[0].DocID) {
			h[0] = Hit{DocID: docIDs[i], Score: score}
			heapSiftDown(h, 0)
		}
	}
	return h, nil
}

// hitWorse reports whether a is strictly WORSE than b in the final ranking
// order (score DESC, doc_id ASC). In the bounded top-K min-heap, the worst
// retained element sits at index 0.
func hitWorse(a, b Hit) bool {
	if a.Score != b.Score {
		return a.Score < b.Score
	}
	return a.DocID > b.DocID
}

func heapPush(h []Hit, item Hit) []Hit {
	h = append(h, item)
	i := len(h) - 1
	for i > 0 {
		p := (i - 1) >> 1
		if !hitWorse(h[i], h[p]) {
			break
		}
		h[i], h[p] = h[p], h[i]
		i = p
	}
	return h
}

func heapSiftDown(h []Hit, i int) {
	n := len(h)
	for {
		l := (i << 1) + 1
		if l >= n {
			break
		}
		worst := l
		if r := l + 1; r < n && hitWorse(h[r], h[l]) {
			worst = r
		}
		if !hitWorse(h[worst], h[i]) {
			break
		}
		h[i], h[worst] = h[worst], h[i]
		i = worst
	}
}

// sortHits sorts hits deterministically by (Score DESC, DocID ASC).
func sortHits(hits []Hit) {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].DocID < hits[j].DocID
	})
}
