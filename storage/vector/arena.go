package vector

import (
	"cmp"
	"context"
	"slices"
)

const (
	atomRevisionKind = "atom_revision"
	cancelCheckMask  = 4095
	pruneMinBatch    = 256
)

type arenaKey struct {
	model         string
	dim           uint32
	seqCounter    int64
	objDelGen     int64
	scopePurgeGen int64
}

func (k arenaKey) olderThan(other arenaKey) bool {
	return k.seqCounter < other.seqCounter ||
		k.objDelGen < other.objDelGen ||
		k.scopePurgeGen < other.scopePurgeGen
}

type docMeta struct {
	docID      string
	objectKind string
	repoID     string
	wtID       string
	taskID     string
}

type arena struct {
	key    arenaKey
	dim    int
	data   []int8
	scales []float32
	docs   []docMeta
}

func newArena(key arenaKey, capacity int) *arena {
	if capacity < 0 {
		capacity = 0
	}
	dim := int(key.dim)
	return &arena{
		key:    key,
		dim:    dim,
		data:   make([]int8, 0, capacity*dim),
		scales: make([]float32, 0, capacity),
		docs:   make([]docMeta, 0, capacity),
	}
}

func (a *arena) appendRaw(docID, objectKind, repoID, wtID, taskID string, scale float32, rawVec []byte) {
	offset := len(a.data)
	need := offset + a.dim
	if need > cap(a.data) {
		newCap := max(cap(a.data)*2, need)
		grown := make([]int8, need, newCap)
		copy(grown, a.data)
		a.data = grown
	} else {
		a.data = a.data[:need]
	}
	copy(int8SliceAsBytes(a.data[offset:need]), rawVec)

	a.scales = append(a.scales, scale)
	a.docs = append(a.docs, docMeta{
		docID:      docID,
		objectKind: objectKind,
		repoID:     repoID,
		wtID:       wtID,
		taskID:     taskID,
	})
}

func matchesScope(f *ScopeFilter, m *docMeta) bool {
	if len(f.ObjectKinds) > 0 && !slices.Contains(f.ObjectKinds, m.objectKind) {
		return false
	}
	isGlobal := m.taskID == "" && m.repoID == "" && m.wtID == ""
	if f.GlobalOnly && !isGlobal {
		return false
	}
	if f.TaskID != "" || f.RepoID != "" || f.WtID != "" {
		if (f.TaskID != "" && m.taskID == f.TaskID) ||
			(f.RepoID != "" && m.repoID == f.RepoID) ||
			(f.WtID != "" && m.wtID == f.WtID) {
			return true
		}
		return f.IncludeGlobalAtoms && m.objectKind == atomRevisionKind && isGlobal
	}
	return true
}

func (a *arena) search(ctx context.Context, qQuery []int8, qScale float32, filter ScopeFilter, topK int) ([]Hit, error) {
	n := len(a.docs)
	if n == 0 || topK <= 0 {
		return []Hit{}, nil
	}
	if topK > n {
		topK = n
	}

	unfiltered := len(filter.ObjectKinds) == 0 && !filter.GlobalOnly &&
		filter.TaskID == "" && filter.RepoID == "" && filter.WtID == ""
	pruneAt := max(topK*2, pruneMinBatch)
	hits := make([]Hit, 0, min(n, pruneAt))

	dim := a.dim
	qScale64 := float64(qScale)
	var cutoff Hit
	hasCutoff := false

	for i := range n {
		if ctx != nil && (i&cancelCheckMask) == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		m := &a.docs[i]
		if !unfiltered && !matchesScope(&filter, m) {
			continue
		}
		off := i * dim
		score := clampCosine(float64(dotInt8(qQuery, a.data[off:off+dim])) * qScale64 * float64(a.scales[i]))
		if hasCutoff && (score < cutoff.Score || (score == cutoff.Score && m.docID >= cutoff.DocID)) {
			continue
		}
		hits = append(hits, Hit{DocID: m.docID, Score: score})
		if len(hits) >= pruneAt {
			sortHits(hits)
			hits = hits[:topK]
			cutoff = hits[topK-1]
			hasCutoff = true
		}
	}

	sortHits(hits)
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits, nil
}

func sortHits(hits []Hit) {
	slices.SortFunc(hits, func(a, b Hit) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		return cmp.Compare(a.DocID, b.DocID)
	})
}
