package segment

import (
	"cmp"
	"math"
	"slices"

	"evertrace/internal/model"
)

// SourceOrderKey supplies the per-record stream and chronological metadata used
// by SortSourceChronological to preserve per-stream source_sequence ordering
// while interleaving multiple rollout streams chronologically.
type SourceOrderKey struct {
	SourceInstanceID string
	SourceRevision   string
	SourceSequence   int64
	EventTimeUS      int64
	JournalSeq       int64
	ObsID            model.SourceObservationID
}

type streamKey struct {
	instanceID string
	revision   string
}

type totalOrderKey struct {
	runningTime      int64
	streamMinTime    int64
	streamMinJournal int64
	instanceID       string
	revision         string
	sourceSequence   int64
	journalSeq       int64
	obsID            string
}

func compareTotalOrderKey(a, b totalOrderKey) int {
	if c := cmp.Compare(a.runningTime, b.runningTime); c != 0 {
		return c
	}
	if c := cmp.Compare(a.streamMinTime, b.streamMinTime); c != 0 {
		return c
	}
	if c := cmp.Compare(a.streamMinJournal, b.streamMinJournal); c != 0 {
		return c
	}
	if c := cmp.Compare(a.instanceID, b.instanceID); c != 0 {
		return c
	}
	if c := cmp.Compare(a.revision, b.revision); c != 0 {
		return c
	}
	if c := cmp.Compare(a.sourceSequence, b.sourceSequence); c != 0 {
		return c
	}
	if c := cmp.Compare(a.journalSeq, b.journalSeq); c != 0 {
		return c
	}
	return cmp.Compare(a.obsID, b.obsID)
}

// SortSourceChronological orders items chronologically across distinct rollout
// streams while strictly preserving each stream's monotonic source_sequence order.
// Never compares source_sequence directly across distinct (source_instance_id, source_revision) streams.
func SortSourceChronological[T any](items []T, keyFn func(*T) SourceOrderKey) {
	n := len(items)
	if n <= 1 {
		return
	}

	keys := make([]SourceOrderKey, n)
	byStream := make(map[streamKey][]int)
	for i := range items {
		k := keyFn(&items[i])
		keys[i] = k
		sk := streamKey{instanceID: k.SourceInstanceID, revision: k.SourceRevision}
		byStream[sk] = append(byStream[sk], i)
	}

	sortKeys := make([]totalOrderKey, n)
	for sk, idxs := range byStream {
		slices.SortFunc(idxs, func(a, b int) int {
			ka, kb := keys[a], keys[b]
			if c := cmp.Compare(ka.SourceSequence, kb.SourceSequence); c != 0 {
				return c
			}
			if c := cmp.Compare(ka.JournalSeq, kb.JournalSeq); c != 0 {
				return c
			}
			return cmp.Compare(string(ka.ObsID), string(kb.ObsID))
		})

		streamMinTime := keys[idxs[0]].EventTimeUS
		streamMinJournal := keys[idxs[0]].JournalSeq
		for _, idx := range idxs[1:] {
			if keys[idx].EventTimeUS < streamMinTime {
				streamMinTime = keys[idx].EventTimeUS
			}
			if keys[idx].JournalSeq < streamMinJournal {
				streamMinJournal = keys[idx].JournalSeq
			}
		}

		var runningTime int64 = math.MinInt64
		for _, idx := range idxs {
			k := keys[idx]
			if k.EventTimeUS > runningTime {
				runningTime = k.EventTimeUS
			}
			sortKeys[idx] = totalOrderKey{
				runningTime:      runningTime,
				streamMinTime:    streamMinTime,
				streamMinJournal: streamMinJournal,
				instanceID:       sk.instanceID,
				revision:         sk.revision,
				sourceSequence:   k.SourceSequence,
				journalSeq:       k.JournalSeq,
				obsID:            string(k.ObsID),
			}
		}
	}

	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		return compareTotalOrderKey(sortKeys[a], sortKeys[b])
	})

	reordered := make([]T, n)
	for i, origIdx := range order {
		reordered[i] = items[origIdx]
	}
	copy(items, reordered)
}
