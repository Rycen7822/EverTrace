package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"evertrace/storage/store"
)

func CasDigestForProtectedBytes(protected []byte) string {
	sum := sha256.Sum256(protected)
	return "cas:" + hex.EncodeToString(sum[:])
}

func SuppressionRefHashForObservation(obsID string) string {
	sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obsID))
	return hex.EncodeToString(sum[:])
}

type watermarkState struct {
	sourceInstance   string
	sourceRevision   string
	previousRevision *string
	revisionMode     string
	admissionSeq     int64
	originFence      *int64

	localEnd  int64
	prefixEnd int64
}

func newWatermarkState(
	existing *store.SourceWatermark,
	sourceInstance, sourceRevision string,
	previousRevision *string,
	revisionMode string,
	originFence *int64,
	admissionSeq int64,
) (*watermarkState, error) {
	if sourceInstance == "" || sourceRevision == "" {
		return nil, ErrInvalidRecord
	}
	if revisionMode == "" {
		revisionMode = "append"
	}
	if existing == nil {
		st := &watermarkState{
			sourceInstance:   sourceInstance,
			sourceRevision:   sourceRevision,
			previousRevision: cloneOptStr(previousRevision),
			revisionMode:     revisionMode,
			admissionSeq:     admissionSeq,
		}
		if originFence != nil {
			if *originFence < 0 {
				return nil, ErrInvalidRecord
			}
			f := *originFence
			st.originFence = &f
			st.localEnd = f
		}
		return st, nil
	}

	if existing.SourceInstanceID != sourceInstance || existing.SourceRevision != sourceRevision {
		return nil, ErrStoreCorrupt
	}

	var fence *int64
	if existing.EarlierFenceByte != nil {
		if originFence != nil && *existing.EarlierFenceByte != *originFence {
			return nil, ErrStoreCorrupt
		}
		f := *existing.EarlierFenceByte
		fence = &f
	} else if originFence != nil {
		f := *originFence
		fence = &f
	}

	var prefixEnd int64
	if fence != nil {
		if existing.EarlierFenceByte == nil || existing.EarlierThroughByte == nil || existing.SourceSequence < *fence {
			return nil, ErrStoreCorrupt
		}
		prefixEnd = *existing.EarlierThroughByte
	}

	prevRev := cloneOptStr(existing.PreviousRevision)
	if prevRev == nil {
		prevRev = cloneOptStr(previousRevision)
	}
	if existing.RevisionMode != "" {
		revisionMode = existing.RevisionMode
	}
	if existing.AdmissionSeq != 0 {
		admissionSeq = existing.AdmissionSeq
	}

	return &watermarkState{
		sourceInstance:   sourceInstance,
		sourceRevision:   sourceRevision,
		previousRevision: prevRev,
		revisionMode:     revisionMode,
		admissionSeq:     admissionSeq,
		originFence:      fence,
		localEnd:         existing.SourceSequence,
		prefixEnd:        prefixEnd,
	}, nil
}

func (s *watermarkState) Covers(start, end int64) bool {
	if s == nil || start < 0 || end <= start {
		return false
	}
	if s.originFence != nil {
		fence := *s.originFence
		if end <= fence {
			return end <= s.prefixEnd
		}
		return start >= fence && end <= s.localEnd
	}
	return end <= s.localEnd
}

func (s *watermarkState) Advance(start, end int64) (store.SourceWatermark, error) {
	if start < 0 || end <= start {
		return store.SourceWatermark{}, ErrInvalidRecord
	}
	if s.originFence != nil && start < *s.originFence && end > *s.originFence {
		return store.SourceWatermark{}, ErrInvalidRecord
	}

	cursor := &s.localEnd
	if s.originFence != nil && end <= *s.originFence {
		cursor = &s.prefixEnd
	}
	if start != *cursor {
		return store.SourceWatermark{}, fmt.Errorf("%w: non-contiguous byte range [%d,%d) expected start %d", ErrInvalidRecord, start, end, *cursor)
	}
	*cursor = end
	return s.Watermark(0), nil
}

func (s *watermarkState) Watermark(updatedSeq int64) store.SourceWatermark {
	wm := store.SourceWatermark{
		SourceInstanceID: s.sourceInstance,
		SourceRevision:   s.sourceRevision,
		PreviousRevision: cloneOptStr(s.previousRevision),
		RevisionMode:     s.revisionMode,
		AdmissionSeq:     s.admissionSeq,
		SourceSequence:   s.localEnd,
		UpdatedSeq:       updatedSeq,
	}
	if s.originFence != nil {
		f := *s.originFence
		t := s.prefixEnd
		wm.EarlierFenceByte = &f
		wm.EarlierThroughByte = &t
	}
	return wm
}

func cloneOptStr(s *string) *string {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}
