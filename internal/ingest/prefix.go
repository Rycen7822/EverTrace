package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"evertrace/internal/canonical"
	"evertrace/internal/store"
)

// CasDigestForProtectedBytes returns the deterministic `cas:<sha256hex>` digest
// of redacted bytes without writing anything to the filesystem.
func CasDigestForProtectedBytes(protected []byte) string {
	sum := sha256.Sum256(protected)
	return "cas:" + hex.EncodeToString(sum[:])
}

// SuppressionRefHashForObservation derives the content-free retrieval
// suppression hash for a source observation ID.
func SuppressionRefHashForObservation(obsID string) string {
	sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obsID))
	return hex.EncodeToString(sum[:])
}

// ConfirmedPrefixDigest computes the exact ETC1 SHA-256 chain digest matching
// Rust `evertrace-engine/src/ingest.rs::confirmed_prefix_digest` byte-for-byte.
func ConfirmedPrefixDigest(
	sourceInstance string,
	sourceRevision string,
	start int64,
	end int64,
	previous *string,
	casRef string,
) (string, error) {
	if sourceInstance == "" || sourceRevision == "" || casRef == "" || start < 0 || end <= start {
		return "", ErrInvalidRecord
	}
	prevVal := canonical.Null()
	if previous != nil {
		prevVal = canonical.String(*previous)
	}
	d, err := canonical.SHA256(ConfirmedPrefixTag, 1, canonical.Seq(
		canonical.String(sourceInstance),
		canonical.String(sourceRevision),
		canonical.Int64(start),
		canonical.Int64(end),
		prevVal,
		canonical.String(casRef),
	))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	return hex.EncodeToString(d[:]), nil
}

// ConfirmedPrefixState tracks contiguous byte-range progress and SHA-256 prefix
// digests for both normal streams (`OriginFence == nil`) and legacy half-fenced
// streams (`OriginFence != nil`: suffix [fence..end] + earlier_prefix [0..fence]).
type ConfirmedPrefixState struct {
	sourceInstance   string
	sourceRevision   string
	previousRevision *string
	revisionMode     string
	admissionSeq     int64
	originFence      *int64

	localEnd     int64
	localDigest  *string
	prefixEnd    int64
	prefixDigest *string
}

// NewConfirmedPrefixState restores state from an existing SourceWatermark (or
// initializes a fresh stream when existing is nil).
func NewConfirmedPrefixState(
	existing *store.SourceWatermark,
	sourceInstance string,
	sourceRevision string,
	previousRevision *string,
	revisionMode string,
	originFence *int64,
	admissionSeq int64,
) (*ConfirmedPrefixState, error) {
	if sourceInstance == "" || sourceRevision == "" {
		return nil, ErrInvalidRecord
	}
	if revisionMode == "" {
		revisionMode = "append"
	}
	if existing == nil {
		var fenceCopy *int64
		localStart := int64(0)
		if originFence != nil {
			if *originFence < 0 {
				return nil, ErrInvalidRecord
			}
			v := *originFence
			fenceCopy = &v
			localStart = v
		}
		return &ConfirmedPrefixState{
			sourceInstance:   sourceInstance,
			sourceRevision:   sourceRevision,
			previousRevision: cloneOptStr(previousRevision),
			revisionMode:     revisionMode,
			admissionSeq:     admissionSeq,
			originFence:      fenceCopy,
			localEnd:         localStart,
		}, nil
	}

	if existing.SourceInstanceID != sourceInstance || existing.SourceRevision != sourceRevision {
		return nil, ErrStoreCorrupt
	}

	var fence *int64
	if existing.EarlierFenceByte != nil {
		if originFence != nil && *existing.EarlierFenceByte != *originFence {
			return nil, ErrStoreCorrupt
		}
		v := *existing.EarlierFenceByte
		fence = &v
	} else if originFence != nil {
		v := *originFence
		fence = &v
	}

	var (
		localEnd     int64
		localDigest  *string
		prefixEnd    int64
		prefixDigest *string
	)
	if fence != nil {
		if existing.EarlierFenceByte == nil || existing.EarlierThroughByte == nil {
			return nil, ErrStoreCorrupt
		}
		f := *fence
		if existing.ConfirmedPrefixDigest != nil {
			if existing.SourceSequence <= f {
				return nil, ErrStoreCorrupt
			}
			localEnd = existing.SourceSequence
			localDigest = cloneOptStr(existing.ConfirmedPrefixDigest)
		} else {
			if existing.SourceSequence != f {
				return nil, ErrStoreCorrupt
			}
			localEnd = f
		}
		prefixEnd = *existing.EarlierThroughByte
		prefixDigest = cloneOptStr(existing.EarlierPrefixDigest)
	} else {
		if existing.EarlierFenceByte != nil || (existing.SourceSequence > 0 && existing.ConfirmedPrefixDigest == nil) {
			return nil, ErrStoreCorrupt
		}
		localEnd = existing.SourceSequence
		localDigest = cloneOptStr(existing.ConfirmedPrefixDigest)
	}

	prevRev := cloneOptStr(existing.PreviousRevision)
	if prevRev == nil {
		prevRev = cloneOptStr(previousRevision)
	}
	revMode := existing.RevisionMode
	if revMode == "" {
		revMode = revisionMode
	}
	admSeq := existing.AdmissionSeq
	if admSeq == 0 {
		admSeq = admissionSeq
	}

	return &ConfirmedPrefixState{
		sourceInstance:   sourceInstance,
		sourceRevision:   sourceRevision,
		previousRevision: prevRev,
		revisionMode:     revMode,
		admissionSeq:     admSeq,
		originFence:      fence,
		localEnd:         localEnd,
		localDigest:      localDigest,
		prefixEnd:        prefixEnd,
		prefixDigest:     prefixDigest,
	}, nil
}

// Covers reports whether the non-empty byte range [start, end) is already
// durably covered by this state. Invalid, empty, or fence-straddling ranges
// are never covered.
func (s *ConfirmedPrefixState) Covers(start, end int64) bool {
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

// Advance extends the confirmed prefix digest chain by [start, end) and casRef.
func (s *ConfirmedPrefixState) Advance(start, end int64, casRef string) (store.SourceWatermark, error) {
	if start < 0 || end <= start || casRef == "" {
		return store.SourceWatermark{}, ErrInvalidRecord
	}
	if s.originFence != nil && start < *s.originFence && end > *s.originFence {
		return store.SourceWatermark{}, ErrInvalidRecord
	}

	var (
		cursor *int64
		prev   **string
	)
	if s.originFence != nil && end <= *s.originFence {
		cursor = &s.prefixEnd
		prev = &s.prefixDigest
	} else {
		cursor = &s.localEnd
		prev = &s.localDigest
	}
	if start != *cursor {
		return store.SourceWatermark{}, fmt.Errorf("%w: non-contiguous byte range [%d,%d) expected start %d", ErrInvalidRecord, start, end, *cursor)
	}

	digest, err := ConfirmedPrefixDigest(s.sourceInstance, s.sourceRevision, start, end, *prev, casRef)
	if err != nil {
		return store.SourceWatermark{}, err
	}
	*cursor = end
	*prev = &digest

	return s.Watermark(0), nil
}

// Watermark snapshots the current SourceWatermark row.
func (s *ConfirmedPrefixState) Watermark(updatedSeq int64) store.SourceWatermark {
	wm := store.SourceWatermark{
		SourceInstanceID:      s.sourceInstance,
		SourceRevision:        s.sourceRevision,
		PreviousRevision:      cloneOptStr(s.previousRevision),
		RevisionMode:          s.revisionMode,
		AdmissionSeq:          s.admissionSeq,
		SourceSequence:        s.localEnd,
		ConfirmedPrefixDigest: cloneOptStr(s.localDigest),
		UpdatedSeq:            updatedSeq,
	}
	if s.originFence != nil {
		f := *s.originFence
		t := s.prefixEnd
		wm.EarlierFenceByte = &f
		wm.EarlierThroughByte = &t
		wm.EarlierPrefixDigest = cloneOptStr(s.prefixDigest)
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
