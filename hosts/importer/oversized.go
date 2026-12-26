package importer

import (
	"bytes"
	"context"
	"errors"
	"time"

	"evertrace/core/security"
	"evertrace/storage/store"
)

type ImportRangeKind uint8

const (
	RangeWhole ImportRangeKind = iota
	RangeProspectiveSuffix
	RangeHistoricalPrefix
)

type OversizedScanKey struct {
	SessionKey string
	RangeKind  ImportRangeKind
}

type OversizedScanState struct {
	SourceInstanceID string
	SourceRevision   string
	Identity         security.FileIdentity
	LineStart        int64
	NextCursor       int64
	ScannedBytes     int64
	TailAnchor       []byte
	TouchedAt        time.Time
	IsOversized      bool
}

type OversizedScanOutcome uint8

const (
	OversizedFound OversizedScanOutcome = iota + 1
	OversizedPaused
	OversizedIncompleteAtEOF
)

type OversizedLineScanResult struct {
	Outcome      OversizedScanOutcome
	LineEnd      int64
	Leftover     []byte
	NextCursor   int64
	ScannedBytes int64
	TailAnchor   []byte
}

type ResumedOversizedKind uint8

const (
	ResumedNone ResumedOversizedKind = iota
	ResumedActive
	ResumedWaitingAtEOF
)

type OversizedScanTracker struct {
	active     map[OversizedScanKey]OversizedScanState
	waitingEOF map[OversizedScanKey]OversizedScanState
}

func NewOversizedScanTracker() *OversizedScanTracker {
	return &OversizedScanTracker{
		active:     make(map[OversizedScanKey]OversizedScanState),
		waitingEOF: make(map[OversizedScanKey]OversizedScanState),
	}
}

func (t *OversizedScanTracker) HasActive() bool {
	return len(t.active) > 0
}

func (t *OversizedScanTracker) WaitingEOFCount() int {
	return len(t.waitingEOF)
}

func (t *OversizedScanTracker) IsSessionActive(sessionKey string) bool {
	for k := range t.active {
		if k.SessionKey == sessionKey {
			return true
		}
	}
	return false
}

func (t *OversizedScanTracker) IsSessionWaitingAtEOF(sessionKey string) bool {
	for k := range t.active {
		if k.SessionKey == sessionKey {
			return false
		}
	}
	for k := range t.waitingEOF {
		if k.SessionKey == sessionKey {
			return true
		}
	}
	return false
}

func (t *OversizedScanTracker) EOFCandidates() []struct {
	Key   OversizedScanKey
	State OversizedScanState
} {
	out := make([]struct {
		Key   OversizedScanKey
		State OversizedScanState
	}, 0, len(t.waitingEOF))
	for k, st := range t.waitingEOF {
		out = append(out, struct {
			Key   OversizedScanKey
			State OversizedScanState
		}{Key: k, State: st})
	}
	return out
}

func (t *OversizedScanTracker) IsWaitingAtEOF(
	key OversizedScanKey,
	sess store.Session,
	id security.FileIdentity,
	offset int64,
	rangeEnd int64,
) bool {
	st, ok := t.waitingEOF[key]
	if !ok {
		return false
	}
	return st.SourceInstanceID == derefStr(sess.SourceInstanceID) &&
		st.SourceRevision == sess.SourceRevision &&
		st.Identity.SameStamp(id) &&
		st.LineStart == offset &&
		st.NextCursor == rangeEnd
}

func (t *OversizedScanTracker) LookupMatchingCandidate(
	key OversizedScanKey,
	sess store.Session,
	offset int64,
	rangeEnd int64,
) (OversizedScanState, bool, bool) {
	instID := derefStr(sess.SourceInstanceID)
	matches := func(st OversizedScanState) bool {
		return st.SourceInstanceID == instID &&
			st.SourceRevision == sess.SourceRevision &&
			st.LineStart == offset &&
			st.NextCursor > offset &&
			st.NextCursor <= rangeEnd
	}
	if st, ok := t.active[key]; ok {
		if matches(st) {
			return st, false, true
		}
		delete(t.active, key)
	}
	if st, ok := t.waitingEOF[key]; ok {
		if st.IsOversized && matches(st) {
			return st, true, true
		}
		delete(t.waitingEOF, key)
	}
	return OversizedScanState{}, false, false
}

func (t *OversizedScanTracker) SaveActive(key OversizedScanKey, st OversizedScanState, capacity int) bool {
	delete(t.waitingEOF, key)
	if capacity <= 0 {
		capacity = 8
	}
	if _, exists := t.active[key]; !exists && len(t.active) >= capacity {
		return false
	}
	t.active[key] = st
	return true
}

func (t *OversizedScanTracker) SaveEOF(key OversizedScanKey, st OversizedScanState) {
	delete(t.active, key)
	evictOldestIfFull(t.waitingEOF, MaxEOFOversizedScans, key, func(v OversizedScanState) time.Time {
		return v.TouchedAt
	})
	t.waitingEOF[key] = st
}

func (t *OversizedScanTracker) RemoveFrom(key OversizedScanKey, fromEOF bool) {
	if fromEOF {
		delete(t.waitingEOF, key)
	} else {
		delete(t.active, key)
	}
}

func (t *OversizedScanTracker) Remove(key OversizedScanKey) {
	delete(t.active, key)
	delete(t.waitingEOF, key)
}

func (t *OversizedScanTracker) ClearSession(sessionKey string) {
	for k := range t.active {
		if k.SessionKey == sessionKey {
			delete(t.active, k)
		}
	}
	for k := range t.waitingEOF {
		if k.SessionKey == sessionKey {
			delete(t.waitingEOF, k)
		}
	}
}

func TailAnchorSlice(b []byte) []byte {
	start := 0
	if len(b) > OversizedTailAnchorBytes {
		start = len(b) - OversizedTailAnchorBytes
	}
	out := make([]byte, len(b)-start)
	copy(out, b[start:])
	return out
}

func UpdateTailAnchor(anchor *[]byte, chunk []byte) {
	if len(chunk) >= OversizedTailAnchorBytes {
		*anchor = TailAnchorSlice(chunk)
		return
	}
	combined := len(*anchor) + len(chunk)
	if combined > OversizedTailAnchorBytes {
		drop := combined - OversizedTailAnchorBytes
		*anchor = append((*anchor)[drop:], chunk...)
		return
	}
	*anchor = append(*anchor, chunk...)
}

func ScanOversizedLineEnd(
	ctx context.Context,
	reader *security.ConfinedRangeReader,
	lineStart int64,
	bufferedLen int64,
	cursor int64,
	rangeEnd int64,
	maxRecordBytes int64,
	tailAnchor []byte,
	consumed *int,
	maxBytes int,
	deadline time.Time,
	now func() time.Time,
) (OversizedLineScanResult, error) {
	totalLen := bufferedLen
	if maxRecordBytes > 0 && totalLen > maxRecordBytes {
		return OversizedLineScanResult{}, ErrUnsupported
	}
	anchor := append([]byte(nil), tailAnchor...)

	for cursor < rangeEnd {
		if (!deadline.IsZero() && !now().Before(deadline)) || *consumed >= maxBytes {
			return OversizedLineScanResult{
				Outcome:      OversizedPaused,
				NextCursor:   cursor,
				ScannedBytes: totalLen,
				TailAnchor:   anchor,
			}, nil
		}
		budgetRem := maxBytes - *consumed
		want := ChunkReadBytes
		if budgetRem < want {
			want = budgetRem
		}
		if rem := rangeEnd - cursor; rem < int64(want) {
			want = int(rem)
		}
		chunkStart := cursor
		chunk, eof, err := reader.ReadRange(ctx, cursor, want)
		if err != nil {
			if errors.Is(err, security.ErrDeadline) || errors.Is(err, context.DeadlineExceeded) {
				return OversizedLineScanResult{
					Outcome:      OversizedPaused,
					NextCursor:   cursor,
					ScannedBytes: totalLen,
					TailAnchor:   anchor,
				}, nil
			}
			return OversizedLineScanResult{}, mapConfinedErr(err)
		}
		if len(chunk) == 0 && !eof {
			return OversizedLineScanResult{}, ErrChanged
		}
		*consumed += len(chunk)
		if nl := bytes.IndexByte(chunk, '\n'); nl >= 0 {
			lineEnd := chunkStart + int64(nl+1)
			if maxRecordBytes > 0 && lineEnd-lineStart > maxRecordBytes {
				return OversizedLineScanResult{}, ErrUnsupported
			}
			if err := reader.Revalidate(ctx); err != nil {
				if errors.Is(err, security.ErrDeadline) || errors.Is(err, context.DeadlineExceeded) {
					return OversizedLineScanResult{
						Outcome:      OversizedPaused,
						NextCursor:   chunkStart,
						ScannedBytes: totalLen,
						TailAnchor:   anchor,
					}, nil
				}
				return OversizedLineScanResult{}, mapConfinedErr(err)
			}
			leftover := make([]byte, len(chunk)-(nl+1))
			copy(leftover, chunk[nl+1:])
			return OversizedLineScanResult{
				Outcome:    OversizedFound,
				LineEnd:    lineEnd,
				Leftover:   leftover,
				NextCursor: chunkStart + int64(len(chunk)),
			}, nil
		}
		UpdateTailAnchor(&anchor, chunk)
		totalLen += int64(len(chunk))
		if maxRecordBytes > 0 && totalLen > maxRecordBytes {
			return OversizedLineScanResult{}, ErrUnsupported
		}
		cursor = chunkStart + int64(len(chunk))
		if eof && cursor < rangeEnd {
			return OversizedLineScanResult{}, ErrChanged
		}
	}

	return OversizedLineScanResult{
		Outcome:      OversizedIncompleteAtEOF,
		NextCursor:   cursor,
		ScannedBytes: totalLen,
		TailAnchor:   anchor,
	}, nil
}

func VerifyTailAnchor(
	ctx context.Context,
	reader *security.ConfinedRangeReader,
	state OversizedScanState,
) error {
	if len(state.TailAnchor) == 0 {
		return nil
	}
	anchorStart := state.NextCursor - int64(len(state.TailAnchor))
	if anchorStart < 0 {
		return ErrChanged
	}
	got, _, err := reader.ReadRange(ctx, anchorStart, len(state.TailAnchor))
	if err != nil {
		return mapConfinedErr(err)
	}
	if err := reader.Revalidate(ctx); err != nil {
		return mapConfinedErr(err)
	}
	if !bytes.Equal(got, state.TailAnchor) {
		return ErrChanged
	}
	return nil
}

func mapConfinedErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, security.ErrChanged):
		return ErrChanged
	case errors.Is(err, security.ErrDeadline), errors.Is(err, security.ErrLimitExceeded), errors.Is(err, context.DeadlineExceeded):
		return ErrBudget
	default:
		return ErrUnavailable
	}
}
