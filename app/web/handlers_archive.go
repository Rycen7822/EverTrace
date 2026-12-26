package web

import (
	"context"
	"encoding/json"
	"strconv"

	"evertrace/storage/store"
)

func (s *Server) readSourceRecordText(ctx context.Context, rec store.SourceRecord, maxBytes uint64) string {
	if rec.SurfaceText != nil && *rec.SurfaceText != "" {
		raw := []byte(*rec.SurfaceText)
		if uint64(len(raw)) > maxBytes {
			sliced, _, _ := UTF8Slice(raw, 0, int(maxBytes))
			return string(sliced)
		}
		return *rec.SurfaceText
	}
	if s.casReader != nil {
		if data, err := s.casReader.ReadProtectedSource(ctx, rec, maxBytes); err == nil && len(data) > 0 {
			if uint64(len(data)) > maxBytes {
				sliced, _, _ := UTF8Slice(data, 0, int(maxBytes))
				return string(sliced)
			}
			return string(data)
		}
	}
	return ""
}

func sourceRoleFromRecord(rec store.SourceRecord) string {
	var m struct {
		SourceRole string `json:"source_role"`
	}
	if json.Unmarshal([]byte(rec.ObservationJSON), &m) == nil && m.SourceRole != "" {
		return m.SourceRole
	}
	return firstNonEmpty(rec.ObservationRole, "host")
}

type archiveRevisionCursor struct {
	IsCurrent      bool   `json:"c"`
	AdmissionSeq   int64  `json:"a"`
	SourceSequence int64  `json:"s"`
	SourceRevision string `json:"r"`
}

type archiveRecordCursor struct {
	SourceSequence  int64  `json:"s"`
	SourceReceiptID string `json:"i"`
}

type readSourceArchiveReq struct {
	Kind  string `json:"kind"`
	Query struct {
		Kind             string      `json:"kind"`
		SourceInstanceID string      `json:"source_instance_id"`
		SourceRevision   string      `json:"source_revision,omitempty"`
		FromSequence     *flexUint64 `json:"from_sequence,omitempty"`
		UntilSequence    *flexUint64 `json:"until_sequence,omitempty"`
	} `json:"query"`
	After *string `json:"after,omitempty"`
	Limit int     `json:"limit,omitempty"`
}

type archiveRecordRow struct {
	StableKey                  string         `json:"stable_key"`
	ObservationID              string         `json:"observation_id"`
	Sequence                   uint64         `json:"sequence"`
	SourceRole                 string         `json:"source_role"`
	DisplayTimeUS              *int64         `json:"display_time_us,omitempty"`
	DefaultRetrievalSuppressed bool           `json:"default_retrieval_suppressed,omitempty"`
	Presentation               string         `json:"presentation"`
	PreviewTruncated           bool           `json:"preview_truncated,omitempty"`
	Parsed                     *JSONLTurnView `json:"parsed,omitempty"`
}

func (s *Server) handleReadSourceArchive(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readSourceArchiveReq](raw)
	if err != nil {
		return nil, err
	}
	limit, err := clampLimit(req.Limit, 32, 32)
	if err != nil {
		return nil, err
	}
	q := req.Query
	if (q.Kind != "revisions" && q.Kind != "records") || !validBoundedText(q.SourceInstanceID, 1024) {
		return nil, errInvalidInput()
	}

	var fromSeq, untilSeq *int64
	if q.Kind == "revisions" {
		if q.SourceRevision != "" || q.FromSequence != nil || q.UntilSequence != nil {
			return nil, errInvalidInput()
		}
	} else {
		if !validHex64(q.SourceRevision) {
			return nil, errInvalidInput()
		}
		if q.FromSequence != nil {
			v := int64(*q.FromSequence)
			fromSeq = &v
		}
		if q.UntilSequence != nil {
			v := int64(*q.UntilSequence)
			untilSeq = &v
		}
		if fromSeq != nil && untilSeq != nil && *fromSeq >= *untilSeq {
			return nil, errInvalidInput()
		}
	}

	var revAfter *store.SourceArchiveRevisionCursor
	var recAfter *store.SourceArchiveRecordCursor
	if req.After != nil && *req.After != "" {
		if q.Kind == "revisions" {
			pos, err := decodeCursor[archiveRevisionCursor](*req.After)
			if err != nil || pos.SourceRevision == "" {
				return nil, errInvalidInput()
			}
			revAfter = &store.SourceArchiveRevisionCursor{
				IsCurrent: pos.IsCurrent, AdmissionSeq: pos.AdmissionSeq,
				SourceSequence: pos.SourceSequence, SourceRevision: pos.SourceRevision,
			}
		} else {
			pos, err := decodeCursor[archiveRecordCursor](*req.After)
			if err != nil || pos.SourceReceiptID == "" {
				return nil, errInvalidInput()
			}
			recAfter = &store.SourceArchiveRecordCursor{
				SourceSequence: pos.SourceSequence, SourceReceiptID: pos.SourceReceiptID,
			}
		}
	}

	var (
		frontier   uint64
		stateStr   = "ready"
		revisions  []string
		rows       []archiveRecordRow
		metaCount  int
		matchCount int64
		totalPages = 1
		nextCur    *string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		allowed, err := rx.IsSourceInstanceReadable(q.SourceInstanceID)
		if err != nil {
			return err
		}
		if !allowed {
			stateStr = "access_denied"
			return nil
		}
		if q.Kind == "revisions" {
			totalRevs, err := rx.CountSourceArchiveRevisions(q.SourceInstanceID)
			if err != nil {
				return err
			}
			revs, hasMore, err := rx.ListSourceArchiveRevisions(q.SourceInstanceID, "", revAfter, limit)
			if err != nil {
				return err
			}
			for _, rv := range revs {
				revisions = append(revisions, rv.Watermark.SourceRevision)
			}
			matchCount = totalRevs
			totalPages = calcTotalPages(matchCount, limit, hasMore)
			if hasMore && len(revs) > 0 {
				last := revs[len(revs)-1]
				c := encodeCursor(archiveRevisionCursor{
					IsCurrent: last.IsCurrent, AdmissionSeq: last.Watermark.AdmissionSeq,
					SourceSequence: last.Watermark.SourceSequence, SourceRevision: last.Watermark.SourceRevision,
				})
				nextCur = &c
			}
			return nil
		}

		recQuery := store.SourceArchiveRecordsQuery{
			SourceInstanceID: q.SourceInstanceID, SourceRevision: q.SourceRevision,
			FromSequence: fromSeq, UntilSequence: untilSeq, After: recAfter, Limit: limit,
		}
		totalRecs, err := rx.CountSourceArchiveRecords(recQuery)
		if err != nil {
			return err
		}
		recs, hasMore, err := rx.ListSourceArchiveRecords(recQuery)
		if err != nil {
			return err
		}
		suppSet := make(map[string]struct{})
		if supps, err := rx.ListSuppressionHashes(); err == nil {
			for _, sh := range supps {
				suppSet[sh.RefHash] = struct{}{}
			}
		}
		for _, rec := range recs {
			if ok, err := rx.IsSourceRecordReadable(&rec); err != nil {
				return err
			} else if !ok {
				continue
			}
			text := s.readSourceRecordText(ctx, rec, archivePreviewBytes)
			suppressed := false
			if rec.SuppressionRefHash != nil {
				_, suppressed = suppSet[*rec.SuppressionRefHash]
			}
			pres := "non_text"
			var parsed *JSONLTurnView
			if text != "" {
				pres = "inline"
				if rec.ProtectedLength > archivePreviewBytes {
					pres = "preview"
				}
				p := ParseHumanJSONL(text, false)
				parsed = &p
				if p.IsMeta {
					metaCount++
				}
			}
			dispTS := rec.EventTimeUS
			if dispTS == 0 {
				dispTS = rec.RecordedAtUS
			}
			var dispPtr *int64
			if dispTS > 0 {
				t := dispTS
				dispPtr = &t
			}
			rows = append(rows, archiveRecordRow{
				StableKey: rec.SourceObservationID, ObservationID: rec.SourceObservationID,
				Sequence: uint64(max(rec.SourceSequence, 0)), SourceRole: sourceRoleFromRecord(rec),
				DisplayTimeUS: dispPtr, DefaultRetrievalSuppressed: suppressed,
				Presentation: pres, PreviewTruncated: rec.ProtectedLength > int64(len(text)), Parsed: parsed,
			})
		}
		matchCount = totalRecs
		totalPages = calcTotalPages(matchCount, limit, hasMore)
		if hasMore && len(recs) > 0 {
			last := recs[len(recs)-1]
			c := encodeCursor(archiveRecordCursor{
				SourceSequence: last.SourceSequence, SourceReceiptID: last.SourceReceiptID,
			})
			nextCur = &c
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var matchOut any
	if stateStr == "ready" {
		matchOut = strconv.FormatInt(matchCount, 10)
	}
	return map[string]any{
		"state":          stateStr,
		"query_kind":     q.Kind,
		"revisions":      revisions,
		"rows":           rows,
		"meta_count":     metaCount,
		"total_pages":    totalPages,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"matching_count": matchOut,
	}, nil
}

func calcTotalPages(totalCount int64, limit int, hasMore bool) int {
	totalPages := 1
	if limit > 0 && totalCount > int64(limit) {
		totalPages = int((totalCount + int64(limit) - 1) / int64(limit))
	}
	if hasMore && totalPages == 1 {
		totalPages = 2
	}
	return totalPages
}

type readContentReq struct {
	Kind           string `json:"kind"`
	Reference      string `json:"reference"`
	Revision       string `json:"revision"`
	Representation string `json:"representation"`
	Offset         int    `json:"offset,omitempty"`
	Backwards      bool   `json:"backwards,omitempty"`
}

func (s *Server) handleReadContent(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readContentReq](raw)
	if err != nil {
		return nil, err
	}
	if !validRef(req.Reference) || !validRef(req.Revision) || req.Offset < 0 || (req.Backwards && req.Offset == 0) {
		return nil, errInvalidInput()
	}
	if req.Representation != "source_text" && req.Representation != "text" && req.Representation != "semantic_json" {
		return nil, errInvalidInput()
	}

	var (
		fullBytes    []byte
		found        bool
		accessDenied bool
		suppressed   bool
		frontier     uint64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if req.Representation == "source_text" {
			rec, err := lookupSourceRecord(rx, req.Reference, req.Revision)
			if err != nil || rec == nil {
				return err
			}
			allowed, err := rx.IsSourceRecordReadable(rec)
			if err != nil {
				return err
			}
			if !allowed {
				accessDenied = true
				return nil
			}
			found = true
			if rec.SuppressionRefHash != nil {
				if supps, err := rx.ListSuppressionHashes(); err == nil {
					for _, sh := range supps {
						if sh.RefHash == *rec.SuppressionRefHash {
							suppressed = true
							break
						}
					}
				}
			}
			fullBytes = []byte(s.readSourceRecordText(ctx, *rec, 16*1024*1024))
			return nil
		}
		target := firstNonEmpty(req.Revision, req.Reference)
		checked, denied, err := checkRecordAccessTx(rx, target)
		if err != nil {
			return err
		}
		if denied {
			accessDenied = true
			return nil
		}
		if !checked.found() {
			return nil
		}
		found = true
		fullBytes = formatRecordPayload(checked, req.Representation)
		return nil
	}); err != nil {
		return nil, err
	}

	if accessDenied || !found {
		st := "missing"
		if accessDenied {
			st = "access_denied"
		}
		return map[string]any{
			"state": st, "representation": req.Representation, "text": nil,
			"prev_offset": nil, "next_offset": nil, "frontier": strconv.FormatUint(frontier, 10),
			"total_bytes": nil, "range_start": nil, "range_end": nil,
		}, nil
	}

	total := len(fullBytes)
	if req.Offset > total {
		return nil, errInvalidInput()
	}
	reqStart, reqEnd := req.Offset, min(req.Offset+contentChunkBytes, total)
	if req.Backwards {
		reqStart, reqEnd = max(0, req.Offset-contentChunkBytes), req.Offset
	}
	sliced, start, end := UTF8Slice(fullBytes, reqStart, reqEnd)

	var prevOffset, nextOffset *int
	if start > 0 {
		v := start
		prevOffset = &v
	}
	if end < total {
		v := end
		nextOffset = &v
	}
	return map[string]any{
		"state":          "ready",
		"representation": req.Representation,
		"text":           string(sliced),
		"suppressed":     suppressed,
		"prev_offset":    prevOffset,
		"next_offset":    nextOffset,
		"frontier":       strconv.FormatUint(frontier, 10),
		"total_bytes":    strconv.Itoa(total),
		"range_start":    strconv.Itoa(start),
		"range_end":      strconv.Itoa(end),
	}, nil
}
