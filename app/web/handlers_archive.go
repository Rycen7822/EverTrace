package web

import (
	"context"
	"encoding/json"
	"strconv"

	"evertrace/core/codec"
	"evertrace/edge/ipc"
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

type sourceArchiveWireCursor struct {
	Algorithm        string               `json:"algorithm"`
	QueryKind        string               `json:"query_kind"`
	SourceInstanceID string               `json:"source_instance_id"`
	SourceRevision   string               `json:"source_revision,omitempty"`
	FromSequence     *int64               `json:"from_sequence,omitempty"`
	UntilSequence    *int64               `json:"until_sequence,omitempty"`
	Frontier         uint64               `json:"frontier"`
	DataIdentity     ipc.ReadDataIdentity `json:"data_identity"`
	Position         json.RawMessage      `json:"position"`
}

type sourceArchiveRevisionCursorPos struct {
	IsCurrent      bool   `json:"is_current"`
	AdmissionSeq   int64  `json:"admission_seq"`
	SourceSequence int64  `json:"source_sequence"`
	SourceRevision string `json:"source_revision"`
}

type sourceArchiveRecordCursorPos struct {
	SourceSequence  int64  `json:"source_sequence"`
	SourceReceiptID string `json:"source_receipt_id"`
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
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

func (s *Server) handleReadSourceArchive(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier", "limit") {
		return nil, errInvalidInput()
	}
	expectedFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	limit, err := parseOptionalLimit(payload, 32, 32)
	if err != nil {
		return nil, err
	}
	qm, ok := payload["query"].(map[string]any)
	if !ok {
		return nil, errInvalidInput()
	}
	qKind, ok := qm["kind"].(string)
	if !ok || (qKind != "revisions" && qKind != "records") {
		return nil, errInvalidInput()
	}
	srcInstID, ok := qm["source_instance_id"].(string)
	if !ok || !validBoundedText(srcInstID, 1024) {
		return nil, errInvalidInput()
	}

	var srcRev string
	var fromSeq, untilSeq *int64
	if qKind == "revisions" {
		if !hasOnlyKeys(qm, "kind", "source_instance_id") {
			return nil, errInvalidInput()
		}
	} else {
		if !hasOnlyKeys(qm, "kind", "source_instance_id", "source_revision", "from_sequence", "until_sequence") {
			return nil, errInvalidInput()
		}
		if !validHex64(qm["source_revision"]) {
			return nil, errInvalidInput()
		}
		srcRev = qm["source_revision"].(string)
		if rawFrom, exists := qm["from_sequence"]; exists && rawFrom != nil {
			u, err := parseFrontier(rawFrom, false, false)
			if err != nil {
				return nil, err
			}
			v := int64(*u)
			fromSeq = &v
		}
		if rawUntil, exists := qm["until_sequence"]; exists && rawUntil != nil {
			u, err := parseFrontier(rawUntil, false, false)
			if err != nil {
				return nil, err
			}
			v := int64(*u)
			untilSeq = &v
		}
		if fromSeq != nil && untilSeq != nil && *fromSeq >= *untilSeq {
			return nil, errInvalidInput()
		}
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var revAfter *store.SourceArchiveRevisionCursor
	var recAfter *store.SourceArchiveRecordCursor
	if hasAfter {
		var cur sourceArchiveWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "source_archive_metadata_v1" ||
			cur.QueryKind != qKind ||
			cur.SourceInstanceID != srcInstID ||
			len(cur.Position) == 0 {
			return nil, errInvalidInput()
		}
		if qKind == "revisions" {
			if cur.SourceRevision != "" || cur.FromSequence != nil || cur.UntilSequence != nil {
				return nil, errInvalidInput()
			}
			var pos sourceArchiveRevisionCursorPos
			if err := codec.UnmarshalStrict(cur.Position, &pos); err != nil || pos.SourceRevision == "" {
				return nil, errInvalidInput()
			}
			revAfter = &store.SourceArchiveRevisionCursor{
				IsCurrent:      pos.IsCurrent,
				AdmissionSeq:   pos.AdmissionSeq,
				SourceSequence: pos.SourceSequence,
				SourceRevision: pos.SourceRevision,
			}
		} else {
			if cur.SourceRevision != srcRev ||
				!equalInt64Ptr(cur.FromSequence, fromSeq) ||
				!equalInt64Ptr(cur.UntilSequence, untilSeq) {
				return nil, errInvalidInput()
			}
			var pos sourceArchiveRecordCursorPos
			if err := codec.UnmarshalStrict(cur.Position, &pos); err != nil || pos.SourceReceiptID == "" {
				return nil, errInvalidInput()
			}
			recAfter = &store.SourceArchiveRecordCursor{
				SourceSequence:  pos.SourceSequence,
				SourceReceiptID: pos.SourceReceiptID,
			}
		}
		conflict, cErr := checkCursorState(state, cur.DataIdentity, cur.Frontier, cursorFrontierAtMost, expectedFrontier)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
			return map[string]any{"conflict": true}, nil
		}
	}
	if expectedFrontier != nil && state.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier uint64
		vm       SourceArchiveData
		nextCur  any
		matchCnt int64
	)
	vm.State = "ready"
	vm.QueryKind = qKind
	vm.SourceInstanceID = srcInstID
	if fromSeq != nil {
		vm.FromSequence = strconv.FormatInt(*fromSeq, 10)
	}
	if untilSeq != nil {
		vm.UntilSequence = strconv.FormatInt(*untilSeq, 10)
	}

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		allowed, aErr := rx.IsSourceInstanceReadable(srcInstID)
		if aErr != nil {
			return aErr
		}
		if !allowed {
			vm.State = "access_denied"
			vm.TotalPages = 1
			return nil
		}
		if qKind == "revisions" {
			totalRevs, err := rx.CountSourceArchiveRevisions(srcInstID)
			if err != nil {
				return err
			}
			revs, hasMore, err := rx.ListSourceArchiveRevisions(srcInstID, "", revAfter, limit)
			if err != nil {
				return err
			}
			for _, rv := range revs {
				vm.Revisions = append(vm.Revisions, rv.Watermark.SourceRevision)
			}
			matchCnt = totalRevs
			vm.MatchingCount = &matchCnt
			vm.TotalPages = calcTotalPages(matchCnt, limit, hasMore)
			if hasMore && len(revs) > 0 {
				last := revs[len(revs)-1]
				if posRaw, mErr := json.Marshal(sourceArchiveRevisionCursorPos{
					IsCurrent:      last.IsCurrent,
					AdmissionSeq:   last.Watermark.AdmissionSeq,
					SourceSequence: last.Watermark.SourceSequence,
					SourceRevision: last.Watermark.SourceRevision,
				}); mErr == nil {
					if s, ok := marshalCursorJSON(sourceArchiveWireCursor{
						Algorithm:        "source_archive_metadata_v1",
						QueryKind:        "revisions",
						SourceInstanceID: srcInstID,
						Frontier:         frontier,
						DataIdentity:     state.DataIdentity,
						Position:         posRaw,
					}).(string); ok {
						nextCur = s
						vm.NextCursor = s
					}
				}
			}
			return nil
		}

		recQuery := store.SourceArchiveRecordsQuery{
			SourceInstanceID: srcInstID,
			SourceRevision:   srcRev,
			FromSequence:     fromSeq,
			UntilSequence:    untilSeq,
			After:            recAfter,
			Limit:            limit,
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
			recOK, aErr := rx.IsSourceRecordReadable(&rec)
			if aErr != nil {
				return aErr
			}
			if !recOK {
				continue
			}
			text := s.readSourceRecordText(ctx, rec, archivePreviewBytes)
			suppressed := rec.SuppressionRefHash != nil
			if suppressed {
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
					vm.MetaCount++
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
			vm.Rows = append(vm.Rows, ArchiveRecordRowView{
				StableKey:                  rec.SourceObservationID,
				ObservationID:              rec.SourceObservationID,
				Sequence:                   uint64(max(rec.SourceSequence, 0)),
				SourceRole:                 sourceRoleFromRecord(rec),
				DisplayTimeUS:              dispPtr,
				DefaultRetrievalSuppressed: suppressed,
				Presentation:               pres,
				PreviewTruncated:           rec.ProtectedLength > int64(len(text)),
				Parsed:                     parsed,
			})
		}
		matchCnt = totalRecs
		vm.MatchingCount = &matchCnt
		vm.TotalPages = calcTotalPages(matchCnt, limit, hasMore)
		if hasMore && len(recs) > 0 {
			last := recs[len(recs)-1]
			if posRaw, mErr := json.Marshal(sourceArchiveRecordCursorPos{
				SourceSequence:  last.SourceSequence,
				SourceReceiptID: last.SourceReceiptID,
			}); mErr == nil {
				if s, ok := marshalCursorJSON(sourceArchiveWireCursor{
					Algorithm:        "source_archive_metadata_v1",
					QueryKind:        "records",
					SourceInstanceID: srcInstID,
					SourceRevision:   srcRev,
					FromSequence:     fromSeq,
					UntilSequence:    untilSeq,
					Frontier:         frontier,
					DataIdentity:     state.DataIdentity,
					Position:         posRaw,
				}).(string); ok {
					nextCur = s
					vm.NextCursor = s
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	htmlStr, err := s.renderTemplate("source_archive.html", vm)
	if err != nil {
		return nil, err
	}
	queryOut := map[string]any{"kind": qKind, "source_instance_id": srcInstID}
	if qKind == "records" {
		queryOut["source_revision"] = srcRev
		if fromSeq != nil {
			queryOut["from_sequence"] = strconv.FormatInt(*fromSeq, 10)
		} else {
			queryOut["from_sequence"] = nil
		}
		if untilSeq != nil {
			queryOut["until_sequence"] = strconv.FormatInt(*untilSeq, 10)
		} else {
			queryOut["until_sequence"] = nil
		}
	}
	countUnit := "retained_source_record"
	if qKind == "revisions" {
		countUnit = "archive_revision"
	}
	var matchOut any
	accuracy := "unknown"
	if vm.State == "ready" {
		matchOut = strconv.FormatInt(matchCnt, 10)
		accuracy = "exact"
	}
	return map[string]any{
		"html":           htmlStr,
		"query":          queryOut,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"state":          vm.State,
		"matching_count": matchOut,
		"count_basis": map[string]any{
			"unit":      countUnit,
			"time_kind": "current",
			"accuracy":  accuracy,
		},
	}, nil
}

func sourceRoleFromRecord(rec store.SourceRecord) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(rec.ObservationJSON), &m); err == nil {
		if role, ok := m["source_role"].(string); ok && role != "" {
			return role
		}
	}
	if rec.ObservationRole != "" {
		return rec.ObservationRole
	}
	return "host"
}

type contentCursor struct {
	Algorithm      string               `json:"algorithm"`
	Reference      string               `json:"reference"`
	Revision       string               `json:"revision"`
	Representation string               `json:"representation"`
	DataIdentity   ipc.ReadDataIdentity `json:"data_identity"`
	Offset         int                  `json:"offset"`
	Backwards      bool                 `json:"backwards"`
}

func (s *Server) handleReadContent(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "reference", "frontier", "revision", "representation", "after") {
		return nil, errInvalidInput()
	}
	reqFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "frontier", false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) {
		return nil, errInvalidInput()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	repr, ok := payload["representation"].(string)
	if !ok || (repr != "source_text" && repr != "text" && repr != "semantic_json") {
		return nil, errInvalidInput()
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	offset := 0
	backwards := false
	if hasAfter {
		var c contentCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &c); err != nil ||
			c.Algorithm != "exact_utf8_v1" ||
			c.Reference != ref || c.Revision != rev || c.Representation != repr ||
			c.Offset < 0 || (c.Backwards && c.Offset == 0) {
			return nil, errInvalidInput()
		}
		conflict, cErr := checkCursorState(state, c.DataIdentity, 0, cursorFrontierAny, nil)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
			return map[string]any{"conflict": true}, nil
		}
		offset = c.Offset
		backwards = c.Backwards
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		fullBytes    []byte
		found        bool
		accessDenied bool
		suppressed   bool
		frontier     = state.Frontier
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if repr == "source_text" {
			rec, err := lookupSourceRecord(rx, ref, rev)
			if err != nil || rec == nil {
				return err
			}
			allowed, aErr := rx.IsSourceRecordReadable(rec)
			if aErr != nil {
				return aErr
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
			text := s.readSourceRecordText(ctx, *rec, 16*1024*1024)
			fullBytes = []byte(text)
			return nil
		}
		target := rev
		if target == "" {
			target = ref
		}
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
		fullBytes = formatRecordPayload(checked, repr)
		return nil
	}); err != nil {
		return nil, err
	}

	if accessDenied || !found {
		st := "missing"
		if accessDenied {
			st = "access_denied"
		}
		vm := ContentData{State: st, Representation: repr}
		htmlStr, err := s.renderTemplate("content.html", vm)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"html":            htmlStr,
			"text":            nil,
			"state":           st,
			"previous_cursor": nil,
			"next_cursor":     nil,
			"frontier":        strconv.FormatUint(frontier, 10),
			"total_bytes":     nil,
			"range_start":     nil,
			"range_end":       nil,
		}, nil
	}

	total := len(fullBytes)
	if offset > total {
		return nil, errInvalidInput()
	}
	reqStart := offset
	reqEnd := min(offset+contentChunkBytes, total)
	if backwards {
		reqStart = max(0, offset-contentChunkBytes)
		reqEnd = offset
	}
	sliced, start, end := UTF8Slice(fullBytes, reqStart, reqEnd)

	encodeCur := func(off int, back bool) string {
		b, _ := json.Marshal(contentCursor{
			Algorithm:      "exact_utf8_v1",
			Reference:      ref,
			Revision:       rev,
			Representation: repr,
			DataIdentity:   state.DataIdentity,
			Offset:         off,
			Backwards:      back,
		})
		return string(b)
	}
	var prevCur, nextCur any
	prevStr, nextStr := "", ""
	if start > 0 {
		prevStr = encodeCur(start, true)
		prevCur = prevStr
	}
	if end < total {
		nextStr = encodeCur(end, false)
		nextCur = nextStr
	}

	vm := ContentData{
		State:                      "ready",
		Representation:             repr,
		RangeStart:                 uint64(start),
		RangeEnd:                   uint64(end),
		TotalBytes:                 uint64(total),
		DefaultRetrievalSuppressed: suppressed,
		PreviousCursor:             prevStr,
		NextCursor:                 nextStr,
	}
	htmlStr, err := s.renderTemplate("content.html", vm)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":            htmlStr,
		"text":            string(sliced),
		"state":           "ready",
		"previous_cursor": prevCur,
		"next_cursor":     nextCur,
		"frontier":        strconv.FormatUint(frontier, 10),
		"total_bytes":     strconv.Itoa(total),
		"range_start":     strconv.Itoa(start),
		"range_end":       strconv.Itoa(end),
	}, nil
}
