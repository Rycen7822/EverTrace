package ingest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
)

// Option configures an ingest Service.
type Option func(*Service)

// WithClock overrides the wall clock used for fallback timestamps.
func WithClock(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.clock = fn
		}
	}
}

// WithPresentationLimits overrides inline and preview payload thresholds.
func WithPresentationLimits(inlineBytes, previewBytes int) Option {
	return func(s *Service) {
		if inlineBytes > 0 {
			s.inlinePayloadBytes = inlineBytes
		}
		if previewBytes > 0 {
			s.previewBytes = previewBytes
		}
	}
}

// Service implements IngestService: zero-CAS ExternalIndexed ingestion into
// SQLite (<= 200 rows/tx), confirmed_prefix_digest chain maintenance, tool
// call/result pairing into work_bindings, and atomic hard purge cleanup.
type Service struct {
	store              *store.Store
	deviceKey          *security.DeviceKey
	clock              func() time.Time
	inlinePayloadBytes int
	previewBytes       int
}

var _ IngestService = (*Service)(nil)

// NewService constructs an ingest Service backed by st and deviceKey.
func NewService(st *store.Store, deviceKey *security.DeviceKey, opts ...Option) *Service {
	s := &Service{
		store:              st,
		deviceKey:          deviceKey,
		clock:              time.Now,
		inlinePayloadBytes: DefaultInlinePayloadBytes,
		previewBytes:       DefaultPreviewBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// CommitExternalChunked splits an arbitrarily large ExternalBatch into chunks
// of <= MaxBatchRows (200) rows, committing each chunk in its own write Tx.
func (s *Service) CommitExternalChunked(ctx context.Context, batch ExternalBatch) (WatermarkAdvance, error) {
	if s == nil || s.store == nil {
		return WatermarkAdvance{}, ErrInvalidRecord
	}
	if len(batch.Records) == 0 {
		return WatermarkAdvance{}, nil
	}
	var total WatermarkAdvance
	for start := 0; start < len(batch.Records); start += MaxBatchRows {
		end := min(start+MaxBatchRows, len(batch.Records))
		chunk := batch
		chunk.Records = batch.Records[start:end]
		if start > 0 {
			chunk.RevisionMode = "append"
		}
		var adv WatermarkAdvance
		if err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			var err error
			adv, err = s.CommitExternalBatch(ctx, tx, chunk)
			return err
		}); err != nil {
			return total, err
		}
		total.Watermark = adv.Watermark
		total.InsertedRecords += adv.InsertedRecords
		total.SkippedExisting += adv.SkippedExisting
		total.PairedBindings += adv.PairedBindings
		total.InsertedSearchDocs += adv.InsertedSearchDocs
		total.LastSequence = adv.LastSequence
	}
	return total, nil
}

// CommitExternalBatch atomically protects and inserts <= 200 ExternalIndexed
// records into source_records, search_docs/search_fts, work_bindings, and
// source_watermarks inside tx. Writes ZERO filesystem CAS or Spool files.
func (s *Service) CommitExternalBatch(ctx context.Context, tx *store.Tx, batch ExternalBatch) (WatermarkAdvance, error) {
	if ctx != nil && ctx.Err() != nil {
		return WatermarkAdvance{}, ctx.Err()
	}
	if tx == nil || batch.SourceInstanceID == "" || batch.SourceRevision == "" {
		return WatermarkAdvance{}, ErrInvalidRecord
	}
	if len(batch.Records) > MaxBatchRows {
		return WatermarkAdvance{}, fmt.Errorf("%w: got %d > %d", ErrBatchTooLarge, len(batch.Records), MaxBatchRows)
	}
	if len(batch.Records) == 0 {
		existing, err := LoadSourceWatermark(tx.Conn(), batch.SourceInstanceID, batch.SourceRevision)
		if err != nil {
			return WatermarkAdvance{}, err
		}
		if existing != nil {
			return WatermarkAdvance{Watermark: *existing, LastSequence: existing.SourceSequence}, nil
		}
		return WatermarkAdvance{}, nil
	}

	// Hard-purge guard: reject late in-flight captures targeting purged repositories.
	if batch.RepositoryID != nil && *batch.RepositoryID != "" {
		purged, err := tx.IsRepositoryPurged(*batch.RepositoryID)
		if err != nil {
			return WatermarkAdvance{}, err
		}
		if purged {
			return WatermarkAdvance{}, ErrSourcePurged
		}
	}

	existingWM, err := LoadSourceWatermark(tx.Conn(), batch.SourceInstanceID, batch.SourceRevision)
	if err != nil {
		return WatermarkAdvance{}, err
	}
	prefixState, err := NewConfirmedPrefixState(
		existingWM,
		batch.SourceInstanceID,
		batch.SourceRevision,
		batch.PreviousRevision,
		batch.RevisionMode,
		batch.OriginFence,
		tx.Seq(),
	)
	if err != nil {
		return WatermarkAdvance{}, err
	}

	var adv WatermarkAdvance
	nowUS := s.clock().UnixMicro()
	advancedAny := false

	for _, rec := range batch.Records {
		if ctx != nil && ctx.Err() != nil {
			return WatermarkAdvance{}, ctx.Err()
		}
		if rec.ByteStart < 0 || rec.ByteEnd <= rec.ByteStart {
			return WatermarkAdvance{}, ErrInvalidRecord
		}
		repoID := rec.RepositoryID
		if repoID == nil {
			repoID = batch.RepositoryID
		}
		wtID := rec.WorktreeID
		if wtID == nil {
			wtID = batch.WorktreeID
		}
		taskID := rec.TaskID
		if taskID == nil {
			taskID = batch.TaskID
		}
		if repoID != nil && *repoID != "" && (batch.RepositoryID == nil || *repoID != *batch.RepositoryID) {
			purged, err := tx.IsRepositoryPurged(*repoID)
			if err != nil {
				return WatermarkAdvance{}, err
			}
			if purged {
				return WatermarkAdvance{}, ErrSourcePurged
			}
		}

		// Protect in memory BEFORE any serialization or SQLite insert (zero CAS!).
		prot := security.Protect(rec.RawBytes, s.deviceKey)
		if err := security.VerifyRedactionIntegrity(prot.Protected, prot.Spans); err != nil {
			return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
		}
		casRef := CasDigestForProtectedBytes(prot.Protected)

		// Idempotent replay check: if byte range is already behind the watermark,
		// verify existing record's cas_ref matches and skip without error.
		if prefixState.Covers(rec.ByteStart, rec.ByteEnd) {
			recIdent := recordIdentityFor(rec)
			obsID, err := model.DeriveSourceObservationID(batch.SourceInstanceID, batch.SourceRevision, recIdent)
			if err != nil {
				return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
			}
			existingCAS, found, err := lookupSourceRecordCAS(tx.Conn(), obsID.String())
			if err != nil {
				return WatermarkAdvance{}, err
			}
			if !found || existingCAS != casRef {
				return WatermarkAdvance{}, fmt.Errorf("%w: replay mismatch at [%d,%d)", ErrStoreCorrupt, rec.ByteStart, rec.ByteEnd)
			}
			adv.SkippedExisting++
			continue
		}

		wm, err := prefixState.Advance(rec.ByteStart, rec.ByteEnd, casRef)
		if err != nil {
			return WatermarkAdvance{}, err
		}
		advancedAny = true

		recIdent := recordIdentityFor(rec)
		obsID, err := model.DeriveSourceObservationID(batch.SourceInstanceID, batch.SourceRevision, recIdent)
		if err != nil {
			return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
		}
		receiptID, err := model.DeriveSourceReceiptID(batch.SourceInstanceID, batch.SourceRevision, recIdent)
		if err != nil {
			return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
		}

		recordedAt := rec.RecordedAtUS
		if recordedAt <= 0 {
			recordedAt = nowUS
		}
		eventTime := rec.EventTimeUS
		if eventTime <= 0 {
			eventTime = recordedAt
		}
		if rec.EventTimeProv != nil {
			if err := model.ValidateTimestampPair(eventTime, recordedAt, rec.EventTimeProv); err != nil {
				// Degrade gracefully to recorded_at_fallback on external timestamp anomaly.
				eventTime = recordedAt
				rec.EventTimeProv = &model.EventTimeProvenance{Kind: model.EventTimeRecordedAtFallback}
			}
		}

		obsRole := rec.ObservationRole
		if obsRole == "" {
			obsRole = model.ObservationRoleOther
		}
		srcRole := rec.SourceRole
		if srcRole == "" {
			srcRole = model.SourceRoleImported
		}
		srcKind := rec.SourceKind
		if srcKind == "" {
			srcKind = model.EvidenceSourceOther
		}

		suppHash := SuppressionRefHashForObservation(obsID.String())

		// Surface extraction (only when eligible & not unsupported).
		var (
			surfaceText     *string
			surfaceSpanHash *string
			surfaceSeq      *int64
			surfaceJSON     *string
			sanitized       bool
		)
		if rec.SurfaceEligible && !rec.Unsupported {
			surfBytes := prot.Protected
			if rec.SurfaceSanitizer != nil {
				surfBytes, sanitized = rec.SurfaceSanitizer(prot.Protected, model.MaxEvidenceSurfaceBytes)
			} else if len(surfBytes) > model.MaxEvidenceSurfaceBytes {
				surfBytes = nil
			}
			if len(surfBytes) > 0 && len(surfBytes) <= model.MaxEvidenceSurfaceBytes && utf8.Valid(surfBytes) {
				text := string(surfBytes)
				if spanDigest, err := model.DeriveEvidenceSpanHash(obsID, CanonicalizationVersion, text); err == nil {
					spanHex := hex.EncodeToString(spanDigest[:])
					seqVal := tx.Seq()
					surfObj := model.EvidenceSurface{
						SourceObservationRef:    obsID,
						CanonicalizationVersion: CanonicalizationVersion,
						ProjectionGeneration:    uint64(seqVal),
						ContentTrust:            contentTrustForRole(srcRole),
						InstructionAuthority:    model.InstructionAuthorityNone,
						SourceSequence:          uint64(rec.ByteEnd),
						CaptureCompleteness:     model.CaptureCompletenessComplete,
						EventTimeUS:             eventTime,
						RecordedAtUS:            recordedAt,
						SpanHash:                spanHex,
						ProtectedText:           text,
					}
					if rawSurf, err := json.Marshal(surfObj); err == nil {
						sJSON := string(rawSurf)
						surfaceText = &text
						surfaceSpanHash = &spanHex
						surfaceSeq = &seqVal
						surfaceJSON = &sJSON
					}
				}
			}
		}

		// Omit protected_presentation whenever surface sanitization stripped content
		// (matching capture.rs:644-649).
		var presentation *model.ProtectedPresentation
		if !sanitized {
			pres := toModelPresentation(security.BuildProtectedPresentation(
				prot.Protected,
				s.inlinePayloadBytes,
				s.previewBytes,
			))
			presentation = &pres
		}

		receiptJSON, err := marshalReceiptJSON(
			receiptID.String(),
			batch.SourceInstanceID,
			batch.SourceRevision,
			recIdent,
			rec,
			casRef,
			prot,
			eventTime,
			recordedAt,
			presentation,
		)
		if err != nil {
			return WatermarkAdvance{}, err
		}
		obsJSON, err := marshalObservationJSON(
			obsID.String(),
			receiptID.String(),
			batch.SourceInstanceID,
			batch.SourceRevision,
			rec,
			obsRole,
			srcRole,
			srcKind,
			eventTime,
			recordedAt,
			repoID,
			wtID,
			taskID,
		)
		if err != nil {
			return WatermarkAdvance{}, err
		}

		byteStart := rec.ByteStart
		byteEnd := rec.ByteEnd
		sr := store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      receiptID.String(),
			SourceInstanceID:     batch.SourceInstanceID,
			SourceRevision:       batch.SourceRevision,
			SourceRecordIdentity: recIdent,
			SourceSessionRef:     rec.SourceSessionRef,
			SourceKind:           string(srcKind),
			ObservationRole:      string(obsRole),
			ArchiveMode:          ArchiveModeExternalIndexed,
			SourceSequence:       rec.ByteEnd,
			ByteStart:            &byteStart,
			ByteEnd:              &byteEnd,
			CasRef:               casRef,
			ProtectedLength:      int64(len(prot.Protected)),
			OriginalLength:       prot.RawLength,
			EventTimeUS:          eventTime,
			RecordedAtUS:         recordedAt,
			RepositoryID:         repoID,
			WorktreeID:           wtID,
			TaskID:               taskID,
			HasUnsupportedClass:  rec.Unsupported,
			HasLifecycle:         rec.HasLifecycle,
			IsWeakSessionImport:  rec.IsWeakSessionImport,
			SurfaceText:          surfaceText,
			SurfaceSpanHash:      surfaceSpanHash,
			SuppressionRefHash:   &suppHash,
			SurfaceSeq:           surfaceSeq,
			UpdatedSeq:           tx.Seq(),
			ReceiptJSON:          receiptJSON,
			ObservationJSON:      obsJSON,
			SurfaceJSON:          surfaceJSON,
		}
		if err := tx.UpsertSourceRecord(sr); err != nil {
			return WatermarkAdvance{}, err
		}
		adv.InsertedRecords++

		if surfaceText != nil {
			candID := obsID.String()
			srcRef := rec.SourceSessionRef
			skStr := string(srcKind)
			okStr := "evidence_surface"
			curStr := "current"
			lifeStr := "active"
			srStr := string(srcRole)
			ctStr := string(contentTrustForRole(srcRole))
			compStr := string(model.CaptureCompletenessComplete)
			timeDom := "recorded_at"
			if rec.EventTimeProv != nil && rec.EventTimeProv.Kind == model.EventTimeSourceTimestamp {
				timeDom = "source_timestamp"
			}
			doc := store.SearchDoc{
				DocID:                 "surf:" + obsID.String(),
				RowVariant:            "evidence_surface",
				CandidateID:           &candID,
				SourceRef:             &srcRef,
				SourceKind:            &skStr,
				ObjectKind:            &okStr,
				Currentness:           &curStr,
				Lifecycle:             &lifeStr,
				InstructionAuthority:  string(model.InstructionAuthorityNone),
				SourceRole:            &srStr,
				ContentTrust:          &ctStr,
				CaptureCompleteness:   &compStr,
				TaskID:                taskID,
				RepositoryID:          repoID,
				WorktreeID:            wtID,
				EventTimeUS:           eventTime,
				RecordedAtUS:          recordedAt,
				SourceSequence:        rec.ByteEnd,
				TimeDomain:            timeDom,
				RetrievalCompleteness: "complete",
				SuppressionRefHash:    &suppHash,
				Text:                  *surfaceText,
				UpdatedSeq:            tx.Seq(),
			}
			if _, err := tx.UpsertSearchDoc(doc); err != nil {
				return WatermarkAdvance{}, err
			}
			adv.InsertedSearchDocs++
		}

		if rec.ToolCallID != "" && (obsRole == model.ObservationRoleIntent || obsRole == model.ObservationRoleResult) {
			paired, err := pairToolCallBinding(
				tx,
				rec.ToolNamespace,
				rec.ToolCallID,
				rec.ToolName,
				obsRole,
				obsID.String(),
				rec.SourceSessionRef,
				batch.SourceInstanceID,
				repoID,
				wtID,
				taskID,
				rec.EpisodeID,
				recordedAt,
			)
			if err != nil {
				return WatermarkAdvance{}, err
			}
			if paired {
				adv.PairedBindings++
			}
		}

		adv.Watermark = wm
		adv.LastSequence = wm.SourceSequence
	}

	if advancedAny {
		wm := prefixState.Watermark(tx.Seq())
		if err := tx.UpsertSourceWatermark(wm); err != nil {
			return WatermarkAdvance{}, err
		}
		adv.Watermark = wm
		adv.LastSequence = wm.SourceSequence
	} else {
		wm := prefixState.Watermark(0)
		adv.Watermark = wm
		adv.LastSequence = wm.SourceSequence
	}

	return adv, nil
}

// ReadExternalIndexedProtectedBytes reads a byte slice from an external host
// transcript under confinedRoot, redacts secrets in memory, verifies expected
// casRef, and degrades gracefully with ErrExternalSourceUnavailable if the
// external transcript has disappeared or changed on disk (T-24).
func ReadExternalIndexedProtectedBytes(
	ctx context.Context,
	root *security.ConfinedRoot,
	relPath string,
	byteStart int64,
	byteEnd int64,
	expectedCasRef string,
	maxBytes int64,
	deviceKey *security.DeviceKey,
) ([]byte, error) {
	if root == nil || relPath == "" || byteStart < 0 || byteEnd <= byteStart {
		return nil, ErrExternalSourceUnavailable
	}
	rawLen := byteEnd - byteStart
	if maxBytes > 0 && rawLen > maxBytes+1 {
		return nil, ErrExternalSliceLimit
	}
	id, err := root.ProbeRegularFile(ctx, relPath)
	if err != nil || id == nil || byteEnd > id.Size {
		return nil, ErrExternalSourceUnavailable
	}
	chunk, err := root.ReadRangeAt(ctx, relPath, byteStart, int(rawLen), *id)
	if err != nil || int64(len(chunk)) != rawLen {
		return nil, ErrExternalSourceUnavailable
	}
	rawLine := bytes.TrimSuffix(chunk, []byte{'\n'})
	prot := security.Protect(rawLine, deviceKey)
	if err := security.VerifyRedactionIntegrity(prot.Protected, prot.Spans); err != nil {
		return nil, ErrExternalSourceUnavailable
	}
	if maxBytes > 0 && int64(len(prot.Protected)) > maxBytes {
		return nil, ErrExternalSliceLimit
	}
	if expectedCasRef != "" && CasDigestForProtectedBytes(prot.Protected) != expectedCasRef {
		return nil, ErrExternalSourceUnavailable
	}
	if err := root.Revalidate(); err != nil {
		return nil, ErrExternalSourceUnavailable
	}
	return prot.Protected, nil
}

// LoadSourceWatermark fetches one (source_instance_id, source_revision) row,
// returning (nil, nil) if absent.
func LoadSourceWatermark(conn *sqlite3.Conn, sourceInstanceID, sourceRevision string) (*store.SourceWatermark, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_instance_id, source_revision, previous_revision, revision_mode,
		       admission_seq, source_sequence, confirmed_prefix_digest,
		       earlier_fence_byte, earlier_through_byte, earlier_prefix_digest, updated_seq
		FROM source_watermarks
		WHERE source_instance_id = ? AND source_revision = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceInstanceID)
	stmt.BindText(2, sourceRevision)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	wm := store.SourceWatermark{
		SourceInstanceID:      stmt.ColumnText(0),
		SourceRevision:        stmt.ColumnText(1),
		PreviousRevision:      colNullText(stmt, 2),
		RevisionMode:          stmt.ColumnText(3),
		AdmissionSeq:          stmt.ColumnInt64(4),
		SourceSequence:        stmt.ColumnInt64(5),
		ConfirmedPrefixDigest: colNullText(stmt, 6),
		EarlierFenceByte:      colNullInt64(stmt, 7),
		EarlierThroughByte:    colNullInt64(stmt, 8),
		EarlierPrefixDigest:   colNullText(stmt, 9),
		UpdatedSeq:            stmt.ColumnInt64(10),
	}
	return &wm, nil
}

func lookupSourceRecordCAS(conn *sqlite3.Conn, obsID string) (string, bool, error) {
	stmt, _, err := conn.Prepare(`SELECT cas_ref FROM source_records WHERE source_observation_id = ?`)
	if err != nil {
		return "", false, err
	}
	defer stmt.Close()
	stmt.BindText(1, obsID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	return stmt.ColumnText(0), true, nil
}

func recordIdentityFor(rec ExternalRecord) string {
	if rec.RecordIdentity != "" {
		return rec.RecordIdentity
	}
	return fmt.Sprintf("bytes:%d-%d", rec.ByteStart, rec.ByteEnd)
}

func contentTrustForRole(role model.SourceRole) model.ContentTrust {
	switch role {
	case model.SourceRoleUser:
		return model.ContentTrustUserStatement
	case model.SourceRoleAssistant:
		return model.ContentTrustAgentClaim
	case model.SourceRoleTool, model.SourceRoleHost:
		return model.ContentTrustObserved
	default:
		return model.ContentTrustImportedClaim
	}
}

func toModelPresentation(p security.ProtectedPresentation) model.ProtectedPresentation {
	switch p.Kind {
	case security.PresentationInline:
		return model.ProtectedPresentation{Kind: model.PresentationInline, Text: p.Text}
	case security.PresentationPreview:
		return model.ProtectedPresentation{Kind: model.PresentationPreview, Text: p.Text}
	default:
		reason := string(p.UnavailableReason)
		if reason == "" {
			reason = string(security.PresentationReasonNonText)
		}
		return model.ProtectedPresentation{Kind: model.PresentationUnavailable, Reason: reason}
	}
}

func marshalReceiptJSON(
	receiptID string,
	sourceInstanceID string,
	sourceRevision string,
	recordIdentity string,
	rec ExternalRecord,
	casRef string,
	prot security.ProtectResult,
	eventTimeUS int64,
	recordedAtUS int64,
	presentation *model.ProtectedPresentation,
) (string, error) {
	type receiptDoc struct {
		SourceReceiptID       string                       `json:"source_receipt_id"`
		SourceInstanceID      string                       `json:"source_instance_id"`
		SourceRevision        string                       `json:"source_revision"`
		SourceRecordIdentity  string                       `json:"source_record_identity"`
		SourceSessionRef      string                       `json:"source_session_ref"`
		SourceFormat          string                       `json:"source_format,omitempty"`
		ArchiveMode           string                       `json:"archive_mode"`
		ByteStart             int64                        `json:"byte_start"`
		ByteEnd               int64                        `json:"byte_end"`
		CasRef                string                       `json:"cas_ref"`
		OriginalLength        int64                        `json:"original_length"`
		ProtectedLength       int64                        `json:"protected_length"`
		RedactionCount        int                          `json:"redaction_count"`
		DetectorRevision      uint32                       `json:"detector_revision"`
		RedactionRevision     uint32                       `json:"redaction_revision"`
		EventTimeUS           int64                        `json:"event_time_us"`
		RecordedAtUS          int64                        `json:"recorded_at_us"`
		EventTimeProvenance   *model.EventTimeProvenance   `json:"event_time_provenance,omitempty"`
		ProtectedPresentation *model.ProtectedPresentation `json:"protected_presentation,omitempty"`
	}
	b, err := json.Marshal(receiptDoc{
		SourceReceiptID:       receiptID,
		SourceInstanceID:      sourceInstanceID,
		SourceRevision:        sourceRevision,
		SourceRecordIdentity:  recordIdentity,
		SourceSessionRef:      rec.SourceSessionRef,
		SourceFormat:          rec.SourceFormat,
		ArchiveMode:           ArchiveModeExternalIndexed,
		ByteStart:             rec.ByteStart,
		ByteEnd:               rec.ByteEnd,
		CasRef:                casRef,
		OriginalLength:        prot.RawLength,
		ProtectedLength:       int64(len(prot.Protected)),
		RedactionCount:        len(prot.Spans),
		DetectorRevision:      prot.DetectorRevision,
		RedactionRevision:     prot.RedactionRevision,
		EventTimeUS:           eventTimeUS,
		RecordedAtUS:          recordedAtUS,
		EventTimeProvenance:   rec.EventTimeProv,
		ProtectedPresentation: presentation,
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func marshalObservationJSON(
	obsID string,
	receiptID string,
	sourceInstanceID string,
	sourceRevision string,
	rec ExternalRecord,
	obsRole model.ObservationRole,
	srcRole model.SourceRole,
	srcKind model.EvidenceSourceKind,
	eventTimeUS int64,
	recordedAtUS int64,
	repoID *string,
	wtID *string,
	taskID *string,
) (string, error) {
	type obsDoc struct {
		SourceObservationID string                   `json:"source_observation_id"`
		SourceReceiptID     string                   `json:"source_receipt_id"`
		SourceInstanceID    string                   `json:"source_instance_id"`
		SourceRevision      string                   `json:"source_revision"`
		SourceSessionRef    string                   `json:"source_session_ref"`
		SourceKind          model.EvidenceSourceKind `json:"source_kind"`
		ObservationRole     model.ObservationRole    `json:"observation_role"`
		SourceRole          model.SourceRole         `json:"source_role"`
		Unsupported         bool                     `json:"unsupported,omitempty"`
		UnsupportedReason   string                   `json:"unsupported_reason,omitempty"`
		HasLifecycle        bool                     `json:"has_lifecycle,omitempty"`
		ToolCallID          string                   `json:"tool_call_id,omitempty"`
		ToolName            string                   `json:"tool_name,omitempty"`
		RepositoryID        *string                  `json:"repository_id,omitempty"`
		WorktreeID          *string                  `json:"worktree_id,omitempty"`
		TaskID              *string                  `json:"task_id,omitempty"`
		EventTimeUS         int64                    `json:"event_time_us"`
		RecordedAtUS        int64                    `json:"recorded_at_us"`
	}
	b, err := json.Marshal(obsDoc{
		SourceObservationID: obsID,
		SourceReceiptID:     receiptID,
		SourceInstanceID:    sourceInstanceID,
		SourceRevision:      sourceRevision,
		SourceSessionRef:    rec.SourceSessionRef,
		SourceKind:          srcKind,
		ObservationRole:     obsRole,
		SourceRole:          srcRole,
		Unsupported:         rec.Unsupported,
		UnsupportedReason:   rec.UnsupportedReason,
		HasLifecycle:        rec.HasLifecycle,
		ToolCallID:          rec.ToolCallID,
		ToolName:            rec.ToolName,
		RepositoryID:        repoID,
		WorktreeID:          wtID,
		TaskID:              taskID,
		EventTimeUS:         eventTimeUS,
		RecordedAtUS:        recordedAtUS,
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func colNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func colNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

// IsPurgeError reports whether err indicates a permanently purged repository.
func IsPurgeError(err error) bool {
	return errors.Is(err, ErrSourcePurged)
}
