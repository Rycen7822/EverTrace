package ingest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"

	"github.com/ncruces/go-sqlite3"
)

type Option func(*Service)

func WithClock(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.clock = fn
		}
	}
}

type Service struct {
	store     *store.Store
	deviceKey *security.DeviceKey
	clock     func() time.Time
}

func NewService(st *store.Store, deviceKey *security.DeviceKey, opts ...Option) *Service {
	s := &Service{
		store:     st,
		deviceKey: deviceKey,
		clock:     time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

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

	existingWM, err := LoadSourceWatermark(tx.Conn(), batch.SourceInstanceID, batch.SourceRevision)
	if err != nil {
		return WatermarkAdvance{}, err
	}
	if len(batch.Records) == 0 {
		if existingWM != nil {
			return WatermarkAdvance{Watermark: *existingWM, LastSequence: existingWM.SourceSequence}, nil
		}
		return WatermarkAdvance{}, nil
	}

	if err := checkRepoNotPurged(tx, batch.RepositoryID); err != nil {
		return WatermarkAdvance{}, err
	}

	wmState, err := newWatermarkState(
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

	var (
		adv         WatermarkAdvance
		nowUS       = s.clock().UnixMicro()
		advancedAny bool
	)

	for _, rec := range batch.Records {
		if ctx != nil && ctx.Err() != nil {
			return WatermarkAdvance{}, ctx.Err()
		}
		if rec.ByteStart < 0 || rec.ByteEnd <= rec.ByteStart {
			return WatermarkAdvance{}, ErrInvalidRecord
		}
		repoID := coalescePtr(rec.RepositoryID, batch.RepositoryID)
		wtID := coalescePtr(rec.WorktreeID, batch.WorktreeID)
		taskID := coalescePtr(rec.TaskID, batch.TaskID)
		if repoID != nil && *repoID != "" && (batch.RepositoryID == nil || *repoID != *batch.RepositoryID) {
			if err := checkRepoNotPurged(tx, repoID); err != nil {
				return WatermarkAdvance{}, err
			}
		}

		prot := security.Protect(rec.RawBytes, s.deviceKey)
		if err := security.VerifyRedactionIntegrity(prot.Protected, prot.Spans); err != nil {
			return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
		}
		casRef := CasDigestForProtectedBytes(prot.Protected)

		recIdent := recordIdentityFor(rec)
		obsID, err := model.DeriveSourceObservationID(batch.SourceInstanceID, batch.SourceRevision, recIdent)
		if err != nil {
			return WatermarkAdvance{}, fmt.Errorf("%w: %v", ErrInvalidRecord, err)
		}

		if wmState.Covers(rec.ByteStart, rec.ByteEnd) {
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

		wm, err := wmState.Advance(rec.ByteStart, rec.ByteEnd)
		if err != nil {
			return WatermarkAdvance{}, err
		}
		advancedAny = true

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

		var (
			surfaceText     *string
			surfaceSpanHash *string
			surfaceSeq      *int64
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
					surfaceText = &text
					surfaceSpanHash = &spanHex
					surfaceSeq = &seqVal
				}
			}
		}

		var presentation *model.ProtectedPresentation
		if !sanitized {
			pres := toModelPresentation(security.BuildProtectedPresentation(
				prot.Protected,
				DefaultInlinePayloadBytes,
				DefaultPreviewBytes,
			))
			presentation = &pres
		}

		receiptJSON, err := marshalCompactJSON(receiptMeta{
			SourceFormat:          rec.SourceFormat,
			RedactionCount:        len(prot.Spans),
			EventTimeProvenance:   rec.EventTimeProv,
			ProtectedPresentation: presentation,
		})
		if err != nil {
			return WatermarkAdvance{}, err
		}
		obsJSON, err := marshalCompactJSON(obsMeta{
			SourceRole:        srcRole,
			ContentTrust:      contentTrustForRole(srcRole),
			UnsupportedReason: rec.UnsupportedReason,
		})
		if err != nil {
			return WatermarkAdvance{}, err
		}

		byteStart, byteEnd := rec.ByteStart, rec.ByteEnd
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
		}
		if err := tx.UpsertSourceRecord(sr); err != nil {
			return WatermarkAdvance{}, err
		}
		adv.InsertedRecords++

		if surfaceText != nil {
			err := upsertSurfaceSearchDoc(
				tx, obsID.String(), rec, srcKind, srcRole,
				repoID, wtID, taskID, eventTime, recordedAt, suppHash, *surfaceText,
			)
			if err != nil {
				return WatermarkAdvance{}, err
			}
			adv.InsertedSearchDocs++
		}

		adv.Watermark = wm
		adv.LastSequence = wm.SourceSequence
	}

	wm := wmState.Watermark(0)
	if advancedAny {
		wm = wmState.Watermark(tx.Seq())
		if err := tx.UpsertSourceWatermark(wm); err != nil {
			return WatermarkAdvance{}, err
		}
	}
	adv.Watermark = wm
	adv.LastSequence = wm.SourceSequence
	return adv, nil
}

func upsertSurfaceSearchDoc(
	tx *store.Tx,
	obsID string,
	rec ExternalRecord,
	srcKind model.EvidenceSourceKind,
	srcRole model.SourceRole,
	repoID, wtID, taskID *string,
	eventTime, recordedAt int64,
	suppHash, surfaceText string,
) error {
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
	_, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                 "surf:" + obsID,
		RowVariant:            "evidence_surface",
		CandidateID:           &obsID,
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
		Text:                  surfaceText,
		UpdatedSeq:            tx.Seq(),
	})
	return err
}

func checkRepoNotPurged(tx *store.Tx, repoID *string) error {
	if repoID == nil || *repoID == "" {
		return nil
	}
	purged, err := tx.IsRepositoryPurged(*repoID)
	if err != nil {
		return err
	}
	if purged {
		return ErrSourcePurged
	}
	return nil
}

func coalescePtr(a, b *string) *string {
	if a != nil {
		return a
	}
	return b
}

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
		return nil, stmt.Err()
	}
	return &store.SourceWatermark{
		SourceInstanceID:      stmt.ColumnText(0),
		SourceRevision:        stmt.ColumnText(1),
		PreviousRevision:      sqlite.ScanNullText(stmt, 2),
		RevisionMode:          stmt.ColumnText(3),
		AdmissionSeq:          stmt.ColumnInt64(4),
		SourceSequence:        stmt.ColumnInt64(5),
		ConfirmedPrefixDigest: sqlite.ScanNullText(stmt, 6),
		EarlierFenceByte:      sqlite.ScanNullInt64(stmt, 7),
		EarlierThroughByte:    sqlite.ScanNullInt64(stmt, 8),
		EarlierPrefixDigest:   sqlite.ScanNullText(stmt, 9),
		UpdatedSeq:            stmt.ColumnInt64(10),
	}, nil
}

func lookupSourceRecordCAS(conn *sqlite3.Conn, obsID string) (string, bool, error) {
	stmt, _, err := conn.Prepare(`SELECT cas_ref FROM source_records WHERE source_observation_id = ?`)
	if err != nil {
		return "", false, err
	}
	defer stmt.Close()
	stmt.BindText(1, obsID)
	if !stmt.Step() {
		return "", false, stmt.Err()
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

type receiptMeta struct {
	SourceFormat          string                       `json:"source_format,omitempty"`
	RedactionCount        int                          `json:"redaction_count,omitempty"`
	EventTimeProvenance   *model.EventTimeProvenance   `json:"event_time_provenance,omitempty"`
	ProtectedPresentation *model.ProtectedPresentation `json:"protected_presentation,omitempty"`
}

type obsMeta struct {
	SourceRole        model.SourceRole   `json:"source_role,omitempty"`
	ContentTrust      model.ContentTrust `json:"content_trust,omitempty"`
	UnsupportedReason string             `json:"unsupported_reason,omitempty"`
}

func marshalCompactJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func IsPurgeError(err error) bool {
	return errors.Is(err, ErrSourcePurged)
}
