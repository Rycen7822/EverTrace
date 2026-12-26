package ingest

import (
	"errors"

	"evertrace/core/model"
	"evertrace/storage/store"
)

const (
	MaxBatchRows = 200

	ConfirmedPrefixTag = "session_import_confirmed_prefix"

	CanonicalizationVersion uint32 = 1

	ArchiveModeExternalIndexed = "external_indexed"
	ArchiveModeExact           = "exact"
	ArchiveModeRedacted        = "redacted"

	DefaultInlinePayloadBytes = 32 * 1024
	DefaultPreviewBytes       = 8 * 1024
)

var (
	ErrInvalidRecord = errors.New("ingest: invalid record or batch parameters")
	ErrBatchTooLarge = errors.New("ingest: batch exceeds 200 rows/tx limit")
	ErrStoreCorrupt  = errors.New("ingest: watermark or confirmed prefix chain corrupt")
	ErrSourcePurged  = errors.New("ingest: repository scope has been permanently purged")
)

type ExternalRecord struct {
	SourceSessionRef    string
	SourceKind          model.EvidenceSourceKind
	SourceFormat        string
	RecordIdentity      string
	ObservationRole     model.ObservationRole
	SourceRole          model.SourceRole
	RawBytes            []byte
	ByteStart           int64
	ByteEnd             int64
	EventTimeUS         int64
	EventTimeProv       *model.EventTimeProvenance
	RecordedAtUS        int64
	SurfaceEligible     bool
	SurfaceSanitizer    func(protected []byte, maxBytes int) ([]byte, bool)
	Unsupported         bool
	UnsupportedReason   string
	HasLifecycle        bool
	IsWeakSessionImport bool

	ToolCallID      string
	ToolName        string
	ToolNamespace   string
	ExecutionLaneID string
	EpisodeID       *string

	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
}

type ExternalBatch struct {
	SourceInstanceID string
	SourceRevision   string
	PreviousRevision *string
	RevisionMode     string // "append" | "replacement"
	OriginFence      *int64
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	Records          []ExternalRecord
}

type WatermarkAdvance struct {
	Watermark          store.SourceWatermark
	InsertedRecords    int
	SkippedExisting    int
	PairedBindings     int
	InsertedSearchDocs int
	LastSequence       int64
}
