// Package ingest implements EverTrace Go v2 zero-CAS/Spool ExternalIndexed
// batch ingestion directly into SQLite (strictly <= 200 rows/tx per Step 0
// finding #451), ETC1 confirmed_prefix_digest chains, and tool call/result
// pairing into work_bindings.
package ingest

import (
	"errors"

	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	// MaxBatchRows caps records committed in a single SQLite write transaction.
	// Binding Step 0 finding (#451): <= 200 rows/tx yields 0 SQLITE_BUSY and
	// compact WAL; NEVER batch 500 rows/tx.
	MaxBatchRows = 200

	// ConfirmedPrefixTag is the ETC1 SHA-256 domain tag matching Rust ingest.rs:30.
	ConfirmedPrefixTag = "session_import_confirmed_prefix"

	// CanonicalizationVersion is the evidence surface canonicalization version.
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

// ExternalRecord describes one raw transcript record to protect in memory and
// commit directly to SQLite without touching any filesystem CAS or Spool.
type ExternalRecord struct {
	SourceSessionRef    string
	SourceKind          model.EvidenceSourceKind
	SourceFormat        string
	RecordIdentity      string // e.g. "bytes:<start>-<end>"
	ObservationRole     model.ObservationRole
	SourceRole          model.SourceRole
	RawBytes            []byte // raw unredacted bytes; protected in-memory BEFORE any persistence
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

	// Optional tool call/result pairing metadata for work_bindings.
	ToolCallID      string
	ToolName        string
	ToolNamespace   string
	ExecutionLaneID string
	EpisodeID       *string

	// Optional per-record scope overrides (falls back to batch scope).
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
}

// ExternalBatch groups up to MaxBatchRows (200) contiguous records belonging to
// one (SourceInstanceID, SourceRevision) stream for atomic single-Tx commit.
type ExternalBatch struct {
	SourceInstanceID string
	SourceRevision   string
	PreviousRevision *string
	RevisionMode     string // "append" | "replacement"
	OriginFence      *int64 // optional legacy half-fenced byte boundary
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	Records          []ExternalRecord
}

// WatermarkAdvance reports the atomic outcome of CommitExternalBatch.
type WatermarkAdvance struct {
	Watermark          store.SourceWatermark
	InsertedRecords    int
	SkippedExisting    int
	PairedBindings     int
	InsertedSearchDocs int
	LastSequence       int64
}
