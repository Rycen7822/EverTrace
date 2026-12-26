package recovery

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/klauspost/compress/zstd"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
)

const (
	RecoveryClassifierRevision uint32 = 1

	MaxUntrackedFiles = 128

	DefaultMaxBundleBytes         int64 = 8 << 20
	DefaultMaxUntrackedFileBytes  int64 = 1 << 20
	DefaultMaxUntrackedTotalBytes int64 = 4 << 20
	DefaultCaptureTimeout               = 15 * time.Second

	maxDecompressFactor = 16
	minDecompressCap    = 1 << 20
	gitApplyOutputLimit = 16 << 10
)

var (
	ErrInvalidInput     = errors.New("recovery: invalid input")
	ErrFenceBusy        = errors.New("recovery: worktree mutation fence is busy")
	ErrNotAdmitted      = errors.New("recovery: target worktree or command not admitted")
	ErrProbeFailed      = errors.New("recovery: worktree probe failed")
	ErrProtectionFailed = errors.New("recovery: payload redaction failed")
	ErrBudgetExceeded   = errors.New("recovery: capture budget exceeded")
	ErrDeadlineExpired  = errors.New("recovery: deadline expired")
	ErrStoreFailed      = errors.New("recovery: bundle store operation failed")
	ErrBundleNotFound   = errors.New("recovery: bundle not found")
	ErrBundleCorrupt    = errors.New("recovery: bundle payload is corrupt or exceeds limit")
	ErrPatchRejected    = errors.New("recovery: patch rejected by safety policy")
)

type BundleStatus string

const (
	StatusPending  BundleStatus = "pending"
	StatusComplete BundleStatus = "complete"
	StatusPartial  BundleStatus = "partial"
	StatusRaced    BundleStatus = "raced"
	StatusTimedOut BundleStatus = "timed_out"
	StatusSkipped  BundleStatus = "skipped"
	StatusFailed   BundleStatus = "failed"
)

type OrderingIntegrity string

const (
	OrderingComplete   OrderingIntegrity = "complete"
	OrderingBestEffort OrderingIntegrity = "best_effort"
	OrderingRaced      OrderingIntegrity = "raced"
)

type OmissionReason string

const (
	OmitFileTooLarge           OmissionReason = "file_too_large"
	OmitUntrackedTotalExceeded OmissionReason = "untracked_total_exceeded"
	OmitBundleBudgetExceeded   OmissionReason = "bundle_budget_exceeded"
	OmitTimeBudgetExceeded     OmissionReason = "time_budget_exceeded"
	OmitRegenerableBuildOutput OmissionReason = "regenerable_build_output"
	OmitUnsupportedKind        OmissionReason = "unsupported_kind"
	OmitConcurrentChange       OmissionReason = "concurrent_change"
	OmitUnreadable             OmissionReason = "unreadable"
	OmitSecretRedacted         OmissionReason = "secret_redacted"
	OmitCriticalTrackedMissing OmissionReason = "critical_tracked_state_missing"
	OmitCriticalIndexMissing   OmissionReason = "critical_index_state_missing"
)

type CaptureBudget struct {
	MaxBundleBytes         int64
	MaxUntrackedFileBytes  int64
	MaxUntrackedTotalBytes int64
	MaxUntrackedFiles      int
	Timeout                time.Duration
}

func DefaultCaptureBudget() CaptureBudget {
	return CaptureBudget{
		MaxBundleBytes:         DefaultMaxBundleBytes,
		MaxUntrackedFileBytes:  DefaultMaxUntrackedFileBytes,
		MaxUntrackedTotalBytes: DefaultMaxUntrackedTotalBytes,
		MaxUntrackedFiles:      MaxUntrackedFiles,
		Timeout:                DefaultCaptureTimeout,
	}
}

func ClampRecoveryLimits(rc config.RecoveryConfig) CaptureBudget {
	b := DefaultCaptureBudget()
	if rc.CaptureTimeout.Duration() > 0 {
		b.Timeout = rc.CaptureTimeout.Duration()
	}
	if rc.MaxBundleMiB > 0 {
		b.MaxBundleBytes = int64(rc.MaxBundleMiB) << 20
	}
	if rc.MaxUntrackedFileMiB > 0 {
		b.MaxUntrackedFileBytes = int64(rc.MaxUntrackedFileMiB) << 20
	}
	if rc.MaxUntrackedTotalMiB > 0 {
		b.MaxUntrackedTotalBytes = int64(rc.MaxUntrackedTotalMiB) << 20
	}
	if b.MaxUntrackedTotalBytes > b.MaxBundleBytes {
		b.MaxUntrackedTotalBytes = b.MaxBundleBytes
	}
	if b.MaxUntrackedFileBytes > b.MaxUntrackedTotalBytes {
		b.MaxUntrackedFileBytes = b.MaxUntrackedTotalBytes
	}
	if err := b.Validate(); err != nil {
		return DefaultCaptureBudget()
	}
	return b
}

func (b CaptureBudget) Validate() error {
	if b.MaxBundleBytes <= 0 ||
		b.MaxUntrackedFileBytes <= 0 ||
		b.MaxUntrackedTotalBytes <= 0 ||
		b.MaxUntrackedFileBytes > b.MaxUntrackedTotalBytes ||
		b.MaxUntrackedTotalBytes > b.MaxBundleBytes ||
		b.MaxUntrackedFiles <= 0 ||
		b.Timeout <= 0 {
		return ErrInvalidInput
	}
	return nil
}

type BundleRecord struct {
	BundleID         model.RecoveryBundleID         `json:"bundle_id"`
	RequestID        model.RecoveryCaptureRequestID `json:"request_id"`
	RepositoryID     model.RepositoryID             `json:"repository_id"`
	WorktreeID       model.WorktreeID               `json:"worktree_id"`
	Status           BundleStatus                   `json:"status"`
	FenceFingerprint string                         `json:"fence_fingerprint,omitempty"`
	CreatedAtUs      int64                          `json:"created_at_us"`
	MetadataJSON     string                         `json:"metadata_json"`
	PayloadZstd      []byte                         `json:"-"`
}

type BundleStore interface {
	InsertPending(ctx context.Context, rec BundleRecord) error
	CompleteBundle(ctx context.Context, rec BundleRecord) error
	GetBundle(ctx context.Context, bundleID model.RecoveryBundleID) (BundleRecord, bool, error)
	ReconcilePendingToTimedOut(ctx context.Context, nowUs int64) (int, error)
}

type BundleOmission struct {
	ItemRef     string         `json:"item_ref"`
	Reason      OmissionReason `json:"reason"`
	MetadataRef string         `json:"metadata_ref,omitempty"`
}

type BundleMetadata struct {
	AdapterManifestID string            `json:"adapter_manifest_id,omitempty"`
	DestructiveClass  string            `json:"destructive_class,omitempty"`
	CommandDigest     string            `json:"command_digest,omitempty"`
	OrderingIntegrity OrderingIntegrity `json:"ordering_integrity"`
	CapturedBytes     int64             `json:"captured_bytes"`
	ItemCount         int               `json:"item_count"`
	Omissions         []BundleOmission  `json:"omissions"`
}

type BundleItemKind string

const (
	ItemTrackedDiff   BundleItemKind = "tracked_diff"
	ItemIndexDiff     BundleItemKind = "index_diff"
	ItemUntrackedFile BundleItemKind = "untracked_file"
)

type BundleItem struct {
	ItemRef          string         `json:"item_ref"`
	Kind             BundleItemKind `json:"kind"`
	ProtectedBytes   []byte         `json:"protected_bytes"`
	ProtectedRelPath []byte         `json:"protected_rel_path,omitempty"`
	OriginalLength   int64          `json:"original_length"`
	ProtectedLength  int64          `json:"protected_length"`
	RedactionSpans   int            `json:"redaction_spans"`
	SecretDigest     string         `json:"secret_digest,omitempty"`
	PathRedacted     bool           `json:"path_redacted,omitempty"`
}

type BundlePayload struct {
	Version int          `json:"version"`
	Items   []BundleItem `json:"items"`
}

func EncodePayloadZstd(payload *BundlePayload) ([]byte, error) {
	if payload == nil {
		return nil, ErrInvalidInput
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(raw, make([]byte, 0, len(raw)/2)), nil
}

func DecodePayloadZstd(compressed []byte, maxBytes int64) (*BundlePayload, error) {
	if len(compressed) == 0 || maxBytes <= 0 {
		return nil, ErrBundleCorrupt
	}
	dec, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxMemory(uint64(maxBytes)))
	if err != nil {
		return nil, ErrBundleCorrupt
	}
	defer dec.Close()

	limited := io.LimitReader(dec, maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, ErrBundleCorrupt
	}
	var payload BundlePayload
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Version != 1 {
		return nil, ErrBundleCorrupt
	}
	return &payload, nil
}

func redactItem(
	itemRef string,
	kind BundleItemKind,
	rawBytes []byte,
	rawRelPath []byte,
	key *security.DeviceKey,
) (BundleItem, bool, error) {
	if key == nil {
		return BundleItem{}, false, ErrProtectionFailed
	}
	res := security.Protect(rawBytes, key)
	if err := security.VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
		return BundleItem{}, false, ErrProtectionFailed
	}
	item := BundleItem{
		ItemRef:         itemRef,
		Kind:            kind,
		ProtectedBytes:  res.Protected,
		OriginalLength:  res.RawLength,
		ProtectedLength: int64(len(res.Protected)),
		RedactionSpans:  len(res.Spans),
	}
	redacted := len(res.Spans) > 0
	if len(res.SecretDigest) > 0 {
		item.SecretDigest = hex.EncodeToString(res.SecretDigest)
	}
	if len(rawRelPath) > 0 {
		pathRes := security.Protect(rawRelPath, key)
		if err := security.VerifyRedactionIntegrity(pathRes.Protected, pathRes.Spans); err != nil {
			return BundleItem{}, false, ErrProtectionFailed
		}
		item.ProtectedRelPath = pathRes.Protected
		if len(pathRes.Spans) > 0 {
			item.PathRedacted = true
			redacted = true
		}
	}
	return item, redacted, nil
}
