// Package importer implements EverTrace Go v2 host session catalog syncing,
// auto-tracking, reversible source_missing deletion propagation, incremental
// atomic SQLite session importing (<= 200 rows/tx), admin queue/revoke, and
// protect-before-parse finite capability inventory scanning.
package importer

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/config"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

const (
	// Batch & budget constants aligned with Rust engine & Step 0 finding #451.
	ImportBatchMaxRows            = ingest.MaxBatchRows // <= 200 rows/tx!
	MaxRecordBytes                = 64 * 1024
	ChunkReadBytes                = 64 * 1024
	DefaultImportCheckpointItems  = 16
	DefaultImportCheckpointBytes  = 256 * 1024
	DefaultImportCheckpointWall   = 250 * time.Millisecond
	DefaultImportLeaseTTL         = 5 * time.Second
	DefaultMaxBodyImportMiBPerRun = 256

	PendingFreshTTL         = 600 * time.Second
	MaxPendingFreshSessions = 64

	MaxLiveTailProbes        = 64
	TailScanChunkBytes       = 64 * 1024
	MaxActiveRefreshSessions = 64
	ActiveRefreshBudget      = 250 * time.Millisecond

	MaxMissingScanSessions   = 256
	MaxMissingEmitPerRefresh = 64

	MaxWorkspaceLocationCache     = 256
	MaxRepositoryReadRestrictions = 32

	MaxAdminBatchSources = 16
	AdminBatchDeadline   = 2 * time.Second

	MaxOversizedPiRecordBytes int64 = 16 * 1024 * 1024
	MaxEOFOversizedScans            = 64
	OversizedTailAnchorBytes        = 64

	MaxForkParentScanBytes int64 = 8 * 1024 * 1024
	MaxForkParentEntryIDs        = 16_384
	MaxPiForkCacheEntries        = 128

	AgyLockRetryInterval = 15 * time.Millisecond

	InventoryQuantumDuration = 250 * time.Millisecond
	InventoryQuantumItems    = 16
	InventoryMaxItems        = 4096
	InventoryMaxBytes        = 2 * 1024 * 1024
	InventoryMaxWallTime     = 3000 * time.Millisecond
	InventoryMaxSkillDepth   = 6
	InventoryMaxDescBytes    = 4096

	SessionMetadataParserVersion = 1
	JobKindSessionImport         = "session_import_v1"
	JobKindInventory             = "capability_inventory_v1"
	SessionImportAlgoRev         = "session_import_v2"
)

// Session body states (sessions.body_state).
const (
	BodyStateNotImported            = "not_imported"
	BodyStateQueued                 = "queued"
	BodyStateImporting              = "importing"
	BodyStatePartial                = "partial"
	BodyStateImported               = "imported"
	BodyStateSourceReplaced         = "source_replaced"
	BodyStateFailed                 = "failed"
	BodyStateBlockedUnapproved      = "blocked_unapproved"
	BodyStateBlockedUntrusted       = "blocked_untrusted"
	BodyStateBlockedScopeUnresolved = "blocked_scope_unresolved"
)

// Session metadata states (sessions.metadata_state).
const (
	MetadataStateIndexed = "indexed"
	MetadataStatePartial = "partial"
)

// Session access decisions (sessions.access_decision).
const (
	AccessDecisionApproved = "approved"
	AccessDecisionRevoked  = "revoked"
)

// Session workspace resolution kinds (sessions.workspace_resolution_kind).
const (
	WorkspaceResolutionRepository    = "repository"
	WorkspaceResolutionNonRepository = "non_repository"
	WorkspaceResolutionAmbiguous     = "ambiguous"
	WorkspaceResolutionUnavailable   = "unavailable"
)

var (
	ErrUnavailable    = errors.New("importer: authority, root, or scope unavailable")
	ErrBusy           = errors.New("importer: scan or operation already in progress")
	ErrInvalidCommand = errors.New("importer: invalid request or parameters")
	ErrStaleFrontier  = errors.New("importer: session rejected or frontier changed")
	ErrUnsupported    = errors.New("importer: unsupported transcript format or record")
	ErrChanged        = errors.New("importer: source file replaced or changed during read")
	ErrBudget         = errors.New("importer: work budget exhausted")
	ErrCorrupt        = errors.New("importer: store or catalog state corrupt")
	ErrConflict       = errors.New("importer: idempotency conflict")
)

// Layer 3 core service interfaces (matching 02_security_hosts_and_import.md §5.1).

// CatalogSyncer manages hook-driven live registration, full catalog scans,
// fast active polling, subagent suppression, and reversible source_missing sync.
type CatalogSyncer interface {
	ObserveSource(ctx context.Context, req ObserveSourceReq) (ObserveSourceResult, error)
	Refresh(ctx context.Context) (RefreshStats, error)
	RefreshActive(ctx context.Context) (RefreshStats, error)
}

// SessionImporter processes queued session_import_v1 jobs atomically.
type SessionImporter interface {
	ProcessQueuedOnce(ctx context.Context, limit int) (int, error)
	HasRunnableJob(ctx context.Context) (bool, error)
}

// AdminService handles idempotent manual QueueImport and RevokeAccess actions.
type AdminService interface {
	QueueImport(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error)
	RevokeAccess(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error)
}

// InventoryScanner discovers host customization assets with redaction before
// frontmatter parsing and verifies snapshot freshness via .git (dev, ino) proofs.
type InventoryScanner interface {
	ScanQuantum(ctx context.Context, req InventoryScanReq) (InventoryScanResult, error)
	IsSnapshotCurrent(ctx context.Context, snapshotID string) (bool, error)
}

// CatalogRootState indicates the health/readiness of a declared session root.
type CatalogRootState string

const (
	RootStateReady        CatalogRootState = "ready"
	RootStateUnavailable  CatalogRootState = "unavailable"
	RootStateHashChanged  CatalogRootState = "hash_changed"
	RootStateCanaryFailed CatalogRootState = "canary_failed"
	RootStateMissing      CatalogRootState = "missing"
)

// CatalogRoot declares one configured host session directory root.
type CatalogRoot struct {
	HostKind    adapter.HostKind
	RootPath    string
	State       CatalogRootState
	ExpectedDev uint64
	ExpectedIno uint64
}

// AgyRootCheckOutcome classifies AGY summary DB root/child verification.
type AgyRootCheckOutcome uint8

const (
	AgyCheckRoot AgyRootCheckOutcome = iota + 1
	AgyCheckChild
	AgyCheckReadError
)

// AgyRootChecker verifies whether an AGY conversation is a root or child
// session in `<brain_root>/../conversation_summaries.db`.
type AgyRootChecker func(ctx context.Context, brainRoot, sessionID string) AgyRootCheckOutcome

// ProspectiveOrigin captures active auto-tracking origin state in metadata_json.
type ProspectiveOrigin struct {
	SnapshotRef *string `json:"snapshot_ref,omitempty"`
	ObservedEnd int64   `json:"observed_end"`
	RecordStart *int64  `json:"record_start,omitempty"`
	Closed      bool    `json:"closed"`
}

// SessionMetadataBlob is persisted in sessions.metadata_json.
type SessionMetadataBlob struct {
	ParserVersion              int                `json:"parser_version"`
	RootDir                    string             `json:"root_dir,omitempty"`
	ProspectiveOrigin          *ProspectiveOrigin `json:"prospective_origin,omitempty"`
	RepositoryReadRestrictions []string           `json:"repository_read_restrictions,omitempty"`
	GitCommitHash              string             `json:"git_commit_hash,omitempty"`
	GitBranch                  string             `json:"git_branch,omitempty"`
	GitRepositoryURL           string             `json:"git_repository_url,omitempty"`
	ParentSession              string             `json:"parent_session,omitempty"`
	HasParentSession           bool               `json:"has_parent_session,omitempty"`
	BodyStateReason            string             `json:"body_state_reason,omitempty"`
}

func decodeSessionMetadata(raw string) SessionMetadataBlob {
	var b SessionMetadataBlob
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &b)
	}
	if b.ParserVersion == 0 {
		b.ParserVersion = SessionMetadataParserVersion
	}
	return b
}

func encodeSessionMetadata(b SessionMetadataBlob) string {
	if b.ParserVersion == 0 {
		b.ParserVersion = SessionMetadataParserVersion
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return `{"parser_version":1}`
	}
	return string(raw)
}

// ObserveSourceReq is passed by host hooks (ObserveSessionSource UDS RPC) to
// register or wake a live session transcript.
type ObserveSourceReq struct {
	HostKind         adapter.HostKind
	SessionID        string
	TranscriptPath   string
	Cwd              string
	HasParentSession bool
	AllowPending     bool
}

// ObserveStatus classifies the outcome of ObserveSource.
type ObserveStatus string

const (
	ObserveTracked      ObserveStatus = "tracked"
	ObservePendingFresh ObserveStatus = "pending_fresh"
	ObservePassive      ObserveStatus = "passive"
	ObserveShortCircuit ObserveStatus = "short_circuit"
	ObserveRejected     ObserveStatus = "rejected"
)

// ObserveSourceResult reports the result of ObserveSource.
type ObserveSourceResult struct {
	Status          ObserveStatus
	SourceKey       string
	Queued          bool
	ObservedPassive bool
	WorkspaceKind   string
	BodyState       string
}

// RefreshStats summarizes one Refresh or RefreshActive pass.
type RefreshStats struct {
	Skipped         bool
	Scanned         int
	Updated         int
	Queued          int
	MarkedMissing   int
	RestoredMissing int
	Conflicts       int
	Recovered       int
	Exhausted       bool
}

// AdminBatchStatus classifies an AdminService batch outcome.
type AdminBatchStatus string

const (
	AdminStatusQueued  AdminBatchStatus = "queued"
	AdminStatusRevoked AdminBatchStatus = "revoked"
	AdminStatusNoDelta AdminBatchStatus = "no_delta"
	AdminStatusPartial AdminBatchStatus = "partial"
)

// AdminBatchResult reports the idempotent result of QueueImport / RevokeAccess.
type AdminBatchResult struct {
	Status      AdminBatchStatus `json:"status"`
	Changed     []string         `json:"changed"`
	Unavailable []string         `json:"unavailable"`
	Remaining   []string         `json:"remaining"`
	Replayed    bool             `json:"replayed,omitempty"`
}

type importerLiveConfig struct {
	policy     config.SessionImportConfig
	configHash [32]byte
}

func cloneSessionImportConfig(src config.SessionImportConfig) config.SessionImportConfig {
	out := src
	out.IncludePaths = slices.Clone(src.IncludePaths)
	out.ExcludePaths = slices.Clone(src.ExcludePaths)
	return out
}

// Dependencies bundles shared runtime dependencies for importer services.
type Dependencies struct {
	Store         *store.Store
	DeviceKey     *security.DeviceKey
	Ingest        *ingest.Service
	Authority     *repo.ReadAuthority
	GitProbe      repo.GitProbe
	Policy        config.SessionImportConfig
	ConfigHash    [32]byte
	Adapters      map[adapter.HostKind]adapter.HostAdapter
	RootsProvider func() []CatalogRoot
	AgyRootCheck  AgyRootChecker
	Clock         func() time.Time
	HomeDir       string

	liveCfg atomic.Pointer[importerLiveConfig]
}

// UpdateLiveConfig atomically updates the hot-reloaded session import policy and
// effective config hash without mutating the startup Policy/ConfigHash fields.
func (d *Dependencies) UpdateLiveConfig(policy config.SessionImportConfig, configHash [32]byte) {
	if d == nil {
		return
	}
	d.liveCfg.Store(&importerLiveConfig{
		policy:     cloneSessionImportConfig(policy),
		configHash: configHash,
	})
}

func (d *Dependencies) livePolicy() config.SessionImportConfig {
	if d == nil {
		return config.SessionImportConfig{}
	}
	if snap := d.liveCfg.Load(); snap != nil {
		return snap.policy
	}
	return d.Policy
}

func (d *Dependencies) liveConfigHash() [32]byte {
	if d == nil {
		return [32]byte{}
	}
	if snap := d.liveCfg.Load(); snap != nil {
		return snap.configHash
	}
	return d.ConfigHash
}

// LivePolicy returns a cloned snapshot of the active session import policy.
func (d *Dependencies) LivePolicy() config.SessionImportConfig {
	return cloneSessionImportConfig(d.livePolicy())
}

// LiveConfigHash returns the active effective config hash stamped onto jobs.
func (d *Dependencies) LiveConfigHash() [32]byte {
	return d.liveConfigHash()
}

func (d *Dependencies) now() time.Time {
	if d != nil && d.Clock != nil {
		return d.Clock()
	}
	return time.Now()
}

func (d *Dependencies) nowUS() int64 {
	return d.now().UnixMicro()
}

func (d *Dependencies) gitProbe() repo.GitProbe {
	if d != nil && d.GitProbe != nil {
		return d.GitProbe
	}
	return repo.DefaultGitProbe{}
}

func (d *Dependencies) adapterForFormat(sourceFormat string) adapter.HostAdapter {
	if d == nil {
		return nil
	}
	for _, a := range d.Adapters {
		if a != nil && a.SourceFormat() == sourceFormat {
			return a
		}
	}
	return nil
}

func (d *Dependencies) adapterForKind(kind adapter.HostKind) adapter.HostAdapter {
	if d == nil {
		return nil
	}
	return d.Adapters[kind]
}

func (d *Dependencies) hostKindForFormat(sourceFormat string) (adapter.HostKind, bool) {
	if a := d.adapterForFormat(sourceFormat); a != nil {
		return a.Kind(), true
	}
	return hostKindForFormat(sourceFormat)
}

func (d *Dependencies) isAgySourceFormat(sourceFormat string) bool {
	kind, ok := d.hostKindForFormat(sourceFormat)
	return ok && kind == adapter.HostAgy
}

func hostKindForFormat(sourceFormat string) (adapter.HostKind, bool) {
	switch sourceFormat {
	case "codex_rollout_jsonl_v1":
		return adapter.HostCodex, true
	case "pi_session_jsonl_v1":
		return adapter.HostPi, true
	case "agy_transcript_jsonl_v1":
		return adapter.HostAgy, true
	default:
		return "", false
	}
}

func evidenceSourceKindForHost(kind adapter.HostKind) model.EvidenceSourceKind {
	switch kind {
	case adapter.HostCodex:
		return model.EvidenceSourceCodexSessionJSONL
	case adapter.HostPi:
		return model.EvidenceSourcePiSessionJSONL
	case adapter.HostAgy:
		return model.EvidenceSourceAgySessionJSONL
	default:
		return model.EvidenceSourceOther
	}
}

func identityMtimeUS(id security.FileIdentity) int64 {
	return id.MtimeSec*1_000_000 + id.MtimeNsec/1_000
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func boolPtr(b bool) *bool {
	return &b
}

func int64Ptr(v int64) *int64 {
	return &v
}

// evictOldestIfFull evicts the single entry with the earliest timestamp when m
// is at or above maxEntries and incoming is not already present.
func evictOldestIfFull[K comparable, V any](
	m map[K]V,
	maxEntries int,
	incoming K,
	ts func(V) time.Time,
) {
	if _, exists := m[incoming]; exists || len(m) < maxEntries {
		return
	}
	var (
		oldestKey K
		oldestAt  time.Time
		first     = true
	)
	for k, v := range m {
		t := ts(v)
		if first || t.Before(oldestAt) {
			oldestKey = k
			oldestAt = t
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}
