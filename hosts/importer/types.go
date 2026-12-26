package importer

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/ingest"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

const (
	ImportBatchMaxRows            = ingest.MaxBatchRows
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

const (
	MetadataStateIndexed = "indexed"
	MetadataStatePartial = "partial"
)

const (
	AccessDecisionApproved = "approved"
	AccessDecisionRevoked  = "revoked"
)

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

type CatalogSyncer interface {
	ObserveSource(ctx context.Context, req ObserveSourceReq) (ObserveSourceResult, error)
	Refresh(ctx context.Context) (RefreshStats, error)
	RefreshActive(ctx context.Context) (RefreshStats, error)
}

type SessionImporter interface {
	ProcessQueuedOnce(ctx context.Context, limit int) (int, error)
	HasRunnableJob(ctx context.Context) (bool, error)
}

type AdminService interface {
	QueueImport(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error)
	RevokeAccess(ctx context.Context, requestID string, sourceKeys []string) (AdminBatchResult, error)
}

type InventoryScanner interface {
	ScanQuantum(ctx context.Context, req InventoryScanReq) (InventoryScanResult, error)
	IsSnapshotCurrent(ctx context.Context, snapshotID string) (bool, error)
}

type CatalogRootState string

const (
	RootStateReady        CatalogRootState = "ready"
	RootStateUnavailable  CatalogRootState = "unavailable"
	RootStateHashChanged  CatalogRootState = "hash_changed"
	RootStateCanaryFailed CatalogRootState = "canary_failed"
	RootStateMissing      CatalogRootState = "missing"
)

type CatalogRoot struct {
	HostKind    adapter.HostKind
	RootPath    string
	State       CatalogRootState
	ExpectedDev uint64
	ExpectedIno uint64
}

type AgyRootCheckOutcome uint8

const (
	AgyCheckRoot AgyRootCheckOutcome = iota + 1
	AgyCheckChild
	AgyCheckReadError
)

type AgyRootChecker func(ctx context.Context, brainRoot, sessionID string) AgyRootCheckOutcome

type ProspectiveOrigin struct {
	SnapshotRef *string `json:"snapshot_ref,omitempty"`
	ObservedEnd int64   `json:"observed_end"`
	RecordStart *int64  `json:"record_start,omitempty"`
	Closed      bool    `json:"closed"`
}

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

type ObserveSourceReq struct {
	HostKind         adapter.HostKind
	SessionID        string
	TranscriptPath   string
	Cwd              string
	HasParentSession bool
	AllowPending     bool
}

type ObserveStatus string

const (
	ObserveTracked      ObserveStatus = "tracked"
	ObservePendingFresh ObserveStatus = "pending_fresh"
	ObservePassive      ObserveStatus = "passive"
	ObserveShortCircuit ObserveStatus = "short_circuit"
	ObserveRejected     ObserveStatus = "rejected"
)

type ObserveSourceResult struct {
	Status          ObserveStatus
	SourceKey       string
	Queued          bool
	ObservedPassive bool
	WorkspaceKind   string
	BodyState       string
}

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

type AdminBatchStatus string

const (
	AdminStatusQueued  AdminBatchStatus = "queued"
	AdminStatusRevoked AdminBatchStatus = "revoked"
	AdminStatusNoDelta AdminBatchStatus = "no_delta"
	AdminStatusPartial AdminBatchStatus = "partial"
)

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

func (d *Dependencies) LivePolicy() config.SessionImportConfig {
	return cloneSessionImportConfig(d.livePolicy())
}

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
