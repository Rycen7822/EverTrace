package adapter

import (
	"context"
	"errors"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

var (
	// ErrInventoryInvalid indicates an inventory asset is missing required
	// frontmatter structure or required fields.
	ErrInventoryInvalid = errors.New("adapter: invalid inventory asset")
	// ErrInventoryUnsupported indicates an inventory asset uses unsupported or
	// malformed syntax.
	ErrInventoryUnsupported = errors.New("adapter: unsupported inventory syntax")
	// ErrInventoryBudget indicates finite capability inventory planning exceeded
	// its item, byte, or deadline budget.
	ErrInventoryBudget = errors.New("adapter: inventory planning budget exceeded")
)

// HostKind identifies a supported EverTrace host integration.
type HostKind string

const (
	HostCodex HostKind = "codex"
	HostPi    HostKind = "pi"
	HostAgy   HostKind = "agy"
)

// Valid reports whether k is one of the closed EverTrace host kinds.
func (k HostKind) Valid() bool {
	switch k {
	case HostCodex, HostPi, HostAgy:
		return true
	default:
		return false
	}
}

// String returns the canonical wire name of k.
func (k HostKind) String() string { return string(k) }

// RegisteredHostID returns the closed daemon host registry identifier for k.
func (k HostKind) RegisteredHostID() string {
	switch k {
	case HostCodex:
		return "codex_installed"
	case HostPi:
		return "pi_installed"
	case HostAgy:
		return "agy_installed"
	default:
		return ""
	}
}

// Label returns the human-facing display label for k.
func (k HostKind) Label() string {
	switch k {
	case HostCodex:
		return "Codex"
	case HostPi:
		return "Pi"
	case HostAgy:
		return "Antigravity"
	default:
		return ""
	}
}

// TranscriptLocator normalizes a host transcript path into its canonical import
// identity (RelPath) while preserving the exact on-disk file observed by hooks
// (WitnessRelPath, e.g. AGY transcript_full.jsonl vs transcript.jsonl).
type TranscriptLocator struct {
	RootDir        string
	RelPath        string
	WitnessRelPath string
	SessionID      string
}

// SessionCandidate captures the parsed header and catalog metadata for a
// discovered host session transcript.
type SessionCandidate struct {
	SessionID        string
	SourceInstanceID string
	SourceFormat     string
	LayoutRevision   string
	RelPath          string
	FileID           security.FileIdentity
	MetadataLength   int64
	Fingerprint      string
	SourceRevision   string
	WorkspaceHint    string
	Title            string
	ParentSession    string
	GitCommitHash    string
	GitBranch        string
	GitRepositoryURL string
	StartedAtUS      *int64
	EndedAtUS        *int64
	IsSubagent       bool // Pi: cross-directory parentSession only (same-dir /fork is false).
	HasParentSession bool
}

// WalkBudget bounds a single confined directory walk page.
type WalkBudget struct {
	MaxEntries int
	MaxBytes   int64
	Deadline   time.Time
}

// WalkEntry pairs a relative transcript path with its captured FileIdentity.
type WalkEntry struct {
	RelPath string
	FileID  security.FileIdentity
}

// WalkPageResult returns one bounded page of discovered transcript files.
type WalkPageResult struct {
	Entries     []WalkEntry
	NextCursor  string
	Exhausted   bool
	Unavailable bool
}

// UnsupportedRecordReason identifies why a transcript record cannot be indexed
// as ordinary semantic evidence.
type UnsupportedRecordReason string

const (
	UnsupportedNone              UnsupportedRecordReason = ""
	UnsupportedReasoning         UnsupportedRecordReason = "reasoning"
	UnsupportedUnknownRecordType UnsupportedRecordReason = "unknown_record_type"
	UnsupportedCorruptJSON       UnsupportedRecordReason = "corrupt_json"
	UnsupportedOversized         UnsupportedRecordReason = "oversized"
)

// ClassifiedRecord is the deterministic adapter classification for a single
// transcript JSONL line.
type ClassifiedRecord struct {
	Role              model.ObservationRole
	SourceRole        model.SourceRole
	SurfaceEligible   bool
	Unsupported       bool
	UnsupportedReason UnsupportedRecordReason
	RecordIdentity    string
	EventTimeUS       *int64
	EventTimeProv     *model.EventTimeProvenance
	EntryID           string
	CorruptGap        bool
}

// SessionAdapter abstracts host-specific transcript discovery, header parsing,
// metadata enrichment, record classification, and surface sanitization.
type SessionAdapter interface {
	Kind() HostKind
	SourceFormat() string
	LayoutRevision() string
	CanonicalizeTranscript(absPath string) (TranscriptLocator, error)
	WalkPage(root *security.ConfinedRoot, rootPath, after string, limit int, budget WalkBudget) (WalkPageResult, error)
	ReadHeader(root *security.ConfinedRoot, rootPath, relPath string, id security.FileIdentity) (SessionCandidate, error)
	EnrichBatch(ctx context.Context, rootPath string, batch []SessionCandidate)
	ClassifyRecord(line []byte) (ClassifiedRecord, error)
	SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool)
	ExtractEntryID(line []byte) (string, bool)
	AllowCorruptLineGaps() bool // true: Pi/AGY, false: Codex
	OversizedRecordCap() int64  // 16 MiB: Pi, 0: Codex/AGY
	TailScanCap() int64         // 16 MiB+1: Codex/Pi, 0: AGY
}

// RootSessionCheckOutcome classifies an asynchronous root-vs-child session check
// on hosts whose parent-session linkage lives in an auxiliary index (e.g. AGY).
type RootSessionCheckOutcome uint8

const (
	RootSessionRoot RootSessionCheckOutcome = iota
	RootSessionChild
	RootSessionReadError
)

// RootSessionVerifier is an optional capability implemented by adapters that
// distinguish root sessions from subagent child sessions via an auxiliary index.
type RootSessionVerifier interface {
	VerifyRootSession(ctx context.Context, rootDir, sessionID string) RootSessionCheckOutcome
}

// HostProbe summarizes verified host executable and feature-probe results.
type HostProbe struct {
	HostKind       HostKind
	ExecutablePath string
	Version        string
	ConfigDir      string
	HooksSupported bool
	HooksEnabled   bool
	Capabilities   map[string]string
}

// WiringTarget records one verified host configuration or wiring file.
type WiringTarget struct {
	Path   string
	Mode   uint32
	Exists bool
	FileID security.FileIdentity
}

// WiringTargets summarizes the verified installation state of a host.
type WiringTargets struct {
	HostKind       HostKind
	ConfigDir      string
	SessionRoots   []string
	HostExecutable string
	WiringHash     string
	HostCandidates []string
	Files          []WiringTarget
	Verified       bool
}

// ManagedInstallPaths specifies the absolute paths used to plan host wiring.
type ManagedInstallPaths struct {
	DataRoot       string
	ConfigPath     string
	HostExecutable string
	HostConfigDir  string
	HookBinary     string
	McpBinary      string
	DaemonBinary   string
}

// InstallPlanFile describes one file mutation to stage inside an adapter.Tx.
type InstallPlanFile struct {
	Path    string
	Mode    uint32
	Content []byte
	Delete  bool
}

// InstallPlan is the ordered set of file mutations required to install or
// uninstall managed wiring for one host.
type InstallPlan struct {
	HostKind HostKind
	Files    []InstallPlanFile
}

// InstallAdapter abstracts host probing, wiring verification, and transactional
// install/uninstall planning.
type InstallAdapter interface {
	Kind() HostKind
	ProbeHost(ctx context.Context, exe, configDir string) (HostProbe, error)
	VerifyWiring(dataRoot, configPath, hostConfig string) (WiringTargets, error)
	HasRemovableManagedWiring(dataRoot, configPath, hostConfig string) bool
	PlanInstall(paths ManagedInstallPaths, uninstall bool) (*InstallPlan, error)
}

// TrustRoots supplies the confined host configuration roots and target workspace
// path for host trust inspection.
type TrustRoots struct {
	HomeDir          string
	HostConfigDir    string
	WorkspacePath    string
	ExplicitOverride bool
}

// InventoryPlanReq specifies the scope and trust context for bounded host asset
// inventory planning.
type InventoryPlanReq struct {
	HostKind       HostKind
	HomeDir        string
	HostConfigDir  string
	WorktreeRoot   string
	Cwd            string
	TrustEvidence  model.TrustEvidence
	DynamicCLIFlag bool
}

// PlanBudget bounds the item count, bytes, and wall time of inventory planning.
type PlanBudget struct {
	MaxItems int
	MaxBytes int64
	Deadline time.Time
}

// AssetKind classifies a host capability inventory asset.
type AssetKind string

const (
	AssetKindSkill        AssetKind = "skill"
	AssetKindPrompt       AssetKind = "prompt"
	AssetKindExtension    AssetKind = "extension"
	AssetKindRule         AssetKind = "rule"
	AssetKindContextDoc   AssetKind = "context_doc"
	AssetKindPluginConfig AssetKind = "plugin_config"
)

// PlannedAsset identifies one bounded asset file to inspect during scanning.
type PlannedAsset struct {
	Kind     AssetKind
	RootDir  string
	RelPath  string
	Scope    string // "global" | "repository" | "worktree" | "cwd"
	Optional bool
}

// MarkerProofSpec identifies a filesystem marker recorded alongside an inventory
// snapshot (e.g. .git matched only by (dev, ino) to avoid commit mtime churn).
type MarkerProofSpec struct {
	Path       string
	DevInoOnly bool
}

// FiniteAssetPlan is the bounded, deterministic inventory plan emitted by a host.
type FiniteAssetPlan struct {
	HostKind           HostKind
	SelectionsObserved bool
	Assets             []PlannedAsset
	MarkerProofs       []MarkerProofSpec
	Warnings           []string
}

// TrustInventoryAdapter abstracts host trust reading, bounded host capability
// inventory planning, and skill frontmatter parsing.
type TrustInventoryAdapter interface {
	Kind() HostKind
	// TODO(wave2b/3): remove ReadTrust after testkit_test migrates to internal/repo.
	ReadTrust(ctx context.Context, roots TrustRoots) (model.TrustEvidence, error)
	PlanInventory(ctx context.Context, req InventoryPlanReq, budget *PlanBudget) (FiniteAssetPlan, error)
	ParseSkillFrontmatter(protected []byte, fallbackName string) (name, description string, err error)
}

// HostAdapter is the unified Wave-1 adapter contract implemented by
// internal/adapter/{codex,pi,agy}.
type HostAdapter interface {
	SessionAdapter
	InstallAdapter
	TrustInventoryAdapter
}
