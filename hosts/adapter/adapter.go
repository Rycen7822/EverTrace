package adapter

import (
	"context"
	"errors"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
)

var (
	ErrInventoryInvalid     = errors.New("adapter: invalid inventory asset")
	ErrInventoryUnsupported = errors.New("adapter: unsupported inventory syntax")
	ErrInventoryBudget      = errors.New("adapter: inventory planning budget exceeded")
)

type HostKind string

const (
	HostCodex HostKind = "codex"
	HostPi    HostKind = "pi"
	HostAgy   HostKind = "agy"
)

func (k HostKind) Valid() bool {
	switch k {
	case HostCodex, HostPi, HostAgy:
		return true
	default:
		return false
	}
}

func (k HostKind) String() string { return string(k) }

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

// TranscriptLocator pairs the canonical import RelPath with the exact on-disk
// WitnessRelPath reported by hooks (e.g. AGY transcript_full.jsonl vs transcript.jsonl).
type TranscriptLocator struct {
	RootDir        string
	RelPath        string
	WitnessRelPath string
	SessionID      string
}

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

type WalkBudget struct {
	MaxEntries int
	MaxBytes   int64
	Deadline   time.Time
}

type WalkEntry struct {
	RelPath string
	FileID  security.FileIdentity
}

type WalkPageResult struct {
	Entries     []WalkEntry
	NextCursor  string
	Exhausted   bool
	Unavailable bool
}

type UnsupportedRecordReason string

const (
	UnsupportedNone              UnsupportedRecordReason = ""
	UnsupportedReasoning         UnsupportedRecordReason = "reasoning"
	UnsupportedUnknownRecordType UnsupportedRecordReason = "unknown_record_type"
	UnsupportedCorruptJSON       UnsupportedRecordReason = "corrupt_json"
	UnsupportedOversized         UnsupportedRecordReason = "oversized"
)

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
	AllowCorruptLineGaps() bool
	OversizedRecordCap() int64 // 0 means uncapped.
	TailScanCap() int64        // 0 means uncapped.
}

type RootSessionCheckOutcome uint8

const (
	RootSessionRoot RootSessionCheckOutcome = iota
	RootSessionChild
	RootSessionReadError
)

type RootSessionVerifier interface {
	VerifyRootSession(ctx context.Context, rootDir, sessionID string) RootSessionCheckOutcome
}

type HostProbe struct {
	HostKind       HostKind
	ExecutablePath string
	Version        string
	ConfigDir      string
	HooksSupported bool
	HooksEnabled   bool
	Capabilities   map[string]string
}

type WiringTarget struct {
	Path   string
	Mode   uint32
	Exists bool
	FileID security.FileIdentity
}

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

type ManagedInstallPaths struct {
	DataRoot       string
	ConfigPath     string
	HostExecutable string
	HostConfigDir  string
	HookBinary     string
	McpBinary      string
	DaemonBinary   string
}

type InstallPlanFile struct {
	Path    string
	Mode    uint32
	Content []byte
	Delete  bool
}

type InstallPlan struct {
	HostKind HostKind
	Files    []InstallPlanFile
}

type InstallAdapter interface {
	Kind() HostKind
	ProbeHost(ctx context.Context, exe, configDir string) (HostProbe, error)
	VerifyWiring(dataRoot, configPath, hostConfig string) (WiringTargets, error)
	HasRemovableManagedWiring(dataRoot, configPath, hostConfig string) bool
	PlanInstall(paths ManagedInstallPaths, uninstall bool) (*InstallPlan, error)
}

type InventoryPlanReq struct {
	HostKind       HostKind
	HomeDir        string
	HostConfigDir  string
	WorktreeRoot   string
	Cwd            string
	TrustEvidence  model.TrustEvidence
	DynamicCLIFlag bool
}

type PlanBudget struct {
	MaxItems int
	MaxBytes int64
	Deadline time.Time
}

type AssetKind string

const (
	AssetKindSkill        AssetKind = "skill"
	AssetKindPrompt       AssetKind = "prompt"
	AssetKindExtension    AssetKind = "extension"
	AssetKindRule         AssetKind = "rule"
	AssetKindContextDoc   AssetKind = "context_doc"
	AssetKindPluginConfig AssetKind = "plugin_config"
)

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

type FiniteAssetPlan struct {
	HostKind           HostKind
	SelectionsObserved bool
	Assets             []PlannedAsset
	MarkerProofs       []MarkerProofSpec
	Warnings           []string
}

type TrustInventoryAdapter interface {
	Kind() HostKind
	PlanInventory(ctx context.Context, req InventoryPlanReq, budget *PlanBudget) (FiniteAssetPlan, error)
	ParseSkillFrontmatter(protected []byte, fallbackName string) (name, description string, err error)
}

type HostAdapter interface {
	SessionAdapter
	InstallAdapter
	TrustInventoryAdapter
}
