package adapter

import (
	"context"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/security"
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

// HookEventKind identifies the normalized lifecycle hook event emitted by a host.
type HookEventKind string

const (
	HookEventSessionStart   HookEventKind = "session_start"
	HookEventPreInvocation  HookEventKind = "pre_invocation"
	HookEventPostInvocation HookEventKind = "post_invocation"
	HookEventPreToolUse     HookEventKind = "pre_tool_use"
	HookEventPostToolUse    HookEventKind = "post_tool_use"
	HookEventStop           HookEventKind = "stop"
	HookEventInputSubmit    HookEventKind = "input_submit"
)

// HookEnvelope carries normalized host hook metadata without SQLite coupling.
type HookEnvelope struct {
	HostKind         HostKind
	EventKind        HookEventKind
	SessionID        string
	TurnID           string
	ToolUseID        string
	ToolName         string
	AgentID          string
	Cwd              string
	TranscriptPath   string
	HasParentSession *bool
	IsReadOnlyTool   bool
	IsEvertraceMCP   bool
	Oversized        bool
	RawPayload       []byte
}

// HookAdapter abstracts host-specific hook envelope recognition and read-only
// tool classification.
type HookAdapter interface {
	Kind() HostKind
	ParseHookPayload(raw []byte, oversized bool) (HookEnvelope, bool, error)
	IsReadOnlyTool(toolName string) bool
	DefaultStopOutput() []byte // AGY: {"decision":""}, Codex/Pi: nil
}

// RecoveryAssessment captures the deterministic destructive-mutation decision
// for a host tool invocation.
type RecoveryAssessment struct {
	DetectionStatus       string // "matched" | "unknown" | "unsupported"
	DestructiveClass      string
	UntrackedCaptureScope string // "standard" | "standard_and_ignored" | "ignored_only"
	TargetWorktree        string
	TargetPaths           []string
	CommandFingerprint    string
	ReasonCode            string
	FailClosed            bool
}

// RecoveryAdapter abstracts host-specific pre-tool mutation classification for
// the recovery barrier.
type RecoveryAdapter interface {
	Kind() HostKind
	ClassifyToolMutation(
		toolName string,
		toolInput []byte,
		cwd string,
		worktreeRoot string,
		knownWorktrees []string,
		protectedPaths []string,
	) (RecoveryAssessment, error)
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
	HostKind     HostKind
	ConfigDir    string
	SessionRoots []string
	Files        []WiringTarget
	Verified     bool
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

// TrustInventoryAdapter abstracts host trust reading (returning Layer 0
// model.TrustEvidence with zero dependency on internal/repo) and bounded host
// capability inventory planning.
type TrustInventoryAdapter interface {
	Kind() HostKind
	ReadTrust(ctx context.Context, roots TrustRoots) (model.TrustEvidence, error)
	PlanInventory(ctx context.Context, req InventoryPlanReq, budget *PlanBudget) (FiniteAssetPlan, error)
}

// HostAdapter is the unified Wave-1 adapter contract implemented by
// internal/adapter/{codex,pi,agy}.
type HostAdapter interface {
	SessionAdapter
	InstallAdapter
	TrustInventoryAdapter
}
