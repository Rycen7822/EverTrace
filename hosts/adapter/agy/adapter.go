package agy

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"evertrace/edge/jsonscan"
	"evertrace/edge/wire"
	hwagy "evertrace/edge/wire/agy"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"

	"golang.org/x/sys/unix"
)

const (
	LocalManifestID       = hwagy.LocalManifestID
	EligibleEventManifest = hwagy.EligibleEventManifest
	SessionLayoutRevision = hwagy.SessionLayoutRevision
	SourceFormat          = hwagy.SourceFormat
	IdentityDomain        = hwagy.IdentityDomain
	HookIdentityDomain    = hwagy.HookIdentityDomain
	PluginName            = hwagy.PluginName
	MCPServerKey          = hwagy.MCPServerKey
	MCPServerName         = hwagy.MCPServerName
	ManagedHookKey        = hwagy.ManagedHookKey

	PreToolUseMatcher = "*"
	ManagedRuleMarker = "<!-- evertrace-managed-rule-v1 -->"

	MaxRecordBytes = 64 * 1024
)

type Options struct {
	ConfigDirOverride   string
	SummaryPoolCapacity int
}

type Adapter struct {
	opts      Options
	summaries *SummaryPool
}

var (
	_ adapter.HostAdapter         = (*Adapter)(nil)
	_ adapter.RootSessionVerifier = (*Adapter)(nil)
)

func New() *Adapter {
	return NewWithOptions(Options{})
}

func NewWithOptions(opts Options) *Adapter {
	poolCap := opts.SummaryPoolCapacity
	if poolCap <= 0 {
		poolCap = DefaultSummaryPoolCapacity
	}
	return &Adapter{
		opts:      opts,
		summaries: NewSummaryPool(poolCap),
	}
}

func (a *Adapter) Close() error {
	if a == nil || a.summaries == nil {
		return nil
	}
	return a.summaries.Close()
}

func (a *Adapter) Kind() adapter.HostKind { return adapter.HostAgy }

func (a *Adapter) SourceFormat() string { return SourceFormat }

func (a *Adapter) LayoutRevision() string { return SessionLayoutRevision }

func (a *Adapter) AllowCorruptLineGaps() bool { return true }

func (a *Adapter) OversizedRecordCap() int64 { return 0 }

func (a *Adapter) TailScanCap() int64 { return 0 }

func (a *Adapter) ExtractEntryID(_ []byte) (string, bool) { return "", false }

func (a *Adapter) VerifyRootSession(ctx context.Context, brainRoot, sessionID string) adapter.RootSessionCheckOutcome {
	if a == nil || a.summaries == nil {
		return adapter.RootSessionReadError
	}
	summaries, err := a.summaries.FetchForBrainRoot(ctx, brainRoot, []string{sessionID})
	if err != nil {
		return adapter.RootSessionReadError
	}
	if summaries == nil {
		return adapter.RootSessionRoot
	}
	if sum, ok := summaries[sessionID]; ok && sum.HasParentSession() {
		return adapter.RootSessionChild
	}
	return adapter.RootSessionRoot
}

var (
	errSafeNotFound             = adapter.ErrSafeNotFound
	errSafeInvalidType          = adapter.ErrSafeInvalidType
	errSafeInvalidPerms         = adapter.ErrSafeInvalidPerms
	errSafeOversize             = adapter.ErrSafeOversize
	lstatNoFollow               = adapter.LstatNoFollow
	safeCheckDir                = adapter.CheckDir
	safeCheckFile               = adapter.CheckFile
	ancestorsAreRealDirs        = adapter.AncestorsAreRealDirs
	readSafeOptionalBoundedFile = adapter.ReadOptionalBoundedFile
)

func DecodeFileURI(raw string) (string, bool) {
	return repo.DecodeFileURI(raw)
}

func ConfigDirFromBrainRoot(brainRoot string) (string, bool) {
	norm, ok := wire.NormalizeLexicalAbsolute(brainRoot)
	if !ok || filepath.Base(norm) != "brain" {
		return "", false
	}
	appDir := filepath.Dir(norm)
	if appDir == "/" || appDir == norm {
		return "", false
	}
	geminiDir := filepath.Dir(appDir)
	if geminiDir == "/" || geminiDir == appDir {
		return "", false
	}
	return filepath.Join(geminiDir, "config"), true
}

func GeminiDirFromEnv(home, envAgyHome string) (string, error) {
	return adapter.ResolveHomeDirFromEnv(home, envAgyHome, ".gemini", false)
}

func validateSafeDirStat(st *unix.Stat_t, allowedUIDs []uint32) error {
	return adapter.ValidateSafeStat(st, unix.S_IFDIR, allowedUIDs)
}

func validateSafeFileStat(st *unix.Stat_t, allowedUIDs []uint32) error {
	return adapter.ValidateSafeStat(st, unix.S_IFREG, allowedUIDs)
}

func parseJSONObjectBytes(raw []byte) (map[string]json.RawMessage, bool) {
	obj, err := jsonscan.DecodeExactJSONObject(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	return obj, err == nil
}

func currentUID() uint32 {
	return uint32(os.Geteuid())
}
