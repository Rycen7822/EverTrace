// Package agy implements the full Antigravity (AGY) host adapter:
// brain/<uuid> dual-transcript discovery, pooled read-only
// conversation_summaries.db enrichment (16-hop ancestor title chase, subagent
// detection, ephemeral worktree fallback), zero-DOM streaming classification
// and bounded 16 KiB surface compaction, zero-dependency fail-closed YAML 1.2
// skill frontmatter parsing, finite capability inventory planning, 4-file
// transactional plugin installation with language_server SemVer upgrade
// resolution, and read-only workspace trust inspection.
package agy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwagy "evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/repo"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

// Canonical AGY host adapter constants (aligned with internal/hostwire/agy).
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

	// MaxRecordBytes caps header / single-line fast reads at 64 KiB.
	MaxRecordBytes = 64 * 1024
)

// Options configures optional overrides for an AGY Adapter instance.
type Options struct {
	// ConfigDirOverride overrides the `<gemini_dir>/config` directory inferred
	// from a brain root during EnrichBatch when non-empty.
	ConfigDirOverride string
	// SummaryPoolCapacity sets the maximum number of pooled conversation_summaries.db
	// readers held concurrently (defaults to DefaultSummaryPoolCapacity = 4).
	SummaryPoolCapacity int
}

// Adapter implements adapter.HostAdapter and adapter.RootSessionVerifier for Antigravity (AGY).
type Adapter struct {
	opts      Options
	summaries *SummaryPool
}

// Compile-time interface conformance checks.
var (
	_ adapter.HostAdapter         = (*Adapter)(nil)
	_ adapter.RootSessionVerifier = (*Adapter)(nil)
)

// New constructs a default AGY Adapter with a pooled read-only summary reader.
func New() *Adapter {
	return NewWithOptions(Options{})
}

// NewWithOptions constructs an AGY Adapter with custom options.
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

// Close releases any pooled read-only SQLite handles held by the adapter.
func (a *Adapter) Close() error {
	if a == nil || a.summaries == nil {
		return nil
	}
	return a.summaries.Close()
}

// Kind implements adapter.SessionAdapter, InstallAdapter, TrustInventoryAdapter,
// HookAdapter, and RecoveryAdapter.
func (a *Adapter) Kind() adapter.HostKind { return adapter.HostAgy }

// SourceFormat implements adapter.SessionAdapter.
func (a *Adapter) SourceFormat() string { return SourceFormat }

// LayoutRevision implements adapter.SessionAdapter.
func (a *Adapter) LayoutRevision() string { return SessionLayoutRevision }

// AllowCorruptLineGaps implements adapter.SessionAdapter (true for AGY).
func (a *Adapter) AllowCorruptLineGaps() bool { return true }

// OversizedRecordCap implements adapter.SessionAdapter (0 = unlimited for AGY).
func (a *Adapter) OversizedRecordCap() int64 { return 0 }

// TailScanCap implements adapter.SessionAdapter (0 = unlimited for AGY).
func (a *Adapter) TailScanCap() int64 { return 0 }

// ExtractEntryID implements adapter.SessionAdapter. AGY records are identified
// by byte range (immune to step_index rewinds), not per-entry IDs.
func (a *Adapter) ExtractEntryID(_ []byte) (string, bool) { return "", false }

// ParseSkillFrontmatter implements adapter.TrustInventoryAdapter.
func (a *Adapter) ParseSkillFrontmatter(protected []byte, fallbackName string) (string, string, error) {
	return ParseSkillFrontmatter(protected, fallbackName)
}

// VerifyRootSession implements adapter.RootSessionVerifier by reusing the
// adapter's pooled read-only conversation_summaries.db reader.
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

// ---- Shared safe filesystem, URI, and path helpers ----

var (
	errSafeNotFound     = errors.New("agy: path not found")
	errSafeInvalidType  = errors.New("agy: invalid path or file type")
	errSafeInvalidPerms = errors.New("agy: unsafe owner or permissions")
	errSafeOversize     = errors.New("agy: file exceeds size limit")
	errSafeIO           = errors.New("agy: filesystem I/O error")
)

// DecodeFileURI safely decodes a local `file://` URI into a normalized lexical
// absolute path via internal/repo.DecodeFileURI.
func DecodeFileURI(raw string) (string, bool) {
	return repo.DecodeFileURI(raw)
}

// ConfigDirFromBrainRoot maps `<gemini_dir>/<app_data_dir>/brain` to its
// sibling `<gemini_dir>/config`.
func ConfigDirFromBrainRoot(brainRoot string) (string, bool) {
	norm, ok := codex.NormalizeLexicalAbsolute(brainRoot)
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

// GeminiDirFromEnv resolves the AGY `~/.gemini` root from home and optional
// environment override (e.g. EVERTRACE_AGY_HOME), expanding `~` / `~/` and
// rejecting relative paths, traversal (`..`), and control characters.
func GeminiDirFromEnv(home, envAgyHome string) (string, error) {
	return adapter.ResolveHomeDirFromEnv(home, envAgyHome, ".gemini", false)
}

func uidAllowed(uid uint32, allowed []uint32) bool {
	for _, a := range allowed {
		if a == uid {
			return true
		}
	}
	return false
}

func validateSafeDirStat(st *unix.Stat_t, allowedUIDs []uint32) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errSafeInvalidType
	}
	if !uidAllowed(st.Uid, allowedUIDs) || st.Mode&0o022 != 0 {
		return errSafeInvalidPerms
	}
	return nil
}

func validateSafeFileStat(st *unix.Stat_t, allowedUIDs []uint32) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errSafeInvalidType
	}
	if !uidAllowed(st.Uid, allowedUIDs) || st.Mode&0o022 != 0 {
		return errSafeInvalidPerms
	}
	return nil
}

func lstatNoFollow(path string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := security.LstatNoEINTR(path, &st)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, errSafeNotFound
		}
		return unix.Stat_t{}, errSafeIO
	}
	return st, nil
}

func safeCheckDir(path string, allowedUIDs []uint32) (security.FileIdentity, error) {
	st, err := lstatNoFollow(path)
	if err != nil {
		return security.FileIdentity{}, err
	}
	if err := validateSafeDirStat(&st, allowedUIDs); err != nil {
		return security.FileIdentity{}, err
	}
	return security.FileIdentityFromStat(&st), nil
}

func safeCheckFile(path string, allowedUIDs []uint32) (security.FileIdentity, error) {
	st, err := lstatNoFollow(path)
	if err != nil {
		return security.FileIdentity{}, err
	}
	if err := validateSafeFileStat(&st, allowedUIDs); err != nil {
		return security.FileIdentity{}, err
	}
	return security.FileIdentityFromStat(&st), nil
}

func ancestorsAreRealDirs(path string, allowMissing bool) (bool, error) {
	if path == "" || path[0] != '/' {
		return false, nil
	}
	cur := path
	for {
		st, err := lstatNoFollow(cur)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return false, nil
			}
		} else if errors.Is(err, errSafeNotFound) {
			if !allowMissing {
				return false, errSafeNotFound
			}
		} else {
			return false, err
		}
		if cur == "/" {
			return true, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return true, nil
		}
		cur = parent
	}
}

func checkSafeOptionalDirBoundary(dir string, allowedUIDs []uint32) (*security.FileIdentity, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(dir)
	if !ok {
		return nil, errSafeInvalidType
	}
	realDirs, err := ancestorsAreRealDirs(norm, true)
	if err != nil {
		return nil, errSafeIO
	}
	if !realDirs {
		return nil, errSafeInvalidType
	}
	id, err := safeCheckDir(norm, allowedUIDs)
	if errors.Is(err, errSafeNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func readSafeOptionalBoundedFile(path string, allowedUIDs []uint32, maxBytes int64) ([]byte, security.FileIdentity, bool, error) {
	if maxBytes < 0 {
		return nil, security.FileIdentity{}, false, errSafeOversize
	}
	fd, err := security.OpenNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, security.FileIdentity{}, false, errSafeInvalidType
		}
		return nil, security.FileIdentity{}, false, errSafeIO
	}
	defer unix.Close(fd)

	var beforeSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &beforeSt); err != nil {
		return nil, security.FileIdentity{}, false, errSafeIO
	}
	if err := validateSafeFileStat(&beforeSt, allowedUIDs); err != nil {
		return nil, security.FileIdentity{}, false, err
	}
	beforeID := security.FileIdentityFromStat(&beforeSt)
	if beforeID.Size < 0 || beforeID.Size > maxBytes {
		return nil, security.FileIdentity{}, false, errSafeOversize
	}

	capHint := min(int(beforeID.Size), 1<<20)
	buf := make([]byte, 0, capHint)
	var chunk [8192]byte
	for {
		n, err := security.ReadNoEINTR(fd, chunk[:])
		if err != nil {
			return nil, security.FileIdentity{}, false, errSafeIO
		}
		if n == 0 {
			break
		}
		if int64(len(buf)+n) > maxBytes {
			return nil, security.FileIdentity{}, false, errSafeOversize
		}
		buf = append(buf, chunk[:n]...)
	}
	if int64(len(buf)) != beforeID.Size {
		return nil, security.FileIdentity{}, false, errSafeInvalidType
	}

	var afterSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, false, errSafeIO
	}
	afterPathID, err := safeCheckFile(path, allowedUIDs)
	if err != nil {
		return nil, security.FileIdentity{}, false, err
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(beforeID) || !afterPathID.SameStamp(beforeID) {
		return nil, security.FileIdentity{}, false, errSafeInvalidType
	}
	return buf, beforeID, true, nil
}

func parseJSONObjectBytes(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	obj, err := jsonscan.DecodeExactJSONObject(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	return obj, err == nil
}

func currentUID() uint32 {
	return uint32(os.Geteuid())
}
