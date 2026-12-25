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
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwagy "evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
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

// Adapter implements adapter.HostAdapter (as well as HookAdapter and
// RecoveryAdapter) for Antigravity (AGY).
type Adapter struct {
	opts      Options
	summaries *SummaryPool
}

// Compile-time interface conformance checks.
var (
	_ adapter.HostAdapter     = (*Adapter)(nil)
	_ adapter.HookAdapter     = (*Adapter)(nil)
	_ adapter.RecoveryAdapter = (*Adapter)(nil)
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

// IsReadOnlyTool implements adapter.HookAdapter.
func (a *Adapter) IsReadOnlyTool(toolName string) bool {
	return hwagy.IsReadOnlyTool(toolName, nil)
}

// DefaultStopOutput implements adapter.HookAdapter. AGY Stop hooks MUST emit
// `{"decision":""}` (never `{}`).
func (a *Adapter) DefaultStopOutput() []byte {
	return hwagy.RenderStopOutput()
}

// ParseHookPayload implements adapter.HookAdapter by delegating to zero-SQLite
// internal/hostwire/agy.
func (a *Adapter) ParseHookPayload(raw []byte, oversized bool) (adapter.HookEnvelope, bool, error) {
	if oversized {
		evName, isAgy := hwagy.DetectEventName(raw, true)
		if !isAgy {
			return adapter.HookEnvelope{}, false, nil
		}
		return adapter.HookEnvelope{
			HostKind:   adapter.HostAgy,
			EventKind:  mapAgyHookEventKind(hwagy.HookEventKind(evName)),
			Oversized:  true,
			RawPayload: raw,
		}, true, nil
	}
	ev, err := hwagy.ParseHookInput(raw)
	if err != nil {
		if errors.Is(err, hwagy.ErrNotAgyEvent) {
			return adapter.HookEnvelope{}, false, nil
		}
		return adapter.HookEnvelope{}, true, err
	}
	env := adapter.HookEnvelope{
		HostKind:         adapter.HostAgy,
		EventKind:        mapAgyHookEventKind(ev.Kind),
		SessionID:        ev.Common.ConversationID,
		Cwd:              ev.Common.Cwd,
		TranscriptPath:   ev.Common.TranscriptPath,
		HasParentSession: ev.Common.HasParentSession(),
		RawPayload:       raw,
	}
	if ev.ToolCall != nil {
		env.ToolUseID = ev.ToolCall.ID
		env.ToolName = ev.ToolCall.Name
		env.TurnID = "step-" + strconv.FormatUint(ev.StepIdx, 10)
		env.IsReadOnlyTool = hwagy.IsReadOnlyTool(ev.ToolCall.Name, ev.ToolCall.Args)
		env.IsEvertraceMCP = hwagy.IsEvertraceMCPToolCall(ev.ToolCall.Name, ev.ToolCall.Args)
	}
	return env, true, nil
}

func mapAgyHookEventKind(k hwagy.HookEventKind) adapter.HookEventKind {
	switch k {
	case hwagy.EventSessionStart:
		return adapter.HookEventSessionStart
	case hwagy.EventPreInvocation:
		return adapter.HookEventPreInvocation
	case hwagy.EventPostInvocation:
		return adapter.HookEventPostInvocation
	case hwagy.EventPreToolUse:
		return adapter.HookEventPreToolUse
	case hwagy.EventPostToolUse:
		return adapter.HookEventPostToolUse
	case hwagy.EventStop:
		return adapter.HookEventStop
	default:
		return ""
	}
}

// ClassifyToolMutation implements adapter.RecoveryAdapter by delegating to
// internal/hostwire/agy.
func (a *Adapter) ClassifyToolMutation(
	toolName string,
	toolInput []byte,
	cwd string,
	worktreeRoot string,
	knownWorktrees []string,
	protectedPaths []string,
) (adapter.RecoveryAssessment, error) {
	_ = knownWorktrees
	_ = protectedPaths
	envelope := map[string]any{
		"cwd":        cwd,
		"tool_name":  toolName,
		"tool_input": json.RawMessage(toolInput),
	}
	if len(bytes.TrimSpace(toolInput)) == 0 {
		envelope["tool_input"] = json.RawMessage("{}")
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return adapter.RecoveryAssessment{
			DetectionStatus: "unknown",
			ReasonCode:      "untyped_or_complex_host_payload",
			FailClosed:      true,
		}, nil
	}
	cls := hwagy.ClassifyPretoolCandidate(string(raw), cwd)
	if cls.DetectionStatus == codex.DetectionMatched && worktreeRoot != "" && toolName != "run_command" {
		targetPath := ""
		if len(cls.TargetPaths) > 0 {
			targetPath = cls.TargetPaths[0]
		}
		cls = hwagy.ClassifyMutationTool(toolName, cwd, targetPath, worktreeRoot)
	}
	return adapter.RecoveryAssessment{
		DetectionStatus:       string(cls.DetectionStatus),
		DestructiveClass:      string(cls.DestructiveClass),
		UntrackedCaptureScope: string(cls.UntrackedCaptureScope),
		TargetWorktree:        cls.TargetWorktree,
		TargetPaths:           cls.TargetPaths,
		CommandFingerprint:    cls.CommandFingerprint,
		ReasonCode:            cls.ReasonCode,
		FailClosed:            cls.DetectionStatus == codex.DetectionUnknown,
	}, nil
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
// absolute path, rejecting remote hosts, query/fragment components, invalid
// escapes, NUL/slash/backslash/control escapes, and raw or percent-encoded
// `.` / `..` segments.
func DecodeFileURI(raw string) (string, bool) {
	if raw == "" || len(raw) > 4096 {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	if strings.ContainsAny(raw, "?#\\") {
		return "", false
	}
	rest, ok := strings.CutPrefix(raw, "file://")
	if !ok {
		return "", false
	}
	var rawPath string
	switch {
	case strings.HasPrefix(rest, "localhost/"):
		rawPath = rest[len("localhost"):]
	case strings.HasPrefix(rest, "/"):
		rawPath = rest
	default:
		return "", false
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", false
	}
	// Reject unsafe percent escapes and raw or %2e-encoded '.' / '..' segments.
	var decoded bytes.Buffer
	decoded.Grow(len(rawPath))
	for _, seg := range strings.Split(rawPath, "/") {
		lower := strings.ToLower(seg)
		unescapedDots := strings.ReplaceAll(lower, "%2e", ".")
		if unescapedDots == "." || unescapedDots == ".." {
			return "", false
		}
	}
	for i := 0; i < len(rawPath); i++ {
		b := rawPath[i]
		if b != '%' {
			decoded.WriteByte(b)
			continue
		}
		if i+2 >= len(rawPath) {
			return "", false
		}
		v, ok := decodeHexByte(rawPath[i+1], rawPath[i+2])
		if !ok {
			return "", false
		}
		if v == 0 || v == '/' || v == '\\' || v < 0x20 || v == 0x7f {
			return "", false
		}
		decoded.WriteByte(v)
		i += 2
	}
	decodedStr := decoded.String()
	if !utf8.ValidString(decodedStr) {
		return "", false
	}
	for _, r := range decodedStr {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return codex.NormalizeLexicalAbsolute(decodedStr)
}

func decodeHexByte(hi, lo byte) (byte, bool) {
	h, ok1 := hexNibble(hi)
	l, ok2 := hexNibble(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << 4) | l, true
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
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
	return resolveHomeDirFromEnv(home, envAgyHome, ".gemini")
}

func resolveHomeDirFromEnv(home, envOverride, defaultRel string) (string, error) {
	homeNorm, ok := codex.NormalizeLexicalAbsolute(home)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	var candidate string
	if envOverride != "" {
		for _, r := range envOverride {
			if unicode.IsControl(r) {
				return "", adapter.ErrInstallInvalidType
			}
		}
		switch {
		case envOverride == "~":
			candidate = homeNorm
		case strings.HasPrefix(envOverride, "~/"):
			rest := strings.TrimLeft(envOverride[2:], "/")
			if rest == "" {
				candidate = homeNorm
			} else {
				candidate = homeNorm + "/" + rest
			}
		default:
			candidate = envOverride
		}
	} else {
		candidate = filepath.Join(homeNorm, defaultRel)
	}
	resolved, ok := codex.NormalizeLexicalAbsolute(candidate)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	return resolved, nil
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
	for {
		err := unix.Fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return unix.Stat_t{}, errSafeNotFound
			}
			return unix.Stat_t{}, errSafeIO
		}
		return st, nil
	}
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
	var fd int
	for {
		var err error
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil, security.FileIdentity{}, false, nil
			}
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return nil, security.FileIdentity{}, false, errSafeInvalidType
			}
			return nil, security.FileIdentity{}, false, errSafeIO
		}
		break
	}
	defer unix.Close(fd)

	var beforeSt unix.Stat_t
	for {
		err := unix.Fstat(fd, &beforeSt)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, security.FileIdentity{}, false, errSafeIO
		}
		break
	}
	if err := validateSafeFileStat(&beforeSt, allowedUIDs); err != nil {
		return nil, security.FileIdentity{}, false, err
	}
	beforeID := security.FileIdentityFromStat(&beforeSt)
	if beforeID.Size < 0 || beforeID.Size > maxBytes {
		return nil, security.FileIdentity{}, false, errSafeOversize
	}

	capHint := int(beforeID.Size)
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	buf := make([]byte, 0, capHint)
	var chunk [8192]byte
	for {
		n, err := unix.Read(fd, chunk[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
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
	for {
		err := unix.Fstat(fd, &afterSt)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, security.FileIdentity{}, false, errSafeIO
		}
		break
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
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, ok := kTok.(string)
		if !ok {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		out[k] = v
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return out, true
}

func currentUID() uint32 {
	return uint32(os.Geteuid())
}
