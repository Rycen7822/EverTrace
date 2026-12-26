package agy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"unicode/utf8"

	"evertrace/core/security"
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

func (a *Adapter) ParseSkillFrontmatter(protected []byte, fallbackName string) (string, string, error) {
	return ParseSkillFrontmatter(protected, fallbackName)
}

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
	errSafeNotFound     = errors.New("agy: path not found")
	errSafeInvalidType  = errors.New("agy: invalid path or file type")
	errSafeInvalidPerms = errors.New("agy: unsafe owner or permissions")
	errSafeOversize     = errors.New("agy: file exceeds size limit")
	errSafeIO           = errors.New("agy: filesystem I/O error")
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
	norm, ok := wire.NormalizeLexicalAbsolute(dir)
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
