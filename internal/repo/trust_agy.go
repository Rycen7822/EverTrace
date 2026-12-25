package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/model"
)

const maxAgyProjectFiles = 512

// DecodeFileURI safely decodes a local `file://` URI into a lexical absolute path,
// rejecting remote hosts, query/fragment, backslashes, NUL/slash/backslash/control
// percent-escapes, and raw or percent-encoded `.`/`..` traversal segments.
func DecodeFileURI(raw string) (string, bool) {
	if raw == "" || len(raw) > maxLocatorBytes || !utf8.ValidString(raw) || strings.ContainsAny(raw, "?#\\") {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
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
	if !strings.HasPrefix(rawPath, "/") || hasUnsafeURIEscapes(rawPath) {
		return "", false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		unescaped := strings.ReplaceAll(strings.ToLower(seg), "%2e", ".")
		if unescaped == "." || unescaped == ".." {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "file" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Host != "" && parsed.Host != "localhost") {
		return "", false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", false
	}
	return normalizeLexicalAbsolute(decoded)
}

func hasUnsafeURIEscapes(rawPath string) bool {
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] != '%' {
			continue
		}
		if i+2 >= len(rawPath) {
			return true
		}
		v, err := strconv.ParseUint(rawPath[i+1:i+3], 16, 8)
		if err != nil {
			return true
		}
		b := byte(v)
		if b == 0 || b == '/' || b == '\\' || b < 0x20 || b == 0x7f {
			return true
		}
		i += 2
	}
	return false
}

type agyDirStamp struct {
	present   bool
	dev       uint64
	ino       uint64
	mtimeSec  int64
	mtimeNsec int64
	mode      uint32
	uid       uint32
}

type agyFileStamp struct {
	present   bool
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
	mode      uint32
	uid       uint32
}

type agyNamedFileStamp struct {
	name  string
	stamp agyFileStamp
}

// AgyTrustStamp snapshots all AGY trust dirs and JSON files for cache invalidation
// and pre/post TOCTOU verification.
type AgyTrustStamp struct {
	cliDir       agyDirStamp
	settingsFile agyFileStamp
	configDir    agyDirStamp
	projectsDir  agyDirStamp
	projectFiles []agyNamedFileStamp
}

func (a AgyTrustStamp) Equal(b AgyTrustStamp) bool {
	return a.cliDir == b.cliDir &&
		a.settingsFile == b.settingsFile &&
		a.configDir == b.configDir &&
		a.projectsDir == b.projectsDir &&
		slices.Equal(a.projectFiles, b.projectFiles)
}

// AgyTrustStore holds the union of trusted workspace roots from AGY's
// `antigravity-cli/settings.json` and `config/projects/*.json`.
type AgyTrustStore struct {
	trustedRoots map[string]struct{}
}

// Lookup performs nearest-ancestor matching against AGY trusted roots.
func (s *AgyTrustStore) Lookup(cwd string) (model.TrustState, string, error) {
	matched := ""
	if err := walkPathAncestors(cwd, func(cur string) bool {
		if _, found := s.trustedRoots[cur]; found {
			matched = cur
			return true
		}
		return false
	}); err != nil {
		return model.TrustUnknown, "", err
	}
	if matched != "" {
		return model.TrustTrusted, matched, nil
	}
	return model.TrustUnknown, "", nil
}

func parseAgySettingsJSON(raw []byte) ([]string, error) {
	body, err := prepareTrustJSONBytes(raw, maxHostTrustJSONBytes)
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, ErrInvalidEvidence
	}
	rawList, exists := obj["trustedWorkspaces"]
	if !exists || bytes.Equal(bytes.TrimSpace(rawList), []byte("null")) {
		return nil, nil
	}
	var items []string
	if err := json.Unmarshal(rawList, &items); err != nil {
		return nil, ErrInvalidEvidence
	}
	var roots []string
	for _, text := range items {
		if norm, ok := normalizeLexicalAbsolute(text); ok {
			roots = append(roots, norm)
		} else if norm, ok := DecodeFileURI(text); ok {
			roots = append(roots, norm)
		}
	}
	return roots, nil
}

func parseAgyProjectJSON(raw []byte) ([]string, error) {
	body, err := prepareTrustJSONBytes(raw, maxHostTrustJSONBytes)
	if err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return nil, ErrInvalidEvidence
	}
	rawPR, exists := root["projectResources"]
	if !exists {
		return nil, nil
	}
	var pr map[string]json.RawMessage
	if err := json.Unmarshal(rawPR, &pr); err != nil || pr == nil {
		return nil, nil
	}
	rawResources, exists := pr["resources"]
	if !exists || bytes.Equal(bytes.TrimSpace(rawResources), []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawResources, &items); err != nil {
		return nil, ErrInvalidEvidence
	}
	var out []string
	for _, item := range items {
		var entry struct {
			FolderURI string `json:"folderUri"`
			GitFolder *struct {
				FolderURI string `json:"folderUri"`
			} `json:"gitFolder"`
		}
		if json.Unmarshal(item, &entry) != nil {
			continue
		}
		if p, ok := DecodeFileURI(entry.FolderURI); ok {
			out = append(out, p)
		}
		if entry.GitFolder != nil {
			if p, ok := DecodeFileURI(entry.GitFolder.FolderURI); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func agyTrustRootsFromConfig(configRoot string) (cliDir, configDir string) {
	switch filepath.Base(configRoot) {
	case "config":
		if parent := filepath.Dir(configRoot); parent != configRoot {
			cliDir = filepath.Join(parent, "antigravity-cli")
		}
		configDir = configRoot
	case "antigravity-cli":
		cliDir = configRoot
		if parent := filepath.Dir(configRoot); parent != configRoot {
			configDir = filepath.Join(parent, "config")
		}
	default:
		cliDir = filepath.Join(configRoot, "antigravity-cli")
		configDir = filepath.Join(configRoot, "config")
	}
	return cliDir, configDir
}

type agyCacheKey struct {
	cliDir    string
	configDir string
}

type cachedAgyTrust struct {
	store        *AgyTrustStore
	evidenceRefs []string
}

var globalAgyTrustCache = NewStampCache[agyCacheKey, AgyTrustStamp, cachedAgyTrust](
	maxTrustCacheEntries,
	func(a, b AgyTrustStamp) bool { return a.Equal(b) },
)

type agyTrustVisitor struct {
	onCLIDir      func(st *unix.Stat_t, settingsPath string) error
	onConfigDir   func(st *unix.Stat_t)
	onProjectsDir func(st *unix.Stat_t)
	onProjectFile func(name, fullPath string) error
}

func walkAgyTrustRoots(ctx context.Context, cliDir, configDir string, euid uint32, v agyTrustVisitor) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrProbeUnavailable
	}
	if cliDir != "" {
		dirSt, exists, err := checkSafeOptionalDirBoundary(cliDir, euid)
		if err != nil {
			return err
		}
		if exists && v.onCLIDir != nil {
			if err := v.onCLIDir(&dirSt, filepath.Join(cliDir, "settings.json")); err != nil {
				return err
			}
		}
	}
	if configDir != "" {
		cfgSt, exists, err := checkSafeOptionalDirBoundary(configDir, euid)
		if err != nil {
			return err
		}
		if exists {
			if v.onConfigDir != nil {
				v.onConfigDir(&cfgSt)
			}
			projectsPath := filepath.Join(configDir, "projects")
			projSt, pExists, pErr := checkSafeOptionalStat(projectsPath, unix.S_IFDIR, euid)
			if pErr != nil {
				return pErr
			}
			if pExists {
				if v.onProjectsDir != nil {
					v.onProjectsDir(&projSt)
				}
				if v.onProjectFile != nil {
					if err := forEachSafeProjectJSON(ctx, projectsPath, maxAgyProjectFiles, v.onProjectFile); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// ProbeAgyTrustStamp probes all AGY trust directories and JSON files while
// enforcing ownership (uid == euid), mode&0o022 == 0, non-symlink ancestors/files,
// MAX_PROJECT_FILES, and context deadline.
func ProbeAgyTrustStamp(ctx context.Context, cliDir, configDir string) (AgyTrustStamp, []string, error) {
	euid := uint32(os.Geteuid())
	var (
		stamp AgyTrustStamp
		refs  []string
	)
	err := walkAgyTrustRoots(ctx, cliDir, configDir, euid, agyTrustVisitor{
		onCLIDir: func(dirSt *unix.Stat_t, settingsPath string) error {
			stamp.cliDir = makeAgyDirStamp(dirSt)
			fSt, fExists, fErr := checkSafeOptionalStat(settingsPath, unix.S_IFREG, euid)
			if fErr != nil {
				return fErr
			}
			if fExists {
				refs = append(refs, fmt.Sprintf("agy_trust_settings:%d:%d", fSt.Dev, fSt.Ino))
				stamp.settingsFile = makeAgyFileStamp(&fSt)
			}
			return nil
		},
		onConfigDir: func(cfgSt *unix.Stat_t) { stamp.configDir = makeAgyDirStamp(cfgSt) },
		onProjectsDir: func(projSt *unix.Stat_t) {
			refs = append(refs, fmt.Sprintf("agy_trust_projects:%d:%d", projSt.Dev, projSt.Ino))
			stamp.projectsDir = makeAgyDirStamp(projSt)
		},
		onProjectFile: func(name, fullPath string) error {
			fSt, fExists, fErr := checkSafeOptionalStat(fullPath, unix.S_IFREG, euid)
			if fErr != nil || !fExists {
				return ErrInvalidEvidence
			}
			stamp.projectFiles = append(stamp.projectFiles, agyNamedFileStamp{
				name:  name,
				stamp: makeAgyFileStamp(&fSt),
			})
			return nil
		},
	})
	if err != nil {
		return AgyTrustStamp{}, nil, err
	}
	slices.SortFunc(stamp.projectFiles, func(a, b agyNamedFileStamp) int {
		return strings.Compare(a.name, b.name)
	})
	return stamp, refs, nil
}

func readAgyTrustStoreFromRoots(ctx context.Context, cliDir, configDir string) (*AgyTrustStore, error) {
	euid := uint32(os.Geteuid())
	store := &AgyTrustStore{trustedRoots: make(map[string]struct{})}
	addParsed := func(path string, required bool, parse func([]byte) ([]string, error)) error {
		data, found, err := readSafeOptionalBoundedOwnerFile(path, euid, maxHostTrustJSONBytes)
		if err != nil || (!found && required) {
			return ErrInvalidEvidence
		}
		if !found {
			return nil
		}
		roots, err := parse(data)
		if err != nil {
			return err
		}
		for _, r := range roots {
			store.trustedRoots[r] = struct{}{}
		}
		return nil
	}
	err := walkAgyTrustRoots(ctx, cliDir, configDir, euid, agyTrustVisitor{
		onCLIDir: func(_ *unix.Stat_t, settingsPath string) error {
			return addParsed(settingsPath, false, parseAgySettingsJSON)
		},
		onProjectFile: func(_, fullPath string) error {
			return addParsed(fullPath, true, parseAgyProjectJSON)
		},
	})
	if err != nil {
		return nil, err
	}
	return store, nil
}

// ReadAgyRepositoryTrustAt reads AGY trust settings & projects using stamp caching
// and TOCTOU verification.
func ReadAgyRepositoryTrustAt(ctx context.Context, adapterRoot, repoPath string) model.TrustEvidence {
	if repoPath == "" || (ctx != nil && ctx.Err() != nil) {
		return unknownTrustEvidence()
	}
	cliDir, configDir := agyTrustRootsFromConfig(adapterRoot)
	key := agyCacheKey{cliDir: cliDir, configDir: configDir}

	stampBefore, refs, err := ProbeAgyTrustStamp(ctx, cliDir, configDir)
	if err != nil || len(refs) == 0 {
		globalAgyTrustCache.Evict(key)
		return unknownTrustEvidence()
	}
	cached, hit := globalAgyTrustCache.GetIfFresh(key, stampBefore)
	if !hit {
		store, err := readAgyTrustStoreFromRoots(ctx, cliDir, configDir)
		if err != nil {
			globalAgyTrustCache.Evict(key)
			return unknownTrustEvidence()
		}
		stampAfter, _, err := ProbeAgyTrustStamp(ctx, cliDir, configDir)
		if err != nil || !stampAfter.Equal(stampBefore) {
			globalAgyTrustCache.Evict(key)
			return unknownTrustEvidence()
		}
		cached = cachedAgyTrust{store: store, evidenceRefs: refs}
		globalAgyTrustCache.Insert(key, stampBefore, cached)
	}
	state, _, err := cached.store.Lookup(repoPath)
	if err != nil {
		return unknownTrustEvidence()
	}
	return model.TrustEvidence{
		State:                   state,
		CanonicalRepositoryPath: repoPath,
		HostKind:                "agy",
		EvidenceRefs:            slices.Clone(cached.evidenceRefs),
	}
}

func readSafeOptionalBoundedOwnerFile(path string, euid uint32, maxBytes int64) ([]byte, bool, error) {
	fd, err := openNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false, nil
		}
		return nil, false, ErrInvalidEvidence
	}
	defer unix.Close(fd)

	var before unix.Stat_t
	if err := fstatNoEINTR(fd, &before); err != nil {
		return nil, false, ErrInvalidEvidence
	}
	if !isSafeOwnedStat(&before, unix.S_IFREG, euid) || before.Size < 0 || before.Size > maxBytes {
		return nil, false, ErrInvalidEvidence
	}
	data, err := readAllFD(fd, maxBytes+1)
	if err != nil || int64(len(data)) > maxBytes || int64(len(data)) != before.Size {
		return nil, false, ErrInvalidEvidence
	}
	var afterFD, afterPath unix.Stat_t
	if err := fstatNoEINTR(fd, &afterFD); err != nil {
		return nil, false, ErrInvalidEvidence
	}
	if err := lstatNoEINTR(path, &afterPath); err != nil {
		return nil, false, ErrInvalidEvidence
	}
	if !isSafeOwnedStat(&afterPath, unix.S_IFREG, euid) ||
		!sameStatSnapshot(&before, &afterFD) || !sameStatSnapshot(&before, &afterPath) {
		return nil, false, ErrInvalidEvidence
	}
	return data, true, nil
}

func sameStatSnapshot(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev &&
		a.Ino == b.Ino &&
		a.Size == b.Size &&
		a.Mtim == b.Mtim &&
		a.Ctim == b.Ctim
}

func makeAgyDirStamp(st *unix.Stat_t) agyDirStamp {
	return agyDirStamp{
		present:   true,
		dev:       st.Dev,
		ino:       st.Ino,
		mtimeSec:  int64(st.Mtim.Sec),
		mtimeNsec: int64(st.Mtim.Nsec),
		mode:      st.Mode,
		uid:       st.Uid,
	}
}

func makeAgyFileStamp(st *unix.Stat_t) agyFileStamp {
	return agyFileStamp{
		present:   true,
		dev:       st.Dev,
		ino:       st.Ino,
		size:      st.Size,
		mtimeSec:  int64(st.Mtim.Sec),
		mtimeNsec: int64(st.Mtim.Nsec),
		ctimeSec:  int64(st.Ctim.Sec),
		ctimeNsec: int64(st.Ctim.Nsec),
		mode:      st.Mode,
		uid:       st.Uid,
	}
}
