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

const (
	maxAgyTrustFileBytes = 1024 * 1024
	maxAgyProjectFiles   = 512
)

// DecodeFileURI safely decodes a local `file://` URI into a lexical absolute path,
// rejecting remote hosts, query/fragment, backslashes, NUL/slash/backslash/control
// percent-escapes, and raw or percent-encoded `.`/`..` traversal segments.
func DecodeFileURI(raw string) (string, bool) {
	if raw == "" || len(raw) > maxLocatorBytes || !utf8.ValidString(raw) {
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
	if strings.HasPrefix(rest, "localhost/") {
		rawPath = rest[len("localhost"):]
	} else if strings.HasPrefix(rest, "/") {
		rawPath = rest
	} else {
		return "", false
	}
	if !strings.HasPrefix(rawPath, "/") || hasUnsafeURIEscapes(rawPath) {
		return "", false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		lower := strings.ToLower(seg)
		unescaped := strings.ReplaceAll(lower, "%2e", ".")
		if unescaped == "." || unescaped == ".." {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "file" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	if parsed.Host != "" && parsed.Host != "localhost" {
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
	norm, ok := normalizeLexicalAbsolute(cwd)
	if !ok {
		return model.TrustUnknown, "", ErrInvalidInput
	}
	cur := norm
	for {
		if _, found := s.trustedRoots[cur]; found {
			return model.TrustTrusted, cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return model.TrustUnknown, "", nil
}

func parseAgySettingsJSON(raw []byte) ([]string, error) {
	if len(raw) > maxAgyTrustFileBytes || !utf8.Valid(raw) {
		return nil, ErrInvalidEvidence
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, ErrInvalidEvidence
	}
	rawList, exists := obj["trustedWorkspaces"]
	if !exists || bytes.Equal(bytes.TrimSpace(rawList), []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(rawList, &items); err != nil {
		return nil, ErrInvalidEvidence
	}
	var roots []string
	for _, item := range items {
		var text string
		if err := json.Unmarshal(item, &text); err != nil {
			return nil, ErrInvalidEvidence
		}
		if norm, ok := normalizeLexicalAbsolute(text); ok {
			roots = append(roots, norm)
		} else if norm, ok := DecodeFileURI(text); ok {
			roots = append(roots, norm)
		}
	}
	return roots, nil
}

func parseAgyProjectJSON(raw []byte) ([]string, error) {
	if len(raw) > maxAgyTrustFileBytes || !utf8.Valid(raw) {
		return nil, ErrInvalidEvidence
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return nil, ErrInvalidEvidence
	}
	pr, ok := root["projectResources"].(map[string]any)
	if !ok {
		return nil, nil
	}
	rawResources, exists := pr["resources"]
	if !exists || rawResources == nil {
		return nil, nil
	}
	items, ok := rawResources.([]any)
	if !ok {
		return nil, ErrInvalidEvidence
	}
	var out []string
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if uri, ok := obj["folderUri"].(string); ok {
			if p, ok := DecodeFileURI(uri); ok {
				out = append(out, p)
			}
		}
		if gf, ok := obj["gitFolder"].(map[string]any); ok {
			if uri, ok := gf["folderUri"].(string); ok {
				if p, ok := DecodeFileURI(uri); ok {
					out = append(out, p)
				}
			}
		}
	}
	return out, nil
}

func agyTrustRootsFromConfig(configRoot string) (cliDir, configDir string) {
	switch filepath.Base(configRoot) {
	case "config":
		parent := filepath.Dir(configRoot)
		if parent != configRoot {
			cliDir = filepath.Join(parent, "antigravity-cli")
		}
		configDir = configRoot
	case "antigravity-cli":
		cliDir = configRoot
		parent := filepath.Dir(configRoot)
		if parent != configRoot {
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

// ProbeAgyTrustStamp probes all AGY trust directories and JSON files while
// enforcing ownership (uid == euid), mode&0o022 == 0, non-symlink ancestors/files,
// MAX_PROJECT_FILES, and context deadline.
func ProbeAgyTrustStamp(ctx context.Context, cliDir, configDir string) (AgyTrustStamp, []string, error) {
	if ctx != nil && ctx.Err() != nil {
		return AgyTrustStamp{}, nil, ErrProbeUnavailable
	}
	euid := uint32(os.Geteuid())
	var (
		stamp AgyTrustStamp
		refs  []string
	)

	if cliDir != "" {
		dirSt, exists, err := checkSafeOptionalDirBoundary(cliDir, euid)
		if err != nil {
			return AgyTrustStamp{}, nil, err
		}
		if exists {
			stamp.cliDir = makeAgyDirStamp(&dirSt)
			fSt, fExists, fErr := checkSafeOptionalFile(filepath.Join(cliDir, "settings.json"), euid)
			if fErr != nil {
				return AgyTrustStamp{}, nil, fErr
			}
			if fExists {
				refs = append(refs, fmt.Sprintf("agy_trust_settings:%d:%d", fSt.Dev, fSt.Ino))
				stamp.settingsFile = makeAgyFileStamp(&fSt)
			}
		}
	}

	if configDir != "" {
		cfgSt, exists, err := checkSafeOptionalDirBoundary(configDir, euid)
		if err != nil {
			return AgyTrustStamp{}, nil, err
		}
		if exists {
			stamp.configDir = makeAgyDirStamp(&cfgSt)
			projectsPath := filepath.Join(configDir, "projects")
			projSt, pExists, pErr := checkSafeOptionalDir(projectsPath, euid)
			if pErr != nil {
				return AgyTrustStamp{}, nil, pErr
			}
			if pExists {
				refs = append(refs, fmt.Sprintf("agy_trust_projects:%d:%d", projSt.Dev, projSt.Ino))
				stamp.projectsDir = makeAgyDirStamp(&projSt)
				entries, err := os.ReadDir(projectsPath)
				if err != nil {
					return AgyTrustStamp{}, nil, ErrInvalidEvidence
				}
				for _, entry := range entries {
					if ctx != nil && ctx.Err() != nil {
						return AgyTrustStamp{}, nil, ErrProbeUnavailable
					}
					name := entry.Name()
					if filepath.Ext(name) != ".json" {
						continue
					}
					if !utf8.ValidString(name) {
						return AgyTrustStamp{}, nil, ErrInvalidEvidence
					}
					if len(stamp.projectFiles) >= maxAgyProjectFiles {
						return AgyTrustStamp{}, nil, ErrInvalidEvidence
					}
					fSt, fExists, fErr := checkSafeOptionalFile(filepath.Join(projectsPath, name), euid)
					if fErr != nil || !fExists {
						return AgyTrustStamp{}, nil, ErrInvalidEvidence
					}
					stamp.projectFiles = append(stamp.projectFiles, agyNamedFileStamp{
						name:  name,
						stamp: makeAgyFileStamp(&fSt),
					})
				}
				slices.SortFunc(stamp.projectFiles, func(a, b agyNamedFileStamp) int {
					return strings.Compare(a.name, b.name)
				})
			}
		}
	}

	return stamp, refs, nil
}

func readAgyTrustStoreFromRoots(ctx context.Context, cliDir, configDir string) (*AgyTrustStore, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ErrProbeUnavailable
	}
	euid := uint32(os.Geteuid())
	store := &AgyTrustStore{trustedRoots: make(map[string]struct{})}

	if cliDir != "" {
		_, exists, err := checkSafeOptionalDirBoundary(cliDir, euid)
		if err != nil {
			return nil, err
		}
		if exists {
			data, found, err := readSafeOptionalBoundedOwnerFile(filepath.Join(cliDir, "settings.json"), euid, maxAgyTrustFileBytes)
			if err != nil {
				return nil, err
			}
			if found {
				roots, err := parseAgySettingsJSON(data)
				if err != nil {
					return nil, err
				}
				for _, r := range roots {
					store.trustedRoots[r] = struct{}{}
				}
			}
		}
	}

	if configDir != "" {
		_, exists, err := checkSafeOptionalDirBoundary(configDir, euid)
		if err != nil {
			return nil, err
		}
		if exists {
			projectsPath := filepath.Join(configDir, "projects")
			_, pExists, err := checkSafeOptionalDirBoundary(projectsPath, euid)
			if err != nil {
				return nil, err
			}
			if pExists {
				entries, err := os.ReadDir(projectsPath)
				if err != nil {
					return nil, ErrInvalidEvidence
				}
				jsonCount := 0
				for _, entry := range entries {
					if ctx != nil && ctx.Err() != nil {
						return nil, ErrProbeUnavailable
					}
					name := entry.Name()
					if filepath.Ext(name) != ".json" {
						continue
					}
					jsonCount++
					if jsonCount > maxAgyProjectFiles {
						return nil, ErrInvalidEvidence
					}
					data, found, err := readSafeOptionalBoundedOwnerFile(filepath.Join(projectsPath, name), euid, maxAgyTrustFileBytes)
					if err != nil || !found {
						return nil, ErrInvalidEvidence
					}
					roots, err := parseAgyProjectJSON(data)
					if err != nil {
						return nil, err
					}
					for _, r := range roots {
						store.trustedRoots[r] = struct{}{}
					}
				}
			}
		}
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

func checkSafeOptionalDirBoundary(dir string, euid uint32) (unix.Stat_t, bool, error) {
	if _, ok := normalizeLexicalAbsolute(dir); !ok {
		return unix.Stat_t{}, false, ErrInvalidInput
	}
	if !ancestorsAreRealDirs(dir, true) {
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	return checkSafeOptionalDir(dir, euid)
}

func checkSafeOptionalDir(dir string, euid uint32) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	err := lstatNoEINTR(dir, &st)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, false, nil
		}
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o022 != 0 {
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	return st, true, nil
}

func checkSafeOptionalFile(path string, euid uint32) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	err := lstatNoEINTR(path, &st)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, false, nil
		}
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != euid || st.Mode&0o022 != 0 {
		return unix.Stat_t{}, false, ErrInvalidEvidence
	}
	return st, true, nil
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
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != euid || before.Mode&0o022 != 0 {
		return nil, false, ErrInvalidEvidence
	}
	if before.Size < 0 || before.Size > maxBytes {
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
	if afterPath.Mode&unix.S_IFMT != unix.S_IFREG || afterPath.Uid != euid || afterPath.Mode&0o022 != 0 {
		return nil, false, ErrInvalidEvidence
	}
	if !sameStatSnapshot(&before, &afterFD) || !sameStatSnapshot(&before, &afterPath) {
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
