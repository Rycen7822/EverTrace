package repo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

const (
	maxTrustCacheEntries     = 16
	maxConfinedTrustFileSize = 256 * 1024
)

// SessionImportPolicy mirrors EverTrace's SessionImportConfig path policy gate
// evaluated in Stage 1 of RepositoryReadAuthority BEFORE host trust or default trust.
type SessionImportPolicy struct {
	OptInOnly    bool
	IncludePaths []string
	ExcludePaths []string
}

// AllowsWorkspacePath evaluates the policy using the current process HOME.
func (p *SessionImportPolicy) AllowsWorkspacePath(workspace string) bool {
	return p.AllowsWorkspacePathWithHome(workspace, os.Getenv("HOME"))
}

// AllowsWorkspacePathWithHome evaluates exclude_paths, opt_in_only, and
// include_paths on path-component boundaries (matching Rust SessionImportConfig).
func (p *SessionImportPolicy) AllowsWorkspacePathWithHome(workspace, home string) bool {
	if p == nil {
		return true
	}
	if workspace == "" {
		return !p.OptInOnly
	}
	normWS, ok := normalizePolicyPath(workspace, home)
	if !ok {
		return false
	}
	for _, pat := range p.ExcludePaths {
		normPat, ok := normalizePolicyPath(pat, home)
		if !ok {
			return false
		}
		if pathHasComponentPrefix(normWS, normPat) {
			return false
		}
	}
	if !p.OptInOnly {
		return true
	}
	for _, pat := range p.IncludePaths {
		normPat, ok := normalizePolicyPath(pat, home)
		if ok && pathHasComponentPrefix(normWS, normPat) {
			return true
		}
	}
	return false
}

func normalizePolicyPath(value, home string) (string, bool) {
	if value == "" || !utf8.ValidString(value) {
		return "", false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	var expanded string
	switch {
	case value == "~":
		if home == "" {
			return "", false
		}
		expanded = home
	case strings.HasPrefix(value, "~/"):
		if home == "" {
			return "", false
		}
		expanded = filepath.Join(home, value[2:])
	case strings.HasPrefix(value, "/"):
		expanded = value
	default:
		return "", false
	}
	if !strings.HasPrefix(expanded, "/") {
		return "", false
	}
	var parts []string
	for _, seg := range strings.Split(expanded, "/") {
		switch seg {
		case "", ".":
		case "..":
			return "", false
		default:
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/", true
	}
	return "/" + strings.Join(parts, "/"), true
}

func normalizeLexicalAbsolute(raw string) (string, bool) {
	if raw == "" || len(raw) > maxLocatorBytes || raw[0] != '/' || !utf8.ValidString(raw) {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		switch seg {
		case "":
		case ".", "..":
			return "", false
		default:
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/", true
	}
	return "/" + strings.Join(parts, "/"), true
}

func pathHasComponentPrefix(path, prefix string) bool {
	if path == "" || prefix == "" || path[0] != '/' || prefix[0] != '/' {
		return false
	}
	if prefix == "/" || path == prefix {
		return true
	}
	return len(path) > len(prefix) && strings.HasPrefix(path, prefix) && path[len(prefix)] == '/'
}

// CombineTrust merges two TrustEvidence values with strict precedence:
// Untrusted > Trusted > Unknown. An explicit Untrusted in ANY host always wins.
func CombineTrust(left, right model.TrustEvidence) model.TrustEvidence {
	canonPath := left.CanonicalRepositoryPath
	if canonPath == "" {
		canonPath = right.CanonicalRepositoryPath
	}
	if left.State == model.TrustUntrusted || right.State == model.TrustUntrusted {
		var refs []string
		if left.State == model.TrustUntrusted {
			refs = append(refs, left.EvidenceRefs...)
		}
		if right.State == model.TrustUntrusted {
			refs = append(refs, right.EvidenceRefs...)
		}
		return model.TrustEvidence{
			State:                   model.TrustUntrusted,
			CanonicalRepositoryPath: canonPath,
			EvidenceRefs:            refs,
		}
	}
	if left.State == model.TrustTrusted || right.State == model.TrustTrusted {
		var refs []string
		if left.State == model.TrustTrusted {
			refs = append(refs, left.EvidenceRefs...)
		}
		if right.State == model.TrustTrusted {
			refs = append(refs, right.EvidenceRefs...)
		}
		return model.TrustEvidence{
			State:                   model.TrustTrusted,
			CanonicalRepositoryPath: canonPath,
			EvidenceRefs:            refs,
		}
	}
	refs := make([]string, 0, len(left.EvidenceRefs)+len(right.EvidenceRefs))
	refs = append(refs, left.EvidenceRefs...)
	refs = append(refs, right.EvidenceRefs...)
	return model.TrustEvidence{
		State:                   model.TrustUnknown,
		CanonicalRepositoryPath: canonPath,
		EvidenceRefs:            refs,
	}
}

func unknownTrustEvidence() model.TrustEvidence {
	return model.TrustEvidence{State: model.TrustUnknown}
}

// StampCache is a thread-safe bounded cache keyed by K and validated against a
// full filesystem stamp S (max 16 entries, matching Rust BoundedStampCache).
type StampCache[K comparable, S any, V any] struct {
	mu      sync.Mutex
	maxSize int
	equal   func(a, b S) bool
	entries map[K]stampCacheEntry[S, V]
}

type stampCacheEntry[S any, V any] struct {
	stamp S
	value V
}

func NewStampCache[K comparable, S any, V any](maxSize int, equal func(a, b S) bool) *StampCache[K, S, V] {
	if maxSize <= 0 {
		maxSize = maxTrustCacheEntries
	}
	return &StampCache[K, S, V]{
		maxSize: maxSize,
		equal:   equal,
		entries: make(map[K]stampCacheEntry[S, V], maxSize),
	}
}

func (c *StampCache[K, S, V]) GetIfFresh(key K, stamp S) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok || !c.equal(ent.stamp, stamp) {
		var zero V
		return zero, false
	}
	return ent.value, true
}

func (c *StampCache[K, S, V]) Insert(key K, stamp S, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		clear(c.entries)
	}
	c.entries[key] = stampCacheEntry[S, V]{stamp: stamp, value: value}
}

func (c *StampCache[K, S, V]) Evict(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

func (c *StampCache[K, S, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
}

type trustFileCacheKey struct {
	root string
	name string
}

type trustFileStamp struct {
	rootDev   uint64
	rootIno   uint64
	rootMode  uint32
	fileDev   uint64
	fileIno   uint64
	fileSize  int64
	mtimeSec  int64
	mtimeNsec int64
	fileMode  uint32
	fileUID   uint32
}

type cachedTrustFile struct {
	bytes    []byte
	identity security.FileIdentity
}

var globalTrustFileCache = NewStampCache[trustFileCacheKey, trustFileStamp, cachedTrustFile](
	maxTrustCacheEntries,
	func(a, b trustFileStamp) bool { return a == b },
)

// ResetTrustCaches clears all process-wide trust stamp caches (for testing).
func ResetTrustCaches() {
	globalTrustFileCache.Clear()
	globalAgyTrustCache.Clear()
}

func ancestorsAreRealDirs(path string, allowMissing bool) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	cur := filepath.Clean(path)
	for {
		var st unix.Stat_t
		err := lstatNoEINTR(cur, &st)
		if err != nil {
			if allowMissing && errors.Is(err, unix.ENOENT) {
				parent := filepath.Dir(cur)
				if parent == cur {
					return true
				}
				cur = parent
				continue
			}
			return false
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return true
		}
		cur = parent
	}
}

func readConfinedOwnerFile(ctx context.Context, adapterRoot, fileName string) (cachedTrustFile, bool) {
	if ctx != nil && ctx.Err() != nil {
		return cachedTrustFile{}, false
	}
	key := trustFileCacheKey{root: adapterRoot, name: fileName}
	if _, ok := normalizeLexicalAbsolute(adapterRoot); !ok || !ancestorsAreRealDirs(adapterRoot, false) {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}
	var rootSt, fileSt unix.Stat_t
	if err := lstatNoEINTR(adapterRoot, &rootSt); err != nil {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}
	filePath := filepath.Join(adapterRoot, fileName)
	if err := lstatNoEINTR(filePath, &fileSt); err != nil {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}
	euid := uint32(os.Geteuid())
	if rootSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
		fileSt.Mode&unix.S_IFMT != unix.S_IFREG ||
		fileSt.Uid != euid ||
		fileSt.Mode&0o022 != 0 {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}

	stamp := trustFileStamp{
		rootDev:   rootSt.Dev,
		rootIno:   rootSt.Ino,
		rootMode:  rootSt.Mode,
		fileDev:   fileSt.Dev,
		fileIno:   fileSt.Ino,
		fileSize:  fileSt.Size,
		mtimeSec:  int64(fileSt.Mtim.Sec),
		mtimeNsec: int64(fileSt.Mtim.Nsec),
		fileMode:  fileSt.Mode,
		fileUID:   fileSt.Uid,
	}
	if hit, ok := globalTrustFileCache.GetIfFresh(key, stamp); ok {
		return hit, true
	}

	confined, err := security.OpenExternalSource(adapterRoot)
	if err != nil {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}
	defer confined.Close()

	data, id, err := confined.ReadFile(ctx, fileName, security.ReadLimits{
		SingleFileRemaining:     maxConfinedTrustFileSize,
		UntrackedTotalRemaining: maxConfinedTrustFileSize,
		BundleRemaining:         maxConfinedTrustFileSize,
	})
	if err != nil {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}

	var afterSt unix.Stat_t
	if err := lstatNoEINTR(filePath, &afterSt); err != nil ||
		afterSt.Mode&unix.S_IFMT != unix.S_IFREG ||
		afterSt.Uid != euid ||
		afterSt.Mode&0o022 != 0 ||
		afterSt.Dev != id.Dev ||
		afterSt.Ino != id.Ino ||
		afterSt.Size != id.Size ||
		confined.Revalidate() != nil {
		globalTrustFileCache.Evict(key)
		return cachedTrustFile{}, false
	}

	afterStamp := trustFileStamp{
		rootDev:   rootSt.Dev,
		rootIno:   rootSt.Ino,
		rootMode:  rootSt.Mode,
		fileDev:   afterSt.Dev,
		fileIno:   afterSt.Ino,
		fileSize:  afterSt.Size,
		mtimeSec:  int64(afterSt.Mtim.Sec),
		mtimeNsec: int64(afterSt.Mtim.Nsec),
		fileMode:  afterSt.Mode,
		fileUID:   afterSt.Uid,
	}
	res := cachedTrustFile{bytes: data, identity: id}
	globalTrustFileCache.Insert(key, afterStamp, res)
	return res, true
}
